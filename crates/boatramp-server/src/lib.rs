//! boatramp HTTP server + publishing API.
//!
//! The server is backend-agnostic: it is handed a [`DeployStore`] (blobs in any
//! [`boatramp_core::Storage`], metadata in any [`boatramp_core::kv::KvStore`])
//! and exposes:
//!
//! - a **publishing API** used by `boatramp sync` — negotiate a manifest,
//!   upload missing blobs (streamed), then atomically activate;
//! - **public serving** of the currently-active deployment for each site.
//!
//! Every byte path streams: uploads flow request→backend, downloads flow
//! backend→response, and only small manifests are ever held in memory.

// Bumped from the default 128: the v0.76.0 run-streaming async/stream type-graph pushes the auto-trait
// (`Send`) solver past 128 when proving the spawned-future bound in `splice.rs` under the full feature
// set (E0275 "overflow evaluating" — a depth limit, not a cycle). 256 gives headroom.
#![recursion_limit = "256"]

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, RawQuery, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Extension, Json, Router};
use boatramp_core::access::{AccessConfig, BasicAuth};
use boatramp_core::authz::{GrantedRole, TokenMeta};
use boatramp_core::config::{DeployConfig, SiteConfig};
use boatramp_core::cose::{self, Claims, Signer};
use boatramp_core::deploy::{
    DeployMetaInput, DeployStore, FileEntry, GcOptions, GcReport, Manifest,
};
use boatramp_core::matcher::Pattern;
use boatramp_core::route::{self, Outcome};
use boatramp_core::{DeployError, StorageError};
use futures::StreamExt;
use serde::{Deserialize, Serialize};

mod admin_api;
/// Cold-start cap-req 09: the cluster-authenticated AOT artifact wire frame (MAC + verify
/// + key derivation). Public so the node can derive the cluster AOT MAC key where it
/// unseals the cluster secret.
pub mod aot;
/// Cap-req 10: zero-copy blob-ref handler responses — the host swaps an empty guest response
/// carrying `x-boatramp-blob-ref` for a sendfile/stream body from the guest's confined blob scope.
/// Gated with its only caller (`handler_dispatch`) — it references the handler blob binding.
#[cfg(feature = "handlers")]
mod blob_ref;
pub mod blob_shim;
pub mod kv_shim;
pub mod messaging_shim;
mod shim_port;
mod shim_token;
pub mod sql_shim;
#[cfg(feature = "oidc")]
pub(crate) use admin_api::auth_exchange;
#[cfg(feature = "blob-upload")]
pub(crate) use admin_api::blob_mint_upload;
pub(crate) use admin_api::{
    DevMessagingBind, activate_deployment, cert_status, clone_from, clone_manifest, clone_stream,
    compute_dev_bind_blob, compute_dev_bind_messaging, compute_dns, compute_dns_resolve,
    compute_exec, compute_ipam, compute_netdiag, compute_reap, compute_reconcile, compute_restart,
    compute_set_health, compute_status, create_deployment, current_deployment, database_status,
    db_leftover_action, db_leftovers_list, declare_database, delete_compute, delete_compute_volume,
    delete_operator_registry_auth, delete_project_backend_policy, delete_project_log_redaction,
    delete_project_tenancy, delete_site, drop_database, drop_user, ensure_database, ensure_user,
    get_compute, get_daemon_config, get_database, get_deployment, get_project_backend_policy,
    get_project_log_redaction, get_project_tenancy, get_site_config, invalidate_cache,
    kv_stratum_read, kv_stratum_write, list_aliases, list_compute, list_compute_volumes,
    list_databases, list_deployments, list_operator_registry_auth, list_sites, migrate_apply,
    migrate_baseline, migrate_dry_run, migrate_status, project_export, project_import,
    project_prune_apply, project_prune_report, prune_delete, prune_report, put_blob, put_compute,
    put_daemon_config, put_project_tenancy, put_site_config, remove_alias, repair_apply,
    repair_dry_run, restart_database, rollback_daemon_config, scrub_blobs, set_alias,
    set_operator_registry_auth, set_project_backend_policy, set_project_log_redaction, sql_exec,
    sql_move, sql_ping, sql_query, sql_status, undecodable_ack, undecodable_ack_withdraw,
    undecodable_acks_list,
};
#[cfg(feature = "handlers")]
pub(crate) use admin_api::{
    delete_graphql_safelist, delete_graphql_subgraph, get_graphql_supergraph,
    list_graphql_safelist, list_graphql_subgraphs, post_graphql_compose,
    put_graphql_function_subgraph, put_graphql_sql_subgraph, put_graphql_subgraph,
    register_graphql_safelist,
};
/// The server-side controller backing the guest `admin` capability (project self-config).
#[cfg(feature = "admin")]
mod admin_controller;
mod auth;
/// The daemon-mediated blob drain (`POST /api/blob-drain`, v0.6.3): the running node drains its OWN
/// configured `[serve.blob_fallback]` secondary → primary over the control plane (no local/SSH),
/// streaming NDJSON progress. Backs `boatramp blob drain --server <url>`.
mod blob_drain;
pub(crate) use blob_drain::blob_drain as blob_drain_handler;
/// The general blob purge (`POST /api/blob-purge`, System·Admin, v0.6.4) + structured blob
/// transition status (`GET /api/blob-status`, System·Read): a PROVABLY-SAFE-only reclaim
/// (unreferenced GC front door, or the drained-secondary decommission) and a way to query the
/// mid-migration state structurally instead of grepping a startup WARNING.
mod blob_purge;
pub(crate) use blob_purge::{
    blob_purge as blob_purge_handler, blob_reconcile as blob_reconcile_handler,
    blob_status as blob_status_handler, blob_verify as blob_verify_handler,
};
/// The control-plane STORE-layout migration admin surface (`/api/store-migrate/*`, `System·Admin`) —
/// the console wizard's back end for the default-scope re-home. Distinct from the per-project SQL
/// schema migration (`/api/migrate/*`, `Project·Admin`); node-destructive, so node-global System·Admin.
mod store_migrate;
pub(crate) use store_migrate::{
    store_migrate_abort as store_migrate_abort_handler,
    store_migrate_arm as store_migrate_arm_handler,
    store_migrate_status as store_migrate_status_handler,
};
/// The server-side minter backing the guest `blob-upload` capability (S3 external ingress): mints the
/// fleet-signed session token, derives the secret, and shapes the presigned-put | temp-credentials
/// variant.
#[cfg(feature = "blob-upload")]
pub mod blob_upload_minter;
#[cfg(feature = "console")]
pub mod console;
mod content;
mod control_api;
mod control_surface;
/// The node-side email delivery spool (best-effort + durable) backing the `email`
/// guest capability.
#[cfg(feature = "email")]
mod email_spool;
/// The server-side session controller + re-entry driver (PLAN-session-primitive Stage 3).
#[cfg(feature = "session")]
mod session_driver;
/// The KV-backed session store backing the duplex/resumable `session` capability
/// (PLAN-session-primitive Stage 3).
#[cfg(feature = "session")]
mod session_store;
#[cfg(feature = "admin")]
pub use admin_controller::ServerAdminController;
#[cfg(feature = "compression")]
pub(crate) use content::maybe_compress;
pub(crate) use content::multipart_byteranges;
pub(crate) use content::{
    MAX_RANGES, negotiate_encoding, parse_ranges, response_headers, set_content_encoding,
};
#[cfg(all(test, feature = "handlers"))]
use control_api::{BootstrapRequest, CreateJoinTokenRequest, JoinRequest};
pub(crate) use control_api::{
    add_root_anchor, auth_whoami, bootstrap_token, cluster_join, cluster_members, cluster_promote,
    cluster_protocol, cluster_protocol_compact, cluster_protocol_pin, cluster_revoke,
    cluster_rotate_key, create_join_token, create_token, delete_email_profile, delete_secret,
    delete_tenant_secret, get_authz_policy, get_overlay_policy, kv_checkpoint, kv_export,
    kv_import, kv_status, list_email_profiles, list_root_anchors, list_secrets,
    list_tenant_secrets, list_tokens, node_version, overlay_dial, overlay_enroll, overlay_expose,
    overlay_invite, overlay_pair_code, overlay_pair_relay, overlay_services, put_authz_policy,
    put_overlay_policy, remove_root_anchor, revoke_token, set_email_profile, set_secret,
    set_tenant_secret, show_email_profile, test_overlay_policy,
};
#[cfg(feature = "email")]
pub use email_spool::NodeEmailSpool;
mod domain_verify;
pub use domain_verify::{spawn_domain_verify_reconcile, verification_pending_page};
/// The node/system-health ALERTING loop (node-health-alerting Stage 2): leader-gated
/// periodic evaluation + the sealed-secret webhook/email delivery channels.
mod health_alert;
pub use health_alert::{HealthAlertDeps, spawn_health_alert_loop};
pub mod envelope;
#[cfg(feature = "handlers")]
mod graphql_apq;
#[cfg(feature = "handlers")]
mod graphql_cache;
#[cfg(feature = "handlers")]
mod graphql_data;
/// The shared, always-compiled SSRF guard (resolve+pin+`is_global_ip`, pinned no-redirect client),
/// used by the OIDC/JWKS fetch (`graphql_data::token`) and the project-clone pull (`admin_api`).
mod ssrf;
/// The node-wide JWKS freshness policy (two-tier: own vs foreign) + the startup pre-warm entry, so the
/// node (`boatramp-node::handlers`) installs the `[handlers]` JWKS knobs into the token-verification
/// cache once at startup. See [`graphql_data::token`]. The token module is `oidc`-gated, so the export
/// requires both `handlers` and `oidc` (a `handlers`-without-`oidc` server has no JWKS verification).
#[cfg(all(feature = "handlers", feature = "oidc"))]
pub use graphql_data::token::{JwksConfig, JwksTier, prewarm_own_jwks, set_jwks_config};
#[cfg(feature = "handlers")]
mod graphql_federation;
#[cfg(feature = "handlers")]
mod graphql_gateway;
#[cfg(feature = "handlers")]
mod graphql_graphiql;
#[cfg(feature = "handlers")]
mod graphql_guard;
#[cfg(feature = "handlers")]
mod graphql_introspect;
#[cfg(feature = "handlers")]
mod graphql_plan;
#[cfg(feature = "handlers")]
mod graphql_registry;
#[cfg(feature = "handlers")]
mod graphql_root_fields;
#[cfg(feature = "handlers")]
mod graphql_subscription;
#[cfg(feature = "handlers")]
mod handler_cache;
#[cfg(feature = "handlers")]
mod handler_dispatch;
#[cfg(feature = "handlers")]
pub(crate) use handler_dispatch::{
    build_bindings, dispatch_consumer_batch, dispatch_handler, precheck_component, read_blob_bytes,
    read_blob_fully, resolve_secret_env,
};
#[cfg(all(feature = "handlers", test))]
use handler_dispatch::{resolve_env, set_forwarded_headers};
/// Handler-declared triggers, deploy-granted: the function deploy lane's admission + reconcile.
#[cfg(feature = "handlers")]
mod declared_triggers;
mod function_api;
#[cfg(feature = "handlers")]
mod manifest_scan;
#[cfg(all(test, feature = "handlers"))]
use function_api::{AliasBody, DeployFunctionQuery, FunctionUpsert, RollbackBody};
/// Capability-surface types (`boatramp capabilities` / `/api/capabilities`). Ungated — a build
/// without `handlers` still names the vocabulary, it just implements nothing.
pub use function_api::{CapabilityFeature, Lifecycle};
pub(crate) use function_api::{
    alias_function, deploy_function, get_deploy_status, list_functions, remove_function,
    rollback_function,
};
/// The capability **features** this host build implements — the registry a guest's manifest
/// `requires` is admission-checked against, re-exported so `boatramp capabilities` reports the
/// exact same set the deploy gate enforces (PLAN v2). `*_detailed` pairs each with its lifecycle;
/// `component_requires`/`unmet_requires` back the shift-left `capabilities check`.
#[cfg(feature = "handlers")]
pub use function_api::{
    component_requires, host_capability_features, host_capability_features_detailed, unmet_requires,
};
mod gateway;
mod host;
pub(crate) use host::{is_local_host, parse_deploy_host, strip_port};
#[cfg(feature = "http3")]
mod http3;
mod limits;
#[cfg(feature = "handlers")]
mod logs;
#[cfg(feature = "handlers")]
mod metrics;
#[cfg(feature = "oidc")]
mod oidc;
mod operator;
pub(crate) use operator::prometheus_metrics;
#[cfg(feature = "handlers")]
pub(crate) use operator::{
    node_health, node_instance_stats, operator_bus_dlq, operator_bus_dlq_list,
    operator_bus_queue_group, operator_bus_queue_groups, operator_bus_queue_pause,
    operator_bus_queue_peek, operator_bus_queue_policy, operator_bus_queue_purge,
    operator_bus_queue_replay, operator_dlq, operator_dlq_list, operator_function_logs,
    operator_function_logs_stream, operator_handler_stats, operator_logs, operator_logs_stream,
    operator_queue_group, operator_queue_groups, operator_queue_pause, operator_queue_peek,
    operator_queue_policy, operator_queue_purge, operator_queue_replay,
};
// The external, authenticated project-bus CONSUMER surface (PLAN-messaging-consumer-delivery):
// long-poll claim (increment a) + the shared ack/nack side-channel, mounted on the control-plane
// API router behind `require_auth`. Entirely handler-runtime-driven, so `handlers`-gated like the
// `_boatramp/bus` operator surface.
#[cfg(feature = "handlers")]
mod bus_consumer;
#[cfg(feature = "handlers")]
pub(crate) use bus_consumer::{bus_ack, bus_claim, bus_nack, bus_subscribe};
// The durable RUN engine (PLAN-run-streaming P1): the correlation-scoped, resumable run event stream
// built on the v0.74 consumer-delivery core + the `RunStore` seam adapter for the guest binding.
// Gated on `run-streaming` (which implies `handlers`), so the module can reuse the bus-consumer pump.
#[cfg(feature = "run-streaming")]
mod run_stream;
#[cfg(feature = "run-streaming")]
pub(crate) use run_stream::{RunEngine, RunStoreImpl};
// The EXTERNAL run front door (PLAN-run-streaming P2): the authenticated control-plane HTTP routes
// (start / attach-SSE-WS-longpoll / cancel) onto the transport-agnostic `RunEngine`, for non-guest
// clients, with the run-scoped capability token for attach/cancel auth. OFF-by-default posture-gated.
#[cfg(feature = "run-streaming")]
mod run_door;
#[cfg(feature = "run-streaming")]
pub(crate) use run_door::{run_cancel, run_events, run_start};
// The project-bus WEBHOOK SINK (PLAN-messaging-consumer-delivery, increment d): a host-run
// pseudo-consumer that drains a sink's topic and delivers each message as an outbound signed POST to a
// sealed, SSRF-confined destination. Two registration surfaces (runtime `PUT/DELETE .../bus/sinks/{name}`
// + the config-declared `routing.webhook_sinks` block) converge on ONE `WebhookSink` record; the
// drainer loop drives both, reusing the shared durable `pump_until_batch` core from increment (b).
// `handlers`-gated like the rest of the consumer surface.
#[cfg(feature = "handlers")]
mod bus_webhook;
#[cfg(feature = "handlers")]
pub use bus_webhook::{WEBHOOK_DRAIN_TICK, spawn_bus_webhook_drainer};
#[cfg(feature = "handlers")]
pub(crate) use bus_webhook::{bus_sink_delete, bus_sink_put};
mod proxy;
pub use proxy::spawn_compute_reconcile;
pub(crate) use proxy::{
    COMPUTE_WAKE_TIMEOUT, HoldKind, compute_endpoint_regions, compute_endpoints, dispatch_gateway,
    hold_for_ready, hold_kind, proxy,
};
mod splice;
// The unified serving front door: TLS + plaintext accept loops that drive every
// connection through boatramp-http's own h1+h2 stack (replaced hyper/axum_server).
mod http_serve;
pub use http_serve::{
    BoundControlListener, ControlListenTarget, ControlListenerTask, PreboundControlListener,
    ReloadableTls, ServeInput, SniPrepare, alpn_h1_h2, bind_control_listener,
    run_with_control_listener, serve_bound_control_listener, serve_plaintext,
    serve_plaintext_listener, serve_router_conn, serve_tls, serve_tls_listener, shutdown_when_any,
    shutdown_when_fired, spawn_control_listener, take_or_bind_control_listener,
};
#[cfg(unix)]
pub use http_serve::{BoundControlSocket, bind_control_unix, serve_plaintext_unix};
pub use http_serve::{control_dir_acl_check, extended_acl_grants_access};
// Only the `handlers`-gated websocket-upgrade path in the serve pipeline uses it.
#[cfg(feature = "handlers")]
pub(crate) use proxy::is_upgrade_request;
#[cfg(all(test, feature = "handlers"))]
use proxy::{CLOUD_METADATA_IPV4, gateway_addr_allowed};
mod project_api;
pub(crate) use project_api::{create_project, delete_project, get_project, list_projects};
mod project_scope;
pub(crate) use project_scope::{OriginalPath, ProjectContext, project_scope};
mod ratelimit;
mod routes;
pub use routes::{router, router_with, router_with_fast, router_with_fast_split};
#[cfg(feature = "mcp")]
mod mcp_http;
#[cfg(feature = "handlers")]
mod scheduler;
mod serve_pipeline;
#[cfg(feature = "handlers")]
mod tenant_resolve;
pub use serve_pipeline::{FastServe, http_redirect_router, set_gateway_egress_allow};
#[cfg(test)]
mod hotpath_test;
pub(crate) use serve_pipeline::{
    BootstrapAttestation, serve_bootstrap_identity, serve_by_host, serve_domain_challenge,
    serve_preview, serve_sites,
};
#[cfg(all(test, feature = "handlers"))]
use serve_pipeline::{apply_vary, parse_cookie_header, parse_query_string};
/// External token signer backends: KMS / HSM / Vault-hosted
/// control-plane root keys behind the [`boatramp_core::cose::Signer`] seam.
pub mod signer;
mod srvmetrics;
#[cfg(all(feature = "handlers", test))]
use scheduler::{AsyncPass, run_scheduler_tick};
#[cfg(feature = "handlers")]
use scheduler::{CONSUMER_BATCH, CONSUMER_LEASE, CONSUMER_MAX_ATTEMPTS};
#[cfg(feature = "handlers")]
pub(crate) use scheduler::{
    CronNow, acquire_component_admission, acquire_site_permit, effective_limits,
    handler_error_response, handler_unavailable, sql_starting_response,
};
/// The server-side wiring seam for the guest `dns-publish` (write) capability (cap-req #24 WS3): the
/// provider-source install hook (`install_provider_source`, populated by the top-level crate) + the
/// per-grant binding attach. Fail-closed by default (no source ⇒ no binding ⇒ `access-denied`).
#[cfg(feature = "dns-publish")]
pub mod dns_publish;
/// The hickory-backed DNS resolver for the guest-facing `dns-resolve` capability (mailroom cap-req
/// #20); the resolver half of the egress story, built once + cached. Rides the `tcp-egress` feature.
#[cfg(feature = "tcp-egress")]
pub mod dns_resolve;
/// DEV/TEST resolver override config + install hook for the consumer-lane `dns-resolve` capability
/// (mailroom cap-req #21 residual). ALWAYS compiled (the config rides in `[handlers]`, parsed in every
/// build); the `tcp-egress` resolver consults it. OFF by default — absent ⇒ the system resolver.
pub mod dns_resolve_override;
/// The server-side wiring seam for the guest `egress-register` self-register capability
/// (PLAN-egress-runtime-authz #12, Surface 2): the concrete deploy-store-backed writer (validate +
/// lock-atomic overlay RMW) + `maybe_attach`, which bakes this invocation's OWN per-workload key.
/// Fail-closed by default (ungranted / no deploy store ⇒ no binding ⇒ `access-denied`).
#[cfg(feature = "egress-register")]
pub mod egress_register;
#[cfg(feature = "handlers")]
mod function_runtime;
/// The server-side owner-gated schema-migration orchestrator (function/sql/extension steps over the
/// node [`MigrationSubstrate`](boatramp_core::sql::MigrationSubstrate) seam).
#[cfg(feature = "handlers")]
mod migrate;
/// S3-compatible external blob ingress (PLAN-blob-s3-ingress) — M1 security core: the temporary-
/// credential model (HKDF-derived secret from a dedicated ingress root + rotation overlap + the
/// fail-closed multi-node guard) and the SigV4 sign/verify engine. Listener/mint/cloud wiring is M2+.
pub mod s3_ingress;
#[cfg(feature = "handlers")]
pub(crate) use function_runtime::{
    b64_decode, b64_encode, blob_storage_prefix, capture_response, delete_trigger_handler,
    dispatch_function_triggers, drain_function_invocations, execute_function, get_function_usage,
    get_invocation_record, invoke_function, list_triggers_handler, new_invocation_id,
    put_trigger_handler, webhook_ingress,
};
#[cfg(feature = "handlers")]
pub use migrate::{MigrateMode, run_migration};
/// Per-source-IP connection-rate admission for host-owned listeners (cap-req 18): a token bucket
/// per peer IP checked at the accept loop, so a FaaS listener guest (which can't see the peer IP)
/// doesn't regress native-daemon brute-force protection.
pub mod peer_conn_limit;
/// PROXY-protocol (v1/v2) header parsing for host-owned listeners (cap-req 18 completion): recover
/// the real client IP behind a trusted L4 proxy, so the per-source-IP limiter + the `peer` handed to
/// the guest are correct. Opt-in per listener (`proxy_protocol = true`); fail-closed when enabled.
#[cfg(feature = "tcp-listener")]
pub mod proxy_protocol;
/// SSE-out + POST-in serving of the duplex/resumable `session` capability
/// (PLAN-session-primitive Stage 4): a `GET` opens the resumable outbound stream, a `POST` delivers
/// an inbound frame that re-enters the guest `session-handler`.
#[cfg(feature = "session")]
mod session_serve;
#[cfg(feature = "handlers")]
mod stream;
/// Host-owned inbound-TCP listener serving (PLAN-handler-tcp-inbound): the reusable accept loop +
/// lifecycle that hands each accepted connection to a guest `tcp-connection-handler`. `pub` so the
/// orchestration layer (`boatramp::serve::spawn_listeners`) can spawn one per `[serve.listeners.<name>]`.
#[cfg(feature = "tcp-listener")]
pub mod tcp_listener_serve;
/// Declarative, protocol-agnostic STARTTLS for inbound guest listeners (cap-req 06, Stage B): the
/// host-side pump that interposes the plaintext dialog, upgrades on a config-declared trigger, and
/// passes decrypted bytes through — with no guest/WIT change. Gated like `tcp_listener_serve` (rustls
/// / tokio-rustls are unconditional deps); the orchestrator only *builds* a grammar under its own
/// `tls` feature.
#[cfg(feature = "tcp-listener")]
pub mod tcp_starttls;
#[cfg(feature = "handlers")]
mod workflow;
pub use auth::{Auth, require_auth};
#[cfg(feature = "http3")]
pub use http3::{
    ANYCAST_CID_LEN, ANYCAST_NODE_ID_OFFSET, Http3Endpoint, Http3Error, NodeCidGenerator,
    advertise_http3, http3_endpoint, node_id_from_cid, quinn_server_config, serve_http3,
    serve_http3_endpoint,
};
pub use limits::{ServerLimits, UploadGuard};
#[cfg(feature = "oidc")]
pub use oidc::{OidcConfig, OidcError, OidcVerifier};
use ratelimit::{KvRateLimiter, RateLimitStore, RateLimiter};
#[cfg(feature = "handlers")]
pub(crate) use stream::{route_matches, serve_stream, serve_ws_stream};
#[cfg(feature = "handlers")]
pub(crate) use workflow::{
    define_workflow, delete_workflow_handler, drain_workflow_runs, get_workflow_handler,
    get_workflow_run_handler, list_workflows_handler, start_workflow_run,
};
// The process-wide HTTP/lifecycle metrics registry. Re-exported so the CLI's
// certificate-renewal path can record renewals against the same counters.
pub use srvmetrics::{CertOrderKind, CertSource, ServerMetrics, server_metrics};

/// The WebAssembly handler runtime: the shared engine plus the per-site binding
/// backends. Cheap to clone (it is an `Arc` inside). Without the `handlers`
/// feature it is an empty placeholder, so the serving signatures stay uniform —
/// pass [`HandlerRuntime::disabled`].
#[derive(Clone, Default)]
pub struct HandlerRuntime {
    #[cfg(feature = "handlers")]
    inner: Option<Arc<HandlerRuntimeInner>>,
}

#[cfg(feature = "handlers")]
struct HandlerRuntimeInner {
    engine: boatramp_handlers::HandlerEngine,
    /// Claim gate for the durable async drain, sized to the engine's async-lane
    /// concurrency. The drain acquires an owned permit before claiming +
    /// spawning an invocation and holds it for the whole run, so a backlog can
    /// never spawn more background jobs than the async lane can run (bounded
    /// fan-out, no attempt-burning overload storm).
    async_drain_gate: Arc<tokio::sync::Semaphore>,
    kv: Arc<dyn boatramp_core::kv::KvStore>,
    /// Per-project blob-backend resolver (PLAN-per-project-blob-backend). The `wasi:blobstore` binding
    /// resolves `blob_backends.backend(project)` at binding build — the serve's HOST-resolved project,
    /// never guest input (invariant 1) — so project ACME can serve its blobs from its own bucket while
    /// an unconfigured project (and node-internal blob paths) resolve `default_backend()` (the global,
    /// byte-identical to the pre-per-project single backend). Key-prefix confinement still runs on top
    /// of whatever resolves (invariant 2). A node that never configured per-project backends gets a
    /// [`GlobalBlobBackend`](boatramp_core::blob_backends::GlobalBlobBackend) here (one backend, one
    /// credential) via [`HandlerRuntime::new`].
    blob_backends: Arc<dyn boatramp_core::blob_backends::BlobBackends>,
    /// The RAW (undecorated) DEFAULT-project blob backend — `blob_backends.backend(DEFAULT)` captured
    /// BEFORE the `default_scope_blob_fallback` migration decorator wraps it (Security LOW-A2). The
    /// store-migration admin surface scans THIS for the data-aware collision gate, so its view of the
    /// bare `hblob/{name}/…` keyspace matches what the migration-authoritative boot stage sees — the
    /// decorated backend's construction-time project snapshot could otherwise translate/hide those
    /// keys and make the wizard under-report. `None` ⇒ the runtime was built without a separate raw
    /// handle (the global `new()` path / tests, where the resolver backend is itself undecorated), and
    /// the caller falls back to `blob_backends.backend(DEFAULT)`.
    raw_default_blob_backend: Option<Arc<dyn boatramp_core::Storage>>,
    /// Per-site SQL database provider (libsql — single-node files by default;
    /// absent = the `sql` capability is not offered, so handlers requesting it
    /// are refused at activation).
    sql: Option<Arc<dyn boatramp_core::sql::SqlBackends>>,
    /// Internal messaging substrate for the `wasi:messaging` binding (publish;
    /// consumer dispatch is driven separately). Absent = messaging not offered.
    messaging: Option<Arc<dyn boatramp_core::messaging::Messaging>>,
    /// Per-site concurrency semaphores (for sites that set `maxConcurrency`), created on first use.
    /// The audited [`KeyedSemaphores`](boatramp_handlers::KeyedSemaphores) now owns the map +
    /// the lock-vs-await discipline — and rebuilds a gate when the site's cap changes, so a
    /// `maxConcurrency` reload takes effect without a restart (the old open-coded `or_insert_with`
    /// silently ignored cap changes).
    site_semaphores: boatramp_handlers::KeyedSemaphores,
    /// The per-component serve-admission cap (image-serve-latency Ask B); `0` ⇒ disabled (legacy
    /// unbounded serve). `None` ⇒ the host-parallelism default ([`default_serve_admission_cap`]);
    /// `Some(n)` is the operator's `[handlers] serve_concurrency`. The gate itself (the per-component
    /// `Arc<Semaphore>` map) lives in the engine — [`boatramp_handlers::HandlerEngine::serve_admission`]
    /// — co-located with the other per-component state; this is just the policy knob the dispatch
    /// reads to size it.
    serve_admission_cap: std::sync::OnceLock<usize>,
    /// Whether to emit the per-phase `Server-Timing` RESPONSE HEADER to clients. Default **off**:
    /// the breakdown always goes to the structured phase-timing LOG (operator-only), but exposing it
    /// on the wire leaks internal phase structure + a timing side-channel to every caller, so the
    /// header is opt-in via `[handlers] server_timing` / [`HandlerRuntime::set_server_timing`]. `None`
    /// ⇒ off.
    server_timing_header: std::sync::OnceLock<bool>,
    /// Per-scope SSE connection semaphores (per-site cap), created on first use and keyed by binding
    /// scope so a preview's streams can't exhaust the live site's budget. The audited
    /// [`KeyedSemaphores`](boatramp_handlers::KeyedSemaphores) owns the map (and re-sizes on a
    /// `maxStreamConnections` reload).
    stream_semaphores: boatramp_handlers::KeyedSemaphores,
    /// Live SSE connection counts per `(scope, client-ip)`, for the per-IP cap.
    /// `Arc` so a connection's RAII guard can decrement it on drop.
    stream_ip_counts: Arc<std::sync::Mutex<std::collections::HashMap<(String, IpAddr), u32>>>,
    /// Per-invocation observability counters, read by the
    /// operator endpoint + Prometheus exporter.
    metrics: metrics::Metrics,
    /// Captured guest stdout/stderr: per-site ring + rate cap.
    logs: Arc<logs::LogStore>,
    /// Per-project memoized composed supergraph + query plans (the federation hot path),
    /// keyed on the registry composition version. Shared by the edge and in-process
    /// `graphql::run` paths; a registry mutation bumps the version and invalidates it.
    #[cfg(feature = "handlers")]
    graphql_cache: graphql_cache::GraphqlCache,
    /// Optional **cron leader gate**: in cluster mode the
    /// scheduler fires crons only when this returns `true` (the node is the Raft
    /// leader), so a cron fires exactly once cluster-wide. `None` (single-node)
    /// always fires. Consumers are *not* gated — leased dispatch distributes
    /// them across nodes.
    cron_leader_gate: std::sync::OnceLock<CronLeaderGate>,
    /// Optional **async-lane shard gate** (B10): in cluster mode the scheduler drains a function's
    /// async invocations / crons / blob watchers on exactly the ONE node that HRW-owns the function
    /// identity, so the leader is no longer the single async funnel. "Do I own this key?" — the key
    /// is `{project}/{function}` (or `{project}/{site}#cron:{id}` for a site-level cron). `None`
    /// (single node / unset / a non-CAS backend) ⇒ own everything, so single-node behavior is
    /// byte-for-byte unchanged and a backend without a linearizable CAS stays leader-gated.
    ///
    /// This is a TEST/wiring **override**; the production gate is derived from the messaging
    /// substrate's `shard_owns` (the same applied-membership HRW the topic drainer uses) — see
    /// [`HandlerRuntimeInner::async_shard_owns`], which prefers this override when set and otherwise
    /// consults `messaging`. NEVER a correctness gate: a transient wrong answer during a membership
    /// change costs a redundant/absent scan, and the CAS claim + the unsharded safety-net keep
    /// at-least-once intact (Invariants 1+2).
    async_shard_gate: std::sync::OnceLock<AsyncShardGate>,
    /// Max bytes a `wasi:blobstore` host read/range/copy may buffer (`0` =
    /// unlimited), from the security posture. Set once at serve
    /// startup via [`HandlerRuntime::set_max_blob_bytes`]; unset reads as `0`.
    max_blob_bytes: std::sync::OnceLock<u64>,
    /// The node's data directory (`<dir>` for filesystem backends; the volume that holds the SlateDB
    /// KV, managed PGDATA, and the secrets KEK). Set once at serve startup via
    /// [`HandlerRuntime::set_data_dir`]; read by the node-health endpoint for `/data` filesystem
    /// headroom (`libc::statvfs`). `None` when unset.
    data_dir: std::sync::OnceLock<std::path::PathBuf>,
    /// Max size of a Wasm component blob accepted at activation (`0` = unlimited),
    /// from the security posture. Checked against the manifest's file
    /// size *before* the blob is read. Set via
    /// [`HandlerRuntime::set_max_component_bytes`]; unset reads as `0`.
    max_component_bytes: std::sync::OnceLock<u64>,
    /// Whether a site handler's / function's `secrets` map may resolve a **bare**
    /// or `env:`-scheme reference against the serve process's own (operator)
    /// environment, from the security posture's `allow_env_secret_refs`. Set once
    /// at startup via [`HandlerRuntime::set_allow_env_secret_refs`]; **unset reads
    /// as `false`** (fail-closed — a runtime that never wired the posture refuses
    /// host-env refs rather than leaking them). When `false`, `resolve_secret_env`
    /// refuses such a ref instead of injecting the host value, closing the
    /// cross-tenant host-env exfiltration path under the multi-tenant posture.
    allow_env_secret_refs: std::sync::OnceLock<bool>,
    /// The declared triggers of a component, by its CONTENT hash (immutable, so never stale): the
    /// scheduler's declared-trigger re-sync reads a function's active component once, not every
    /// pass. Bounded (cleared when it grows past a cap).
    /// The declared-trigger re-sync's per-trigger retry backoff (after a failed registration).
    declared_trigger_backoff: std::sync::Mutex<crate::declared_triggers::ResyncBackoff>,
    declared_triggers_cache: std::sync::Mutex<
        std::collections::HashMap<
            String,
            Arc<Vec<boatramp_core::declared_trigger::DeclaredTrigger>>,
        >,
    >,
    /// Whether a site/function that imports `sql`/`orm` must declare an explicit in-site tenancy
    /// decision (Dimension 0), from the posture's `require_tenancy_declaration`. Set at startup
    /// via [`HandlerRuntime::set_tenancy_posture`]; **unset reads as `true`** (fail-closed — a
    /// runtime that never wired the posture refuses an undeclared db importer rather than running
    /// it plain).
    require_tenancy_declaration: std::sync::OnceLock<bool>,
    /// Whether an in-site tenancy `all` grant may actually reach across tenants, from the
    /// posture's `allow_cross_tenant_db`. Set via [`HandlerRuntime::set_tenancy_posture`];
    /// **unset reads as `false`** (fail-closed — an `all` grant is capped to `own` until the
    /// posture is wired to permit crossing tenants).
    allow_cross_tenant_db: std::sync::OnceLock<bool>,
    /// The project-scoped internal secret store (sealed with the `[secrets]`
    /// envelope). Backs the `boatramp:<name>` secret-ref scheme — the
    /// multi-tenant-safe alternative to a host-env ref. Set once at startup via
    /// [`HandlerRuntime::set_secret_store`]; **unset means no `boatramp:` ref can
    /// resolve** (fail-closed — `resolve_secret_env` errors rather than injecting).
    secret_store: std::sync::OnceLock<Arc<boatramp_core::secret_store::SecretStore>>,
    /// Cold-start cap-req 09 — the `[secrets]` key envelope, retained SOLELY to seal/unseal
    /// the cluster AOT root secret. Set (by the node) ONLY when the `aot_artifact_cache`
    /// posture/config is enabled; **unset ⇒ the portable cross-node AOT path is OFF** (the
    /// serve path still compiles + the warm floor + local dir-cache still work). Its presence
    /// is the AOT enable flag.
    aot_envelope: std::sync::OnceLock<Arc<dyn boatramp_core::envelope::KeyEnvelope>>,
    /// The per-PUT ceiling for an AOT artifact upload (native code is large); `0` ⇒ unlimited.
    /// Set beside [`aot_envelope`](Self::aot_envelope). Absent ⇒ no AOT (envelope unset too).
    aot_max_bytes: std::sync::OnceLock<u64>,
    /// The lazily-derived cluster AOT MAC key (`HKDF(unseal(aot_mac_key KV), …)`), resolved
    /// on first producer/consumer use. `Some(None)` memoizes "AOT unavailable" (no envelope,
    /// or the get-or-create/unseal failed) so a degraded node does not retry every request.
    aot_mac_key: tokio::sync::OnceCell<Option<[u8; 32]>>,
    /// The per-**tenant** sealed secret store (task #493) backing the guest
    /// `boatramp:handlers/tenant-secrets` binding. Set once at startup via
    /// [`HandlerRuntime::set_tenant_secret_store`] (the SAME `Arc` the control-plane routes hold),
    /// gated on the `[secrets]` envelope. Unset ⇒ the binding is not built (every call
    /// `access-denied`/`not-configured`). Only consulted when the `tenant-secrets` feature is
    /// compiled; the field is present regardless so the setter has one home.
    tenant_secret_store: std::sync::OnceLock<Arc<boatramp_core::secret_store::TenantSecretStore>>,
    /// Injectable source for config-named host-env lookups (a site/function
    /// `secrets` `env:`/bare ref, resolved by `resolve_secret_env`). **Unset ⇒
    /// [`boatramp_core::env::SystemEnv`]** (the real process environment); a test
    /// wires a `MapEnv` via [`HandlerRuntime::set_env_source`] so host-env secret
    /// resolution is exercised without mutating (or racing on) the global process
    /// environment (which is also `unsafe` to mutate in edition 2024).
    env_source: std::sync::OnceLock<Arc<dyn boatramp_core::env::EnvSource>>,
    /// Per-function locks serializing the metering + rate-limit read-modify-write
    /// (FA-4), so concurrent invocations of one function can't lose an update.
    /// Created on first use, keyed by function name.
    function_meter_locks:
        std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Per-function concurrency semaphores (for functions that set a
    /// `max_concurrent` quota), created on first use.
    function_semaphores:
        std::sync::Mutex<std::collections::HashMap<String, Arc<tokio::sync::Semaphore>>>,
    /// Optional cloud **blob-change notification provisioner** (FA-5b2): when set,
    /// adding a `Blob` trigger provisions the native pipeline (S3→SQS, …) per the
    /// [`provision_tier`](Self::provision_tier), and removing it retracts. Absent
    /// on a self-watching backend (fs), which needs no provisioning.
    watch_provider: std::sync::OnceLock<Arc<dyn boatramp_core::blob_provision::WatchProvider>>,
    /// The operator tier governing the [`watch_provider`](Self::watch_provider):
    /// dry-run (recipe) / provision / verify-only / refuse. Unset reads as the
    /// fail-closed default (`Refuse`).
    provision_tier: std::sync::OnceLock<boatramp_core::blob_notify::ProvisionTier>,
    /// The function-to-function invoke resolver (FI): backs the `invoke`
    /// capability. Set once at startup with the deploy store (a self-referential
    /// `Weak` back to this runtime), so a granted function can call a sibling
    /// in-process. Unset ⇒ the `invoke` capability is not offered. Held as the
    /// concrete type so a binding can derive a **project-scoped** invoker
    /// ([`FunctionInvoker::scoped`]) resolving the caller's siblings within its
    /// own tenant project, not `default`.
    invoker: std::sync::OnceLock<Arc<function_runtime::FunctionInvoker>>,
    /// Per-project reuse of the legacy-persona trust scan (issuer-less pre-0.17 seals).
    persona_scan_cache: handler_dispatch::PersonaScanCache,
    /// The supergraph runner backing the `graphql` capability: runs a guest's GraphQL
    /// operation against the project's composed supergraph in-process (plan + execute over
    /// the invoke path). Set once at startup alongside [`invoker`](Self::invoker); unset ⇒ the
    /// `graphql` capability is not offered. Project-scoped per grant, like the invoker.
    federation_runner: std::sync::OnceLock<Arc<graphql_gateway::FederationRunner>>,
    /// The per-project SMTP email-profile store backing the `email` capability's
    /// host-side profile resolution (sealed with the `[secrets]` envelope, like
    /// [`secret_store`](Self::secret_store)). Set via
    /// [`HandlerRuntime::set_email_profile_store`]; unset ⇒ no profile resolves.
    #[cfg(feature = "email")]
    email_profile_store: std::sync::OnceLock<Arc<boatramp_core::email_config::EmailProfileStore>>,
    /// The shared node email delivery spool backing the `email` capability. Set via
    /// [`HandlerRuntime::set_email_spool`] at startup **only when the
    /// `allow_guest_email` posture permits guest email**; unset ⇒ email is not
    /// offered (a guest granted `email` gets `access-denied`).
    #[cfg(feature = "email")]
    email_spool: std::sync::OnceLock<Arc<dyn boatramp_handlers::EmailSpool>>,
    /// The server-side controller backing the guest `admin` capability. Set at startup via
    /// [`HandlerRuntime::set_admin`]; unset ⇒ admin is not offered (a granted guest gets
    /// `access-denied`). `.scoped(project)` per grant.
    #[cfg(feature = "admin")]
    admin_controller: std::sync::OnceLock<Arc<admin_controller::ServerAdminController>>,
    /// The config surfaces the operator posture enables for guest admin (the posture-on subset
    /// of {domains,email,site,secrets}); a guest's grant is intersected with this. Empty/unset ⇒
    /// no surface is offered.
    #[cfg(feature = "admin")]
    admin_surfaces:
        std::sync::OnceLock<std::collections::BTreeSet<boatramp_handlers::AdminSurface>>,
    /// The KV-backed store behind the duplex/resumable `session` capability (PLAN-session-primitive).
    /// Lazily built over this runtime's own `kv` with the default [`SessionLimits`] on first session
    /// use ([`session_serve`]); a session needs no external wiring, so unlike `email`/`admin` there
    /// is no operator gate — the `session` cargo feature + the guest's declared capability + the
    /// site's import allowlist govern it. (Operator-tunable limits land with the Stage-7 posture
    /// knobs.)
    #[cfg(feature = "session")]
    session_store: std::sync::OnceLock<session_store::SessionStore>,
    /// The fleet [`Signer`] used to **mint + verify** anonymous session cookies (R3,
    /// PLAN-tenancy-principal — the `ScopeAxis::Session` fact). Set once at startup from the node's
    /// `issuer` (its public half is the verify anchor). **Unset ⇒ no session cookies are issued or
    /// verified** (the R3 disjunct then has only the tenant arm — fail-safe: no anon session axis).
    session_signer: std::sync::OnceLock<Arc<dyn Signer>>,
    /// The operator ceiling (seconds) on a guest-minted capability's TTL (R5,
    /// PLAN-delegable-capabilities). Set at startup **only when** the `allow_guest_mint_capability`
    /// posture is on and a positive ceiling is configured; **unset ⇒ guest capability minting is not
    /// offered** (the `capability` binding is never attached). The fleet signer is reused from
    /// [`session_signer`](Self::session_signer).
    #[cfg(feature = "capability")]
    capability_max_ttl_secs: std::sync::OnceLock<u64>,
    /// The guest `blob-upload` minting config (S3 external ingress): the shared S3-ingress secret, the
    /// endpoint/region the minted credential targets, and the operator TTL + max-bytes ceilings. Set at
    /// startup via [`HandlerRuntime::set_blob_upload_minting`] **only when** the local S3 face is wired
    /// (a shared secret + a reachable endpoint); **unset ⇒ guest blob-upload minting is not offered**
    /// (the binding is never attached, so a granted guest's `mint` is `failed`). The fleet signer is
    /// reused from [`session_signer`](Self::session_signer).
    #[cfg(feature = "blob-upload")]
    blob_upload_config: std::sync::OnceLock<BlobUploadMintConfig>,
    /// The **cloud** blob-upload minter (M4), set at startup ONLY when the node's blob backend is a
    /// cloud object store (S3/GCS/Azure) AND that cloud's `blob-upload-*` feature is compiled in. When
    /// present it is used INSTEAD of the local-face [`ServerBlobUploadMinter`] for both the guest
    /// binding and the operator mint route — a different `BlobUploadMinter` behind the SAME seam,
    /// brokering a native scoped credential so the client uploads directly to the real store. Unset ⇒
    /// the local S3 face minter is used (an fs/in-memory backend). Type-erased so this layer needs no
    /// cloud SDK. The operator ceilings still come from [`blob_upload_config`](Self::blob_upload_config).
    #[cfg(feature = "blob-upload")]
    blob_upload_cloud_minter: std::sync::OnceLock<Arc<dyn boatramp_handlers::BlobUploadMinter>>,
    /// Per-project overrides (Gap 4a) of the resolved tenancy/capability knobs, project name →
    /// resolved knobs (base posture ⊕ the operator's `[security.projects.<p>]` override). Consulted
    /// at each in-project enforcement point via [`HandlerRuntimeInner::project_tenancy_knobs`];
    /// **unset / a project not listed ⇒ the node base** (today's behavior). Set once at startup.
    #[cfg(feature = "handlers")]
    /// Whether a credential minted before project incarnations existed (a target capability with no
    /// audience incarnation) is still honoured on a pre-0.78 project — the `honour_unbound_tokens`
    /// posture knob. Unset ⇒ the 0.78 default (on).
    honour_unbound_credentials: std::sync::OnceLock<bool>,
    tenancy_posture_overrides: std::sync::OnceLock<
        Arc<std::collections::BTreeMap<String, boatramp_core::security::ResolvedProjectTenancy>>,
    >,
    /// Event-driven delivery cadences (Phase A, B17): the two operator `[handlers]` knobs the
    /// delivery drainer reads — the safety-net reconcile interval and the ready-set rebuild interval.
    /// Set once at startup via [`HandlerRuntime::set_delivery_config`]; **unset ⇒ the built-in
    /// defaults** ([`DeliveryConfig::default`]). Never affects at-least-once (the durable ready-set +
    /// due-heap are the authority regardless of cadence) — only latency vs idle-wakeup tradeoff.
    #[cfg(feature = "handlers")]
    delivery_config: std::sync::OnceLock<DeliveryConfig>,
    /// The run-sweep TTLs (PLAN-run-streaming enable-precondition): the operator override for the
    /// terminal-retention + idle-run reclaim windows; **unset ⇒ the built-in defaults**
    /// ([`boatramp_core::run::RunSweepTtls::default`]). Set once at startup via
    /// [`HandlerRuntime::set_run_sweep_ttls`]. A pure reclaim-latency knob (the capability is
    /// posture-OFF by default; this only tunes how promptly a terminal/abandoned run is reclaimed).
    #[cfg(feature = "run-streaming")]
    run_sweep_ttls: std::sync::OnceLock<boatramp_core::run::RunSweepTtls>,
    /// The node-default work-queue retention policy (v0.77.0 — ROADMAP #15/#17b): the default-on
    /// time + size windows the leader's maintenance retention sweep applies to a TRUE-ORPHAN topic,
    /// overridable per-topic via [`boatramp_core::messaging::TopicPolicy`]. **Unset ⇒ the built-in
    /// default-on defaults** ([`boatramp_core::messaging::MessagingRetention::default`]). Set once at
    /// startup via [`HandlerRuntime::set_messaging_retention`].
    messaging_retention: std::sync::OnceLock<boatramp_core::messaging::MessagingRetention>,
    /// Count of async invocations claimed by the **unsharded safety-net** pass rather than the sharded
    /// fast path (B10/B14 observability). A rising counter is the "wake/ownership gap" early warning —
    /// work IS getting drained, but only by the coarse backstop, not the owning node's fast path — so
    /// an operator can tell a shard gap (owner stale/absent → safety-net picks up the slack) from a
    /// healthy fast-path drain, with no server logs. Best-effort/monotonic; never a correctness gate.
    #[cfg(feature = "handlers")]
    safetynet_only_drains: std::sync::atomic::AtomicU64,
    /// Which topics the active consumers cover, as found by the last complete maintenance walk (plus
    /// a generation that advances only when it changes). The delivery drainer reads it to park a
    /// ready topic that no consumer covers, instead of re-dispatching it on every wake; the orphan
    /// maintenance pass reads it to find orphaned topics. See [`scheduler::CoverageState`].
    #[cfg(feature = "handlers")]
    consumer_coverage: std::sync::Mutex<scheduler::CoverageState>,
    /// Scheduler loop counters (drainer dispatch passes, orphan maintenance passes), so a test (or a
    /// debugger) can see how often the loops actually run.
    #[cfg(feature = "handlers")]
    scheduler_counters: scheduler::SchedulerCounters,
    /// How often the orphan maintenance pass (orphan detection, its retention sweep, the orphan
    /// gauges and WARN) runs, and the cap on an uncovered topic's drainer backoff. Unset ⇒
    /// [`scheduler::ORPHAN_MAINTENANCE_INTERVAL`]. Crate-internal (tests shorten it).
    #[cfg(feature = "handlers")]
    orphan_maintenance_interval: std::sync::OnceLock<Duration>,
    /// When each function's async drain last did its FULL scan (every invocation record, restoring
    /// missing pending markers), keyed `{project}/{function}`. Between full scans the drain reads
    /// only the pending markers. Per node; a restart starts with full scans.
    #[cfg(feature = "handlers")]
    invocation_full_scans: function_runtime::FullScanClock,
    /// The same, for each workflow's full run scan (its own map: a function and a workflow may
    /// share a name).
    #[cfg(feature = "handlers")]
    workflow_full_scans: function_runtime::FullScanClock,
}

/// The async-lane shard observability snapshot (B10/B14/B15), mirroring the delivery `DeliveryStats`
/// block: which functions this node drains + a shard-gap counter. Serialized into the operator stats.
#[cfg(feature = "handlers")]
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AsyncShardStats {
    /// One entry per function this node OWNS (drains): its identity key, owning-node label, and the
    /// current queued/running invocation depth. Absent functions are owned + reported by other nodes.
    pub functions: Vec<AsyncShardEntry>,
    /// Cumulative count of invocations claimed by the unsharded safety-net rather than a fast-path
    /// owner (a rising value flags a shard/ownership gap the backstop is covering — B16-style signal).
    pub safetynet_only_drains: u64,
}

/// One owned function-shard in [`AsyncShardStats`]: the async-lane analogue of a per-consumer
/// `owning_node` + backlog (B15).
#[cfg(feature = "handlers")]
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AsyncShardEntry {
    /// The function identity key (`{project}/{function}`) this node HRW-owns.
    pub key: String,
    /// The node draining this shard (this node's delivery identity). Empty on a single-node
    /// deployment where the concept is degenerate.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub owning_node: String,
    /// Queued + running invocations waiting on this function (the per-shard backlog depth).
    pub queued: usize,
}

/// The two event-driven-delivery cadences (B17), resolved from the node `[handlers]` config (absent ⇒
/// default). Both are pure latency/idle-cost tradeoffs — the durable ready-set + due-heap remain the
/// at-least-once authority whatever the cadence, so a misconfigured knob can never lose or strand a message.
#[cfg(feature = "handlers")]
#[derive(Debug, Clone, Copy)]
pub struct DeliveryConfig {
    /// The safety-net reconcile cadence: how often the drainer wakes on the timer (absent a fast-path
    /// wake) to drain the ready-set + fire due lease-expiry redelivery. Default ~2 s.
    pub safetynet_interval: Duration,
    /// The ready-set rebuild cadence: how often the drainer re-derives the ready-set from the
    /// authoritative index (the lost-marker / fresh-node self-heal). Default ~30 s.
    pub rebuild_interval: Duration,
}

#[cfg(feature = "handlers")]
impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            safetynet_interval: Duration::from_millis(2000),
            rebuild_interval: Duration::from_millis(30_000),
        }
    }
}

/// The startup config for the guest `blob-upload` minting capability (S3 external ingress). Holds the
/// shared S3-ingress secret + endpoint/region the minted credential targets + the operator ceilings.
/// Set once via [`HandlerRuntime::set_blob_upload_minting`] when the local S3 face is wired.
#[cfg(feature = "blob-upload")]
#[derive(Clone)]
pub struct BlobUploadMintConfig {
    /// The dedicated S3-ingress secret, shared with the face (so a minted credential verifies).
    pub secret: Arc<crate::s3_ingress::credential::S3IngressSecret>,
    /// Endpoint + region/service the minted credential targets (the local S3 face).
    pub face: crate::blob_upload_minter::BlobUploadFaceConfig,
    /// The operator ceiling on a minted credential's TTL, seconds (`0` ⇒ minting disabled).
    pub max_ttl_secs: u64,
    /// The operator ceiling on a minted credential's `max_bytes`; `None` ⇒ no host-side clamp (the
    /// per-container ceiling at the face still applies).
    pub max_bytes_ceiling: Option<u64>,
}

/// The default per-component serve-admission cap when the operator sets no `[handlers]
/// serve_concurrency` (image-serve-latency Ask B). Derived from host parallelism so a small-core node
/// bounds oversubscription out of the box: `available_parallelism * 4`, floored at 8. The `*4` keeps
/// enough in-flight to overlap the I/O-bound serve legs (the blob GET) while capping the runnable-task
/// count far below the ~48-wide burst that produced the park — on a 2-vCPU node this is 8, which cut
/// the measured 48-wide `bindgap` without throttling normal traffic (handlers rarely need >8
/// concurrent per component on 2 cores). Generous on big hosts; an operator caps it explicitly if a
/// component should be tighter, or sets `0` to disable the gate entirely.
#[cfg(feature = "handlers")]
fn default_serve_admission_cap() -> usize {
    let cores = match std::thread::available_parallelism() {
        Ok(n) => n.get(),
        Err(_) => 1,
    };
    cores.saturating_mul(4).max(8)
}

#[cfg(feature = "handlers")]
impl HandlerRuntimeInner {
    /// The portable-AOT per-PUT ceiling (`0` ⇒ unlimited); `None` ⇒ AOT is disabled.
    #[cfg(feature = "handlers")]
    pub(crate) fn aot_max_bytes(&self) -> Option<u64> {
        self.aot_max_bytes.get().copied()
    }

    /// The cluster AOT MAC key (cold-start cap-req 09), derived lazily on first use and
    /// memoized. `None` ⇒ the cross-node AOT path is OFF for this node: AOT not enabled (no
    /// envelope), or the sealed-root get-or-create/unseal failed (a degraded node then just
    /// compiles from source — fail-safe, and the result is memoized so it never retries).
    ///
    /// Get-or-create: read the envelope-sealed cluster AOT root from the control-plane KV; if
    /// absent, generate 32 random bytes, seal, and create-if-absent CAS them (a loser re-reads
    /// the winner's), so every node converges on ONE root and derives the SAME MAC key.
    #[cfg(feature = "handlers")]
    pub(crate) async fn aot_mac_key(&self) -> Option<[u8; 32]> {
        *self
            .aot_mac_key
            .get_or_init(|| self.derive_aot_mac_key())
            .await
    }

    #[cfg(feature = "handlers")]
    async fn derive_aot_mac_key(&self) -> Option<[u8; 32]> {
        let envelope = self.aot_envelope.get()?;
        let kv_key = boatramp_core::deploy::aot_mac_key_kv_key();
        let root: Vec<u8> = match self.kv.get(&kv_key).await {
            Ok(Some(wrapped)) => envelope.unwrap(&wrapped).await.ok()?,
            Ok(None) => {
                let mut fresh = [0u8; 32];
                if getrandom::getrandom(&mut fresh).is_err() {
                    return None;
                }
                let wrapped = envelope.wrap(&fresh).await.ok()?;
                match self.kv.compare_and_swap(&kv_key, None, wrapped).await {
                    // We created it — use our root.
                    Ok(true) => fresh.to_vec(),
                    // Lost the race (or CAS unsupported) — adopt the stored value.
                    _ => {
                        let stored = self.kv.get(&kv_key).await.ok()??;
                        envelope.unwrap(&stored).await.ok()?
                    }
                }
            }
            Err(_) => return None,
        };
        if root.len() != 32 {
            tracing::warn!(
                target: "boatramp::handler",
                "cluster AOT root is not 32 bytes; cross-node AOT disabled"
            );
            return None;
        }
        let mut root32 = [0u8; 32];
        root32.copy_from_slice(&root);
        Some(crate::aot::derive_key(&root32))
    }

    /// The effective per-component serve-admission cap: the operator's `[handlers] serve_concurrency`
    /// if set, else the host-parallelism default. `0` ⇒ the gate is disabled (legacy unbounded serve).
    #[cfg(feature = "handlers")]
    pub(crate) fn serve_admission_cap(&self) -> usize {
        self.serve_admission_cap
            .get()
            .copied()
            .unwrap_or_else(default_serve_admission_cap)
    }

    /// Whether to emit the per-phase `Server-Timing` response header (default **off** — the
    /// breakdown is always in the structured log; the header is an opt-in client exposure).
    #[cfg(feature = "handlers")]
    pub(crate) fn server_timing_header(&self) -> bool {
        self.server_timing_header.get().copied().unwrap_or(false)
    }

    /// The injectable env source for config-named host-env secret lookups — the
    /// real process environment ([`boatramp_core::env::SystemEnv`]) unless a test
    /// wired a `MapEnv` via [`HandlerRuntime::set_env_source`]. Threaded into
    /// `resolve_secret_env`/`resolve_env` so a bare/`env:` `secrets` ref reads
    /// through this rather than calling `std::env::var` directly.
    #[cfg(feature = "handlers")]
    pub(crate) fn env_source(&self) -> &dyn boatramp_core::env::EnvSource {
        static SYSTEM: boatramp_core::env::SystemEnv = boatramp_core::env::SystemEnv;
        match self.env_source.get() {
            Some(source) => source.as_ref(),
            None => &SYSTEM as &dyn boatramp_core::env::EnvSource,
        }
    }

    /// The injectable env source as an owned `Arc` — for a component (e.g. the GraphQL
    /// [`BackendRouter`](crate::graphql_gateway::BackendRouter)) that must STORE the source rather
    /// than borrow it. Unset ⇒ a fresh `Arc<SystemEnv>` (the real process env).
    #[cfg(feature = "handlers")]
    pub(crate) fn env_source_arc(&self) -> Arc<dyn boatramp_core::env::EnvSource> {
        match self.env_source.get() {
            Some(source) => source.clone(),
            None => Arc::new(boatramp_core::env::SystemEnv),
        }
    }

    /// Resolve the tenancy/capability knobs for `project` (Gap 4a): the operator's per-project
    /// override if one was declared, else the node base. The lookup key is the **host-routed**
    /// project (never guest input), so it can't be spoofed. Consulted at every in-project
    /// enforcement point (tenancy-declaration + cross-tenant `all` in `build_bindings` /
    /// `function_runtime`; the guest capability-mint gate).
    pub(crate) fn project_tenancy_knobs(
        &self,
        project: &str,
    ) -> boatramp_core::security::ResolvedProjectTenancy {
        if let Some(map) = self.tenancy_posture_overrides.get()
            && let Some(knobs) = map.get(project)
        {
            return *knobs;
        }
        boatramp_core::security::ResolvedProjectTenancy {
            require_tenancy_declaration: self
                .require_tenancy_declaration
                .get()
                .copied()
                .unwrap_or(true),
            allow_cross_tenant_db: self.allow_cross_tenant_db.get().copied().unwrap_or(false),
            #[cfg(feature = "capability")]
            capability_max_ttl_secs: self.capability_max_ttl_secs.get().copied(),
            #[cfg(not(feature = "capability"))]
            capability_max_ttl_secs: None,
        }
    }

    /// The resolved event-driven-delivery cadences (B17): the operator's `[handlers]` knobs if set,
    /// else [`DeliveryConfig::default`]. Read by the delivery drainer.
    #[cfg(feature = "handlers")]
    fn delivery_config(&self) -> DeliveryConfig {
        self.delivery_config.get().copied().unwrap_or_default()
    }

    /// The resolved run-sweep TTLs (PLAN-run-streaming enable-precondition): the operator override if
    /// set, else [`boatramp_core::run::RunSweepTtls::default`] (terminal-retention 24h, idle 1h). Read
    /// by the scheduler's once-a-minute run sweep. A pure reclaim-latency knob (never affects delivery
    /// or tenancy).
    #[cfg(feature = "run-streaming")]
    fn run_sweep_ttls(&self) -> boatramp_core::run::RunSweepTtls {
        self.run_sweep_ttls.get().copied().unwrap_or_default()
    }

    /// The resolved node-default work-queue retention policy (v0.77.0 — ROADMAP #15/#17b): the
    /// operator override if set, else [`boatramp_core::messaging::MessagingRetention::default`]
    /// (default-on: 7-day time window + 256 MiB/topic size cap). Read by the scheduler's leader-gated
    /// orphan-detection pass to bound a true-orphan topic's no-consumer backlog.
    fn messaging_retention(&self) -> boatramp_core::messaging::MessagingRetention {
        self.messaging_retention.get().copied().unwrap_or_default()
    }

    /// The orphan maintenance cadence (and the cap on an uncovered topic's drainer backoff).
    #[cfg(feature = "handlers")]
    fn orphan_maintenance_interval(&self) -> Duration {
        self.orphan_maintenance_interval
            .get()
            .copied()
            .unwrap_or(scheduler::ORPHAN_MAINTENANCE_INTERVAL)
    }

    /// **Does THIS node own the async-lane work for `key`?** (B10 — the async-lane shard gate.) The
    /// key is a function/cron identity (see [`async_shard_key_function`]/[`async_shard_key_site_cron`]).
    ///
    /// Fail-safe defaults to **own-all** (`true`) whenever sharding can't be applied safely, so the
    /// single-node path is byte-for-byte unchanged and a fleet on a non-linearizable-CAS backend
    /// stays leader-gated (Invariant: never shard a claim we can't make race-safe — B18):
    /// - the KV backend has no linearizable CAS (`!supports_invocation_cas`) — sharding would open the
    ///   double-owner window with a plain read-then-write claim, which is exactly the double-execution
    ///   hazard. **This guard is checked FIRST**, so not even a test/wiring override can shard a
    ///   non-CAS backend; or
    /// - no messaging substrate (nothing to derive an assignment from).
    ///
    /// Otherwise: a test/wiring **override** ([`async_shard_gate`](Self::async_shard_gate)) if set,
    /// else the messaging substrate's applied-membership HRW ([`Messaging::shard_owns`]) — the SAME
    /// assignment the Phase-D topic drainer uses, so async work and topic delivery agree on ownership.
    #[cfg(feature = "handlers")]
    async fn async_shard_owns(&self, deploy: &DeployStore, key: &str) -> bool {
        // Only shard when the claim can be made race-safe by a linearizable CAS (B10); otherwise own
        // all so a plain read-then-write claim never races a second node. Checked before the override
        // so `set_async_shard_gate` can never defeat the fail-closed posture on a non-CAS backend.
        if !deploy.supports_invocation_cas() {
            return true;
        }
        if let Some(gate) = self.async_shard_gate.get() {
            return gate(key);
        }
        match &self.messaging {
            Some(m) => m.shard_owns(key).await,
            None => true,
        }
    }
}

/// Predicate gating cron firing to the cluster leader (see
/// [`HandlerRuntime::set_cron_leader_gate`]).
pub type CronLeaderGate = Arc<dyn Fn() -> bool + Send + Sync>;

/// Predicate answering "does THIS node own the async-lane work for `key`?" (B10 async-lane sharding),
/// keyed on function identity (`{project}/{function}`, or `{project}/{site}#cron:{id}` for a
/// site-level cron). A test/wiring override for [`HandlerRuntime::set_async_shard_gate`]; the
/// production gate is normally derived from the messaging substrate's applied-membership HRW
/// (`shard_owns`). Returning `true` for a key = own it (drain/fire/watch it here). Unset ⇒ own all.
pub type AsyncShardGate = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// The async-lane ownership key (B10) for a **top-level function**: `{project}/{function}`. All of a
/// function's invocations, crons, and blob watchers HRW-own to one node via this key, so they stay
/// colocated (the drain, the cron that enqueues into it, and the watcher that feeds it are one shard).
#[cfg(feature = "handlers")]
pub(crate) fn async_shard_key_function(project: &str, function: &str) -> String {
    format!("{project}/{function}")
}

/// The async-lane ownership key (B10) for a **site-level cron** (not function-bound):
/// `{project}/{site}#cron:{idx}`. Distinct keyspace from a function key so a site's crons shard
/// independently of any same-named function.
#[cfg(feature = "handlers")]
pub(crate) fn async_shard_key_site_cron(project: &str, site: &str, idx: usize) -> String {
    format!("{project}/{site}#cron:{idx}")
}

impl HandlerRuntime {
    /// An empty runtime — handler dispatch disabled (the static path is unchanged).
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Build a runtime over `engine`. The `wasi:keyvalue` / `wasi:blobstore`
    /// bindings are served from the server's own `kv` / `storage` backends (each
    /// namespaced per site); `sql`, if a provider is given, serves a per-site
    /// database (the default `""` database). `sql: None` means the `sql`
    /// capability is not offered.
    #[cfg(feature = "handlers")]
    pub fn new(
        engine: boatramp_handlers::HandlerEngine,
        kv: Arc<dyn boatramp_core::kv::KvStore>,
        storage: Arc<dyn boatramp_core::Storage>,
        sql: Option<Arc<dyn boatramp_core::sql::SqlBackends>>,
        messaging: Option<Arc<dyn boatramp_core::messaging::Messaging>>,
    ) -> Self {
        // No per-project blob backends: every project resolves the one global `storage` (the
        // pre-per-project behavior — one backend, one credential, byte-identical). The node wiring that
        // configures `[serve.blob_backends]` uses [`Self::new_with_backends`] with a
        // `CompositeBlobBackends` resolver instead.
        Self::new_with_backends(
            engine,
            kv,
            Arc::new(boatramp_core::blob_backends::GlobalBlobBackend::new(
                storage,
            )),
            // No separate raw handle: this global backend is itself undecorated, so the admin scan
            // falls back to `blob_backends.backend(DEFAULT)` (identical here).
            None,
            sql,
            messaging,
        )
    }

    /// Build a runtime whose `wasi:blobstore` binding resolves its backend per project through
    /// `blob_backends` (PLAN-per-project-blob-backend) instead of a single global `storage`. The
    /// resolver's `default_backend()` is the node-wide backend (used for the reserved `default`
    /// project, any unconfigured project, and node-internal blob paths — watch/messaging), so a
    /// resolver built from only a global backend is behavior-identical to [`Self::new`]. Each backend
    /// in the resolver is already decorator-wrapped (MarkerHeadCache + opt-in HedgedStorage) by the
    /// node wiring, exactly like the global.
    #[cfg(feature = "handlers")]
    pub fn new_with_backends(
        engine: boatramp_handlers::HandlerEngine,
        kv: Arc<dyn boatramp_core::kv::KvStore>,
        blob_backends: Arc<dyn boatramp_core::blob_backends::BlobBackends>,
        raw_default_blob_backend: Option<Arc<dyn boatramp_core::Storage>>,
        sql: Option<Arc<dyn boatramp_core::sql::SqlBackends>>,
        messaging: Option<Arc<dyn boatramp_core::messaging::Messaging>>,
    ) -> Self {
        // Size the async drain gate to the engine's async-lane concurrency
        // (read before `engine` is moved into the runtime).
        let async_drain_slots = engine.async_max_concurrency().max(1);
        Self {
            inner: Some(Arc::new(HandlerRuntimeInner {
                engine,
                async_drain_gate: Arc::new(tokio::sync::Semaphore::new(async_drain_slots)),
                kv,
                blob_backends,
                raw_default_blob_backend,
                sql,
                messaging,
                site_semaphores: boatramp_handlers::KeyedSemaphores::new(),
                serve_admission_cap: std::sync::OnceLock::new(),
                server_timing_header: std::sync::OnceLock::new(),
                stream_semaphores: boatramp_handlers::KeyedSemaphores::new(),
                stream_ip_counts: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
                metrics: metrics::Metrics::default(),
                logs: Arc::new(logs::LogStore::default()),
                #[cfg(feature = "handlers")]
                graphql_cache: graphql_cache::GraphqlCache::default(),
                cron_leader_gate: std::sync::OnceLock::new(),
                async_shard_gate: std::sync::OnceLock::new(),
                max_blob_bytes: std::sync::OnceLock::new(),
                data_dir: std::sync::OnceLock::new(),
                max_component_bytes: std::sync::OnceLock::new(),
                allow_env_secret_refs: std::sync::OnceLock::new(),
                declared_trigger_backoff: std::sync::Mutex::new(Default::default()),
                declared_triggers_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
                require_tenancy_declaration: std::sync::OnceLock::new(),
                allow_cross_tenant_db: std::sync::OnceLock::new(),
                secret_store: std::sync::OnceLock::new(),
                aot_envelope: std::sync::OnceLock::new(),
                aot_max_bytes: std::sync::OnceLock::new(),
                aot_mac_key: tokio::sync::OnceCell::new(),
                tenant_secret_store: std::sync::OnceLock::new(),
                env_source: std::sync::OnceLock::new(),
                function_meter_locks: std::sync::Mutex::new(std::collections::HashMap::new()),
                function_semaphores: std::sync::Mutex::new(std::collections::HashMap::new()),
                watch_provider: std::sync::OnceLock::new(),
                provision_tier: std::sync::OnceLock::new(),
                invoker: std::sync::OnceLock::new(),
                persona_scan_cache: handler_dispatch::PersonaScanCache::default(),
                federation_runner: std::sync::OnceLock::new(),
                #[cfg(feature = "email")]
                email_profile_store: std::sync::OnceLock::new(),
                #[cfg(feature = "email")]
                email_spool: std::sync::OnceLock::new(),
                #[cfg(feature = "admin")]
                admin_controller: std::sync::OnceLock::new(),
                #[cfg(feature = "admin")]
                admin_surfaces: std::sync::OnceLock::new(),
                #[cfg(feature = "session")]
                session_store: std::sync::OnceLock::new(),
                session_signer: std::sync::OnceLock::new(),
                #[cfg(feature = "capability")]
                capability_max_ttl_secs: std::sync::OnceLock::new(),
                #[cfg(feature = "blob-upload")]
                blob_upload_config: std::sync::OnceLock::new(),
                #[cfg(feature = "blob-upload")]
                blob_upload_cloud_minter: std::sync::OnceLock::new(),
                #[cfg(feature = "handlers")]
                tenancy_posture_overrides: std::sync::OnceLock::new(),
                honour_unbound_credentials: std::sync::OnceLock::new(),
                #[cfg(feature = "handlers")]
                delivery_config: std::sync::OnceLock::new(),
                #[cfg(feature = "run-streaming")]
                run_sweep_ttls: std::sync::OnceLock::new(),
                messaging_retention: std::sync::OnceLock::new(),
                safetynet_only_drains: std::sync::atomic::AtomicU64::new(0),
                #[cfg(feature = "handlers")]
                consumer_coverage: std::sync::Mutex::new(scheduler::CoverageState::default()),
                #[cfg(feature = "handlers")]
                scheduler_counters: scheduler::SchedulerCounters::default(),
                #[cfg(feature = "handlers")]
                orphan_maintenance_interval: std::sync::OnceLock::new(),
                #[cfg(feature = "handlers")]
                invocation_full_scans: std::sync::Mutex::new(std::collections::HashMap::new()),
                #[cfg(feature = "handlers")]
                workflow_full_scans: std::sync::Mutex::new(std::collections::HashMap::new()),
            })),
        }
    }

    /// The per-site SQL database provider, if one is configured. Lets the control plane
    /// introspect a site's database (e.g. to generate a SQL federation subgraph's SDL).
    #[cfg(feature = "handlers")]
    pub(crate) fn sql_provider(&self) -> Option<Arc<dyn boatramp_core::sql::SqlBackends>> {
        self.inner.as_ref().and_then(|inner| inner.sql.clone())
    }

    /// Precompile an uploaded **component** blob to warm the compiled-module cache
    /// (deploy-resilience #1a), so a later deploy-time introspection / first request finds a cache
    /// hit instead of paying a cold cranelift compile on the critical path. Runs **no guest code**
    /// (compile + pre-instantiate only) and is best-effort + concurrency-gated (#2). Always
    /// callable; a no-op when this node has no wasm engine. A component that fails to compile is
    /// simply not warmed — the deploy that later activates it is the authority that rejects it.
    pub async fn precompile_component(&self, hash: &str, wasm: &[u8]) -> Result<(), String> {
        #[cfg(feature = "handlers")]
        if let Some(inner) = self.inner.as_ref() {
            return inner
                .engine
                .precompile_gated(hash, wasm)
                .await
                .map_err(|e| e.to_string());
        }
        let _ = (hash, wasm);
        Ok(())
    }

    /// Drive one host-owned inbound-TCP connection through a guest `tcp-connection-handler`
    /// (PLAN-handler-tcp-inbound). Resolve the OPERATOR-PINNED project+site's ACTIVE deployment, load
    /// `component`, build the guest bindings with an operator-pinned Dimension-0 tenancy
    /// ([`FnTenant::Background`] — a raw socket carries no Host/path/principal, so there is nothing
    /// per-connection to resolve), and hand the already-accepted connection's `wasi:io` streams to the
    /// guest via the engine conn lane. The guest receives NO `wasi:sockets`. `fn_config` MUST carry an
    /// EMPTY `egress_allowlist` (the caller enforces it; a tcp-connection-host guest can't hold
    /// `wasi:sockets` anyway), so the conn-lane store never installs a permissive socket check.
    ///
    /// `Ok(())` is a clean end (the guest returned, or an idle / max-duration teardown); `Err(_)` is a
    /// dispatch or handler failure. The accept loop logs the outcome. A no-op `Err` on a `disabled()`
    /// runtime (a node with no wasm engine — it would never have spawned a listener).
    #[cfg(all(feature = "handlers", feature = "tcp-listener"))]
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_tcp_connection<R, W>(
        &self,
        deploy: &boatramp_core::deploy::DeployStore,
        project: &str,
        site: &str,
        component: &str,
        fn_config: &boatramp_core::function::FunctionConfig,
        peer: String,
        // Generic over the stream halves (cap-req 06) so BOTH a plaintext socket
        // (`OwnedReadHalf`/`OwnedWriteHalf`) AND a host-terminated TLS stream's split halves
        // (`ReadHalf`/`WriteHalf` of a `tokio_rustls::server::TlsStream`) flow through unchanged —
        // the engine's `dispatch_tcp_connection` is already generic over `AsyncRead`/`AsyncWrite`,
        // so TLS termination is transparent below here (the guest always sees decrypted bytes).
        read_half: R,
        write_half: W,
        idle_timeout: std::time::Duration,
        max_conn_duration: std::time::Duration,
        // Live wire-security of this connection (mailroom cap-req #16), exposed to the guest via
        // `tcp-connection-context`.
        conn_security: boatramp_handlers::ConnectionSecurity,
    ) -> Result<(), String>
    where
        R: tokio::io::AsyncRead + Send + Unpin + 'static,
        W: tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        let Some(inner) = self.inner.as_ref() else {
            return Err("handler runtime disabled (no wasm engine on this node)".into());
        };
        let project_ref = boatramp_core::project::ProjectRef::new(project);
        let manifest = deploy
            .current_manifest(project_ref, site)
            .await
            .map_err(|e| format!("resolve manifest {project}/{site}: {e}"))?
            .ok_or_else(|| format!("no active deployment for {project}/{site}"))?;
        let entry = manifest.files.get(component).ok_or_else(|| {
            format!("listener component {component:?} not in the {project}/{site} deployment")
        })?;
        let hash = entry.hash.clone();
        let wasm = crate::handler_dispatch::read_blob_bytes(deploy, &hash)
            .await
            .map_err(|e| format!("read component blob {hash}: {e}"))?;
        // Operator-pinned Dimension-0 tenancy: `Background` carries no per-connection source, so the
        // only tenancy is `fn_config.tenancy` (resolved once from the listener config).
        let scope = project_ref.qualified(site);
        let bindings = crate::function_runtime::build_function_bindings(
            inner,
            project_ref,
            &scope,
            site,
            fn_config,
            0,
            &crate::function_runtime::FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        .map_err(|e| match e {
            crate::handler_dispatch::BindingsError::Refused(detail) => {
                format!("listener bindings refused: {detail}")
            }
            crate::handler_dispatch::BindingsError::NotReady { detail, .. } => {
                format!("listener bindings not ready (managed dependency starting): {detail}")
            }
        })?
        // cap-req 19: a listener may reach out through the host-mediated `tcp-egress` binding (gated
        // by `fn_config.egress_allowlist` + the egress posture + SSRF floor), but its raw
        // `wasi:sockets` stays denied — `host_mediated_egress_only` keeps `new_store` from installing
        // the guest socket check even with a non-empty allowlist.
        .with_host_mediated_egress();
        let limits = crate::function_runtime::function_limits(fn_config.limits.as_ref());
        inner
            .engine
            .dispatch_tcp_connection(
                &hash,
                &wasm,
                peer,
                read_half,
                write_half,
                bindings,
                limits,
                idle_timeout,
                max_conn_duration,
                // The serve accept loop only runs for an operator-DECLARED listener (it iterates the
                // config map), so the operator-declared gate is satisfied; the posture gate is
                // enforced inside the engine (`tcp_listener_dispatch_decision`, defense-in-depth).
                true,
                conn_security,
            )
            .await
            .map_err(|e| format!("tcp-connection dispatch: {e}"))
    }

    /// Drive a host-owned inbound-TCP listener connection through the re-entrant SESSION model
    /// (cap-req 08, `[serve.listeners.<name>] mode = "session"`). The host owns the socket; each
    /// inbound read becomes one `session-handler` re-entry carrying the host-held resume checkpoint,
    /// and **NO wasm instance is held between re-entries** — so a mostly-idle connection costs ~a
    /// socket + a small in-memory checkpoint, not a pinned instance. The guest holds neither
    /// `wasi:sockets` nor `wasi:io` (only opaque frames), so isolation is strictly stronger than the
    /// `tcp-connection-host` model. A quiet connection is PARKED (the loop blocks on the socket read),
    /// never evicted for inactivity — so a protocol-idle-but-alive peer (IMAP IDLE) survives; only a
    /// dead peer (EOF/error) or the absolute `max_conn_duration` cap ends it. Framing stays
    /// protocol-agnostic: each read chunk is delivered as one opaque frame and the guest reassembles
    /// partial protocol units across re-entries via its checkpoint.
    ///
    /// **Connect-time dispatch (cap-req 17):** BEFORE the first inbound read, the guest is re-entered
    /// once with an empty `frames: []` batch, so a server-speaks-first protocol (IMAP `* OK` / SMTP
    /// `220` / POP3 `+OK`) can `send` its greeting + `checkpoint` at accept, without waiting for the
    /// client to speak first. A guest that doesn't greet on an empty batch is a no-op here and the
    /// connection proceeds straight to the read loop.
    ///
    /// Delivery is **at-least-once** w.r.t. guest effects (Security review INFO): a `send` reaches the
    /// wire and a `checkpoint` updates the in-memory cell DURING a re-entry, but a per-invocation SQL
    /// txn commits only on a clean re-entry — so a trap AFTER a `send` leaves bytes already on the wire
    /// with the DB rolled back. A trap ends the connection (no resume), so there is no
    /// stale-checkpoint-resume hazard, but a `session-handler` must be idempotent w.r.t. its own
    /// effects, as with any streaming protocol.
    #[cfg(all(feature = "handlers", feature = "tcp-listener", feature = "session"))]
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch_session_connection<R, W>(
        &self,
        deploy: &boatramp_core::deploy::DeployStore,
        project: &str,
        site: &str,
        component: &str,
        fn_config: &boatramp_core::function::FunctionConfig,
        peer: String,
        mut read_half: R,
        write_half: W,
        // Per-re-entry wall-clock bound (Security review HIGH-1): the max time ONE re-entry may spend
        // processing a chunk + writing its response. Bounds a guest stalled writing to a slow/zero-window
        // peer so it can't pin a session-pool slot + instance indefinitely. A PARKED (between-re-entry)
        // connection is NOT bound by this — only by `max_conn_duration` + dead-peer EOF.
        reentry_timeout: std::time::Duration,
        max_conn_duration: std::time::Duration,
        // Live wire-security of this connection (mailroom cap-req #16); the SAME handle is passed on
        // every re-entry so a guest observes a STARTTLS upgrade the moment the pump flips it.
        conn_security: boatramp_handlers::ConnectionSecurity,
        // PER-LISTENER promoted-splice sub-cap (cap-req #22, Security review MEDIUM-2): shared across
        // this listener's connections; a `promote-connection` acquires BOTH this and the node-global
        // ceiling, so one listener can't monopolize the global splice budget.
        listener_splice_gate: std::sync::Arc<tokio::sync::Semaphore>,
    ) -> Result<(), String>
    where
        R: tokio::io::AsyncRead + Send + Unpin + 'static,
        W: tokio::io::AsyncWrite + Send + Unpin + 'static,
    {
        use tokio::io::AsyncReadExt;
        // Coalesce all currently-available inbound bytes per read into one opaque frame (protocol-
        // agnostic — the guest reassembles partial protocol units across re-entries via its checkpoint).
        const SESSION_CONN_READ_BUF: usize = 64 * 1024;
        let Some(inner) = self.inner.as_ref() else {
            return Err("handler runtime disabled (no wasm engine on this node)".into());
        };
        // Node-global live-session-connection ceiling (Security review LOW backstop): admit this
        // connection, or refuse if the node is at the cap. The permit is held for the connection's
        // WHOLE life (parked included) and released when this function returns.
        let Some(_conn_permit) = inner.engine.acquire_session_conn() else {
            return Err(format!(
                "node at the session-connection ceiling; refusing {peer} (per-listener max_conns + a \
                 node-global backstop bound the aggregate socket/checkpoint footprint)"
            ));
        };
        // Per-CONNECTION `dns-resolve` budget (mailroom cap-req #20, senior-architect review): seed ONE
        // counter for this connection and share it (by `Arc` clone) across EVERY re-entry's store, so
        // the lookup budget spans the whole connection. A session re-entry builds a fresh store per
        // inbound frame, so a per-store budget would reset on every frame — attacker-resettable. The
        // engine's configured default ([`HandlerEngine::with_dns_resolve_budget`]) seeds it.
        #[cfg(feature = "tcp-egress")]
        let dns_budget = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(
            inner.engine.dns_resolve_budget_default(),
        ));
        let project_ref = boatramp_core::project::ProjectRef::new(project);
        // Resolve the component ONCE for the connection's life (a stable deployment; a redeploy is
        // picked up by a reconnect). A component that does not export `session-handler` fails the first
        // re-entry's `session_pre` → the connection is dropped (fail-closed world check).
        let manifest = deploy
            .current_manifest(project_ref, site)
            .await
            .map_err(|e| format!("resolve manifest {project}/{site}: {e}"))?
            .ok_or_else(|| format!("no active deployment for {project}/{site}"))?;
        let entry = manifest.files.get(component).ok_or_else(|| {
            format!(
                "session listener component {component:?} not in the {project}/{site} deployment"
            )
        })?;
        let hash = entry.hash.clone();
        let wasm = crate::handler_dispatch::read_blob_bytes(deploy, &hash)
            .await
            .map_err(|e| format!("read component blob {hash}: {e}"))?;
        let limits = crate::function_runtime::function_limits(fn_config.limits.as_ref());
        // Socket-path session limits: a TIGHTER per-connection checkpoint cap than the HTTP-session
        // default (Security review LOW — the checkpoint is in-memory and held for the connection's life;
        // a session protocol's resume state is KB, not MB). 256 KiB comfortably fits a mail/IMAP session
        // while bounding the aggregate (ceiling-capped connections × this) well down from the 4 MiB
        // default. The frame cap still bounds a single outbound `send`.
        let session_limits = boatramp_core::session::SessionLimits {
            max_checkpoint_bytes: 256 * 1024,
            ..boatramp_core::session::SessionLimits::default()
        };
        let scope = project_ref.qualified(site);

        // Shared per-connection socket state: the boxed write half + in-memory checkpoint + closed flag
        // + cursor. A fresh controller per re-entry clones these `Arc`s; the store/instance is dropped
        // at the end of each `dispatch_session_socket`, so an idle connection holds none.
        let state = crate::session_driver::SocketSessionState::new(std::sync::Arc::new(
            tokio::sync::Mutex::new(
                Box::new(write_half) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>
            ),
        ));
        // A process-unique opaque session id the guest sees (so same-peer reconnects never collide).
        static CONN_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = format!(
            "{peer}#{}",
            CONN_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );

        // cap-req 22 (session→connection escalation): build the promote-connection context ONCE for
        // this connection — the gate-reusing egress dialer scoped to THIS listener's `egress_allowlist`
        // (so a `promote-connection` dial is authorized by the EXACT same posture + allowlist + SSRF
        // floor as a `tcp-egress` dial — not a new bypass) plus the node-global AND per-listener
        // persistent-splice ceilings. Cloned into each re-entry's controller. (`None`-equivalent when
        // the `tcp-egress` feature is off: the controller's `promote` then fail-closes `not-authorized`.)
        //
        // STRICT EGRESS-GRANT PARITY (Security review MEDIUM-1): driving a host-dialed egress leg must
        // require the SAME deploy-time grant a raw `tcp-egress` dial requires — the component being
        // GRANTED `wasi:sockets` (declared in `imports`) — not merely the `session` grant + a populated
        // allowlist. So the dialer's allowlist is the listener's `egress_allowlist` ONLY when
        // `wasi:sockets` is granted; otherwise it is EMPTY, which makes the reused gate refuse every
        // dial `refused-by-gate` → `not-authorized`. This mirrors `function_runtime`'s
        // `granted("wasi:sockets") && !egress_allowlist.is_empty()` guard exactly (a session listener
        // that legitimately bridges upstreams simply declares the `wasi:sockets` token, as the egress
        // config already documents). The posture + SSRF floor still apply inside the gate on top.
        #[cfg(feature = "tcp-egress")]
        let promote_allowlist: std::sync::Arc<[String]> =
            if fn_config.imports.iter().any(|i| i == "wasi:sockets") {
                std::sync::Arc::from(fn_config.egress_allowlist.clone())
            } else {
                std::sync::Arc::from(Vec::new())
            };
        #[cfg(feature = "tcp-egress")]
        let promote_ctx = crate::session_driver::PromoteCtx {
            dialer: std::sync::Arc::new(inner.engine.egress_dialer(promote_allowlist)),
            splice_gate: inner.engine.promoted_splice_gate(),
            listener_splice_gate: std::sync::Arc::clone(&listener_splice_gate),
            max_preamble_bytes: crate::session_driver::MAX_PROMOTE_PREAMBLE_BYTES,
        };

        let deadline = tokio::time::Instant::now() + max_conn_duration;

        // Compile (or find warm) the component BEFORE the connect re-entry, outside the per-re-entry
        // `reentry_timeout`: that deadline bounds guest processing + its writes, and a cold compile —
        // CPU-bound, and slower under contention — must not close the first connection after a deploy
        // or restart as a "stuck guest". Bounded by the connection's absolute deadline instead (and
        // by the engine's compile gate). Refused here, as the re-entry would be, when the listener
        // posture is off.
        let prepared = tokio::select! {
            res = inner.engine.prepare_session_socket(&hash, &wasm, true) => res.map_err(|e| e.to_string()),
            () = tokio::time::sleep_until(deadline) => {
                Err("max_conn_duration elapsed while the component compiled".to_string())
            }
        };
        if let Err(e) = prepared {
            tracing::warn!(%peer, error = %e, "session listener component not ready at connect; closing");
            state.shutdown().await;
            return Ok(());
        }

        // Connect-time dispatch (mailroom cap-req 17): invoke the guest ONCE, BEFORE the first
        // inbound read, with an EMPTY `frames: []` batch — the host's "connect" re-entry for a
        // server-speaks-first protocol (IMAP `* OK` / SMTP `220` / POP3 `+OK`). `resumed` is
        // `state.checkpoint_snapshot()`, which is `None` here (the state was just created above) —
        // exactly the shape the FIRST inbound re-entry would otherwise carry, so this is simply "the
        // guest's first re-entry happens at connect instead of waiting on the first client byte".
        // Zero WIT/guest change: `session-input { id, resumed, frames }` already allows an empty
        // `frames` list. A guest that doesn't greet (a client-speaks-first guest) returns having sent
        // nothing, and the driver falls straight through to the read loop below — one extra guest
        // invocation, no added latency, no hang.
        //
        // Idempotency / at-least-once (mirrors the loop's own contract documented on this fn): this
        // dispatch runs EXACTLY ONCE per accepted connection — the host never retries it (a trap here
        // ends the connection outright, exactly like a trapped inbound re-entry; there is no "connect
        // dispatch redelivery" path on this socket transport, unlike the HTTP/SSE session transport's
        // `Idempotency-Key` dedup window). A reconnect gets a brand-new `id` (`CONN_SEQ`) and a fresh,
        // unresumed `state`, so it is indistinguishable from any other first-ever re-entry. Safety
        // against double-greeting a SINGLE connection's own redelivery therefore rests, as documented
        // above, on the guest's own idempotency guard — a checkpointed `greeted` flag — the same
        // guard any session-handler must already have to tolerate at-least-once effects.
        let bindings = match crate::function_runtime::build_function_bindings(
            inner,
            project_ref,
            &scope,
            site,
            fn_config,
            0,
            &crate::function_runtime::FnTenant::Background,
            None,
            None,
            None,
        )
        .await
        {
            // cap-req 19: host-mediated `tcp-egress` allowed (gated by the allowlist + posture + SSRF
            // floor), raw `wasi:sockets` stays denied — see the connection-lane wrapper above.
            Ok(b) => {
                #[allow(unused_mut)]
                let mut controller = crate::session_driver::SocketSessionController::new(
                    state.clone(),
                    session_limits.max_frame_bytes,
                    session_limits.max_checkpoint_bytes,
                );
                // cap-req 22: attach promote-connection support (the gate-reusing dialer + splice cap).
                #[cfg(feature = "tcp-egress")]
                {
                    controller = controller.with_promote(promote_ctx.clone());
                }
                b.with_session(std::sync::Arc::new(controller))
                    .with_host_mediated_egress()
            }
            Err(e) => {
                tracing::warn!(
                    %peer,
                    "session listener bindings unavailable at connect; closing: {e:?}"
                );
                state.shutdown().await;
                return Ok(());
            }
        };
        let connect_batch = boatramp_handlers::SessionBatch {
            id: id.clone(),
            resumed: state.checkpoint_snapshot(),
            frames: vec![],
        };
        let connect_reentry = inner.engine.dispatch_session_socket(
            &hash,
            &wasm,
            connect_batch,
            bindings,
            limits,
            true,
            conn_security.clone(),
            #[cfg(feature = "tcp-egress")]
            dns_budget.clone(),
        );
        let mut connect_failed = false;
        tokio::select! {
            res = connect_reentry => {
                if let Err(e) = res {
                    tracing::warn!(%peer, error = %e, "session listener connect dispatch failed; closing");
                    connect_failed = true;
                }
            }
            _ = tokio::time::sleep(reentry_timeout) => {
                tracing::warn!(
                    %peer, ?reentry_timeout,
                    "session listener connect dispatch exceeded its processing deadline; closing \
                     (slow peer / stuck guest)"
                );
                connect_failed = true;
            }
        }
        // A trap/timeout ends the connection outright (no resume), same as the loop below; a clean
        // connect dispatch that itself closed the session (e.g. a guest that refuses at connect) also
        // ends here rather than entering the read loop.
        if connect_failed || state.is_closed() {
            state.shutdown().await;
            return Ok(());
        }
        // cap-req 22: the guest may promote at CONNECT (before any client byte) — e.g. a protocol
        // that authenticates on a token in the first handshake. The re-entry has returned, so its
        // session-socket permit is already released; hand the client read half + the reclaimed write
        // half to the persistent splice, which runs on the listener's own task (NOT the re-entry pool
        // or the shared async lane) and owns the connection for the rest of its life.
        #[cfg(feature = "tcp-egress")]
        if let Some(promo) = state.take_promotion() {
            let client_write = state.take_write_half().await;
            return crate::session_driver::run_promoted_splice(
                read_half,
                client_write,
                promo,
                deadline,
                &peer,
            )
            .await;
        }

        let mut buf = vec![0u8; SESSION_CONN_READ_BUF];
        loop {
            let n = tokio::select! {
                r = read_half.read(&mut buf) => match r {
                    Ok(0) => break, // peer closed (FIN/EOF) — a dead/finished peer
                    Ok(n) => n,
                    Err(e) => {
                        tracing::debug!(%peer, error = %e, "session listener read error; closing");
                        break;
                    }
                },
                _ = tokio::time::sleep_until(deadline) => {
                    tracing::debug!(%peer, "session listener connection hit max_conn_duration; closing");
                    break;
                }
            };
            // Operator-pinned Background tenancy (identical to the tcp-connection listener), plus the
            // socket-backed session controller for this re-entry.
            let bindings = match crate::function_runtime::build_function_bindings(
                inner,
                project_ref,
                &scope,
                site,
                fn_config,
                0,
                &crate::function_runtime::FnTenant::Background,
                None,
                None,
                None,
            )
            .await
            {
                // cap-req 19: host-mediated `tcp-egress` allowed, raw `wasi:sockets` denied (as above).
                Ok(b) => {
                    #[allow(unused_mut)]
                    let mut controller = crate::session_driver::SocketSessionController::new(
                        state.clone(),
                        session_limits.max_frame_bytes,
                        session_limits.max_checkpoint_bytes,
                    );
                    // cap-req 22: attach promote-connection support (gate-reusing dialer + splice cap).
                    #[cfg(feature = "tcp-egress")]
                    {
                        controller = controller.with_promote(promote_ctx.clone());
                    }
                    b.with_session(std::sync::Arc::new(controller))
                        .with_host_mediated_egress()
                }
                Err(e) => {
                    tracing::warn!(%peer, "session listener bindings unavailable; closing: {e:?}");
                    break;
                }
            };
            let batch = boatramp_handlers::SessionBatch {
                id: id.clone(),
                resumed: state.checkpoint_snapshot(),
                frames: vec![buf[..n].to_vec()],
            };
            // Wall-clock watchdog around the WHOLE re-entry (permit acquire + instantiate + handle +
            // the guest's socket writes) — Security review HIGH-1. If a re-entry exceeds
            // `reentry_timeout` (a guest stalled on a slow-peer write, say), drop the dispatch future
            // (which releases the session-pool permit + the store/instance) and end the connection,
            // rather than pinning a slot/instance for up to `max_conn_duration`. `true` = this is an
            // operator-declared listener (the accept loop only drives declared listeners).
            let reentry = inner.engine.dispatch_session_socket(
                &hash,
                &wasm,
                batch,
                bindings,
                limits,
                true,
                conn_security.clone(),
                #[cfg(feature = "tcp-egress")]
                dns_budget.clone(),
            );
            tokio::select! {
                res = reentry => {
                    if let Err(e) = res {
                        tracing::warn!(%peer, error = %e, "session listener re-entry failed; closing");
                        break;
                    }
                }
                _ = tokio::time::sleep(reentry_timeout) => {
                    tracing::warn!(
                        %peer, ?reentry_timeout,
                        "session listener re-entry exceeded its processing deadline; closing \
                         (slow peer / stuck guest)"
                    );
                    break;
                }
            }
            // The guest closed the session this re-entry ⇒ end the connection.
            if state.is_closed() {
                break;
            }
            // cap-req 22: the guest promoted this re-entry (after authenticating) ⇒ leave the
            // re-entry loop and dispatch the connection as a PERSISTENT duplex splice. The re-entry
            // future has returned (its session-socket permit released), so the splice runs on this
            // listener task's own resourcing, never the re-entry pool / shared async lane. It owns the
            // connection for the rest of its life (both halves + the splice permit are torn down
            // deterministically when it returns).
            #[cfg(feature = "tcp-egress")]
            if let Some(promo) = state.take_promotion() {
                let client_write = state.take_write_half().await;
                return crate::session_driver::run_promoted_splice(
                    read_half,
                    client_write,
                    promo,
                    deadline,
                    &peer,
                )
                .await;
            }
        }
        // Best-effort shut the socket on exit (no-op if the guest already closed).
        state.shutdown().await;
        Ok(())
    }

    /// Acquire a compile permit (deploy-resilience #2/#1a), held by the caller across a blob read +
    /// [`precompile_component_holding_permit`](Self::precompile_component_holding_permit) so an
    /// upload burst holds at most `compile_concurrency` full blobs resident at once. `None` when
    /// this node has no engine — the caller then skips warming entirely (nothing to compile).
    #[cfg(feature = "handlers")]
    pub(crate) async fn acquire_compile_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        match self.inner.as_ref() {
            Some(inner) => Some(inner.engine.acquire_compile_permit().await),
            None => None,
        }
    }

    /// Precompile a component the caller has already gated by holding a permit from
    /// [`acquire_compile_permit`](Self::acquire_compile_permit) — so it does NOT re-acquire the
    /// compile gate (which would deadlock at concurrency 1). Runs no guest code; best-effort.
    #[cfg(feature = "handlers")]
    pub(crate) async fn precompile_component_holding_permit(
        &self,
        hash: &str,
        wasm: &[u8],
    ) -> Result<(), String> {
        match self.inner.as_ref() {
            Some(inner) => inner
                .engine
                .precompile_off_runtime(hash, wasm)
                .await
                .map_err(|e| e.to_string()),
            None => Ok(()),
        }
    }

    /// The function invoker, if wired (set at serve startup). Lets the control plane run a
    /// deployed function in-process — e.g. to introspect a function subgraph's SDL via its
    /// federation `_service { sdl }` field when registering it.
    #[cfg(feature = "handlers")]
    pub(crate) fn invoker(&self) -> Option<Arc<function_runtime::FunctionInvoker>> {
        self.inner
            .as_ref()
            .and_then(|inner| inner.invoker.get().cloned())
    }

    /// Introspect a **specific component's** federation SDL by running `{ _service { sdl } }`
    /// against it — targeting a pending (not-yet-active) version so a subgraph redeploy can be
    /// composed-checked before it goes live. `Unavailable` if this node has no wasm engine.
    #[cfg(feature = "handlers")]
    pub(crate) async fn introspect_subgraph_sdl(
        &self,
        deploy: &DeployStore,
        project: boatramp_core::project::ProjectRef<'_>,
        function: &boatramp_core::function::Function,
        component: &str,
    ) -> Result<String, function_runtime::SubgraphSdlError> {
        match self.inner.as_ref() {
            Some(inner) => {
                function_runtime::introspect_service_sdl(
                    inner, deploy, project, function, component,
                )
                .await
            }
            None => Err(function_runtime::SubgraphSdlError::Unavailable),
        }
    }

    /// Wire the function-to-function invoke resolver (FI). Set once at startup,
    /// after the deploy store exists: it holds a `Weak` back to this runtime plus
    /// the deploy store, so a function granted `invoke` can resolve + run a
    /// sibling in-process. A no-op runtime (no `inner`) leaves it unset, and the
    /// `invoke` capability is then simply never granted.
    #[cfg(feature = "handlers")]
    pub fn set_invoker(&self, deploy: DeployStore) {
        if let Some(inner) = self.inner.as_ref() {
            let invoker = Arc::new(function_runtime::FunctionInvoker::new(
                deploy,
                Arc::downgrade(inner),
            ));
            let _ = inner.invoker.set(invoker);
            // The supergraph runner shares the same self-referential `Weak`; it reaches the
            // invoker (set above) to dispatch a guest run's sub-fetches in-process.
            let runner = Arc::new(graphql_gateway::FederationRunner::new(Arc::downgrade(
                inner,
            )));
            let _ = inner.federation_runner.set(runner);
        }
    }

    /// The per-site SQL provider, if the `sql` capability is offered. Backs the
    /// compute sql-shim (PLAN-compute-bindings) so an opaque workload reaches the
    /// same tenant-scoped database a handler does.
    #[cfg(feature = "handlers")]
    pub fn sql_backends(&self) -> Option<Arc<dyn boatramp_core::sql::SqlBackends>> {
        self.inner.as_ref().and_then(|inner| inner.sql.clone())
    }

    /// The node's single control-plane [`KvStore`](boatramp_core::kv::KvStore), if a handler
    /// runtime is present. Backs the compute kv-shim (PLAN-compute-bindings) so an opaque
    /// workload reads/writes the SAME per-site `hkv/{qualified-site}/…` namespace — over the
    /// SAME store — the `wasi:keyvalue` host binding resolves. Unlike [`Self::sql_backends`] /
    /// [`Self::blob_backends`], there is no per-project provider to look up: every project
    /// shares this one store, namespaced entirely by key prefix (`inner.kv` is exactly what
    /// `handler_dispatch`'s `with_keyvalue` passes).
    #[cfg(feature = "handlers")]
    pub fn kv(&self) -> Option<Arc<dyn boatramp_core::kv::KvStore>> {
        self.inner.as_ref().map(|inner| inner.kv.clone())
    }

    /// The per-project blob-backend resolver, if a handler runtime is present. Backs the
    /// compute blob-shim (PLAN-compute-bindings) so an opaque workload reads/writes the
    /// SAME per-site `hblob/{qualified-site}/…` namespace — over the SAME [`Storage`]
    /// backend — the `wasi:blobstore` host binding resolves. The symmetric analogue of
    /// [`Self::sql_backends`].
    #[cfg(feature = "handlers")]
    pub fn blob_backends(&self) -> Option<Arc<dyn boatramp_core::blob_backends::BlobBackends>> {
        self.inner.as_ref().map(|inner| inner.blob_backends.clone())
    }

    /// The internal messaging substrate, if a handler runtime with messaging is present. Backs
    /// the compute messaging-shim (PLAN-compute-bindings) so an opaque workload publishes to the
    /// SAME `{project}/bus/<topic>` project bus — over the SAME [`Messaging`](boatramp_core::messaging::Messaging)
    /// substrate — a `wasi:messaging` producer's `bus:` publish reaches. The symmetric analogue of
    /// [`Self::sql_backends`] / [`Self::blob_backends`]; `None` ⇒ no messaging substrate wired.
    #[cfg(feature = "handlers")]
    pub fn messaging(&self) -> Option<Arc<dyn boatramp_core::messaging::Messaging>> {
        self.inner
            .as_ref()
            .and_then(|inner| inner.messaging.clone())
    }

    /// The node secret store (the SAME `Arc` set via [`Self::set_secret_store`]), if wired. Backs the
    /// project-bus **webhook sink** ([`crate::bus_webhook`]): a sink's sealed `boatramp:<name>`
    /// url/sign secrets are resolved against it under the sink's PROJECT at register + delivery time.
    /// `None` ⇒ no `[secrets]` envelope wired, so a sink's destination cannot be unsealed (fail-closed).
    #[cfg(feature = "handlers")]
    pub(crate) fn secret_store(&self) -> Option<Arc<boatramp_core::secret_store::SecretStore>> {
        self.inner
            .as_ref()
            .and_then(|inner| inner.secret_store.get().cloned())
    }

    /// The RAW (undecorated) DEFAULT-project blob backend, for the store-migration data-aware
    /// collision scan (Security LOW-A2). `None` ⇒ no separate raw handle was wired (the global
    /// `new()` path / tests); the caller then falls back to `blob_backends().backend(DEFAULT)`.
    #[cfg(feature = "handlers")]
    pub fn raw_default_blob_backend(&self) -> Option<Arc<dyn boatramp_core::Storage>> {
        self.inner
            .as_ref()
            .and_then(|inner| inner.raw_default_blob_backend.clone())
    }

    /// Wire the cloud blob-change notification provisioner (FA-5b2). Set once at
    /// startup when the storage backend is a cloud object store; a no-op runtime,
    /// or a self-watching backend (fs), leaves it unset.
    #[cfg(feature = "handlers")]
    pub fn set_watch_provider(
        &self,
        provider: Arc<dyn boatramp_core::blob_provision::WatchProvider>,
    ) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.watch_provider.set(provider);
        }
    }

    /// Set the operator provisioning tier for the
    /// [`watch_provider`](Self::set_watch_provider). Set once at startup; unset is
    /// the fail-closed `Refuse`.
    #[cfg(feature = "handlers")]
    pub fn set_provision_tier(&self, tier: boatramp_core::blob_notify::ProvisionTier) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.provision_tier.set(tier);
        }
    }

    /// Cap the bytes a `wasi:blobstore` host read/range/copy may buffer (`0` =
    /// unlimited), from the security posture. Set once at startup; a
    /// no-op runtime ignores it.
    #[cfg(feature = "handlers")]
    pub fn set_max_blob_bytes(&self, max_bytes: u64) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.max_blob_bytes.set(max_bytes);
        }
    }

    /// Set the per-component serve-admission cap from `[handlers] serve_concurrency` (image-serve-latency
    /// Ask B). `0` disables the gate (legacy unbounded). Unset ⇒ the host-parallelism default
    /// ([`default_serve_admission_cap`]). Set once at serve startup; see
    /// [`HandlerRuntimeInner::component_admission`].
    #[cfg(feature = "handlers")]
    pub fn set_serve_concurrency(&self, cap: usize) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.serve_admission_cap.set(cap);
        }
    }

    /// Enable the per-phase `Server-Timing` RESPONSE HEADER (`[handlers] server_timing`). Default
    /// **off**: the breakdown always goes to the structured phase-timing log, but the header exposes
    /// internal phase structure + a timing side-channel to every client, so it is opt-in (turn it on
    /// for a debugging window, off in production). Set once at serve startup.
    #[cfg(feature = "handlers")]
    pub fn set_server_timing(&self, enabled: bool) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.server_timing_header.set(enabled);
        }
    }

    /// The EFFECTIVE `Server-Timing` header setting (default off). Logged at startup so an operator
    /// can confirm the header is not being exposed in production.
    #[cfg(feature = "handlers")]
    pub fn server_timing_enabled(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.server_timing_header())
    }

    /// The EFFECTIVE per-component serve-admission cap (the operator's `[handlers] serve_concurrency`,
    /// else the host-parallelism default; `0` ⇒ disabled). The node logs this at startup so an
    /// operator can correlate a post-upgrade latency change to the default-on gate.
    #[cfg(feature = "handlers")]
    pub fn serve_concurrency(&self) -> usize {
        self.inner
            .as_ref()
            .map(|i| i.serve_admission_cap())
            .unwrap_or(0)
    }

    /// Record the node's data directory (the volume holding the SlateDB KV, managed PGDATA, and the
    /// secrets KEK). Set once at serve startup; the node-health endpoint reads its filesystem headroom.
    #[cfg(feature = "handlers")]
    pub fn set_data_dir(&self, dir: std::path::PathBuf) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.data_dir.set(dir);
        }
    }

    /// The node's data directory, if recorded (see [`HandlerRuntime::set_data_dir`]).
    #[cfg(feature = "handlers")]
    pub fn data_dir(&self) -> Option<&std::path::Path> {
        self.inner
            .as_ref()
            .and_then(|i| i.data_dir.get())
            .map(std::path::PathBuf::as_path)
    }

    /// Wire the MF-3 GraphQL-registry stale-authz fence (multi-writer `shared` mode): the uncached
    /// control-plane `backing` store + this keyspace's [`AuthzFence`](boatramp_core::cache_coherence::AuthzFence).
    /// The edge/resolve registry-version read then reads THROUGH `backing` when the fence cannot
    /// confirm currency, and denies if the store is unreachable — closing the stale-`@edgeHidden`
    /// confidentiality hole. Call ONCE at serve bootstrap, and ONLY for a multi-writer backend; a
    /// single-writer / single-node node never calls it and its registry path is unchanged.
    #[cfg(feature = "handlers")]
    pub fn set_registry_fence(
        &self,
        backing: Arc<dyn boatramp_core::kv::KvStore>,
        fence: Arc<boatramp_core::cache_coherence::AuthzFence>,
    ) {
        if let Some(inner) = self.inner.as_ref() {
            inner.graphql_cache.set_registry_fence(backing, fence);
        }
    }

    /// Cap the size of a Wasm component blob accepted at activation (`0` =
    /// unlimited), from the security posture. Set once at startup.
    #[cfg(feature = "handlers")]
    pub fn set_max_component_bytes(&self, max_bytes: u64) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.max_component_bytes.set(max_bytes);
        }
    }

    /// Permit (or forbid) resolving a **bare** / `env:`-scheme secret ref against
    /// the serve process's own environment, from the security posture's
    /// `allow_env_secret_refs`. Set once at startup; **unset reads as `false`**
    /// (fail-closed), so a runtime that never wired the posture refuses host-env
    /// refs rather than leaking them. Under the multi-tenant posture (`false`) an
    /// untrusted tenant's `secrets` map can no longer name an arbitrary host env
    /// var to exfiltrate it into their guest.
    #[cfg(feature = "handlers")]
    pub fn set_allow_env_secret_refs(&self, allow: bool) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.allow_env_secret_refs.set(allow);
        }
    }

    /// Wire the in-site tenancy posture (Stage 0): `require_declaration` (a sql/orm importer must
    /// declare an explicit tenancy decision) and `allow_cross_tenant` (an `all` grant may reach
    /// across tenants). Set once at startup; **unset reads fail-closed** (`require = true`,
    /// `allow_cross_tenant = false`).
    #[cfg(feature = "handlers")]
    pub fn set_tenancy_posture(&self, require_declaration: bool, allow_cross_tenant: bool) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.require_tenancy_declaration.set(require_declaration);
            let _ = inner.allow_cross_tenant_db.set(allow_cross_tenant);
        }
    }

    /// Wire the `honour_unbound_tokens` posture knob: whether a target capability minted before
    /// project incarnations existed is still redeemed on a pre-0.78 project. Set once at startup;
    /// unset ⇒ the 0.78 default (on).
    #[cfg(feature = "handlers")]
    pub fn set_honour_unbound_credentials(&self, honour: bool) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.honour_unbound_credentials.set(honour);
        }
    }

    /// Wire per-project tenancy/capability posture overrides (Gap 4a): project name → the resolved
    /// knobs (fleet base ⊕ the operator's `[security.projects.<p>]` override). A project not in the
    /// map uses the node base ([`set_tenancy_posture`](Self::set_tenancy_posture) +
    /// [`set_capability_minting`](Self::set_capability_minting)). Set once at startup; a per-project
    /// override tunes only that project's own in-project isolation + guest capability-mint ceiling
    /// (cross-project isolation is structural, never a knob). No-op on a plain runtime / empty map.
    #[cfg(feature = "handlers")]
    pub fn set_project_tenancy_overrides(
        &self,
        overrides: std::collections::BTreeMap<
            String,
            boatramp_core::security::ResolvedProjectTenancy,
        >,
    ) {
        if overrides.is_empty() {
            return;
        }
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.tenancy_posture_overrides.set(Arc::new(overrides));
        }
    }

    /// Wire the fleet [`Signer`] used to mint + verify anonymous session cookies (R3). Pass the
    /// node's issuing signer (typically the same `issuer` that mints control-plane tokens); its
    /// public half becomes the session-cookie verify anchor. Set once at startup; **unset ⇒ the
    /// host issues/verifies no session cookies** (the `Session` scope axis stays dormant — a
    /// project's `TenantOrSession` reads then carry only the tenant arm). No-op on a plain runtime.
    #[cfg(feature = "handlers")]
    pub fn set_session_signer(&self, signer: Arc<dyn Signer>) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.session_signer.set(signer);
        }
    }

    /// Enable guest capability minting (`boatramp:handlers/capability`, PLAN-delegable-capabilities)
    /// with an operator TTL ceiling (seconds). Call **only when** the `allow_guest_mint_capability`
    /// posture is on and `max_ttl_secs > 0`; unset (or `0`) ⇒ the `capability` binding is never
    /// attached and a guest `mint` returns `access-denied`. Minting reuses the fleet
    /// [`set_session_signer`](Self::set_session_signer) key (a capability is verified against the same
    /// anchor), so wire that too. No-op on a plain runtime.
    #[cfg(feature = "capability")]
    pub fn set_capability_minting(&self, max_ttl_secs: u64) {
        if max_ttl_secs == 0 {
            return;
        }
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.capability_max_ttl_secs.set(max_ttl_secs);
        }
    }

    /// Enable guest blob-upload minting (`boatramp:handlers/blob-upload`, S3 external ingress). Call
    /// **only when** the local S3 face is wired: pass the SAME S3-ingress secret the face verifies
    /// under (a shared `Arc`), the endpoint/region a minted credential targets, and the operator TTL +
    /// max-bytes ceilings. Unset (or a `0` TTL ceiling) ⇒ the `blob-upload` binding is never attached,
    /// so a granted guest's `mint` fails. Minting reuses the fleet
    /// [`set_session_signer`](Self::set_session_signer) key (the session token is signed + verified
    /// against the same anchor), so wire that too. No-op on a plain runtime.
    #[cfg(feature = "blob-upload")]
    pub fn set_blob_upload_minting(&self, config: BlobUploadMintConfig) {
        if config.max_ttl_secs == 0 {
            return;
        }
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.blob_upload_config.set(config);
        }
    }

    /// Wire a **cloud** blob-upload minter (M4) — used INSTEAD of the local-face minter for both the
    /// guest binding and the operator mint route when the node's blob backend is a cloud object store
    /// (S3/GCS/Azure). It brokers a native scoped credential (STS session policy / signed URL + CAB /
    /// user-delegation SAS) so the client uploads directly to the real store. A different
    /// `BlobUploadMinter` behind the SAME seam — the pre-confined `MintScope` is unchanged, so a cloud
    /// minter can only shape the returned credential, never widen scope. The operator ceilings still
    /// come from [`set_blob_upload_minting`](Self::set_blob_upload_minting), which MUST also be called
    /// (a `0` ceiling there disables minting even with a cloud minter set). No-op on a plain runtime.
    #[cfg(feature = "blob-upload")]
    pub fn set_blob_upload_cloud_minter(
        &self,
        minter: Arc<dyn boatramp_handlers::BlobUploadMinter>,
    ) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.blob_upload_cloud_minter.set(minter);
        }
    }

    /// The wired guest/operator blob-upload minter, if minting is enabled (the local S3 face was set
    /// up via [`set_blob_upload_minting`](Self::set_blob_upload_minting) AND the fleet session signer
    /// is present). `None` ⇒ minting is not offered on this node. Used by the operator control-plane
    /// `POST /api/blob-mint-upload` route to mint a scoped credential (host-forcing project + site);
    /// the guest binding wires its own instance in `build_bindings`. The operator ceilings
    /// (`max_ttl_secs` / `max_bytes_ceiling`) are returned alongside so the caller clamps identically.
    #[cfg(feature = "blob-upload")]
    pub fn blob_upload_minter(
        &self,
    ) -> Option<(
        Arc<dyn boatramp_handlers::BlobUploadMinter>,
        u64,
        Option<u64>,
    )> {
        let inner = self.inner.as_ref()?;
        let cfg = inner.blob_upload_config.get()?;
        // A cloud minter (M4), if wired, takes precedence over the local-face minter — the node's blob
        // backend is a cloud store, so credentials are brokered natively. Both are the SAME seam; the
        // operator ceilings come from the config either way.
        if let Some(cloud) = inner.blob_upload_cloud_minter.get() {
            return Some((cloud.clone(), cfg.max_ttl_secs, cfg.max_bytes_ceiling));
        }
        let signer = inner.session_signer.get()?;
        let minter: Arc<dyn boatramp_handlers::BlobUploadMinter> =
            Arc::new(crate::blob_upload_minter::ServerBlobUploadMinter {
                signer: signer.clone(),
                secret: cfg.secret.clone(),
                config: cfg.face.clone(),
                incarnations: Some(inner.kv.clone()),
            });
        Some((minter, cfg.max_ttl_secs, cfg.max_bytes_ceiling))
    }

    /// Wire the project-scoped internal secret store (sealed with the `[secrets]`
    /// envelope) that backs the `boatramp:<name>` secret-ref scheme. Set once at
    /// startup; if never set, a `boatramp:` ref cannot resolve and
    /// `resolve_secret_env` errors fail-closed rather than injecting a value.
    #[cfg(feature = "handlers")]
    pub fn set_secret_store(&self, store: Arc<boatramp_core::secret_store::SecretStore>) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.secret_store.set(store);
        }
    }

    /// Enable the portable cross-node AOT artifact cache (cold-start cap-req 09): retain the
    /// `[secrets]` key envelope (used ONLY to seal/unseal the cluster AOT root) + the per-PUT
    /// size ceiling. Called by the node ONLY when the `aot_artifact_cache` config is on AND an
    /// envelope exists; otherwise the AOT path stays off (the serve path still compiles, and
    /// the warm floor + local dir-cache are unaffected). Idempotent (set-once).
    #[cfg(feature = "handlers")]
    pub fn enable_aot(
        &self,
        envelope: Arc<dyn boatramp_core::envelope::KeyEnvelope>,
        max_bytes: u64,
    ) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.aot_envelope.set(envelope);
            let _ = inner.aot_max_bytes.set(max_bytes);
        }
    }

    /// Wire the per-**tenant** sealed secret store (task #493) that backs the guest
    /// `boatramp:handlers/tenant-secrets` binding — the SAME `Arc` the control-plane routes hold, so
    /// a guest `get` and a control-plane `PUT` seal/unseal against ONE store. Set once at startup,
    /// gated on the `[secrets]` envelope; if never set the binding is not built and every
    /// tenant-secret call fails closed. Present regardless of the `tenant-secrets` feature so the
    /// node has one call site; the binding is only actually constructed when the feature is on.
    #[cfg(feature = "handlers")]
    pub fn set_tenant_secret_store(
        &self,
        store: Arc<boatramp_core::secret_store::TenantSecretStore>,
    ) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.tenant_secret_store.set(store);
        }
    }

    /// Wire the per-**tenant** sealed DNS-zone CREDENTIAL store (cap-req #31) that backs the RUNTIME
    /// guest `dns-publish` register/route/unregister path — installing the process-wide runtime source
    /// (store + an acme-backed provider factory) into the serve binding seam. Set once at startup, gated
    /// on the `[secrets]` envelope; if never set the runtime path stays fail-closed (`access-denied`). A
    /// no-op unless the `dns-publish` feature is compiled (the node has one unconditional call site).
    #[cfg(feature = "handlers")]
    pub fn set_dns_cred_store(&self, store: Arc<boatramp_core::secret_store::TenantDnsCredStore>) {
        #[cfg(feature = "dns-publish")]
        crate::dns_publish::install_dns_cred_source((*store).clone());
        #[cfg(not(feature = "dns-publish"))]
        let _ = store;
    }

    /// Wire an injectable environment source for config-named host-env secret
    /// lookups. Production leaves this unset (⇒ the real process env,
    /// [`boatramp_core::env::SystemEnv`]); a test wires a `MapEnv` so host-env
    /// secret resolution is exercised without mutating (or racing on) the global
    /// process environment.
    #[cfg(feature = "handlers")]
    pub fn set_env_source(&self, source: Arc<dyn boatramp_core::env::EnvSource>) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.env_source.set(source);
        }
    }

    /// Wire the per-project SMTP email-profile store that backs the `email`
    /// capability's host-side profile resolution (same sealed store the admin API
    /// exposes redacted). Set once at startup; unset ⇒ no profile resolves.
    #[cfg(feature = "email")]
    pub fn set_email_profile_store(
        &self,
        store: Arc<boatramp_core::email_config::EmailProfileStore>,
    ) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.email_profile_store.set(store);
        }
    }

    /// Wire the shared node email delivery spool backing the `email` capability.
    /// Called at startup **only when the `allow_guest_email` posture permits guest
    /// email**, so leaving it unset (posture off, or no spool) makes email
    /// unavailable and a granted guest's `send` returns `access-denied`.
    #[cfg(feature = "email")]
    pub fn set_email_spool(&self, spool: Arc<dyn boatramp_handlers::EmailSpool>) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.email_spool.set(spool);
        }
    }

    /// Wire the guest `admin` capability: the server controller + the operator-enabled surface
    /// set (the posture-on subset). Called at startup only when at least one
    /// `allow_guest_admin_*` posture bit is on; unset ⇒ admin is not offered and a granted
    /// guest's calls return `access-denied`. A guest's grant is intersected with `surfaces`.
    #[cfg(feature = "admin")]
    pub fn set_admin(
        &self,
        controller: Arc<admin_controller::ServerAdminController>,
        surfaces: std::collections::BTreeSet<boatramp_handlers::AdminSurface>,
    ) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.admin_controller.set(controller);
            let _ = inner.admin_surfaces.set(surfaces);
        }
    }

    /// The resolved `allow_env_secret_refs` posture bool (fail-closed `false` if
    /// unset, or if there is no runtime). Lets the function deploy-admission path
    /// refuse a forbidden `secrets` map at deploy time — the same gate the
    /// resolution-time backstop enforces.
    #[cfg(feature = "handlers")]
    pub(crate) fn allow_env_secret_refs(&self) -> bool {
        self.inner
            .as_ref()
            .and_then(|inner| inner.allow_env_secret_refs.get().copied())
            .unwrap_or(false)
    }

    /// Validate a site config's `[handlers].secrets` refs against the live posture — the SAME
    /// admission [`precheck_activation`](Self::precheck_activation) applies (via
    /// [`admit_secret_refs`](crate::handler_dispatch::admit_secret_refs)), hoisted so a rejectable
    /// `secrets` map fails at the config-write (the `put_site_config` PUT) BEFORE it is stored and
    /// served — never stored, then refused at `activate` with the config already live and the site's
    /// verified domain stranded in the window between the two. Well-formedness only: a `boatramp:`
    /// ref (and, under the single-tenant posture, a bare/`env:` ref) is admitted without requiring
    /// the referenced secret to exist; a bare/`env:` ref under the multi-tenant posture and any
    /// unsupported scheme are refused — matching exactly what `activate` rejects on. `Ok` when the
    /// config has no ENABLED handlers block (the pool is inert then, so its refs are not a live
    /// surface — mirroring `precheck_activation`, which only reaches the admission for an enabled
    /// site).
    #[cfg(feature = "handlers")]
    pub(crate) fn validate_site_secret_refs(&self, config: &SiteConfig) -> Result<(), String> {
        let Some(handlers) = config.handlers.as_ref().filter(|h| h.enabled) else {
            return Ok(());
        };
        crate::handler_dispatch::admit_secret_refs(&handlers.secrets, self.allow_env_secret_refs())
            .map_err(|err| format!("handler secrets: {err}"))
    }

    /// Without the `handlers` feature there is no secret resolver and no activation admission, so
    /// there is nothing to hoist — accept every config (parity with the no-op `precheck_activation`).
    #[cfg(not(feature = "handlers"))]
    pub(crate) fn validate_site_secret_refs(&self, _config: &SiteConfig) -> Result<(), String> {
        Ok(())
    }

    /// Gate cron firing on a predicate (cluster mode: the node is the Raft
    /// leader), so a cron fires exactly once cluster-wide.
    /// Set once at startup; a no-op runtime ignores it. Consumers are never
    /// gated (leased dispatch already distributes them).
    #[cfg(feature = "handlers")]
    pub fn set_cron_leader_gate(&self, gate: CronLeaderGate) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.cron_leader_gate.set(gate);
        }
    }

    /// Override the **async-lane shard gate** (B10) with an explicit "do I own this key?" predicate,
    /// bypassing the messaging-derived default. Set once at startup; a no-op runtime ignores it.
    /// Mainly for tests + embedders that shard the async lane on their own assignment; the normal
    /// cluster path leaves it unset and lets [`HandlerRuntimeInner::async_shard_owns`] derive
    /// ownership from the messaging substrate's applied-membership HRW.
    #[cfg(feature = "handlers")]
    pub fn set_async_shard_gate(&self, gate: AsyncShardGate) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.async_shard_gate.set(gate);
        }
    }

    /// The async-lane shard observability snapshot (B10/B14/B15): for each function this node OWNS,
    /// its queued-invocation count + the owning node label; plus the cumulative safety-net-only-drain
    /// counter (a shard-gap early warning). Answers "which node drains F" and "is this a shard gap vs
    /// a drain bug" from `stats`, no server logs — the async-lane analogue of the delivery
    /// `owning_node` plus the safety-net-only counter. `None` on a no-runtime build. A single-node /
    /// non-CAS backend reports every function (it owns all) with an empty node label (degenerate there).
    #[cfg(feature = "handlers")]
    /// A read-only snapshot of the node's wasm instance-lifecycle + memory stats (an
    /// instance-observability request): per-lane warm/cold/evict counters + durations, the live warm
    /// set, in-flight vs ceiling, and process RSS vs the per-instance limit. `None` when no handler
    /// runtime is configured (the static server). Node-global — the engine is shared across sites.
    pub fn instance_stats(&self) -> Option<boatramp_handlers::InstanceStatsSnapshot> {
        self.inner.as_ref().map(|i| i.engine.instance_stats())
    }

    #[cfg(feature = "handlers")]
    pub async fn async_shard_stats(&self, deploy: &DeployStore) -> Option<AsyncShardStats> {
        use std::sync::atomic::Ordering;
        let inner = self.inner.as_ref()?;
        let owning_node = match &inner.messaging {
            Some(m) => m
                .delivery_stats("")
                .await
                .map(|s| s.this_node)
                .unwrap_or_default(),
            None => String::new(),
        };
        let mut functions = Vec::new();
        // Enumerate every project's functions; report the ones THIS node owns with their queued depth.
        let projects = deploy.discover_projects().await.unwrap_or_default();
        for project_name in &projects {
            let project = boatramp_core::project::ProjectRef::new(project_name);
            // A report: list the decodable functions, and name (never silently drop) any record
            // this build cannot decode.
            let Ok((fns, undecodable)) = deploy.list_stored_functions_lossy(project).await else {
                continue;
            };
            for key in &undecodable {
                tracing::warn!(%key, "async status: a stored function record this build cannot decode");
            }
            for function in fns {
                let key = async_shard_key_function(project_name, &function.name);
                if !inner.async_shard_owns(deploy, &key).await {
                    continue; // another node owns + reports this shard
                }
                // Queued-count-per-shard: how many invocations are waiting on this owned function.
                let queued = deploy
                    .list_invocations(project, &function.name)
                    .await
                    .map(|invs| {
                        invs.iter()
                            .filter(|i| {
                                matches!(
                                    i.status,
                                    boatramp_core::function::InvocationStatus::Queued
                                        | boatramp_core::function::InvocationStatus::Running
                                )
                            })
                            .count()
                    })
                    .unwrap_or(0);
                functions.push(AsyncShardEntry {
                    key,
                    owning_node: owning_node.clone(),
                    queued,
                });
            }
        }
        Some(AsyncShardStats {
            functions,
            safetynet_only_drains: inner.safetynet_only_drains.load(Ordering::Relaxed),
        })
    }

    /// Set the event-driven-delivery cadences (B17) from the node `[handlers]` config. Set once at
    /// startup; a no-op runtime ignores it, and an unset runtime uses [`DeliveryConfig::default`].
    /// Never affects at-least-once — only the latency/idle-cost tradeoff.
    #[cfg(feature = "handlers")]
    pub fn set_delivery_config(&self, config: DeliveryConfig) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.delivery_config.set(config);
        }
    }

    /// Set the run-sweep TTLs (PLAN-run-streaming enable-precondition) from the node config. Set once
    /// at startup; a no-op runtime ignores it, and an unset runtime uses
    /// [`boatramp_core::run::RunSweepTtls::default`] (terminal-retention 24h, idle 1h). A pure
    /// reclaim-latency knob — it never affects at-least-once delivery or the per-run tenancy fence.
    #[cfg(feature = "run-streaming")]
    pub fn set_run_sweep_ttls(&self, ttls: boatramp_core::run::RunSweepTtls) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.run_sweep_ttls.set(ttls);
        }
    }

    /// Set the node-default work-queue retention policy (v0.77.0 — ROADMAP #15/#17b) from the node
    /// config. Set once at startup; a no-op runtime ignores it, and an unset runtime uses
    /// [`boatramp_core::messaging::MessagingRetention::default`] (default-on: 7-day window + 256
    /// MiB/topic cap). Bounds a true-orphan topic's no-consumer backlog; never touches a live-consumer
    /// topic or the per-topic tenancy fence.
    #[cfg(feature = "handlers")]
    pub fn set_messaging_retention(&self, retention: boatramp_core::messaging::MessagingRetention) {
        if let Some(inner) = self.inner.as_ref() {
            let _ = inner.messaging_retention.set(retention);
        }
    }

    /// Pre-activation gate: refuse to flip a deployment
    /// whose handlers can't be satisfied — the site must enable handlers and
    /// allow each requested import (the resolution rule), and every component
    /// must compile (so a broken component never goes live; this also pre-warms
    /// the cache). `Err(reason)` means "do not activate". A no-op for deploys
    /// with no handlers, or without the `handlers` feature/runtime.
    #[cfg(feature = "handlers")]
    async fn precheck_activation(
        &self,
        deploy: &DeployStore,
        manifest: &Manifest,
        site_config: Option<&SiteConfig>,
        project: &str,
    ) -> Result<(), String> {
        let Some(inner) = self.inner.as_ref() else {
            return Ok(());
        };
        // Stream guest-mediated authz deploy-order gate (stream-authz hardening, FIX-B): a
        // `guest_mediated` stream names a TOP-LEVEL function as its per-subscribe authorizer, which
        // the serve path resolves through the INVOKE runtime
        // (`deploy.get_function(project, handler)` → the function's active component). It is NOT a
        // site route — a `routing.handlers` handler has no invocable function record. If the named
        // function is not deployed (or has no resolvable active version), EVERY subscribe silently
        // 503s per-request; catch it LOUDLY at activation instead, fail-closed. The check mirrors the
        // exact runtime resolution the serve path performs (`FunctionInvoker::invoke`'s two
        // `InvokeError::NotFound` arms: a missing record, OR an unresolvable `active`). Run BEFORE the
        // handlers/consumers early-return so a stream-only deploy is covered too — a stream's
        // authorizer is a top-level function, never one of this manifest's `handlers`.
        {
            use boatramp_core::config::StreamAuthz;
            let project_ref = boatramp_core::project::ProjectRef::new(project);
            for stream in &manifest.config.streams {
                let Some(StreamAuthz::GuestMediated { handler, .. }) = &stream.authz else {
                    continue;
                };
                // Resolve the RAW handler — serve uses the EXACT KV key
                // (`get_function(project, handler)`), never a trimmed one. A leading/trailing-
                // whitespace value is rejected at validate (`DeployConfig::compile_check`), but
                // precheck stays the fail-closed backstop here if a crafted manifest bypasses that,
                // so it must match serve byte-for-byte — never trim (a trimmed check here that
                // serve does not do would re-open the precheck-passes-but-serve-503 gap).
                let resolvable = match deploy.get_function(project_ref, handler).await {
                    Ok(Some(f)) => f.resolve(&f.active).is_some(),
                    Ok(None) => false,
                    Err(err) => {
                        return Err(format!(
                            "stream {:?} is `guest_mediated` but its authorizer function {handler:?} \
                             could not be resolved: {err}",
                            stream.route
                        ));
                    }
                };
                if !resolvable {
                    return Err(format!(
                        "stream {:?} is `guest_mediated` but its authorizer function {handler:?} is \
                         not deployed (or has no active version). `handler` is the BARE NAME of a \
                         TOP-LEVEL function — the invoke target the host calls per subscribe — not a \
                         route path and not `<site>/<name>`. Deploy the authorizer FIRST (`boatramp \
                         function deploy {handler} <component.wasm>`, or a top-level `functions:` \
                         block), then activate this deployment.",
                        stream.route
                    ));
                }
            }
        }
        // Consumer-only deploys must be prechecked too: skip only
        // when neither handlers nor consumers ship.
        if manifest.config.handlers.is_empty() && manifest.config.consumers.is_empty() {
            return Ok(());
        }
        // A deploy that ships handlers or consumers requires the site to enable them.
        let site_handlers = site_config
            .and_then(|c| c.handlers.as_ref())
            .filter(|h| h.enabled)
            .ok_or_else(|| {
                "deployment ships handlers/consumers but the site has them disabled".to_string()
            })?;
        let max_component = inner.max_component_bytes.get().copied().unwrap_or(0);

        // Fail loud at deploy on a `secrets` map the posture forbids: under the
        // multi-tenant posture a bare / `env:` ref reads the operator's environment
        // (cross-tenant host-env exfiltration), so refuse the activation with the
        // same message the resolution-time backstop would raise — the tenant sees
        // the failure now, not at first request. Uses the runtime's resolved
        // `allow_env_secret_refs` (fail-closed if never wired).
        let allow_env_secret_refs = inner.allow_env_secret_refs.get().copied().unwrap_or(false);
        crate::handler_dispatch::admit_secret_refs(&site_handlers.secrets, allow_env_secret_refs)
            .map_err(|err| format!("handler secrets: {err}"))?;

        // Per-guest secret allowlist (task #492): every name a handler/consumer declares in its
        // `secrets` allowlist must be a KEY of the site `[handlers].secrets` pool. Validated here
        // (not in the offline `DeployConfig::check_handlers`) because the pool lives in the
        // site-scoped `HandlersSiteConfig`, which the deploy manifest can't see. An unknown name is a
        // hard refusal that names the guest + the offending secret (typo/rot protection); a guest
        // that declares any allowlist while the site pool is EMPTY is refused too (there is nothing
        // to grant). An empty allowlist means "inject the whole pool" and is never checked.
        for handler in &manifest.config.handlers {
            crate::handler_dispatch::admit_secret_allowlist(
                &site_handlers.secrets,
                &handler.secrets,
                &format!(
                    "handler route {:?} [{}]",
                    handler.route,
                    handler.methods.join(",")
                ),
            )?;
        }
        for consumer in &manifest.config.consumers {
            crate::handler_dispatch::admit_secret_allowlist(
                &site_handlers.secrets,
                &consumer.secrets,
                &format!("consumer {:?}", consumer.topic),
            )?;
        }

        // #503 apply-time validation (defense-in-depth for the runtime resolve-gate): every table a
        // route lists in its `tenancy.unscoped_writes` must exist in the stored project tenancy
        // schema and resolve to a plain `Unscoped` global — an unknown / tenant-kind entry is a hard
        // refusal (the list can never write a tenant table unstamped anyway; G1). A redundant entry
        // (the table is already `writable: true`) is a WARNING, not a refusal. Load the schema ONCE.
        // The runtime resolve-gate remains the primary guard; this fails the deploy fast + speakingly.
        let project_ref = boatramp_core::project::ProjectRef::new(project);
        let schema_for_uw =
            boatramp_core::deploy::load_project_tenancy(inner.kv.as_ref(), project_ref)
                .await
                .ok()
                .flatten();
        let check_unscoped_writes = |tenancy: Option<&boatramp_core::tenancy::Tenancy>,
                                     label: &str|
         -> Result<(), String> {
            let Some(t) = tenancy else { return Ok(()) };
            let list = t.unscoped_writes();
            if list.is_empty() {
                return Ok(());
            }
            for warn in
                crate::handler_dispatch::admit_unscoped_writes(schema_for_uw.as_ref(), list, label)?
            {
                tracing::warn!("{warn}");
            }
            Ok(())
        };
        for handler in &manifest.config.handlers {
            check_unscoped_writes(
                handler.tenancy.as_ref(),
                &format!(
                    "handler route {:?} [{}]",
                    handler.route,
                    handler.methods.join(",")
                ),
            )?;
        }
        for consumer in &manifest.config.consumers {
            check_unscoped_writes(
                consumer.tenancy.as_ref(),
                &format!("consumer {:?}", consumer.topic),
            )?;
        }

        // Sync-timeout footgun: a handler/site timeout above the sync ceiling is
        // silently clamped for connection-bearing (sync HTTP) calls, so a legit
        // long call dies as a mysterious runtime 504. Warn loudly at deploy. The
        // same value is valid for the async lane (`?mode=async` / triggers), clamped
        // to the larger async ceiling — so this is a warning, not a refusal.
        let sync_ceiling = inner.engine.sync_timeout_ms();
        let async_ceiling = inner.engine.async_timeout_ms();
        if let Some(ms) = site_handlers.max_timeout_ms
            && u64::from(ms) > sync_ceiling
        {
            tracing::warn!(
                "site max_timeout_ms={ms} exceeds sync_max_timeout_ms={sync_ceiling}: \
                     synchronous HTTP handlers are capped at {sync_ceiling}ms; the extra time \
                     applies only to async calls (?mode=async / triggers), capped at \
                     async_max_timeout_ms={async_ceiling}"
            );
        }

        // The operator posture governing `all` (key 3) — used only to WARN (never refuse) when an
        // authorized ceiling-exceeding route to `all` would be clamped to `own` at runtime.
        let allow_cross_tenant = inner.project_tenancy_knobs(project).allow_cross_tenant_db;

        // Same import/size/compile gate for every handler and consumer component.
        for handler in &manifest.config.handlers {
            // #470 tenancy-ceiling precheck (BEFORE activation): a per-route `tenancy` may narrow
            // within the site ceiling, and may EXCEED it only under the authorized three-key model.
            // Catch a violation here with a speaking, key-aware error instead of the opaque runtime
            // bind refusal (which stays as the fail-closed backstop). Covers BOTH runtime enforcement
            // sites — the `/graphql` gateway route is itself a `HandlerConfig` in this list.
            if let (Some(route_tenancy), Some(ceiling)) =
                (handler.tenancy.as_ref(), site_handlers.tenancy.as_ref())
            {
                use boatramp_core::tenancy::{AccessMode, Tenancy};
                let route = &handler.route;
                let methods = handler.methods.join(",");
                if !route_tenancy
                    .narrows_within_authorized(ceiling, site_handlers.allow_ceiling_exceptions)
                {
                    // Distinguish the failing key(s) so the deployer knows exactly what to turn.
                    let has_token = matches!(
                        route_tenancy,
                        Tenancy::Scoped {
                            exceed_site_ceiling: true,
                            ..
                        }
                    );
                    let fix = if has_token && !site_handlers.allow_ceiling_exceptions {
                        format!(
                            "route {route:?} [{methods}] carries `exceed_site_ceiling: true` but \
                             this site does not permit ceiling exceptions — set \
                             `allow_ceiling_exceptions = true` on the site to authorize it, or \
                             narrow the route's tenancy"
                        )
                    } else if has_token {
                        format!(
                            "route {route:?} [{methods}] declares `exceed_site_ceiling` but its \
                             tenancy is not a scoped read/write widening on the site ceiling's \
                             tenant column — the exception can only widen read/write (up to `all`) \
                             on the SAME column, never change the column or switch the own/target \
                             axis. Align the route with the site ceiling"
                        )
                    } else if site_handlers.allow_ceiling_exceptions {
                        format!(
                            "route {route:?} [{methods}] declares a tenancy that widens the site \
                             ceiling. This site permits ceiling exceptions — add \
                             `exceed_site_ceiling: true` to this route to authorize it, or narrow \
                             the route's tenancy"
                        )
                    } else {
                        format!(
                            "route {route:?} [{methods}] declares a tenancy that widens the site \
                             ceiling (a per-route tenancy may narrow within the site's `tenancy`, \
                             never widen it). To widen deliberately, set `exceed_site_ceiling: \
                             true` on the route AND `allow_ceiling_exceptions = true` on the site; \
                             otherwise narrow the route"
                        )
                    };
                    return Err(format!(
                        "tenancy: {fix}. (An `all` grant additionally requires the operator posture \
                         `allow_cross_tenant_db` to permit cross-tenant, else it is clamped to \
                         `own` at runtime.)"
                    ));
                } else if !route_tenancy.narrows_within(ceiling) {
                    // Reached the `else` only via the authorized exception (plain `narrows_within`
                    // failed) — a genuine, deliberate widening. If it reaches `all` but the operator
                    // posture is off, it will clamp to `own` at runtime; surface that now (#9) so the
                    // deployer sees the effective tenancy rather than a silent demotion.
                    let wants_all = matches!(
                        route_tenancy,
                        Tenancy::Scoped {
                            read: AccessMode::All,
                            ..
                        }
                    ) || matches!(
                        route_tenancy,
                        Tenancy::Scoped {
                            write: AccessMode::All,
                            ..
                        }
                    );
                    if wants_all && !allow_cross_tenant {
                        tracing::warn!(
                            "route {route:?} [{methods}] is authorized to exceed the site ceiling to \
                             `all`, but the operator posture `allow_cross_tenant_db` is off — it will \
                             run as `own` at runtime until the posture permits cross-tenant"
                        );
                    }
                }
            }
            if let Some(ms) = handler.limits.as_ref().and_then(|l| l.timeout_ms)
                && u64::from(ms) > sync_ceiling
            {
                let route = &handler.route;
                tracing::warn!(
                    "route {route:?} declares limits.timeout_ms={ms}, above \
                         sync_max_timeout_ms={sync_ceiling}: synchronous HTTP calls to this route \
                         are capped at {sync_ceiling}ms; the {ms}ms only applies to async calls \
                         (?mode=async / a queue trigger / a #[consumer]), capped at \
                         async_max_timeout_ms={async_ceiling}. If you need {ms}ms synchronously, \
                         that isn't possible — move the work to the async lane"
                );
            }
            // ONE streamed, bounded read of the component's function-manifest serves both checks
            // below — never the whole blob in memory (`crate::manifest_scan`).
            //
            // Fail loud at deploy if the guest's function-manifest `requires` a capability feature
            // this host build does not implement — availability lives in metadata, not the linkable
            // WIT (PLAN v2). A clear message beats an opaque runtime failure later.
            let sections = crate::function_api::site_component_requires(
                deploy,
                manifest,
                &handler.component,
                &format!("route {:?} [{}]", handler.route, handler.methods.join(",")),
            )
            .await?;
            // A guest that self-declares a streaming handler (`#[handler(stream)]`) but whose
            // config doesn't mark the route `streaming` would run on the tight sync request lane
            // and be cut at the sync timeout — a silent footgun for a long-lived SSE/agent stream.
            // Warn (don't block) so the operator sets `streaming = true` for the dedicated lane.
            if !handler.streaming
                && crate::function_api::sections_declare_streaming_route(&sections, &handler.route)
            {
                let route = &handler.route;
                tracing::warn!(
                    "route {route:?} is a streaming handler (#[handler(stream)]) but \
                                 its config lacks streaming = true: it will run on the sync request \
                                 lane and be cut at sync_max_timeout_ms={sync_ceiling}ms. Set \
                                 streaming = true so it serves on the dedicated streaming lane (its \
                                 own concurrency budget + a much larger wall-clock)."
                );
            }
            precheck_component(
                deploy,
                manifest,
                site_handlers,
                inner,
                max_component,
                &handler.imports,
                &handler.component,
                // Name route + methods (matching the client-side validator), so with
                // one component on several routes the operator sees which is at fault.
                &format!("route {:?} [{}]", handler.route, handler.methods.join(",")),
                false,
            )
            .await?;
        }
        for consumer in &manifest.config.consumers {
            // The same `requires` admission as a route: a consumer's component may need a
            // capability feature this host build lacks.
            crate::function_api::site_component_requires(
                deploy,
                manifest,
                &consumer.component,
                &format!("consumer {:?}", consumer.topic),
            )
            .await?;
            precheck_component(
                deploy,
                manifest,
                site_handlers,
                inner,
                max_component,
                &consumer.imports,
                &consumer.component,
                &format!("consumer {:?}", consumer.topic),
                true,
            )
            .await?;
            // Secondary deploy-time validation (v0.7.1, Item 6): WARN — never hard-fail — if a
            // consumer subscription can structurally match no delivery form. Topics are producer-
            // driven (the concrete set is runtime state), so the only structural defect visible at
            // activation is a topic that no concrete topic could EVER match: an empty segment (a
            // `//` or a leading/trailing `/`, or a bare `bus:`). A `{tenant}` segment is a valid
            // routable template (matches any concrete tenant), so it is NOT flagged. This is the
            // signal that would have caught the original silent stuck backlog at deploy time.
            let raw = consumer
                .topic
                .strip_prefix(boatramp_handlers::BUS_TOPIC_SELECTOR)
                .unwrap_or(&consumer.topic);
            if raw.is_empty() || raw.split('/').any(str::is_empty) {
                tracing::warn!(
                    project,
                    topic = %consumer.topic,
                    "consumer subscription topic has an empty segment — it can structurally match \
                     no concrete delivery topic, so this consumer will never claim (a likely typo)"
                );
            }
        }
        Ok(())
    }

    #[cfg(not(feature = "handlers"))]
    async fn precheck_activation(
        &self,
        _deploy: &DeployStore,
        _manifest: &Manifest,
        _site_config: Option<&SiteConfig>,
        _project: &str,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Advisories for an activation that is allowed to proceed — returned to the deploying client
    /// (never a refusal: a node-local posture can differ across nodes and change after deploy).
    /// Today: a handler or consumer that imports `run` while this node's posture
    /// (`[security] allow_guest_run_streaming`) is off — every `run.*` call it makes will be
    /// `access-denied`, so the operator learns it now, not from a runtime denial.
    pub(crate) fn activation_warnings(&self, manifest: &Manifest) -> Vec<String> {
        #[cfg(all(feature = "handlers", feature = "run-streaming"))]
        if let Some(inner) = self.inner.as_ref()
            && !inner.engine.allow_run_streaming()
        {
            let handlers = manifest
                .config
                .handlers
                .iter()
                .filter(|h| h.imports.iter().any(|i| i == "run"))
                .map(|h| format!("route {:?}", h.route));
            let consumers = manifest
                .config
                .consumers
                .iter()
                .filter(|c| c.imports.iter().any(|i| i == "run"))
                .map(|c| format!("consumer {:?}", c.topic));
            return handlers
                .chain(consumers)
                .map(|who| {
                    format!(
                        "{who} imports `run`, but this node's posture has the run capability \
                         disabled: every run call it makes will be denied. Set [security] \
                         allow_guest_run_streaming = true on the node (it gates run create, \
                         emit, attach and cancel, not only streaming)"
                    )
                })
                .collect();
        }
        #[cfg(not(all(feature = "handlers", feature = "run-streaming")))]
        let _ = manifest;
        Vec::new()
    }
}

/// Fallback server cap on a minted dial capability's lifetime (24h) when `[overlay]
/// max_dial_ttl_secs` is unset. Overlay-dial caps are offline-verified (no revocation), so an
/// unbounded TTL is a standing risk — the dial route clamps every request to this (Security MEDIUM-D).
pub const DEFAULT_MAX_DIAL_TTL_SECS: u64 = 24 * 60 * 60;

/// A live view of this node's reverse-ingress exposers (`boatramp expose`), shared from the overlay
/// relay role so the control plane can MERGE currently-published services into the directory
/// (increment 2). The `egress_id` each target carries is the exposer identity the relay VERIFIED AT
/// REGISTRATION (holder-bound) — the id a forward client pins over the AUTHENTICATED control-plane
/// response; it is **never** a data-plane-asserted value. Implemented by the `boatramp` binary over
/// the shared `ExposerRegistry`, so `boatramp-server` stays free of the overlay-transport deps.
#[async_trait::async_trait]
pub trait LiveExposers: Send + Sync {
    /// Every live exposed service as a resolvable `(service, target)` at `now_unix`, service-ordered.
    async fn live_targets(&self, now_unix: u64) -> Vec<(String, OverlayTarget)>;
    /// Resolve one exposed service to its target, or `None` if no live exposer publishes it.
    async fn resolve_target(&self, service: &str, now_unix: u64) -> Option<OverlayTarget>;
}

/// A mint hook for pairing SHORT-CODE aliases (overlay follow-up #2 inc3), shared from the overlay
/// relay role so the control plane's `POST /api/overlay/pair-code` can mint one into the SAME alias
/// table the relay's short-redeem handler resolves against. Implemented by the `boatramp` binary
/// over the shared `boatramp_overlay::PairShortCodes`, so `boatramp-server` stays free of the
/// overlay-transport deps (mirrors [`LiveExposers`] bridging `ExposerRegistry`).
#[async_trait::async_trait]
pub trait PairShortCodeMint: Send + Sync {
    /// Mint + park a NEW short-code alias for `rendezvous_id` (the full 128-bit id, already parked /
    /// about to be parked under the long `bropair1` path), expiring at `expires_at`. Returns the bare
    /// digit string (the wire/registry key) and the grouped human-typeable rendering, or an error
    /// description on exhausted collision retries.
    async fn mint(
        &self,
        rendezvous_id: Vec<u8>,
        expires_at: u64,
        now_unix: u64,
    ) -> Result<(String, String), String>;
}

/// Whether a relay's pairing PARK service is offered OPEN (unauthenticated, the default) or
/// AUTHENTICATED (requires a holder-bound `overlay-pairing-park` capability + possession proof) — the
/// owner's per-relay operator choice (`[overlay] pairing_park`). Mirrors
/// `boatramp_overlay::net::PairingParkMode`, the type the relay's park handler actually enforces;
/// kept as its own small type here so `boatramp-server` stays free of the overlay-transport deps (the
/// same split as [`LiveExposers`]/[`PairShortCodeMint`] bridging the real `boatramp-overlay` types).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PairingParkMode {
    /// Unauthenticated park (today's behavior) — the DEFAULT.
    #[default]
    Open,
    /// Park requires a holder-bound `overlay-pairing-park` capability + a proven-possession match.
    Authenticated,
}

/// This node's ingress-relay self-topology for the self-serve PUBLISH path
/// (`POST /api/overlay/expose`): the relay an exposer dials OUT to, plus the cluster trust root the
/// exposer verifies each incoming forward client's dial capability against (zero-trust terminator).
/// `Some` only when this node runs an ingress relay accepting exposed services
/// (`[overlay] accept_exposed`).
#[derive(Clone)]
pub struct ExposeRelay {
    /// The relay/ingress `host:port` an exposer dials OUT to (and registers over).
    pub relay: String,
    /// The relay's overlay identity the exposer pins (`ed25519:<hex>`).
    pub relay_id: String,
    /// The cluster trust root's PUBLIC key (`<alg>:<hex>`) — the exposer verifies each incoming
    /// forward client's dial capability against it (zero-trust).
    pub trust_root: String,
    /// The relay's client-auth posture ("capability-only" | "mutual-pin").
    pub client_auth: String,
    /// The shared pairing SHORT-CODE mint hook (overlay follow-up #2 inc3) — present whenever this
    /// node runs an ingress relay (set alongside the rest of this struct), so `overlay_pair_code` can
    /// mint a short code into the relay's own alias table. `None` would mean no relay topology either
    /// (this struct wouldn't exist), so in practice this is always `Some` when `ExposeRelay` is.
    pub pair_short_codes: Option<std::sync::Arc<dyn PairShortCodeMint>>,
    /// This relay's operator-chosen pairing-PARK mode (`[overlay] pairing_park`, default `Open`) — so
    /// `overlay_pair_code` knows whether to ALSO mint an `overlay-pairing-park` capability alongside
    /// the rendezvous code.
    pub pairing_park: PairingParkMode,
}

/// The overlay forward-flow **service directory**: a service name → the relay + egress a dial to it
/// uses. Built from `[overlay] routes` at serve setup and read by the `/api/overlay/*` handlers to
/// resolve a self-serve `boatramp forward svc/<name>` and mint its dial capability. When this node
/// runs an ingress relay accepting exposed services, it also carries a live view of the reverse-
/// ingress [`LiveExposers`], so the directory is a MERGED view = static `[overlay]` routes ∪ the
/// currently-published exposers (a live exposer WINS a name collision, matching the data-plane
/// forwarding where a registered exposer takes precedence over a static egress).
#[derive(Default, Clone)]
pub struct OverlayDirectory {
    services: std::collections::BTreeMap<String, OverlayTarget>,
    /// Server cap on a minted dial cap's TTL (seconds); `None` ⇒ [`DEFAULT_MAX_DIAL_TTL_SECS`].
    max_dial_ttl: Option<u64>,
    /// A live view of reverse-ingress exposers, merged into dial resolution + the directory listing.
    /// `None` unless this node runs an ingress relay accepting exposed services.
    exposers: Option<Arc<dyn LiveExposers>>,
    /// This node's ingress-relay self-topology for `POST /api/overlay/expose` (self-serve publish).
    expose_relay: Option<ExposeRelay>,
}

/// One overlay service target: where a dial to it goes.
#[derive(Clone)]
pub struct OverlayTarget {
    /// The relay/ingress `host:port` the client dials.
    pub relay: String,
    /// The relay's overlay identity to pin (`ed25519:<hex>`).
    pub relay_id: String,
    /// The egress/terminator's overlay identity to pin for the E2EE session.
    pub egress_id: String,
    /// The relay's client-auth posture — `"capability-only"` or `"mutual-pin"` (Security Blocker #1).
    /// It tells a self-serve client its TLS posture when dialing: capability-only relays are
    /// server-auth-only (the client presents NO cert), mutual-pin relays pin the client's cert.
    pub client_auth: String,
}

impl OverlayDirectory {
    /// Build from `(service, target)` entries (the TTL cap defaults to [`DEFAULT_MAX_DIAL_TTL_SECS`]).
    pub fn from_entries(entries: impl IntoIterator<Item = (String, OverlayTarget)>) -> Self {
        Self {
            services: entries.into_iter().collect(),
            max_dial_ttl: None,
            exposers: None,
            expose_relay: None,
        }
    }
    /// Set the server cap on a minted dial cap's TTL (from `[overlay] max_dial_ttl_secs`; `None` keeps
    /// the [`DEFAULT_MAX_DIAL_TTL_SECS`] fallback).
    #[must_use]
    pub fn with_max_dial_ttl(mut self, secs: Option<u64>) -> Self {
        self.max_dial_ttl = secs;
        self
    }
    /// Attach the live reverse-ingress exposer view (from the overlay relay role), so the directory
    /// merges currently-published services into dial resolution + listing (increment 2).
    #[must_use]
    pub fn with_exposers(mut self, exposers: Option<Arc<dyn LiveExposers>>) -> Self {
        self.exposers = exposers;
        self
    }
    /// Attach this node's ingress-relay self-topology for `POST /api/overlay/expose` (self-serve
    /// publish). `None` ⇒ this node runs no ingress relay accepting exposed services, so expose 404s.
    #[must_use]
    pub fn with_expose_relay(mut self, relay: Option<ExposeRelay>) -> Self {
        self.expose_relay = relay;
        self
    }
    /// This node's ingress-relay self-topology for the self-serve PUBLISH path, if any.
    #[must_use]
    pub fn expose_relay(&self) -> Option<&ExposeRelay> {
        self.expose_relay.as_ref()
    }
    /// The effective TTL cap a dial/publish request is clamped to.
    #[must_use]
    pub fn max_dial_ttl_secs(&self) -> u64 {
        self.max_dial_ttl.unwrap_or(DEFAULT_MAX_DIAL_TTL_SECS)
    }
    /// Resolve a STATIC service name to its target (the `[overlay] routes` only — not the live
    /// exposers). Use [`resolve_merged`](Self::resolve_merged) for the full directory.
    #[must_use]
    pub fn resolve(&self, service: &str) -> Option<&OverlayTarget> {
        self.services.get(service)
    }
    /// Every STATIC `(service, target)`, service-ordered (the `[overlay] routes` only).
    pub fn iter(&self) -> impl Iterator<Item = (&String, &OverlayTarget)> {
        self.services.iter()
    }
    /// Resolve a service over the MERGED directory = static routes ∪ live exposers. A LIVE exposer
    /// WINS a name collision (matching the data-plane forwarding, where a registered exposer takes
    /// precedence over a static egress — so the `egress_id` a forward client pins matches the peer it
    /// actually reaches). The returned target's `egress_id` for an exposed service is the holder-bound
    /// identity the relay verified at registration.
    pub async fn resolve_merged(&self, service: &str, now_unix: u64) -> Option<OverlayTarget> {
        if let Some(exposers) = &self.exposers
            && let Some(target) = exposers.resolve_target(service, now_unix).await
        {
            return Some(target);
        }
        self.services.get(service).cloned()
    }
    /// The MERGED directory listing = static routes ∪ live exposers, service-ordered (a live exposer
    /// overlays a static route of the same name).
    pub async fn list_merged(&self, now_unix: u64) -> Vec<(String, OverlayTarget)> {
        let mut map: std::collections::BTreeMap<String, OverlayTarget> = self.services.clone();
        if let Some(exposers) = &self.exposers {
            for (service, target) in exposers.live_targets(now_unix).await {
                map.insert(service, target);
            }
        }
        map.into_iter().collect()
    }
    /// Whether the STATIC directory carries no services (no `[overlay] routes` configured). Does not
    /// consider live exposers.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
    }
}

#[cfg(test)]
mod overlay_directory_tests {
    use super::*;

    /// A mock live-exposer view standing in for the shared `ExposerRegistry` — the `egress_id` each
    /// target carries is what the real registry returns as the holder-bound, registration-verified id.
    struct MockExposers(Vec<(String, OverlayTarget)>);

    #[async_trait::async_trait]
    impl LiveExposers for MockExposers {
        async fn live_targets(&self, _now_unix: u64) -> Vec<(String, OverlayTarget)> {
            self.0.clone()
        }
        async fn resolve_target(&self, service: &str, _now_unix: u64) -> Option<OverlayTarget> {
            self.0
                .iter()
                .find(|(s, _)| s == service)
                .map(|(_, t)| t.clone())
        }
    }

    fn target(egress_id: &str) -> OverlayTarget {
        OverlayTarget {
            relay: "relay.example:9000".into(),
            relay_id: "ed25519:relay".into(),
            egress_id: egress_id.into(),
            client_auth: "capability-only".into(),
        }
    }

    /// The MERGED directory surfaces the LIVE exposer's `egress_id` (the pinning value the control
    /// plane returns to a forward client), and a live exposer WINS a name collision with a static
    /// route — matching the data-plane forwarding where a registered exposer beats a static egress, so
    /// the id a client pins matches the peer it actually reaches.
    #[tokio::test]
    async fn merged_directory_surfaces_live_exposer_egress_id_and_wins_collisions() {
        let directory =
            OverlayDirectory::from_entries([("svc/db".to_string(), target("ed25519:STATIC"))])
                .with_exposers(Some(Arc::new(MockExposers(vec![
                    ("svc/live".to_string(), target("ed25519:EXPOSER")),
                    ("svc/db".to_string(), target("ed25519:EXPOSER_WINS")),
                ]))));

        // resolve_merged: an exposed service resolves to the EXPOSER-published egress id; a collision
        // resolves to the live exposer, NEVER the static egress.
        assert_eq!(
            directory
                .resolve_merged("svc/live", 0)
                .await
                .unwrap()
                .egress_id,
            "ed25519:EXPOSER"
        );
        assert_eq!(
            directory
                .resolve_merged("svc/db", 0)
                .await
                .unwrap()
                .egress_id,
            "ed25519:EXPOSER_WINS",
            "a live exposer must win a name collision with a static route"
        );
        assert!(directory.resolve_merged("svc/absent", 0).await.is_none());

        // A static-only directory (no exposers attached) still resolves its static routes.
        let static_only =
            OverlayDirectory::from_entries([("svc/db".to_string(), target("ed25519:STATIC"))]);
        assert_eq!(
            static_only
                .resolve_merged("svc/db", 0)
                .await
                .unwrap()
                .egress_id,
            "ed25519:STATIC"
        );

        // list_merged overlays the live exposer onto the static route, service-ordered.
        let listed = directory.list_merged(0).await;
        let names: Vec<&str> = listed.iter().map(|(s, _)| s.as_str()).collect();
        assert_eq!(names, vec!["svc/db", "svc/live"]);
        let db = listed.iter().find(|(s, _)| s == "svc/db").unwrap();
        assert_eq!(
            db.1.egress_id, "ed25519:EXPOSER_WINS",
            "the merged listing must show the live exposer's egress id for a collided name"
        );
    }

    /// The `POST /api/overlay/expose` relay topology round-trips through the directory builder.
    #[test]
    fn expose_relay_topology_is_carried_when_set() {
        let directory = OverlayDirectory::default();
        assert!(directory.expose_relay().is_none());
        let directory = directory.with_expose_relay(Some(ExposeRelay {
            relay: "relay.example:9000".into(),
            relay_id: "ed25519:relay".into(),
            trust_root: "ed25519:root".into(),
            client_auth: "capability-only".into(),
            pair_short_codes: None,
            pairing_park: PairingParkMode::Open,
        }));
        let relay = directory.expose_relay().expect("expose relay present");
        assert_eq!(relay.relay, "relay.example:9000");
        assert_eq!(relay.trust_root, "ed25519:root");
    }
}

/// Server runtime knobs that aren't part of the core (deploy, auth, handlers)
/// triple: operational request [`limits`](ServerLimits) and an optional custom
/// domain-ownership [`DomainProbe`] (defaults to the live network probe).
///
/// [`DomainProbe`]: boatramp_core::domain_verify::DomainProbe
#[derive(Default, Clone)]
pub struct ServerOptions {
    /// Operational upload limits (size / idle / concurrency).
    pub limits: ServerLimits,
    /// Domain-ownership probe override (tests inject a scripted one); `None`
    /// uses the live HTTP/DNS probe.
    pub probe: Option<Arc<dyn boatramp_core::domain_verify::DomainProbe>>,
    /// Generic DNS record-verifier probe override (tests inject a scripted one);
    /// `None` uses the live DoH [`ServerRecordProbe`](domain_verify::ServerRecordProbe),
    /// built once so its resolver cache is reused across the server's lifetime.
    pub record_probe: Option<Arc<dyn boatramp_core::record_verify::RecordProbe>>,
    /// Site to serve for a `Host` that matches no domain, instead of `404`.
    /// `None` keeps the 404 default.
    pub default_site: Option<String>,
    /// Resolve an unmatched `Host` to a site **without** an explicit domain
    /// registration — by first host label (`<site>.host`), or, when exactly one
    /// site is served, as the sole site. The effective gate (posture knob OR a
    /// loopback bind), computed by `serve`. `false` (the default) keeps the
    /// strict behavior: an unmatched host resolves only to `default_site` or 404.
    pub implicit_routing: bool,
    /// Require a valid control-plane token to view a deployment **preview**
    /// (`/_deploy/<id>/…` and `<id>.deploy.<host>`) — the
    /// `previews.protect` setting. Off by default (previews are unguessable capability
    /// URLs).
    pub protect_previews: bool,
    /// When set, rate limiting uses a **cluster-wide** KV-backed fixed-window
    /// counter over this store instead of the per-node in-process buckets.
    /// Pass the shared/replicated KV (e.g. the cluster `RaftKv`).
    pub cluster_rate_limit_kv: Option<Arc<dyn boatramp_core::kv::KvStore>>,
    /// The token signer (root private key / KMS / HSM), when this node issues
    /// tokens (the `/api/tokens` create route and the OIDC→token exchange).
    /// `None` ⇒ verify-only.
    pub issuer: Option<Arc<dyn Signer>>,
    /// An operator-set, single-use **bootstrap secret** enabling the
    /// `POST /api/tokens/bootstrap` first-token route. `None` ⇒ that route returns
    /// `501`. Compared by SHA-256, single-use (rotating the secret re-enables it);
    /// unset once bootstrapped.
    pub bootstrap_secret: Option<String>,
    /// A **bootstrap-TLS identity attestation** (base64url `COSE_Sign1`) served at
    /// `GET /.well-known/boatramp-bootstrap-identity` — the root key vouching for
    /// this node's `--tls rpk` control-plane TLS public key, so a client pinning
    /// only the root key can learn + pin the TLS identity. Set by `serve` under
    /// `--tls rpk` when an issuer is present; `None` ⇒ the route returns `404`.
    pub bootstrap_attestation: Option<String>,
    /// The cluster mesh control hook, wired in cluster mode over
    /// `ClusterNode`. Backs `POST /api/cluster/join` + `/rotate-key`; `None`
    /// (single-node) ⇒ those routes return `501`.
    pub mesh_control: Option<Arc<dyn MeshControl>>,
    /// The overlay forward-flow service directory (`[overlay]` routes). Backs the self-serve
    /// `GET /api/overlay/services` + `POST /api/overlay/dial` (resolve + mint). Empty ⇒ those
    /// routes report an empty directory / 404 on resolve.
    pub overlay_directory: OverlayDirectory,
    /// The overlay-enrollment ADMIT hook, wired when this node runs an overlay relay accepting
    /// enrollments. Backs `POST /api/overlay/enroll` (redeem an `overlay-enroll` invitation →
    /// trust the key in the relay's live set). `None` ⇒ that route returns `501`.
    pub overlay_enroll: Option<Arc<dyn OverlayEnroll>>,
    /// Origins allowed to call the control-plane `/api/*` routes cross-origin
    /// (CORS). Empty (the default) ⇒ no `Access-Control-*` headers at all, i.e.
    /// same-origin only — which is exactly the dogfood console, served from the
    /// same origin as the API. Set this to host the console (or any browser
    /// client) on a *different* origin: each entry is an exact
    /// `scheme://host[:port]` (e.g. `https://console.example.com`), or `*` to
    /// allow any origin. The API authenticates with a Bearer token (not cookies),
    /// so credentials are not enabled; the matched origin is echoed back with
    /// `Vary: Origin`, and a preflight `OPTIONS` is answered before auth runs.
    pub cors_allowed_origins: Vec<String>,
    /// The OIDC verifier for `/api/auth/exchange` (validates the IdP JWT before
    /// minting a token). Only with the `oidc` feature + an issuer key.
    #[cfg(feature = "oidc")]
    pub oidc_verifier: Option<Arc<oidc::OidcVerifier>>,
    /// The resolved operator security posture (the hardening knobs).
    /// Carried as an extension so the gateway, proxy, domain-verify, and upload
    /// paths can consult it. Defaults to the strict `multi-tenant` preset.
    pub posture: boatramp_core::security::SecurityPosture,
    /// Whether this server's listener terminates TLS (the connection scheme is
    /// `https`). Set by `serve` from the TLS mode; used to derive the request
    /// scheme when `X-Forwarded-Proto` can't be trusted. Default
    /// `false` (plain HTTP).
    pub served_over_tls: bool,
    /// The fleet's **canonical public origin** (e.g. `https://cp.example.com`) that
    /// a per-request PoP proof must be bound to (`aud`). Set from `[serve]
    /// pop_origin` in `boatramp.cfg`. Compared against a proof's bound origin —
    /// **never** derived from a `Host`/`X-Forwarded-*` header. A holder-bound
    /// (`cnf`) token cannot be used against a server that has not configured this
    /// (its proof can't be verified, so the request is rejected).
    pub pop_origin: Option<String>,
    /// A pre-built dynamic daemon-config runtime. `serve` supplies one (built via
    /// [`config_baseline`] + [`DaemonRuntime::new`]) so it can wake it on
    /// SIGHUP / changelog; `None` (tests, embedders) ⇒ the router builds its own.
    pub daemon_runtime: Option<Arc<DaemonRuntime>>,
    /// Control-plane KV degraded state (v0.9.0 KV-recovery, C6): a BOOT-TIME snapshot of the store's
    /// `DEGRADED.json` breadcrumb, read once after the store opened. `Some` ⇒ a self-heal-on-open
    /// quarantined a torn WAL tail this boot; served (read-only) on `GET /api/kv-status` (System·Read)
    /// so a monitor sees the degraded node while it is UP. `None` ⇒ clean (or the store-down case is
    /// handled by the recovery-mode listener's own `/api/kv-status`). A boot snapshot: it does not
    /// change while serving, and a later `kv status --ack` clears the file (reflected on next boot).
    pub kv_degraded: Option<boatramp_core::kv::DegradedMarker>,
    /// Operator SQL capability for managed databases (migrations / queries via the
    /// sealed credential, resolved server-side). Backs `POST /api/sql/{db}/{exec,query}`;
    /// `None` ⇒ those routes return `501`. Wired by the node when a managed DB exists.
    pub operator_sql: Option<Arc<dyn boatramp_core::sql::OperatorSql>>,
    /// Owner-gated schema-migration substrate for managed databases: the node-side seam (owner-role
    /// connection + host-owned ledger + `sql`/`extension` execution + the `migrate-ddl` owner-DDL
    /// seam) the server-side orchestrator drives to apply an ordered set of function/sql/extension
    /// steps. Backs the `Project·Admin`-gated `/api/migrate/{db}/{apply,dry-run,baseline,status}`;
    /// `None` ⇒ those routes return `501`. Wired by the node when a managed DB exists.
    pub migration_substrate: Option<Arc<dyn boatramp_core::sql::MigrationSubstrate>>,
    /// Owner-gated provisioning **drift-repair** capability for managed databases: diffs a shared
    /// tenant's actual provisioning against spec and converges the delta (owner-model retrofit —
    /// create/seal the owner role, re-own the db + objects + ledger to it), idempotent +
    /// data-preserving. Backs the `Project·Admin`-gated `/api/repair/{db}` + `/dry-run`; `None` ⇒
    /// those routes return `501`. Wired by the node when a managed DB exists.
    pub tenant_repair: Option<Arc<dyn boatramp_core::sql::TenantRepair>>,
    /// Project-scoped declarative managed-database capability (#501 Stage B): persists a
    /// manifest `databases:` entry to `project/{project}/database/{name}`, enforces the
    /// security invariants (daemon-config-wins at the merge point, identity-change
    /// refusal, caller's-project binding), lowers it to the managed-credential path, and
    /// eagerly provisions it. Backs the `Project·Admin`-gated
    /// `PUT /api/projects/{proj}/databases/{name}` + `POST /api/databases/{name}/ensure`;
    /// `None` ⇒ those routes return `501`. Wired by the node when a managed SQL engine + a
    /// `[secrets]` envelope are both present.
    pub managed_db_declare: Option<Arc<dyn boatramp_core::sql::ManagedDbDeclare>>,
    /// Tenant-deprovision capability: drops a deleted tenant's managed databases +
    /// roles + sealed credentials on project/site delete. `None` ⇒ delete does no
    /// managed-DB teardown. Wired by the node when a compute-backed managed database
    /// exists; the delete handlers call it best-effort after the store delete.
    pub tenant_deprovisioner: Option<Arc<dyn boatramp_core::sql::TenantDeprovisioner>>,
    /// Operator compute-exec capability (run a command inside a running workload).
    /// Backs `POST /api/compute/{name}/exec`; `None` ⇒ `501`. Gated at the handler by
    /// the `allow_compute_exec` posture. Wired by the node with the compute backends.
    pub compute_exec: Option<Arc<dyn boatramp_core::compute::ComputeExec>>,
    /// The compute **blob-shim** binding resolver, retained so the dev/CI affordance
    /// `POST /api/compute/dev-bind-blob` can mint a `BOATRAMP_BLOB_URL` + token for a
    /// NON-managed local process (the blob analogue of `DATABASE_URL`). `None` ⇒ `501`.
    /// Gated at the handler by the `allow_dev_blob_bind` posture (off outside `dev`) AND
    /// `System·Admin`. Wired by the node with the blob-shim (a clone of the reconcile
    /// resolver), so the dev bind mints + registers through the EXACT managed path.
    pub dev_blob_bind: Option<Arc<dyn boatramp_core::compute::ComputeBindingResolver>>,
    /// The compute **messaging-shim** binding resolver, retained so the dev/CI affordance
    /// `POST /api/compute/dev-bind-messaging` can mint a `BOATRAMP_MESSAGING_URL` + token for a
    /// NON-managed local process (the messaging analogue of `DATABASE_URL`). `None` ⇒ `501`.
    /// Gated at the handler by the `allow_dev_messaging_bind` posture (off outside `dev`) AND
    /// `System·Admin`. Wired by the node with the messaging-shim (a clone of the reconcile
    /// resolver), so the dev bind mints + registers through the EXACT managed path.
    pub dev_messaging_bind: Option<Arc<dyn boatramp_core::compute::ComputeBindingResolver>>,
    /// Native project export/import capability (env-clone). Backs
    /// `POST /api/project-export` / `POST /api/project-import` (`System·Admin`); `None`
    /// ⇒ those routes return `501`. Wired by the node when the `project-export` driver
    /// is built (a managed-DB + compute node).
    pub project_export: Option<Arc<dyn boatramp_core::project_export::ProjectExport>>,
    /// Operator volume-reclamation capability (list + remove persistent volumes).
    /// Backs `GET /api/compute/volumes` + `DELETE /api/compute/volumes/{name}`;
    /// `None` ⇒ `501`. Admin-scoped (the deny-safe `/api/compute/*` default). Wired
    /// by the node with the compute backends.
    pub compute_volumes: Option<Arc<dyn boatramp_core::compute::ComputeVolumes>>,
    /// Operator reconcile-plane control capability (restart a replica). Backs
    /// `POST /api/compute/maintenance/restart`; `None` ⇒ `501`. Admin-scoped
    /// (`is_compute_maintenance_path`). Wired by the node with the compute backends.
    pub compute_control: Option<Arc<dyn boatramp_core::compute::ComputeControl>>,
    /// The DESTRUCTIVE orphaned-compute-replica reaper (node-health-alerting Stage 2).
    /// Backs `POST /api/compute/maintenance/reap` (System·Admin, `is_compute_maintenance_path`);
    /// `None` ⇒ `501`. The handler forces dry-run-by-default + re-checks orphan-ness
    /// fail-closed (no desired workload + container gone) before any destroy. Wired by the
    /// node with the compute backends + store.
    pub compute_reaper: Option<Arc<dyn boatramp_core::compute::ComputeReaper>>,
    /// The managed-database LEFTOVER verbs (list / reap / recover / forget the soft-deleted
    /// databases and failed teardowns bound to the incarnation that left them). Backs
    /// `/api/compute/maintenance/db-leftovers{,/reap,/recover,/forget}` (System·Admin,
    /// `is_compute_maintenance_path`); `None` ⇒ `501`. Wired by the node when a secrets envelope
    /// is present.
    pub managed_db_leftovers: Option<Arc<dyn boatramp_core::sql::ManagedDbLeftovers>>,
    /// U14 cross-node scale-to-zero snapshot store. Used by the project force-delete cascade to
    /// sweep a purged tenant's parked snapshots (`csnap/<project>/`) — guest-RAM images that may
    /// hold secrets/PII — so they never orphan in Storage after the tenant is gone (`purge_project`
    /// nukes the replica-state records directly, so the reconcile's own per-replica cleanup never
    /// Stops them). `None` ⇒ cross-node s2z off / no blob backend ⇒ nothing to orphan. Wired by
    /// the node alongside the reconcile's snapshot store.
    pub snapshot_store: Option<Arc<dyn boatramp_core::compute::SnapshotStore>>,
    /// The project-scoped internal secret store (sealed with the `[secrets]`
    /// envelope). Backs the admin secrets API (`/api/projects/{proj}/secrets{,/{name}}`,
    /// rewritten onto `/api/secrets{,/{name}}`) — set/list/delete of names + metadata,
    /// **never** values. `None` ⇒ no `[secrets]` envelope was configured, and every
    /// secrets endpoint returns a clear `501` ("no key envelope configured"), never a
    /// panic. Not `handlers`-gated: `SecretStore` lives in boatramp-core, so the admin
    /// API works on a lean node too. Wired by the node alongside the envelope.
    pub secret_store: Option<Arc<boatramp_core::secret_store::SecretStore>>,
    /// The per-**tenant** sealed secret store (task #493), sealed with the SAME `[secrets]`
    /// envelope. Backs both the control-plane CRUD (`/api/projects/{p}/tenant-secrets/{tenant}
    /// {,/{name}}`, rewritten onto `/api/tenant-secrets/…`) and — when the `tenant-secrets` feature
    /// is compiled — the runtime guest binding (the node hands the SAME `Arc` to both). `None` ⇒ no
    /// `[secrets]` envelope was configured, and every tenant-secret endpoint returns a clear `501`,
    /// never a panic. Not `handlers`-gated: `TenantSecretStore` lives in boatramp-core, so the
    /// control-plane API compiles on a lean node too (Backend C5).
    pub tenant_secret_store: Option<Arc<boatramp_core::secret_store::TenantSecretStore>>,
    /// The per-project SMTP email-profile store backing the admin API
    /// (`/api/email/profiles{,/{name}}`) — set/list/show/delete of a profile's
    /// **redacted** config (the password is never returned). `None` ⇒ no
    /// `[secrets]` envelope was configured, and the email endpoints fail closed with
    /// a clear `501`. Not `handlers`-gated: `EmailProfileStore` lives in
    /// boatramp-core, so the admin API works on a lean node. Wired by the node
    /// alongside the envelope, like [`secret_store`](Self::secret_store).
    pub email_profile_store: Option<Arc<boatramp_core::email_config::EmailProfileStore>>,
    /// The embedded web-console mount (`[serve.console]`), when the operator
    /// enabled it and the binary was built with the `console` feature. `None` ⇒
    /// not served. The static SPA is served unauthenticated at this host+path.
    #[cfg(feature = "console")]
    pub console: Option<console::ConsoleMount>,
    /// Backend + DERIVED-coordination description for `GET /api/kv-status` (kv-sql WS4, Architect
    /// C7). Set by the node bootstrap so the status handler reports the real backend/coordination
    /// instead of the hardcoded SlateDB `manifest_latest` vocabulary (which lies for SQL). `None` ⇒
    /// the handler serves the pre-WS4 SlateDB-flavored shape (the cluster path and embedders that
    /// don't set it), so existing behavior is unchanged.
    pub kv_coordination: Option<KvStatusInfo>,
    /// Process readiness/drain flag (PLAN-anycast AC-1). `/readyz` returns `503`
    /// once [`Readiness::begin_drain`] fires (on `SIGTERM`/Ctrl-C via
    /// [`drain_aware_shutdown`]), so an Anycast/ECMP LB withdraws this node from
    /// rotation before its listeners close. Default = ready; `boatramp serve`
    /// shares one handle between the router (so `/readyz` reads it) and the serve
    /// loop's shutdown future (which flips it).
    pub readiness: Readiness,
    /// How long the graceful-shutdown path holds listeners open AFTER flipping
    /// [`readiness`](Self::readiness) to draining (AC-1), so a load balancer's
    /// `/readyz` poll fails and withdraws this node first. `0` (the default for an
    /// embedder) ⇒ no hold (prior timing). `boatramp serve` sets it from
    /// `[serve] drain_delay_secs` / `--drain-delay` (default 5s).
    pub drain_delay: Duration,
    /// OPT-IN dedicated listener for the whole CONTROL SURFACE — `/api` + the embedded console + the
    /// in-serve `/mcp` endpoint — as a [`ControlListenTarget`]. `None` (the default) ⇒ the control
    /// surface is merged onto the public `addr` listener (current behaviour). When set, `serve` builds
    /// the split routers ([`router_with_fast_split`](crate::router_with_fast_split)), serves the PUBLIC
    /// router (public vhosts + health, no control surface) on `addr`, and binds the control-surface
    /// router on this dedicated listener — failing closed (refusing to serve) if that listener cannot
    /// bind, so the control surface is never silently re-exposed on the public edge. `serve` sets it
    /// from `[serve.control_listen]`.
    pub control_listen: Option<ControlListenTarget>,
    /// The control listener for [`control_listen`](Self::control_listen), ALREADY BOUND by the serve
    /// entry point (`boatramp serve` binds it before starting any background work, so a bind failure
    /// returns with nothing to tear down). Empty (the default — e.g. an embedder calling
    /// [`serve_with`] directly) ⇒ the serve tail binds it itself, still before spawning anything.
    pub control_bound: PreboundControlListener,
}

/// Backend + derived-coordination description for `GET /api/kv-status` (kv-sql WS4, Architect C7).
/// Built by the node bootstrap from the resolved backend and (shared mode) the control-plane
/// identity, and carried into the status handler so the reported backend / coordination / durability
/// is HONEST per backend. Every string is already credential-redacted by the builder.
#[derive(Clone, Debug)]
pub struct KvStatusInfo {
    /// Backend family: `slatedb` | `sql` | `memory` | `cloudflare`.
    pub backend_family: String,
    /// SQL dialect when `backend_family == "sql"` (`sqlite` | `postgres` | `mysql`), else `None`.
    pub backend_dialect: Option<String>,
    /// The backend's declared writer model: `single_writer` | `multi_writer`.
    pub writer_model: String,
    /// Where the store lives, CREDENTIAL-REDACTED (e.g. `<data-dir>/kv-slate`, `sqlite:/data/kv.db`,
    /// `postgres (url from env BOATRAMP_PG_URL)`) — never a URL with inline credentials.
    pub location: String,
    /// Connection health as known at boot (`ok`). The store opened (a dead store never reaches here —
    /// it routes to the recovery-mode listener's own status), so this is `ok` once serving.
    pub connection: String,
    /// The DERIVED coordination model: `none` | `raft` | `shared` (never a user knob).
    pub coordination_mode: String,
    /// A one-line explanation of how the coordination model was derived (for operator legibility).
    pub coordination_derived_from: String,
    /// Shared mode: the positive control-plane id this node joined (short form), else `None`.
    pub control_plane_id: Option<String>,
    /// Shared mode: this node's member id, else `None`.
    pub this_node: Option<String>,
    /// Shared mode: distinct members seen on this database within the liveness window, else `None`.
    pub members_seen: Option<usize>,
}

/// The listener's own connection scheme (`true` = `https`), carried as an
/// extension so the serving path can derive the scheme without trusting a
/// forged `X-Forwarded-Proto` from a direct client.
#[derive(Clone, Copy)]
struct ServedOverTls(bool);

/// The control-plane KV degraded-state boot snapshot (v0.9.0 KV-recovery, C6), carried as an
/// extension so the `GET /api/kv-status` handler can serve it without touching the store. `None` ⇒
/// the store opened clean (or a self-heal was zero-loss).
#[derive(Clone, Default)]
struct KvDegraded(Option<boatramp_core::kv::DegradedMarker>);

/// The backend + derived-coordination description (kv-sql WS4, Architect C7), carried as an extension
/// so the `GET /api/kv-status` handler reports the real backend/coordination. `None` ⇒ the handler
/// serves the pre-WS4 SlateDB-flavored shape (unchanged).
#[derive(Clone, Default)]
struct KvCoord(Option<KvStatusInfo>);

/// Whether the host fallback may resolve an unmatched `Host` to a site without an
/// explicit domain registration (first-label `<site>.host`, or the sole served
/// site). Carried as an extension; the effective gate is resolved by `serve`
/// (posture knob OR loopback bind). `false` = strict (default_site or 404 only).
#[derive(Clone, Copy, Default)]
struct ImplicitRouting(bool);

/// Holds the live, resolved [`EffectiveConfig`] (`file baseline ⊕ dynamic
/// overrides`) plus the active generation hash. Request handlers read the current
/// operational values through [`effective`](Self::effective); the daemon-config
/// API and the SIGHUP handler [`reload`](Self::reload) it from the store, so a
/// change converges without a restart.
/// Defensive backstop interval for re-resolving the dynamic daemon config.
/// Convergence is **fully notification-driven** — a local write applies
/// immediately; a SIGHUP, a shared-store changelog invalidation of `daemon/*`, or
/// a Raft apply of a replicated `daemon/*` write each wakes an immediate reload via
/// [`DaemonRuntime::notify_reload`]. This long tick is only a safety net against a
/// missed wake; it is not the convergence mechanism.
const DAEMON_RELOAD_BACKSTOP: std::time::Duration = std::time::Duration::from_secs(300);

pub struct DaemonRuntime {
    baseline: boatramp_core::daemon_config::ConfigBaseline,
    state: std::sync::RwLock<DaemonState>,
    /// Woken (by SIGHUP / changelog / a local write) to trigger an immediate
    /// reload instead of waiting for the backstop tick.
    reload: tokio::sync::Notify,
}

struct DaemonState {
    effective: Arc<boatramp_core::daemon_config::EffectiveConfig>,
    generation: Option<String>,
}

/// The daemon-config file baseline derived from [`ServerOptions`] (the resolved
/// `boatramp.cfg`). `serve` uses this to build a [`DaemonRuntime`] it can wake on
/// SIGHUP/changelog; the posture's upload cap is the ceiling a dynamic override
/// may not exceed.
pub fn config_baseline(options: &ServerOptions) -> boatramp_core::daemon_config::ConfigBaseline {
    // The static `[serve.console]` mount is the baseline the dynamic
    // `DaemonConfig.console` override layers over. `Some(mount)` ⇒ enabled at the
    // file level; without the `console` feature there is nothing to serve.
    #[cfg(feature = "console")]
    let (console_enabled, console_host, console_path) = match options.console.as_ref() {
        Some(m) => (true, Some(m.host.clone()), Some(m.path.clone())),
        None => (false, None, None),
    };
    #[cfg(not(feature = "console"))]
    let (console_enabled, console_host, console_path) = (false, None, None);
    boatramp_core::daemon_config::ConfigBaseline {
        default_site: options.default_site.clone(),
        protect_previews: options.protect_previews,
        max_upload_bytes: options.limits.max_upload_bytes.unwrap_or(0),
        upload_idle_timeout_secs: options.limits.upload_idle_timeout.map(|d| d.as_secs()),
        max_concurrent_uploads: options.limits.max_concurrent_uploads.map(|n| n as u64),
        cluster_rate_limit: options.cluster_rate_limit_kv.is_some(),
        compute_vcpus: 0,
        compute_mem_mib: 0,
        console_enabled,
        console_host,
        console_path,
        max_upload_ceiling: options.posture.max_upload_bytes,
        max_concurrent_uploads_ceiling: None,
        posture: options.posture,
    }
}

impl DaemonRuntime {
    /// Build with the file baseline; the effective config starts equal to the
    /// baseline (no dynamic override) until [`reload`](Self::reload) runs. `serve`
    /// builds this (via [`config_baseline`]) so it can wake it on SIGHUP/changelog.
    pub fn new(baseline: boatramp_core::daemon_config::ConfigBaseline) -> Self {
        let effective =
            Arc::new(boatramp_core::daemon_config::DaemonConfig::default().resolve(&baseline));
        Self {
            baseline,
            state: std::sync::RwLock::new(DaemonState {
                effective,
                generation: None,
            }),
            reload: tokio::sync::Notify::new(),
        }
    }

    /// Wake an immediate re-resolve from the store. Called by the SIGHUP handler,
    /// the shared-store changelog poller (when a `daemon/*` key changed), and after
    /// a local write — so convergence is push-driven, not poll-driven.
    pub fn notify_reload(&self) {
        self.reload.notify_one();
    }

    /// The current effective operational config.
    pub fn effective(&self) -> Arc<boatramp_core::daemon_config::EffectiveConfig> {
        self.state
            .read()
            .expect("daemon config lock")
            .effective
            .clone()
    }

    /// The active generation hash (the `daemon/current` content address), or
    /// `None` when running on the pure file baseline.
    pub fn generation(&self) -> Option<String> {
        self.state
            .read()
            .expect("daemon config lock")
            .generation
            .clone()
    }

    /// The file baseline (+ static ceilings) a write is validated against.
    pub fn baseline(&self) -> &boatramp_core::daemon_config::ConfigBaseline {
        &self.baseline
    }

    /// Re-resolve `baseline ⊕ stored dynamic config` and hot-swap the live values.
    /// Called after a write and on SIGHUP.
    pub async fn reload(&self, deploy: &DeployStore) -> Result<(), DeployError> {
        let cfg = deploy.get_daemon_config().await?.unwrap_or_default();
        let generation = deploy.daemon_config_generation().await?;
        let effective = Arc::new(cfg.resolve(&self.baseline));
        *self.state.write().expect("daemon config lock") = DaemonState {
            effective,
            generation,
        };
        Ok(())
    }
}

/// Preview-access policy, carried as an extension so the preview handlers can
/// require a token when `protect` is set.
#[derive(Clone, Copy, Default)]
struct PreviewPolicy {
    protect: bool,
}

/// The token issuing signer (root private key / KMS / HSM), carried as an
/// extension for the token-create and OIDC-exchange handlers. `None` ⇒ this node
/// verifies tokens but does not issue them (it has only the public key); issuing
/// routes return `501`.
#[derive(Clone, Default)]
struct Issuer(Option<Arc<dyn Signer>>);

/// The first-token bootstrap gate: the SHA-256 hex of the operator-set bootstrap
/// secret plus an in-process lock that serializes the check-and-spend (the KV has
/// no compare-and-set; a persisted marker keeps it single-use across restarts).
/// `None` ⇒ bootstrap disabled (the route returns `501`).
#[derive(Clone, Default)]
struct BootstrapGate(Option<Arc<BootstrapInner>>);

struct BootstrapInner {
    /// SHA-256 hex of the configured secret — used for both the constant-work
    /// comparison and the single-use marker key.
    secret_hash: String,
    /// Serializes the read-marker → mint → write-marker section so two concurrent
    /// redemptions can't both mint.
    lock: tokio::sync::Mutex<()>,
}

impl BootstrapGate {
    fn new(secret: Option<&str>) -> Self {
        Self(secret.filter(|s| !s.is_empty()).map(|s| {
            Arc::new(BootstrapInner {
                secret_hash: boatramp_core::deploy::sha256_hex(s.as_bytes()),
                lock: tokio::sync::Mutex::new(()),
            })
        }))
    }
}

/// The cluster mesh control operations exposed to the control-plane API,
/// implemented by the cluster runtime over `ClusterNode`;
/// `None` on a non-cluster node (the routes then return `501`).
#[async_trait::async_trait]
pub trait MeshControl: Send + Sync {
    /// Admit a joining node presenting a bearer join token whose single-use handle
    /// is `jti`: **verify the possession proof** (`possession_proof` over
    /// `cose::join_challenge(jti, mesh_pubkey_hex, proof_iat)`, fresh at `now`)
    /// against `mesh_pubkey_hex`, then — if valid and the token isn't spent — trust
    /// the key cluster-wide, add it to membership (id derived from the key), and
    /// return the current members as **root-signed** assertions. `Err` is a
    /// human-readable failure (e.g. this node has no root key to vouch for members).
    ///
    /// `joiner_protocol` is the cluster protocol the joiner's binary supports (`0` = it predates
    /// the protocol gate); a joiner below the cluster's active protocol is refused
    /// ([`JoinOutcome::ProtocolTooOld`]) before the token is spent.
    #[allow(clippy::too_many_arguments)]
    async fn admit(
        &self,
        mesh_pubkey_hex: &str,
        jti: &str,
        possession_proof: &[u8],
        proof_iat: u64,
        now: u64,
        advertise_addr: Option<&str>,
        joiner_protocol: u32,
    ) -> Result<JoinOutcome, String>;

    /// The cluster wire-protocol status (`GET /api/cluster/protocol`) as JSON: the active
    /// protocol, the operator ceiling, this binary's protocol, and each node's advertisement.
    async fn protocol_status(&self) -> Result<serde_json::Value, String> {
        Err("cluster protocol status is not supported by this node".to_string())
    }

    /// Set (`Some`) or clear (`None`) the operator protocol ceiling
    /// (`POST /api/cluster/protocol`), returning the status afterwards.
    async fn pin_protocol(&self, ceiling: Option<u32>) -> Result<serde_json::Value, String> {
        let _ = ceiling;
        Err("cluster protocol pinning is not supported by this node".to_string())
    }

    /// The downgrade drain on THIS node (`POST /api/cluster/protocol/compact`): snapshot, purge
    /// the log, and report whether any entry an older binary can't decode remains.
    async fn compact_protocol(&self) -> Result<serde_json::Value, String> {
        Err("cluster protocol compaction is not supported by this node".to_string())
    }

    /// Rotate **this node's** mesh identity (make-before-break) and return the new
    /// public key (SPKI hex). Node-local: only the node itself can mint + persist
    /// its private key, so this rotates the key of the node whose API is hit.
    async fn rotate_key(&self) -> Result<String, String>;

    /// Revoke `node` from the mesh: delete its trust cluster-wide (so it can no
    /// longer authenticate) and drop it from the quorum. `Err` is a
    /// human-readable failure.
    async fn revoke(&self, node: u64) -> Result<(), String>;

    /// The current Raft membership (voters + learners), for the Kubernetes
    /// operator's membership reconciler. `caught_up` is meaningful only on the
    /// leader; hit the leader for a promote decision.
    async fn members(&self) -> Result<Vec<MeshMember>, String>;

    /// Promote a caught-up learner `node` to a voter (leader-only; a no-op on a
    /// follower). `Err` is a human-readable failure.
    async fn promote(&self, node: u64) -> Result<(), String>;
}

/// The result of a join admission ([`MeshControl::admit`]).
pub enum JoinOutcome {
    /// Admitted — carries the current members as root-signed assertions plus the
    /// advisory `node_id -> mesh URL` routing for them.
    Admitted {
        /// Root-signed member assertions the joiner verifies against the anchor.
        members: Vec<String>,
        /// Advisory `node_id -> mesh URL` routing (not signed).
        addrs: std::collections::BTreeMap<u64, String>,
    },
    /// The join token was already spent (single-use) → `409`.
    TokenSpent,
    /// The possession proof was missing/stale/invalid → `403`.
    ProofInvalid,
    /// The presented key is revoked (a durable tombstone bars it, F6) — an
    /// explicit un-revoke is required before it can rejoin → `403`.
    Revoked,
    /// The joiner's binary supports a lower cluster protocol than the cluster runs (it could not
    /// decode the log) → `409` with the message; the token is NOT spent.
    ProtocolTooOld(String),
}

/// One node's Raft membership, reported by `GET /api/cluster/members`.
#[derive(Debug, Clone, Serialize)]
pub struct MeshMember {
    /// The node id.
    pub node: u64,
    /// `true` ⇒ a voter (counts toward quorum); `false` ⇒ a learner.
    pub voter: bool,
    /// Whether a learner has caught up to the leader's log (ready to promote).
    pub caught_up: bool,
    /// Whether this node is the current leader.
    pub leader: bool,
    /// The node's advisory mesh URL, if this node knows it — the address-primary
    /// handle `cluster status`/`remove` use (dynamic-join learns addresses at
    /// admit; a static-genesis node has them from config). `None` ⇒ unknown here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
}

/// The mesh control hook, carried as an extension for the join/rotate handlers.
/// `None` ⇒ this node is not a cluster node, so those routes return `501`.
#[derive(Clone, Default)]
struct MeshControlHandle(Option<Arc<dyn MeshControl>>);

/// The overlay-enrollment ADMIT hook exposed to the control-plane API, implemented by the
/// `boatramp` binary over its live overlay relay (the trust set + an in-memory single-use jti
/// ledger + a revoked-key bar). `None` on a node that runs no overlay relay accepting enrollments
/// (`POST /api/overlay/enroll` then returns `501`).
///
/// Mirrors [`MeshControl`]: the control-plane HANDLER verifies the `overlay-enroll` invitation
/// (signature + `exp` + kind) against the trust anchor and hands the verified single-use `jti`, the
/// enrollee's presented key, and the possession proof to [`admit`](OverlayEnroll::admit). The impl —
/// which lives in the binary, where the overlay transport deps (`boatramp-rpktls`) are — verifies the
/// possession proof against the PRESENTED key, then ATOMICALLY (one critical section): bars a revoked
/// key, refuses an already-spent `jti` (single-use), and on success spends the `jti` and inserts the
/// key into the relay's LIVE trust set. This is the exact split `cluster_join` uses (token verified in
/// the handler; proof-verify + atomic spend+trust in the `MeshControl` impl), kept so `boatramp-server`
/// stays free of the overlay-transport deps (the same reason [`LiveExposers`]/[`MeshControl`] are traits).
#[async_trait::async_trait]
pub trait OverlayEnroll: Send + Sync {
    /// Admit the enrollee presenting an `overlay-enroll` invitation whose verified single-use handle
    /// is `jti`, enrolling `overlay_pubkey_hex` (`ed25519:<hex>`) with a `possession_proof` (an
    /// Ed25519 signature over `cose::join_challenge(jti, overlay_pubkey_hex, proof_iat)`, fresh at
    /// `now`). On success the key is trusted in the relay's live set and the `jti` is spent. `Err` is a
    /// human-readable internal failure.
    async fn admit(
        &self,
        overlay_pubkey_hex: &str,
        jti: &str,
        possession_proof: &[u8],
        proof_iat: u64,
        now: u64,
    ) -> Result<OverlayEnrollOutcome, String>;
}

/// The result of an overlay enrollment admission ([`OverlayEnroll::admit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayEnrollOutcome {
    /// Admitted — the enrollee's key is now trusted in the relay's live set and the `jti` is spent.
    Admitted,
    /// The invitation's `jti` was already spent (single-use) → `409`.
    TokenSpent,
    /// The possession proof was missing/stale/invalid, or did not match the presented key → `403`.
    ProofInvalid,
    /// The presented key is barred (revoked) from (re-)enrollment → `403`.
    Revoked,
}

/// The overlay-enrollment admit hook, carried as an extension for the enroll handler.
/// `None` ⇒ this node runs no overlay relay accepting enrollments, so `POST /api/overlay/enroll`
/// returns `501`.
#[derive(Clone, Default)]
struct OverlayEnrollHandle(Option<Arc<dyn OverlayEnroll>>);

/// The OIDC verifier for the exchange endpoint, carried as an extension.
#[cfg(feature = "oidc")]
#[derive(Clone, Default)]
struct OidcState(Option<Arc<oidc::OidcVerifier>>);

/// TTL for an OIDC-exchanged token: short, since the holder can re-exchange
/// against the IdP at any time.
#[cfg(feature = "oidc")]
const EXCHANGE_TTL_SECS: u64 = 3600;

use boatramp_core::time::now_unix;

/// The configured CORS allowlist, carried as middleware state for the API.
#[derive(Clone)]
struct CorsState(Arc<Vec<String>>);

/// Methods the control-plane API exposes; advertised in a preflight response.
const CORS_ALLOW_METHODS: &str = "GET, POST, PUT, DELETE, OPTIONS";
/// Request headers a browser client needs (Bearer auth + JSON bodies); the
/// fallback when a preflight doesn't list `Access-Control-Request-Headers`.
const CORS_ALLOW_HEADERS: &str = "authorization, content-type";
/// How long a browser may cache a preflight result (seconds).
const CORS_MAX_AGE: &str = "600";
/// Methods a native (host-served) stream route exposes; advertised in its
/// preflight response. A stream serves a `GET` (SSE, or a WebSocket upgrade) and
/// a Connect/gRPC-web server-stream `POST`; `OPTIONS` is the preflight itself.
/// Only the `handlers`-gated stream serving path consumes it.
#[cfg(feature = "handlers")]
pub(crate) const CORS_STREAM_ALLOW_METHODS: &str = "GET, POST, OPTIONS";

/// Whether `origin` is permitted by the configured allowlist. `*` allows any
/// origin (the specific origin is still echoed back, with `Vary: Origin`);
/// otherwise the match is an exact `scheme://host[:port]` comparison.
fn cors_origin_allowed(allowed: &[String], origin: &str) -> bool {
    allowed.iter().any(|a| a == "*" || a == origin)
}

/// The request's `Origin` iff the allowlist permits it — the single matching
/// seam shared by the control-plane middleware and the native-stream serving
/// path. Returns `None` for an absent or non-allowlisted origin (so neither
/// path ever reflects an unmatched origin, and `*` echoes the specific origin,
/// never literal `*`).
pub(crate) fn cors_matched_origin(allowed: &[String], req_headers: &HeaderMap) -> Option<String> {
    req_headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|o| cors_origin_allowed(allowed, o))
        .map(str::to_string)
}

/// Echo `Access-Control-Allow-Origin` (+ append `Vary: Origin`) onto an actual
/// (non-preflight) response for a `cors_matched_origin`. `None` ⇒ nothing is set,
/// so a disallowed/absent origin gets no `Access-Control-*` header and the
/// browser blocks the cross-origin read. `allow_credentials` (opt-in; the
/// control-plane API always passes `false`) additionally emits
/// `Access-Control-Allow-Credentials: true` — but ONLY when the echoed `origin`
/// is a genuine specific value, never literal `*`. `origin` is ordinarily always
/// specific (`cors_matched_origin` echoes the caller's own `Origin` header, never
/// the allowlist's `*` sentinel) — the `!= "*"` check is a defense-in-depth
/// backstop against a crafted literal `Origin: *` request header (no real browser
/// ever sends one) hitting a `["*"]` allowlist, which would otherwise pair
/// `ACAO: *` with `ACAC: true`: the one combination the Fetch spec disallows for a
/// credentialed request (browsers already refuse to honor it, but it's
/// scanner-flaggable audit noise worth never emitting in the first place).
pub(crate) fn cors_apply_actual(
    response: &mut Response,
    origin: Option<&str>,
    allow_credentials: bool,
) {
    if let Some(origin) = origin {
        let headers = response.headers_mut();
        set_header(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        // `Vary: Origin` so a shared cache can't serve one origin's CORS
        // response to another; appended so any existing `Vary` is preserved.
        if let Ok(value) = HeaderValue::from_str("Origin") {
            headers.append(header::VARY, value);
        }
        if allow_credentials && origin != "*" {
            set_header(headers, header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
        }
    }
}

/// Build a CORS preflight (`OPTIONS`) response for `allowed` + the request headers,
/// advertising `allow_methods`. For an allowlisted `Origin` it echoes
/// `Access-Control-Allow-Origin` + `Vary: Origin` + the allow-methods/-headers +
/// max-age; a disallowed/absent origin gets a bare `204` with **no**
/// `Access-Control-*` headers. `allow_credentials` (opt-in; the control-plane API
/// always passes `false`) additionally echoes `Access-Control-Allow-Credentials:
/// true` for a matched origin ONLY — never alongside an unmatched/absent origin.
/// `origin` is ordinarily always a genuine specific value (`cors_matched_origin`
/// echoes the caller's own `Origin` header, never the allowlist's `*` sentinel);
/// the extra `!= "*"` check is a defense-in-depth backstop against a crafted
/// literal `Origin: *` request header (no real browser ever sends one) hitting a
/// `["*"]` allowlist, which would otherwise pair `ACAO: *` with `ACAC: true` — the
/// one combination the Fetch spec disallows for a credentialed request (browsers
/// already refuse to honor it, but it's scanner-flaggable audit noise worth never
/// emitting in the first place). Shared by the control-plane middleware and the
/// native-stream serving path so there is one audited preflight builder.
pub(crate) fn cors_preflight_response(
    allowed: &[String],
    req_headers: &HeaderMap,
    allow_methods: &str,
    allow_credentials: bool,
) -> Response {
    let origin = cors_matched_origin(allowed, req_headers);
    // Echo the browser's requested headers when present, else our known set.
    let allow_headers = req_headers
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| CORS_ALLOW_HEADERS.to_string());
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    if let Some(origin) = origin {
        let headers = response.headers_mut();
        set_header(headers, header::ACCESS_CONTROL_ALLOW_ORIGIN, &origin);
        set_header(headers, header::VARY, "Origin");
        set_header(headers, header::ACCESS_CONTROL_ALLOW_METHODS, allow_methods);
        set_header(
            headers,
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            &allow_headers,
        );
        set_header(headers, header::ACCESS_CONTROL_MAX_AGE, CORS_MAX_AGE);
        if allow_credentials && origin != "*" {
            set_header(headers, header::ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
        }
    }
    response
}

/// Opt-in CORS for the control-plane `/api/*` routes (see
/// [`ServerOptions::cors_allowed_origins`]). Answers a preflight `OPTIONS`
/// itself — before the auth layer, since a preflight carries no credentials —
/// and, for an allowed `Origin`, echoes `Access-Control-Allow-Origin` plus
/// `Vary: Origin` onto the response. A disallowed/absent origin gets no
/// `Access-Control-*` headers, so the browser blocks the cross-origin read.
async fn cors(
    State(allowed): State<CorsState>,
    request: Request,
    next: axum::middleware::Next,
) -> Response {
    // A CORS preflight is an OPTIONS carrying `Access-Control-Request-Method`.
    let is_preflight = request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    if is_preflight {
        return cors_preflight_response(&allowed.0, request.headers(), CORS_ALLOW_METHODS, false);
    }
    let origin = cors_matched_origin(&allowed.0, request.headers());
    let mut response = next.run(request).await;
    // The control-plane API authenticates with a Bearer token (not cookies), so credentials are
    // never enabled here — see `ServerOptions::cors_allowed_origins`.
    cors_apply_actual(&mut response, origin.as_deref(), false);
    response
}

/// How long the shutdown drain may run before the listener is forced closed.
/// Generous enough for any in-flight handler invocation to finish (each is
/// itself bounded by the engine's epoch timeout); it only caps stuck or
/// abusive connections so a SIGTERM can't hang forever.
const DRAIN_DEADLINE: Duration = Duration::from_secs(30);

/// A failure starting or running the HTTP server.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// Binding the listener, or an axum serve I/O error.
    #[error("server I/O: {0}")]
    Io(#[from] std::io::Error),
}

/// Bind `addr` and serve until a shutdown signal (Ctrl-C / SIGTERM), then drain
/// in-flight requests under [`DRAIN_DEADLINE`]. Default [`ServerOptions`].
pub async fn serve(
    addr: SocketAddr,
    deploy: DeployStore,
    auth: Auth,
    handlers: HandlerRuntime,
) -> Result<(), ServeError> {
    serve_with(addr, deploy, auth, handlers, ServerOptions::default()).await
}

/// Disable Nagle's algorithm on an accepted connection.
///
/// Without `TCP_NODELAY`, small HTTP responses on **keep-alive** connections stall
/// on Nagle's algorithm interacting with the peer's delayed ACK — a fixed ~40 ms
/// per request. That is boatramp's hot path in production: on Fly and Cloudflare
/// the platform terminates TLS and forwards **plaintext** HTTP to the app over
/// persistent connections, so the stall would hit every small response. This runs
/// on each accepted stream via [`axum::serve::ListenerExt::tap_io`]; it is
/// best-effort — a failure only forfeits the latency win, never the connection.
pub(crate) fn disable_nagle(stream: &mut tokio::net::TcpStream) {
    if let Err(err) = stream.set_nodelay(true) {
        tracing::debug!(%err, "failed to set TCP_NODELAY on an accepted connection");
    }
}

/// Parse the listener bind [`SocketAddr`] from a compute-shim base URL
/// (`scheme://host:port[/…]`) — shared by the sql-shim and the blob-shim. The shim binds the
/// HOST the operator named in the URL (the compute bridge-gateway IP / loopback that makes it
/// reachable from the guests) and NEVER widens to all interfaces on its own: a literal IP binds
/// that exact IP; a hostname is resolved and its first address bound (so a name resolving to no
/// local address simply fails the subsequent `bind`, fail-closed); an explicit `0.0.0.0` / `[::]`
/// is the operator's own choice, honored as-is. Returns `None` when the URL carries no resolvable
/// `host:port`.
///
/// SECURITY (why not `0.0.0.0`): a shim is a token-gated DATA plane — a whole tenant SQL database,
/// or the whole `hblob/{site}/` object namespace — whose per-replica token is injected into an
/// often-untrusted compute-guest env. Binding all interfaces would turn any token leak or future
/// auth regression into an off-node/internet-reachable one on a node that has a public interface.
/// Operators MUST point `compute.{sql,blob}_shim_url` at the compute bridge-gateway IP (or
/// loopback), never a public address.
pub(crate) fn shim_bind_addr(base_url: &str) -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    // Drop the scheme (if present) and any path/query/fragment, leaving `host:port`.
    let authority = base_url
        .rsplit_once("://")
        .map_or(base_url, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()?;
    // `to_socket_addrs` parses `IP:port` directly and resolves `name:port` — the one-time startup
    // resolution; a config that cannot resolve returns `None` (fail-closed, no all-interfaces widen).
    authority.to_socket_addrs().ok()?.next()
}

/// [`serve`] with explicit [`ServerOptions`] (e.g. operational request limits).
pub async fn serve_with(
    addr: SocketAddr,
    deploy: DeployStore,
    auth: Auth,
    handlers: HandlerRuntime,
    mut options: ServerOptions,
) -> Result<(), ServeError> {
    let tcp = tokio::net::TcpListener::bind(addr).await?;
    // Opt-in dedicated control-surface listener (PLAN-control-listener), taken out of `options` before
    // the router is built. `None` (default) ⇒ the control surface (`/api` + console + `/mcp`) is merged
    // onto this public listener (today's behaviour). `Some` ⇒ the PUBLIC router (vhosts + health, no
    // control surface) is served here and the control-surface router on a SEPARATE listener — this is
    // the `--tls off` plaintext path, so the control listener is plaintext too (a UDS uses its
    // filesystem permissions as the gate). FAIL-CLOSED + N1: the control listener is taken from
    // `options.control_bound` (bound earlier by the serve entry point) or, for an embedder that bound
    // nothing, BOUND HERE — either way before the scheduler, the gateway prober, or anything else is
    // spawned — so a bind/chmod/chown failure returns with nothing to quiesce, and the public listener
    // is never served with the control surface silently re-merged onto it.
    let control_listen = options.control_listen.take();
    let control_bound =
        take_or_bind_control_listener(control_listen.as_ref(), &options.control_bound).await?;
    tracing::info!(%addr, auth = !auth.is_disabled(), "boatramp server listening");
    // The splice fast-path, the router, and the console must all read ONE daemon-config runtime (the
    // console mount + `default_site` are live values): materialise it now if the embedder did not
    // supply one — exactly what the router would otherwise build for itself — so the splice classifier
    // can never disagree with the router about what the console owns (N2).
    if options.daemon_runtime.is_none() {
        options.daemon_runtime = Some(Arc::new(DaemonRuntime::new(config_baseline(&options))));
    }
    // Context for the Linux `splice()` reverse-proxy fast-path: the store, the
    // resolved posture (SSRF gate), and a live read of the catch-all `default_site`
    // (so host resolution matches the serving pipeline) — the SAME daemon runtime the
    // router uses.
    let splice_ctx = splice::SpliceCtx {
        deploy: deploy.clone(),
        posture: options.posture,
        daemon: options.daemon_runtime.clone(),
        // Bound the fast-path's own keep-alive client/upstream reads like the normal
        // `boatramp_http::serve_connection` path it bypasses (slow-loris / stalled-peer DoS).
        read_timeout: boatramp_http::h1::DEFAULT_READ_TIMEOUT,
    };
    // Background scheduler: drives consumers/crons for active deployments
    // (no-op without the handlers feature/runtime). Aborted after the drain.
    #[cfg(feature = "handlers")]
    let scheduler = handlers.spawn_scheduler(deploy.clone());
    // Background gateway active-health prober: probes the
    // backends of upstreams with `active_health` so a dead one leaves rotation
    // before client traffic. Idle until a request arms an upstream.
    let gateway_prober = gateway::spawn_active_health_prober();
    // Drain state (PLAN-anycast AC-1): the router's `/readyz` reads this handle, and
    // the serve loop's shutdown future (below) flips it on `SIGTERM`/Ctrl-C and holds
    // listeners open for `drain_delay`, so a load balancer withdraws this node before
    // the listener closes. Captured before `options` moves into the router.
    let readiness = options.readiness.clone();
    let drain_delay = options.drain_delay;
    // The graceful drain begins when the OS signal fires; `signalled` flips when the
    // drain-aware shutdown future resolves (i.e. after the AC-1 drain delay), so the
    // in-flight drain deadline covers the actual connection drain that follows. The SAME
    // signal stops the dedicated control-surface listener (one shared drain-aware shutdown).
    // `stop` is the supervisor's signal to stop one listener when the other ends unexpectedly (M2).
    let (signalled_tx, signalled_rx) = tokio::sync::watch::channel(false);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    // Connect-info make-service so handlers can see the peer address (for IP
    // rules / rate limiting / access logs).
    let (router, fast, control_task) = match control_listen.zip(control_bound) {
        None => {
            let (router, fast) = router_with_fast(deploy, auth, handlers, options);
            (router, fast, None)
        }
        Some((target, bound)) => {
            let (public, control, fast) =
                router_with_fast_split(deploy, auth, handlers, options, &target);
            // Serve the already-bound control listener. SUPERVISED below: an early exit fails the
            // node; its drain completes before this returns (so the caller closes the store after).
            let task = serve_bound_control_listener(
                bound,
                control,
                None,
                shutdown_when_any(signalled_rx.clone(), stop_rx.clone()),
            );
            (public, fast, Some(task))
        }
    };
    // The splice serve loop intercepts eligible plaintext reverse-proxy connections
    // (Linux) and serves everything else through `boatramp-http` — an eligible plain
    // site GET/HEAD via the `fast` hot-path bypass, the rest through the full `router`.
    // It also stops (and drains) when the supervisor raises `stop`.
    let server = splice::serve(tcp, splice_ctx, (router, fast), async move {
        tokio::select! {
            () = drain_aware_shutdown(readiness, drain_delay) => {}
            () = shutdown_when_fired(stop_rx) => {}
        }
        let _ = signalled_tx.send(true);
    });
    let signalled = {
        let mut rx = signalled_rx.clone();
        async move {
            let _ = rx.wait_for(|fired| *fired).await;
        }
    };
    // Supervise the optional control-surface listener alongside the public serve: an early control
    // exit fails the node, and on shutdown BOTH drains complete before this returns (so the caller
    // closes the store only after in-flight control requests finish). `None` ⇒ just the public serve.
    let result = serve_with_drain_deadline(
        run_with_control_listener(
            async move { server.await.map_err(ServeError::from) },
            control_task,
            signalled_rx,
            stop_tx,
        ),
        signalled,
        DRAIN_DEADLINE,
    )
    .await;
    // Fully QUIESCE the scheduler once the server has drained — not a bare abort of the outer
    // loop, but abort+await of its detached children (delivery drainer, blob watchers, in-flight
    // crons) so none can issue a KV write after the caller closes the store (Part A). Awaiting
    // here means `serve_with` does not return until the scheduler tree has stopped writing, so the
    // caller's subsequent `kv.close()` is race-free. Bounded upstream by the caller's close timeout.
    #[cfg(feature = "handlers")]
    if let Some(handle) = scheduler {
        handle.quiesce().await;
    }
    gateway_prober.abort();
    result
}

/// A read-only diagnostic served by the RECOVERY-MODE listener (v0.9.0 KV-recovery, C5) when the
/// control-plane KV failed to open. Non-sensitive by construction (no secrets): it carries the loud
/// open error alongside the `GET /api/kv-status` JSON body (built by the caller from the store's
/// `DEGRADED.json` breadcrumb, the error, and the recovery steps), so the diagnostic is meaningful
/// even though the recovery listener has NO auth stack (the authz policy lives in the down store).
#[derive(Clone)]
pub struct RecoveryDiagnostic {
    /// The fatal KV-open error (already the loud, actionable `map_open_error` message).
    pub error: String,
    /// The pretty JSON body for `GET /api/kv-status`.
    pub kv_status_json: String,
}

/// Bind `addr` and serve a RECOVERY-MODE listener (v0.9.0 KV-recovery, C5) instead of letting a
/// fatal control-plane KV open propagate to `exit(1)` and a fly crash-loop. It keeps the machine
/// reachable so a daemon-mediated `boatramp kv recover` (and a human) can see WHY the node is down:
///
/// - `/healthz` + `/readyz` → **200** — KEEP the fly/k8s liveness+readiness green so the node is NOT
///   flap-restarted (the recurring crash-loop is the exact failure this feature removes). The
///   degraded/failure detail lives on `kv-status`, not the probe (C6). Sites returning 503 is the
///   honest per-request signal; a restart-inducing probe failure is not.
/// - `GET /api/kv-status` → **503** + the JSON diagnostic. Unauthenticated by necessity (safe — no
///   secrets, only the open error + recovery guidance).
/// - everything else (site routes, other `/api/*`) → **503** + a short plaintext diagnostic — never
///   a 000 connection-refused.
///
/// Serves until SIGTERM/Ctrl-C (a redeploy with a fix, or an operator recover, ends it).
pub async fn serve_recovery_mode(
    addr: SocketAddr,
    diagnostic: RecoveryDiagnostic,
) -> Result<(), ServeError> {
    let fallback_body = format!(
        "boatramp is in KV RECOVERY MODE: the control-plane store failed to open, so no site can be \
         served. See `GET /api/kv-status` for the diagnosis, or run `boatramp kv recover`.\n\n{}\n",
        diagnostic.error
    );
    let kv_status_json = diagnostic.kv_status_json;
    let router: Router = Router::new()
        .route(
            "/healthz",
            get(|| async { (StatusCode::OK, "ok recovering\n") }),
        )
        .route("/readyz", get(|| async { (StatusCode::OK, "ready\n") }))
        .route(
            "/api/kv-status",
            get(move || {
                let json = kv_status_json.clone();
                async move {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        [(header::CONTENT_TYPE, "application/json")],
                        json,
                    )
                }
            }),
        )
        .fallback(move || {
            let body = fallback_body.clone();
            async move { (StatusCode::SERVICE_UNAVAILABLE, body) }
        });
    let tcp = tokio::net::TcpListener::bind(addr).await?;
    tracing::error!(
        %addr,
        "boatramp KV RECOVERY MODE listening: control-plane KV failed to open — serving 503 for \
         sites, 200 for health probes, diagnosis on `GET /api/kv-status`. Run `boatramp kv recover`."
    );
    axum::serve(tcp, router)
        .with_graceful_shutdown(async {
            shutdown_signal().await;
        })
        .await
        .map_err(ServeError::from)?;
    Ok(())
}

/// Run the graceful-serve future `server`, but if the drain runs longer than
/// `deadline` *after* `signalled` resolves, stop waiting and return (dropping
/// `server`, which closes any still-open connections). Pulled out of [`serve`]
/// so the deadline behaviour is unit-testable without sockets or real signals.
async fn serve_with_drain_deadline<Srv, Sig>(
    server: Srv,
    signalled: Sig,
    deadline: Duration,
) -> Result<(), ServeError>
where
    Srv: Future<Output = Result<(), ServeError>>,
    Sig: Future<Output = ()>,
{
    tokio::pin!(server);
    let drain_cap = async move {
        signalled.await;
        tokio::time::sleep(deadline).await;
    };
    tokio::select! {
        result = &mut server => result,
        _ = drain_cap => {
            tracing::warn!(
                deadline_s = deadline.as_secs(),
                "drain deadline exceeded; forcing shutdown with requests still in flight"
            );
            Ok(())
        }
    }
}

/// A shared process **readiness / drain** flag (PLAN-anycast AC-1). `/readyz`
/// returns `503 Service Unavailable` once [`begin_drain`](Self::begin_drain) is
/// called — which the graceful-shutdown path does on `SIGTERM`/Ctrl-C — while
/// `/healthz` stays `200`. A BGP/ECMP speaker or load balancer health-gated on
/// `/readyz` then withdraws this node from the Anycast rotation *before* its
/// listeners close, removing the rolling-restart connection blip.
///
/// Cloneable; every clone shares one flag. Default = **ready** (not draining), so
/// an embedder or test that never flips it sees the pre-AC-1 behaviour.
#[derive(Clone, Default)]
pub struct Readiness(Arc<std::sync::atomic::AtomicBool>);

impl Readiness {
    /// A fresh, ready (not-draining) handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Flip the node into **draining**: `/readyz` now answers `503`. Idempotent.
    pub fn begin_drain(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the node is draining (a shutdown is in progress).
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Await the OS shutdown signal (Ctrl-C / SIGTERM), then flip `readiness` to
/// **draining** and hold for `drain_delay` before resolving (PLAN-anycast AC-1).
/// Used in place of [`shutdown_signal`] as a serve loop's graceful-shutdown
/// future: the listener keeps accepting during the hold, so a load balancer's
/// next `/readyz` poll fails and withdraws this node from the Anycast/ECMP set
/// *before* the loop stops accepting — no new connection lands on a node that is
/// about to vanish. A zero `drain_delay` flips the flag and resolves at once (the
/// default for an embedder, so `serve`/`serve_with` keep their prior timing).
pub async fn drain_aware_shutdown(readiness: Readiness, drain_delay: Duration) {
    shutdown_signal().await;
    readiness.begin_drain();
    if !drain_delay.is_zero() {
        tracing::info!(
            drain_delay_s = drain_delay.as_secs(),
            "draining: /readyz now reports 503 (not ready); holding listeners open for the drain \
             delay so an Anycast/LB health check withdraws this node before it stops accepting \
             connections"
        );
        tokio::time::sleep(drain_delay).await;
    }
}

/// Resolve when the process receives Ctrl-C or SIGTERM, so in-flight requests
/// can drain before exit.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received; draining");
}

/// Liveness probe. Also reports the active daemon-config **generation** hash so an
/// operator can confirm every node in a cluster converged to the same config
/// (`ok` alone = running on the pure file baseline).
async fn healthz(Extension(daemon): Extension<Arc<DaemonRuntime>>) -> String {
    match daemon.generation() {
        Some(generation) => format!("ok gen={generation}"),
        None => "ok".to_string(),
    }
}

/// Readiness probe: `200 ready` when the metadata backend answers, else `503`.
///
/// AC-1 (PLAN-anycast): a node that has begun draining (`SIGTERM`/Ctrl-C)
/// returns `503` **before** the KV probe, so an Anycast/ECMP front-end or load
/// balancer health-gated on `/readyz` withdraws it from rotation while its
/// listeners are still open (the configurable drain delay). `/healthz` stays
/// `200` throughout, so a k8s/liveness probe does not restart the draining node.
async fn readyz(
    State(deploy): State<DeployStore>,
    Extension(readiness): Extension<Readiness>,
) -> Response {
    if readiness.is_draining() {
        return (StatusCode::SERVICE_UNAVAILABLE, "draining\n").into_response();
    }
    match deploy.ready().await {
        Ok(()) => (StatusCode::OK, "ready\n").into_response(),
        Err(err) => {
            tracing::warn!(error = %err, "readiness probe failed");
            (StatusCode::SERVICE_UNAVAILABLE, "not ready\n").into_response()
        }
    }
}

/// A per-request correlation id assigned by the access-log layer and readable downstream via
/// the request extensions — the handler dispatch tags captured guest logs with it, so a guest
/// line correlates with its `boatramp::access` line. Public so an embedder (or a test) can seed
/// its own id into the request extensions.
#[derive(Clone)]
pub struct RequestId(pub String);

/// The routed domain's opaque **tenant context tag** ([`boatramp_core::project::DomainOwner`]'s
/// `context`), stashed in the request extensions at host routing time so the handler-dispatch path
/// can resolve a [`boatramp_core::tenancy::TenantSource::Domain`] scope without re-reading the
/// routing index. Present only on the host-routed serving path; absent elsewhere (a domain source
/// then fails closed).
#[cfg(feature = "handlers")]
#[derive(Clone)]
pub struct DomainContext(pub String);

/// The correlation id for a request: an upstream proxy's `X-Request-Id` when present (sanitized,
/// length-capped), else a generated time-ordered, per-process-unique id.
fn request_id_for(headers: &HeaderMap) -> String {
    if let Some(id) = headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return id.chars().filter(|c| !c.is_control()).take(128).collect();
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{:x}-{:x}", boatramp_core::time::now_unix_ms(), n)
}

/// One access-log line, emitted when the response body finishes streaming, so
/// `bytes` (response size) and `elapsed_ms` (time-to-last-byte) are accurate for
/// fixed-size *and* streamed/proxied responses.
struct AccessLog {
    request_id: String,
    method: Method,
    path: String,
    host: String,
    client: String,
    status: u16,
    /// Response `Content-Encoding` (`br`/`gzip`/`identity`).
    encoding: String,
    start: std::time::Instant,
    bytes: std::sync::atomic::AtomicU64,
}

impl Drop for AccessLog {
    fn drop(&mut self) {
        let bytes = self.bytes.load(std::sync::atomic::Ordering::Relaxed);
        // Aggregate into the process-wide Prometheus counters (status class +
        // cache result + bytes) before emitting the per-request line.
        srvmetrics::server_metrics().record_request(self.status, bytes);
        tracing::info!(
            target: "boatramp::access",
            request_id = %self.request_id,
            method = %self.method,
            path = %self.path,
            host = %self.host,
            client = %self.client,
            status = self.status,
            bytes = bytes,
            encoding = %self.encoding,
            cache_result = srvmetrics::cache_result(self.status),
            elapsed_ms = self.start.elapsed().as_millis() as u64,
            "request"
        );
    }
}

/// Assign the request correlation id (from the client's header or freshly minted) and
/// make it readable downstream — handler dispatch tags captured guest logs with it.
/// Runs for every request regardless of the access-log level; returns the id. Shared by
/// the [`access_log`] middleware and any direct serve path so correlation is never
/// skipped on a bypass. (Serve hot-path bypass, stage 1.)
pub(crate) fn assign_request_id(request: &mut axum::extract::Request) -> String {
    let request_id = request_id_for(request.headers());
    request
        .extensions_mut()
        .insert(RequestId(request_id.clone()));
    request_id
}

/// Request metadata captured *before* the response is produced, for the access-log line
/// plus the Prometheus request counters — both emitted from [`AccessLog`]'s `Drop` once
/// the body has fully streamed (or the client disconnected). Extracted so the access-log
/// middleware and a direct serve path share one implementation.
pub(crate) struct AccessLogCtx {
    request_id: String,
    method: Method,
    path: String,
    host: String,
    client: String,
    start: std::time::Instant,
}

impl AccessLogCtx {
    /// Capture the request for logging, or `None` when the `boatramp::access` line is
    /// filtered out — in which case logging *and* the per-request metric aggregation are
    /// both skipped (~4 string allocations plus a body-stream wrapper avoided, matching
    /// how nginx/Envoy run with `access_log off`). The id is assigned separately and
    /// unconditionally via [`assign_request_id`].
    pub(crate) fn capture(request: &axum::extract::Request, request_id: String) -> Option<Self> {
        if !tracing::enabled!(target: "boatramp::access", tracing::Level::INFO) {
            return None;
        }
        Some(Self {
            request_id,
            method: request.method().clone(),
            path: request.uri().path().to_string(),
            host: request
                .headers()
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .or_else(|| request.uri().host()) // HTTP/2: `:authority` lives in the URI
                .unwrap_or("-")
                .to_string(),
            client: request
                .extensions()
                .get::<axum::extract::ConnectInfo<SocketAddr>>()
                .map(|info| info.0.ip().to_string())
                .unwrap_or_else(|| "-".to_string()),
            start: std::time::Instant::now(),
        })
    }

    /// Wrap `response` so its bytes are tallied as they stream; the access line + request
    /// metrics emit from the counter's `Drop` when the body finishes (or the client
    /// disconnects).
    pub(crate) fn finish(self, response: Response) -> Response {
        let encoding = response
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("identity")
            .to_string();
        let log = AccessLog {
            request_id: self.request_id,
            method: self.method,
            path: self.path,
            host: self.host,
            client: self.client,
            status: response.status().as_u16(),
            encoding,
            start: self.start,
            bytes: std::sync::atomic::AtomicU64::new(0),
        };
        let (parts, body) = response.into_parts();
        let counted = body.into_data_stream().map(move |chunk| {
            if let Ok(bytes) = &chunk {
                log.bytes
                    .fetch_add(bytes.len() as u64, std::sync::atomic::Ordering::Relaxed);
            }
            chunk
        });
        Response::from_parts(parts, Body::from_stream(counted))
    }
}

/// Structured access-log middleware: assigns the correlation id, then (when access
/// logging is on) records method / path / host / client IP / status / response bytes /
/// duration once the body has fully streamed. Assignment and the capture/finish logic
/// are shared with any direct serve path via [`assign_request_id`] + [`AccessLogCtx`].
async fn access_log(mut request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let request_id = assign_request_id(&mut request);
    match AccessLogCtx::capture(&request, request_id) {
        None => next.run(request).await,
        Some(ctx) => ctx.finish(next.run(request).await),
    }
}

/// Whether the request's `If-None-Match` matches `etag` (or `*`).
fn if_none_match(req_headers: &HeaderMap, etag: &str) -> bool {
    req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .map(str::trim)
                .any(|tag| tag == "*" || tag == etag || tag.trim_start_matches("W/") == etag)
        })
}

fn set_header(headers: &mut HeaderMap, name: header::HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found\n").into_response()
}

fn redirect(status: u16, location: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND);
    match HeaderValue::from_str(location) {
        Ok(location) => {
            let mut headers = HeaderMap::new();
            headers.insert(header::LOCATION, location);
            (status, headers).into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "bad redirect target\n").into_response(),
    }
}

/// Map a [`DeployError`] to an HTTP response.
///
/// The full error — including any backend SDK context (S3/Tigris/R2 status, error code,
/// request-id, endpoint/bucket/key) carried by [`StorageError::BackendRead`] /
/// [`StorageError::Backend`] / [`StorageError::Io`] — always goes to the operator WARN log.
/// The PUBLIC response body echoes the error's own message only for the deterministic,
/// caller-facing variants; a blob/KV backend or I/O fault collapses to a coarse,
/// non-leaking body so the serve/dispatch path never leaks backend internals to a client
/// (the same coarse-body posture the wasm-guest `blob_err` already enforces).
fn deploy_error_response(err: DeployError) -> Response {
    let status = match &err {
        DeployError::NotFound(_) | DeployError::Storage(StorageError::NotFound(_)) => {
            StatusCode::NOT_FOUND
        }
        DeployError::HashMismatch { .. } => StatusCode::BAD_REQUEST,
        DeployError::Incomplete(_) => StatusCode::CONFLICT,
        // A host already claimed by another site — refuse the overwrite.
        DeployError::Conflict(_) => StatusCode::CONFLICT,
        DeployError::PreconditionFailed(_) => StatusCode::PRECONDITION_FAILED,
        // An ambiguous preview-id prefix is not a usable capability → not found.
        DeployError::Ambiguous(_) => StatusCode::NOT_FOUND,
        // A submitted config failed content validation (e.g. an empty target public predicate).
        DeployError::Invalid(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    tracing::warn!(error = %err, "request failed");
    // A blob/KV backend or I/O fault carries backend status/code/request-id and may name
    // the endpoint/bucket/key (it is already in the WARN above); collapse the PUBLIC body
    // so no backend internals reach a client. Every other variant is deterministic and
    // caller-facing, so its own message stands.
    let body = match &err {
        DeployError::Storage(
            StorageError::BackendRead { .. } | StorageError::Backend(_) | StorageError::Io(_),
        )
        | DeployError::Kv(_) => "backend unavailable\n".to_string(),
        // A stored record this build cannot decode: the keys (which can name ANOTHER tenant's
        // project / workload, e.g. on a cross-project listing) and the decode detail stay in the
        // WARN above — the client gets a generic message.
        DeployError::UndecodableRecords { .. } | DeployError::Serde(_) => {
            "a stored record could not be read by this server version; the operator has the \
             details in the server log\n"
                .to_string()
        }
        _ => format!("{err}\n"),
    };
    (status, body).into_response()
}

/// Reject a resource name (site/function/compute/workflow) that is unsafe at the
/// store-key boundary, returning `Some(422)` to short-circuit the handler. The
/// name arrives here already percent-decoded by axum's `Path` extractor, so a
/// smuggled `%2F` is caught as a literal `/`. `None` = the name is fine.
/// The ONE gate every route that can bring a project into being by name goes through — project
/// create, import, clone, and a `project sync` write onto a target — on top of
/// [`reject_invalid_name`]: a name reserved as an internal-DNS label of its own
/// ([`RESERVED_DNS_LABELS`](boatramp_core::project::RESERVED_DNS_LABELS): `shared`) is refused
/// (`409`). Routes that only read, manage or delete an existing project do not call it, so a
/// `shared` project created before the reservation can still be exported, cloned away and deleted.
fn reject_reserved_target(name: &str) -> Option<Response> {
    if !boatramp_core::project::RESERVED_DNS_LABELS.contains(&name) {
        return None;
    }
    let why = boatramp_core::project::reserved_project_name(name)?;
    Some((StatusCode::CONFLICT, format!("{why}\n")).into_response())
}

fn reject_invalid_name(kind: &'static str, value: &str) -> Option<Response> {
    boatramp_core::project::validate_resource_name(kind, value)
        .err()
        .map(|err| {
            // Operator-facing surface: carry the v0.7.0 slug cure pointing at
            // `project doctor` so a breaking-change rejection tells the fix.
            let body = format!("{err}; {}\n", boatramp_core::project::INVALID_NAME_CURE);
            (StatusCode::UNPROCESSABLE_ENTITY, body).into_response()
        })
}

#[cfg(test)]
mod drain_tests {
    use super::*;

    #[tokio::test]
    async fn deadline_forces_shutdown_after_signal() {
        // Server never finishes draining; once the signal has fired the
        // deadline must end the wait (Ok — we forced shutdown deliberately).
        let server = std::future::pending::<Result<(), ServeError>>();
        let signalled = async {}; // signal already fired
        let result = serve_with_drain_deadline(server, signalled, Duration::from_millis(20)).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn server_finishing_first_wins() {
        // If the server drains before the deadline, its result is returned and
        // the deadline never trips (signal never even fires here).
        let server = async { Ok(()) };
        let signalled = std::future::pending::<()>();
        let result = serve_with_drain_deadline(server, signalled, Duration::from_secs(30)).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn deadline_does_not_trip_before_signal() {
        // The deadline is measured from the signal: with no signal it never
        // trips, even past its length. The server completes (here with an
        // error) and that result propagates.
        let server = async {
            tokio::time::sleep(Duration::from_millis(40)).await;
            Err(ServeError::Io(std::io::Error::other("server error")))
        };
        let signalled = std::future::pending::<()>();
        let result = serve_with_drain_deadline(server, signalled, Duration::from_millis(10)).await;
        assert!(result.is_err());
    }
}

/// The JS-SDK component loader shared by the JS twins of the gates (P2 JS acceptance).
#[cfg(all(test, feature = "handlers"))]
#[path = "../../boatramp-handlers/tests/common/js_fixture.rs"]
mod js_fixture;

/// Test support shared by every test module of this crate, whatever its features.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use boatramp_core::deploy::DeployStore;
    use boatramp_core::kv::KvStore;
    use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, StorageError};
    use futures::StreamExt as _;

    /// Create a project record for each of `names` (each with a fresh incarnation) and return the
    /// project incarnation bindings a role token minted now for them carries.
    pub(crate) async fn create_projects(
        kv: &Arc<dyn KvStore>,
        names: &[&str],
    ) -> std::collections::BTreeMap<String, String> {
        let deploy = DeployStore::new(Arc::new(MemStorage::default()), kv.clone());
        let mut out = std::collections::BTreeMap::new();
        for name in names {
            if deploy.get_project(name).await.unwrap().is_none() {
                deploy
                    .put_project(&boatramp_core::project::Project {
                        version: 1,
                        name: (*name).to_string(),
                        created_at: 1,
                        meta: Default::default(),
                        config: Default::default(),
                        secrets_ref: None,
                    })
                    .await
                    .unwrap();
            }
            out.insert(
                (*name).to_string(),
                deploy.project_incarnation(name).await.unwrap(),
            );
        }
        out
    }

    #[derive(Default)]
    pub(crate) struct MemStorage {
        objects: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
    }

    #[async_trait::async_trait]
    impl boatramp_core::Storage for MemStorage {
        async fn get(&self, key: &str) -> Result<GetObject, StorageError> {
            let bytes = self
                .objects
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
            let body: ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
            Ok(GetObject {
                meta: ObjectMeta {
                    key: key.to_string(),
                    ..Default::default()
                },
                body,
            })
        }
        async fn get_range(
            &self,
            key: &str,
            _: u64,
            _: Option<u64>,
        ) -> Result<GetObject, StorageError> {
            self.get(key).await
        }
        async fn put(
            &self,
            key: &str,
            mut body: ByteStream,
            _: PutMeta,
        ) -> Result<ObjectMeta, StorageError> {
            use futures::StreamExt;
            let mut buf = Vec::new();
            while let Some(chunk) = body.next().await {
                buf.extend_from_slice(&chunk?);
            }
            self.objects.lock().unwrap().insert(key.to_string(), buf);
            Ok(ObjectMeta {
                key: key.to_string(),
                ..Default::default()
            })
        }
        async fn head(&self, key: &str) -> Result<ObjectMeta, StorageError> {
            self.objects
                .lock()
                .unwrap()
                .get(key)
                .map(|_| ObjectMeta {
                    key: key.to_string(),
                    ..Default::default()
                })
                .ok_or_else(|| StorageError::NotFound(key.to_string()))
        }
        async fn delete(&self, key: &str) -> Result<(), StorageError> {
            self.objects.lock().unwrap().remove(key);
            Ok(())
        }
        async fn list(&self, _: &str) -> Result<Vec<ObjectMeta>, StorageError> {
            Ok(Vec::new())
        }
    }
}

#[cfg(all(test, feature = "handlers"))]
mod tests {
    use super::*;
    use crate::scheduler::ConsumerFilter;
    use boatramp_core::cose::{LocalSigner, TokenAlg};
    use boatramp_core::project::ProjectRef;

    #[test]
    fn query_string_parses_and_url_decodes() {
        let q = parse_query_string("lang=fr&city=S%C3%A3o+Paulo&flag&dup=1&dup=2");
        assert_eq!(q.get("lang").map(String::as_str), Some("fr"));
        assert_eq!(q.get("city").map(String::as_str), Some("São Paulo")); // %C3%A3 + '+'
        assert_eq!(q.get("flag").map(String::as_str), Some("")); // bare key
        assert_eq!(q.get("dup").map(String::as_str), Some("1")); // first value wins
    }

    #[test]
    fn cookie_header_parses_pairs() {
        let c = parse_cookie_header("beta=1; sid = abc ; empty=");
        assert_eq!(c.get("beta").map(String::as_str), Some("1"));
        assert_eq!(c.get("sid").map(String::as_str), Some("abc"));
        assert_eq!(c.get("empty").map(String::as_str), Some(""));
    }

    #[test]
    fn apply_vary_merges_without_duplicates() {
        let base = (StatusCode::OK, "x").into_response();
        let r = apply_vary(base, &["accept-language".into()]);
        assert_eq!(r.headers().get(header::VARY).unwrap(), "accept-language");
        // Merges into an existing Vary, de-duplicating case-insensitively.
        let r = apply_vary(r, &["cookie".into(), "accept-language".into()]);
        let v = r.headers().get(header::VARY).unwrap().to_str().unwrap();
        assert!(v.contains("accept-language") && v.contains("cookie"));
        assert_eq!(v.matches("accept-language").count(), 1);
        // Empty vary is a no-op.
        let plain = apply_vary((StatusCode::OK, "y").into_response(), &[]);
        assert!(plain.headers().get(header::VARY).is_none());
    }

    /// CUSTODY — a blob/KV backend read fault must NOT leak backend internals (HTTP
    /// status, error code, request-id, SDK context / endpoint / bucket / key) into the
    /// PUBLIC serve/dispatch response body; it collapses to a coarse reason (the operator
    /// still gets the full detail in the WARN log). The surgical collapse must not touch
    /// the deterministic, caller-facing variants (e.g. `NotFound` keeps its message + 404).
    /// A stored record this build cannot decode answers a GENERIC public body: the keys (which can
    /// name another tenant's project / workload) and the decode detail stay in the server log.
    #[tokio::test]
    async fn deploy_error_response_hides_undecodable_record_keys() {
        for err in [
            DeployError::UndecodableRecords {
                what: "project \"othertenant\" compute workloads".into(),
                keys: vec!["project/othertenant/compute/secretworkload".into()],
            },
            DeployError::Serde("unknown field `secretfield` at project/othertenant".into()),
        ] {
            let resp = deploy_error_response(err);
            assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(body.contains("could not be read"), "{body}");
            for leak in ["othertenant", "secretworkload", "secretfield"] {
                assert!(
                    !body.contains(leak),
                    "public body leaked `{leak}`: {body:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn deploy_error_response_hides_backend_internals_from_the_public_body() {
        // The new granular read fault, carrying would-be-leaky backend metadata.
        let resp = deploy_error_response(DeployError::Storage(StorageError::BackendRead {
            reason: "s3 endpoint https://fly.storage.tigris.dev bucket SECRETBUCKET key SECRETKEY"
                .to_string(),
            status: Some(403),
            code: Some("AccessDenied".to_string()),
            request_id: Some("REQ-LEAK-123".to_string()),
        }));
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert_eq!(body, "backend unavailable\n");
        for leak in [
            "403",
            "AccessDenied",
            "REQ-LEAK-123",
            "SECRETBUCKET",
            "SECRETKEY",
            "tigris",
        ] {
            assert!(
                !body.contains(leak),
                "public body leaked `{leak}`: {body:?}"
            );
        }

        // The legacy opaque backend error (pre-existing SDK-context leak) is collapsed too.
        let resp = deploy_error_response(DeployError::Storage(StorageError::Backend(
            "DispatchFailure: https://internal.endpoint SECRETCTX".to_string(),
        )));
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8(body.to_vec()).unwrap(),
            "backend unavailable\n"
        );

        // Surgical: a genuine not-found still surfaces its caller-facing message + 404.
        let resp = deploy_error_response(DeployError::Storage(StorageError::NotFound(
            "abc".to_string(),
        )));
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(String::from_utf8(body.to_vec()).unwrap().contains("abc"));
    }

    /// The `/api/cluster/join-token` handler mints a verifiable **bearer** token,
    /// and refuses cleanly on a verify-only node (no root key) → 501. Admin-gating
    /// is the deny-safe `Right::required` default for `/api/cluster/*`.
    #[tokio::test]
    async fn join_token_endpoint_mints_a_verifiable_bearer_token() {
        let keys: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let public = keys.public_key();

        // Happy path: the returned token verifies + yields a single-use jti.
        let resp = create_join_token(
            Extension(Issuer(Some(keys.clone()))),
            Json(CreateJoinTokenRequest {
                ttl_secs: Some(600),
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let token = parsed["token"].as_str().unwrap();
        let jti = cose::verify_join(token, &public, now_unix()).unwrap();
        assert!(!jti.is_empty());

        // A verify-only node (no issuing key) cannot mint → 501.
        let no_issuer = create_join_token(
            Extension(Issuer(None)),
            Json(CreateJoinTokenRequest { ttl_secs: None }),
        )
        .await;
        assert_eq!(no_issuer.status(), StatusCode::NOT_IMPLEMENTED);
    }

    /// FA-2: the top-level function **write** path driven through the HTTP handlers —
    /// deploy two versions, roll back, alias, remove — plus the two 400/absent-blob
    /// guards. The store-layer semantics are the `boatramp-core` oracle; this pins the
    /// handler wrapper (status codes, blob gate, JSON echo).
    #[tokio::test]
    async fn function_write_path_deploy_rollback_alias_remove() {
        use boatramp_core::function::Lifecycle;
        use boatramp_core::kv::MemoryKv;
        use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};

        // A storage whose `head` (hence `has_blob`) is toggleable — enough to drive
        // both the blob-present deploy path and the absent-blob 400. A present blob reads as
        // empty (no function-manifest, so the deploy's `requires` admission has nothing to refuse).
        struct FakeStorage {
            present: bool,
        }
        #[async_trait::async_trait]
        impl Storage for FakeStorage {
            async fn get(&self, key: &str) -> Result<GetObject, StorageError> {
                if self.present {
                    Ok(GetObject {
                        meta: ObjectMeta {
                            key: key.to_string(),
                            ..Default::default()
                        },
                        body: Box::pin(futures::stream::empty()),
                    })
                } else {
                    Err(StorageError::NotFound(key.to_string()))
                }
            }
            async fn get_range(
                &self,
                _: &str,
                _: u64,
                _: Option<u64>,
            ) -> Result<GetObject, StorageError> {
                Err(StorageError::NotFound(String::new()))
            }
            async fn put(
                &self,
                _: &str,
                _: ByteStream,
                _: PutMeta,
            ) -> Result<ObjectMeta, StorageError> {
                Err(StorageError::unsupported("fake"))
            }
            async fn head(&self, key: &str) -> Result<ObjectMeta, StorageError> {
                if self.present {
                    Ok(ObjectMeta {
                        key: key.to_string(),
                        ..Default::default()
                    })
                } else {
                    Err(StorageError::NotFound(key.to_string()))
                }
            }
            async fn delete(&self, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
            async fn list(&self, _: &str) -> Result<Vec<ObjectMeta>, StorageError> {
                Ok(Vec::new())
            }
        }

        async fn body_json(resp: Response) -> (StatusCode, serde_json::Value) {
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let value = if bytes.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            };
            (status, value)
        }

        let deploy = DeployStore::new(
            Arc::new(FakeStorage { present: true }),
            Arc::new(MemoryKv::new()),
        );
        let v1 = "a".repeat(64);
        let v2 = "b".repeat(64);

        // Deploy v1 → created, active = v1.
        let (st, body) = body_json(
            deploy_function(
                State(deploy.clone()),
                axum::extract::Extension(crate::ProjectContext::default()),
                axum::extract::Extension(Arc::new(crate::HandlerRuntime::disabled())),
                axum::extract::Query(DeployFunctionQuery::default()),
                Path("greeter".to_string()),
                Json(FunctionUpsert {
                    component: v1.clone(),
                    config: Default::default(),
                    lifecycle: Lifecycle::Independent,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["active"], v1);

        // Deploy v2 → active advances, two versions retained.
        let (_, body) = body_json(
            deploy_function(
                State(deploy.clone()),
                axum::extract::Extension(crate::ProjectContext::default()),
                axum::extract::Extension(Arc::new(crate::HandlerRuntime::disabled())),
                axum::extract::Query(DeployFunctionQuery::default()),
                Path("greeter".to_string()),
                Json(FunctionUpsert {
                    component: v2.clone(),
                    config: Default::default(),
                    lifecycle: Lifecycle::Independent,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(body["active"], v2);
        assert_eq!(body["versions"].as_array().unwrap().len(), 2);

        // Roll back to v1.
        let (st, body) = body_json(
            rollback_function(
                State(deploy.clone()),
                axum::extract::Extension(crate::ProjectContext::default()),
                axum::extract::Extension(Arc::new(crate::HandlerRuntime::disabled())),
                Path("greeter".to_string()),
                Json(RollbackBody { to: v1.clone() }),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["active"], v1);

        // Rolling back to an unknown version is a 400 (plain-text body).
        let resp = rollback_function(
            State(deploy.clone()),
            axum::extract::Extension(crate::ProjectContext::default()),
            axum::extract::Extension(Arc::new(crate::HandlerRuntime::disabled())),
            Path("greeter".to_string()),
            Json(RollbackBody { to: "c".repeat(64) }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Alias prod → v2.
        let (st, body) = body_json(
            alias_function(
                State(deploy.clone()),
                axum::extract::Extension(crate::ProjectContext::default()),
                Path(("greeter".to_string(), "prod".to_string())),
                Json(AliasBody {
                    version: v2.clone(),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["aliases"]["prod"], v2);

        // Remove → 204, and it's gone.
        let (st, _) = body_json(
            remove_function(
                State(deploy.clone()),
                axum::extract::Extension(crate::ProjectContext::default()),
                axum::extract::Extension(Arc::new(crate::HandlerRuntime::disabled())),
                Path("greeter".to_string()),
            )
            .await,
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        assert!(
            deploy
                .get_function(ProjectRef::DEFAULT, "greeter")
                .await
                .unwrap()
                .is_none()
        );

        // Deploying a component whose blob was never uploaded is a 400.
        let empty = DeployStore::new(
            Arc::new(FakeStorage { present: false }),
            Arc::new(MemoryKv::new()),
        );
        let resp = deploy_function(
            State(empty),
            axum::extract::Extension(crate::ProjectContext::default()),
            axum::extract::Extension(Arc::new(crate::HandlerRuntime::disabled())),
            axum::extract::Query(DeployFunctionQuery::default()),
            Path("orphan".to_string()),
            Json(FunctionUpsert {
                component: v1.clone(),
                config: Default::default(),
                lifecycle: Lifecycle::default(),
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    /// A configurable stub: records the `(mesh_pubkey, jti)` it's asked to admit and
    /// returns a chosen [`JoinOutcome`] (the real possession-proof + member signing
    /// lives in the cluster impl; here we test the handler's dispatch + status map).
    struct StubControl {
        admits: std::sync::Mutex<Vec<(String, String)>>,
        respond: StubJoin,
    }
    #[derive(Clone, Copy)]
    enum StubJoin {
        Admit,
        Spent,
        Invalid,
        Revoked,
    }

    #[async_trait::async_trait]
    impl MeshControl for StubControl {
        async fn admit(
            &self,
            mesh_pubkey_hex: &str,
            jti: &str,
            _proof: &[u8],
            _proof_iat: u64,
            _now: u64,
            _advertise_addr: Option<&str>,
            _joiner_protocol: u32,
        ) -> Result<JoinOutcome, String> {
            self.admits
                .lock()
                .unwrap()
                .push((mesh_pubkey_hex.to_string(), jti.to_string()));
            Ok(match self.respond {
                StubJoin::Admit => JoinOutcome::Admitted {
                    members: vec!["signed-member".to_string()],
                    addrs: std::collections::BTreeMap::from([(7u64, "https://x:7000".to_string())]),
                },
                StubJoin::Spent => JoinOutcome::TokenSpent,
                StubJoin::Invalid => JoinOutcome::ProofInvalid,
                StubJoin::Revoked => JoinOutcome::Revoked,
            })
        }
        async fn rotate_key(&self) -> Result<String, String> {
            Ok("cafe".to_string())
        }
        async fn revoke(&self, _node: u64) -> Result<(), String> {
            Ok(())
        }
        async fn members(&self) -> Result<Vec<MeshMember>, String> {
            Ok(Vec::new())
        }
        async fn promote(&self, _node: u64) -> Result<(), String> {
            Ok(())
        }
    }

    /// `POST /api/cluster/join`: a valid bearer token dispatches to the admitter and
    /// maps its outcome (admitted→200+members, spent→409, proof-invalid→403); a bad
    /// token → 401, a non-hex proof → 400, and no cluster hook → 501.
    #[tokio::test]
    async fn cluster_join_dispatches_and_maps_outcomes() {
        let keys: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let auth = Auth::with_key(keys.public_key(), kv);
        let token = cose::mint_join(600, now_unix(), &*keys).await.unwrap();
        let req = |proof: &str| JoinRequest {
            token: token.clone(),
            mesh_pubkey: "302a300506032b6570032100feed".into(),
            possession_proof: proof.to_string(),
            proof_iat: now_unix(),
            advertise_addr: Some("https://joiner:7000".into()),
            protocol: 1,
        };

        // Admitted → 200 + the signed members, and the admitter saw the jti.
        let admitter = Arc::new(StubControl {
            admits: std::sync::Mutex::new(Vec::new()),
            respond: StubJoin::Admit,
        });
        let resp = cluster_join(
            Extension(auth.clone()),
            Extension(MeshControlHandle(Some(admitter.clone()))),
            Json(req("aa01")),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(admitter.admits.lock().unwrap().len(), 1);

        // Spent token → 409; proof-invalid → 403 (the impl's verdicts, mapped).
        let spent = Arc::new(StubControl {
            admits: std::sync::Mutex::new(Vec::new()),
            respond: StubJoin::Spent,
        });
        assert_eq!(
            cluster_join(
                Extension(auth.clone()),
                Extension(MeshControlHandle(Some(spent))),
                Json(req("aa01")),
            )
            .await
            .status(),
            StatusCode::CONFLICT
        );
        let invalid = Arc::new(StubControl {
            admits: std::sync::Mutex::new(Vec::new()),
            respond: StubJoin::Invalid,
        });
        assert_eq!(
            cluster_join(
                Extension(auth.clone()),
                Extension(MeshControlHandle(Some(invalid))),
                Json(req("aa01")),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );
        // A revoked key → 403 (a tombstone bars re-admission until un-revoked).
        let revoked = Arc::new(StubControl {
            admits: std::sync::Mutex::new(Vec::new()),
            respond: StubJoin::Revoked,
        });
        assert_eq!(
            cluster_join(
                Extension(auth.clone()),
                Extension(MeshControlHandle(Some(revoked))),
                Json(req("aa01")),
            )
            .await
            .status(),
            StatusCode::FORBIDDEN
        );

        // A non-hex possession proof → 400 (before dispatch).
        let ok = Arc::new(StubControl {
            admits: std::sync::Mutex::new(Vec::new()),
            respond: StubJoin::Admit,
        });
        assert_eq!(
            cluster_join(
                Extension(auth.clone()),
                Extension(MeshControlHandle(Some(ok))),
                Json(req("not-hex")),
            )
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );

        // No cluster hook → 501.
        let none = cluster_join(
            Extension(auth),
            Extension(MeshControlHandle(None)),
            Json(req("aa01")),
        )
        .await;
        assert_eq!(none.status(), StatusCode::NOT_IMPLEMENTED);
    }

    /// `POST /api/tokens/bootstrap`: the right single-use secret mints a verifiable,
    /// recorded first token exactly once; a wrong secret is `401`, a reused one
    /// `409`, and a node without a bootstrap secret configured is `501`.
    #[tokio::test]
    async fn bootstrap_mints_the_first_token_once() {
        use axum::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
        let keys: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let public = keys.public_key();
        let deploy = DeployStore::new(
            Arc::new(MemStorage::default()),
            Arc::new(MemoryKv::new()) as Arc<dyn KvStore>,
        );
        let secret = "s3cr3t-bootstrap-value";
        let gate = BootstrapGate::new(Some(secret));
        let issuer = Issuer(Some(keys.clone()));
        let bearer = |s: &str| {
            let mut h = HeaderMap::new();
            h.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {s}")).unwrap(),
            );
            h
        };
        let req = || BootstrapRequest {
            roles: vec!["admin".to_string()],
            ttl_secs: None,
        };

        // Wrong secret → 401.
        let bad = bootstrap_token(
            State(deploy.clone()),
            Extension(issuer.clone()),
            Extension(gate.clone()),
            bearer("wrong"),
            Json(req()),
        )
        .await;
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

        // Correct secret → 201, a token the root key verifies as admin, recorded.
        let ok = bootstrap_token(
            State(deploy.clone()),
            Extension(issuer.clone()),
            Extension(gate.clone()),
            bearer(secret),
            Json(req()),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::CREATED);
        let body = axum::body::to_bytes(ok.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let token = json["token"].as_str().unwrap();
        let id = json["id"].as_str().unwrap();
        let verified = cose::verify(token, &public, now_unix()).unwrap();
        assert!(verified.roles.iter().any(|r| r.name == "admin"));
        assert!(
            deploy
                .list_token_meta()
                .await
                .unwrap()
                .iter()
                .any(|m| m.revocation_id == id)
        );

        // Reuse of the same secret → 409 (single-use).
        let reuse = bootstrap_token(
            State(deploy.clone()),
            Extension(issuer.clone()),
            Extension(gate),
            bearer(secret),
            Json(req()),
        )
        .await;
        assert_eq!(reuse.status(), StatusCode::CONFLICT);

        // No bootstrap secret configured → 501.
        let disabled = bootstrap_token(
            State(deploy),
            Extension(issuer),
            Extension(BootstrapGate(None)),
            bearer(secret),
            Json(req()),
        )
        .await;
        assert_eq!(disabled.status(), StatusCode::NOT_IMPLEMENTED);
    }

    /// `POST /api/cluster/rotate-key` rotates via the control hook and returns the
    /// new pubkey; `501` on a non-cluster node.
    #[tokio::test]
    async fn cluster_rotate_key_returns_the_new_pubkey_or_501() {
        let control = Arc::new(StubControl {
            admits: std::sync::Mutex::new(Vec::new()),
            respond: StubJoin::Admit,
        });
        let resp = cluster_rotate_key(Extension(MeshControlHandle(Some(control)))).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["pubkey"].as_str(), Some("cafe"));

        let none = cluster_rotate_key(Extension(MeshControlHandle(None))).await;
        assert_eq!(none.status(), StatusCode::NOT_IMPLEMENTED);
    }

    #[test]
    fn gateway_addr_gate_refuses_metadata_and_private_per_posture() {
        use boatramp_core::security::SecurityProfile;
        let strict = SecurityProfile::MultiTenant.preset();
        let loose = SecurityProfile::SingleTenant.preset(); // allows private upstreams

        let public: IpAddr = "93.184.216.34".parse().unwrap(); // example.com
        let private: IpAddr = "10.1.2.3".parse().unwrap();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let metadata: IpAddr = IpAddr::V4(CLOUD_METADATA_IPV4);

        // Strict (multi-tenant): only globally-routable addresses are allowed.
        assert!(gateway_addr_allowed(public, &strict));
        assert!(!gateway_addr_allowed(private, &strict));
        assert!(!gateway_addr_allowed(loopback, &strict));
        assert!(!gateway_addr_allowed(metadata, &strict));

        // Operator opt-in: private/loopback allowed, but cloud-metadata is still
        // refused (defense in depth — it is never a legitimate target).
        assert!(gateway_addr_allowed(public, &loose));
        assert!(gateway_addr_allowed(private, &loose));
        assert!(gateway_addr_allowed(loopback, &loose));
        assert!(!gateway_addr_allowed(metadata, &loose));
    }

    #[test]
    fn gateway_addr_gate_is_tier_aware() {
        use crate::proxy::{GatewayTargetPolicy, gateway_addr_allowed_for};
        use boatramp_core::security::SecurityProfile;
        let strict = SecurityProfile::MultiTenant.preset();
        let loose = SecurityProfile::SingleTenant.preset(); // allows SITE private upstreams

        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let private: IpAddr = "10.1.2.3".parse().unwrap();
        let metadata: IpAddr = IpAddr::V4(CLOUD_METADATA_IPV4);

        // Operator arm == the wrapper (posture is the authority).
        assert_eq!(
            gateway_addr_allowed_for(private, GatewayTargetPolicy::Operator, &loose),
            gateway_addr_allowed(private, &loose)
        );
        assert!(gateway_addr_allowed_for(
            private,
            GatewayTargetPolicy::Operator,
            &loose
        ));
        assert!(!gateway_addr_allowed_for(
            private,
            GatewayTargetPolicy::Operator,
            &strict
        ));

        // ProjectRaw: public-only, POSTURE-INDEPENDENT — a private target is refused even under the
        // permissive posture (the project tier can never self-grant private reach).
        assert!(gateway_addr_allowed_for(
            public,
            GatewayTargetPolicy::ProjectRaw,
            &strict
        ));
        assert!(gateway_addr_allowed_for(
            public,
            GatewayTargetPolicy::ProjectRaw,
            &loose
        ));
        assert!(!gateway_addr_allowed_for(
            private,
            GatewayTargetPolicy::ProjectRaw,
            &strict
        ));
        assert!(
            !gateway_addr_allowed_for(private, GatewayTargetPolicy::ProjectRaw, &loose),
            "a project raw target must be refused a private addr even under a permissive posture"
        );

        // ProjectOwnWorkload: a project-scoped replica addr (private by design) is admitted.
        assert!(gateway_addr_allowed_for(
            private,
            GatewayTargetPolicy::ProjectOwnWorkload,
            &strict
        ));

        // Cloud-metadata is refused under EVERY policy (defense in depth).
        for policy in [
            GatewayTargetPolicy::Operator,
            GatewayTargetPolicy::ProjectRaw,
            GatewayTargetPolicy::ProjectOwnWorkload,
        ] {
            assert!(!gateway_addr_allowed_for(metadata, policy, &loose));
            assert!(!gateway_addr_allowed_for(metadata, policy, &strict));
        }
    }

    /// Task #492 per-guest secret allowlist at the REAL `resolve_env` choke point (the exact
    /// function `build_bindings` calls). Two guests share one 2-entry site pool: guest A declares
    /// an allowlist of one key, guest B declares none. Asserts A's resolved env carries ONLY its
    /// granted secret (the other is ABSENT) while B carries both. Non-hollow: drop the filter and
    /// A's resolved env would carry the ungranted secret, failing the `!any(... == "SECRET_B")`
    /// assertion. This is the resolved-env layer that complements the end-to-end guest gate in
    /// `conformance.rs::handler_secret_allowlist_scopes_the_site_pool_end_to_end`.
    #[tokio::test]
    async fn resolve_env_applies_the_per_guest_secret_allowlist() {
        use boatramp_core::config::HandlersSiteConfig;

        let env_source = boatramp_core::env::MapEnv::new()
            .with("BOATRAMP_TEST_ALLOWLIST_A", "value-a")
            .with("BOATRAMP_TEST_ALLOWLIST_B", "value-b");

        let deploy_env = std::collections::BTreeMap::new();
        // One shared 2-entry pool for BOTH guests on the site.
        let site_handlers = HandlersSiteConfig::builder()
            .enabled(true)
            .secrets(std::collections::BTreeMap::from([
                (
                    "SECRET_A".to_string(),
                    "env:BOATRAMP_TEST_ALLOWLIST_A".to_string(),
                ),
                (
                    "SECRET_B".to_string(),
                    "env:BOATRAMP_TEST_ALLOWLIST_B".to_string(),
                ),
            ]))
            .build();

        // Guest A: allowlist grants ONLY SECRET_A → SECRET_B must be filtered out.
        let a = resolve_env(
            "blog",
            boatramp_core::project::ProjectRef::DEFAULT,
            &deploy_env,
            &site_handlers,
            &["SECRET_A".to_string()],
            true,
            None,
            &env_source,
        )
        .await
        .expect("resolves");
        assert!(
            a.contains(&("SECRET_A".to_string(), "value-a".to_string())),
            "granted secret is injected: {a:?}"
        );
        assert!(
            !a.iter().any(|(k, _)| k == "SECRET_B"),
            "an UNGRANTED secret must be absent (the load-bearing property): {a:?}"
        );

        // Guest B: no allowlist ⇒ the whole pool (today's default).
        let b = resolve_env(
            "blog",
            boatramp_core::project::ProjectRef::DEFAULT,
            &deploy_env,
            &site_handlers,
            &[],
            true,
            None,
            &env_source,
        )
        .await
        .expect("resolves");
        assert!(b.contains(&("SECRET_A".to_string(), "value-a".to_string())));
        assert!(
            b.contains(&("SECRET_B".to_string(), "value-b".to_string())),
            "no allowlist ⇒ the whole pool: {b:?}"
        );
    }

    #[tokio::test]
    async fn resolve_env_merges_static_and_host_secrets() {
        use boatramp_core::config::HandlersSiteConfig;

        // A uniquely-named host var holds the real secret value (injected via MapEnv).
        let env_source =
            boatramp_core::env::MapEnv::new().with("BOATRAMP_TEST_RESOLVE_SECRET", "topsecret");

        let deploy_env = std::collections::BTreeMap::from([
            ("GREETING".to_string(), "hi".to_string()),
            ("OVERRIDE_ME".to_string(), "static".to_string()),
        ]);
        let site_handlers = HandlersSiteConfig::builder()
            .enabled(true)
            .secrets(std::collections::BTreeMap::from([
                // guest var <- host env var holding the value
                (
                    "SECRET_TOKEN".to_string(),
                    "BOATRAMP_TEST_RESOLVE_SECRET".to_string(),
                ),
                (
                    "OVERRIDE_ME".to_string(),
                    "BOATRAMP_TEST_RESOLVE_SECRET".to_string(),
                ),
                (
                    "MISSING".to_string(),
                    "BOATRAMP_TEST_NOT_SET_VAR".to_string(),
                ),
            ]))
            .build();
        // Single-tenant / dev: host-env secret refs are permitted (the operator
        // authors the site config), so this resolves exactly as before.
        let env = resolve_env(
            "blog",
            boatramp_core::project::ProjectRef::DEFAULT,
            &deploy_env,
            &site_handlers,
            // Empty allowlist ⇒ the whole site pool (the default, non-breaking behavior).
            &[],
            true,
            None,
            &env_source,
        )
        .await
        .expect("resolves");

        // Static var present; secret resolved from the host env; a secret
        // overrides a static of the same name; a secret whose host var is unset
        // is skipped (never injected as empty).
        assert!(env.contains(&("GREETING".to_string(), "hi".to_string())));
        assert!(env.contains(&("SECRET_TOKEN".to_string(), "topsecret".to_string())));
        assert!(env.contains(&("OVERRIDE_ME".to_string(), "topsecret".to_string())));
        assert!(!env.iter().any(|(k, _)| k == "MISSING"));
    }

    #[tokio::test]
    async fn multi_tenant_posture_refuses_a_host_env_handler_secret() {
        use boatramp_core::config::HandlersSiteConfig;

        // The exfiltration vector: an untrusted tenant names another tenant's / the
        // operator's host env var (bare or `env:`) in its site `secrets` map. Under
        // the multi-tenant posture (`allow_env_secret_refs = false`) the resolver
        // must REFUSE — never read the host env — and name the offending guest var.
        // Present in the injected env — the test proves the resolver REFUSES without
        // ever reading it (the value must never appear in the error).
        let env_source =
            boatramp_core::env::MapEnv::new().with("BOATRAMP_TEST_OTHER_TENANT_SECRET", "leak-me");
        let deploy_env = std::collections::BTreeMap::new();
        let bare = HandlersSiteConfig::builder()
            .enabled(true)
            .secrets(std::collections::BTreeMap::from([(
                "STOLEN".to_string(),
                "BOATRAMP_TEST_OTHER_TENANT_SECRET".to_string(),
            )]))
            .build();
        let err = resolve_env(
            "evil",
            boatramp_core::project::ProjectRef::DEFAULT,
            &deploy_env,
            &bare,
            &[],
            false,
            None,
            &env_source,
        )
        .await
        .expect_err("multi-tenant must refuse a bare host-env ref");
        assert!(
            err.contains("STOLEN"),
            "error names the offending guest var: {err}"
        );
        assert!(
            err.contains("multi-tenant"),
            "error steers the tenant: {err}"
        );
        assert!(
            !err.contains("leak-me"),
            "the host value must never appear (never read): {err}"
        );

        // The explicit `env:` scheme is refused identically.
        let explicit = HandlersSiteConfig::builder()
            .enabled(true)
            .secrets(std::collections::BTreeMap::from([(
                "STOLEN".to_string(),
                "env:BOATRAMP_TEST_OTHER_TENANT_SECRET".to_string(),
            )]))
            .build();
        assert!(
            resolve_env(
                "evil",
                boatramp_core::project::ProjectRef::DEFAULT,
                &deploy_env,
                &explicit,
                &[],
                false,
                None,
                &env_source,
            )
            .await
            .is_err()
        );

        // A reserved-but-unimplemented scheme is also refused (no silent fall-through).
        let reserved = HandlersSiteConfig::builder()
            .enabled(true)
            .secrets(std::collections::BTreeMap::from([(
                "TOKEN".to_string(),
                "vault:kv/data/app#token".to_string(),
            )]))
            .build();
        let err = resolve_env(
            "evil",
            boatramp_core::project::ProjectRef::DEFAULT,
            &deploy_env,
            &reserved,
            &[],
            true,
            None,
            &env_source,
        )
        .await
        .expect_err("a reserved scheme is not yet supported, even under single-tenant");
        assert!(err.contains("not yet supported"), "{err}");

        // The rule is provider-neutral: ANY value with a colon is a scheme, so an
        // un-enumerated one (a cloud secret manager) is refused too — never misread
        // as a bare host var literally named "aws:sm/prod/apikey".
        let arbitrary = HandlersSiteConfig::builder()
            .enabled(true)
            .secrets(std::collections::BTreeMap::from([(
                "KEY".to_string(),
                "aws:sm/prod/apikey".to_string(),
            )]))
            .build();
        let err = resolve_env(
            "evil",
            boatramp_core::project::ProjectRef::DEFAULT,
            &deploy_env,
            &arbitrary,
            &[],
            true,
            None,
            &env_source,
        )
        .await
        .expect_err("any unknown scheme is reserved, even under single-tenant");
        assert!(
            err.contains("not yet supported") && err.contains("aws"),
            "provider-neutral reservation names the scheme: {err}"
        );
    }

    #[tokio::test]
    async fn function_resolve_secret_env_reads_host_and_matches_handler_semantics() {
        // A top-level function resolves its `secrets` map exactly like a site
        // handler: `resolve_secret_env` reads the host env var named by the map's
        // value and injects it under the map's key. This is the SAME helper the
        // handler path uses, so the semantics are identical by construction.
        let env_source =
            boatramp_core::env::MapEnv::new().with("BOATRAMP_TEST_FN_SECRET", "fnsecret");

        let static_env = std::collections::BTreeMap::from([
            ("STAGE".to_string(), "prod".to_string()),
            ("OVERRIDE_ME".to_string(), "static".to_string()),
        ]);
        let secrets = std::collections::BTreeMap::from([
            // guest ENV_VAR <- host env var holding the value
            ("DB_URL".to_string(), "BOATRAMP_TEST_FN_SECRET".to_string()),
            // a secret overrides a static of the same name
            (
                "OVERRIDE_ME".to_string(),
                "BOATRAMP_TEST_FN_SECRET".to_string(),
            ),
            // an unset host referent is skipped, never injected empty
            (
                "MISSING".to_string(),
                "BOATRAMP_TEST_FN_NOT_SET".to_string(),
            ),
        ]);
        // Single-tenant / dev: host-env refs permitted, so this resolves as before.
        let env = resolve_secret_env(
            "fn/api",
            boatramp_core::project::ProjectRef::DEFAULT,
            &static_env,
            &secrets,
            true,
            None,
            &env_source,
        )
        .await
        .expect("resolves");

        assert!(env.contains(&("STAGE".to_string(), "prod".to_string())));
        // The secret is injected under its target ENV_VAR, read from the host env.
        assert!(env.contains(&("DB_URL".to_string(), "fnsecret".to_string())));
        // A secret overrides a static of the same name.
        assert!(env.contains(&("OVERRIDE_ME".to_string(), "fnsecret".to_string())));
        // Absent host var → skipped (matches the handler's missing-var behavior).
        assert!(!env.iter().any(|(k, _)| k == "MISSING"));
    }

    #[tokio::test]
    async fn multi_tenant_posture_refuses_a_host_env_function_secret() {
        // The function analog of the handler exfiltration vector: a function's
        // `secrets` map naming a host env var must be REFUSED under the multi-tenant
        // posture (never read), using the SAME helper the handler path uses — so the
        // fail-closed semantics are identical by construction.
        let env_source = boatramp_core::env::MapEnv::new().with("BOATRAMP_TEST_FN_LEAK", "leak-me");
        let static_env = std::collections::BTreeMap::new();
        let secrets = std::collections::BTreeMap::from([(
            "DB_URL".to_string(),
            "BOATRAMP_TEST_FN_LEAK".to_string(),
        )]);

        // Multi-tenant: refused, names the offending guest var, host value never read.
        let err = resolve_secret_env(
            "fn/api",
            boatramp_core::project::ProjectRef::DEFAULT,
            &static_env,
            &secrets,
            false,
            None,
            &env_source,
        )
        .await
        .expect_err("multi-tenant must refuse a function host-env ref");
        assert!(
            err.contains("DB_URL"),
            "error names the offending guest var: {err}"
        );
        assert!(
            !err.contains("leak-me"),
            "host value must never appear: {err}"
        );

        // Single-tenant / dev: the same ref resolves + injects (operator owns config).
        let env = resolve_secret_env(
            "fn/api",
            boatramp_core::project::ProjectRef::DEFAULT,
            &static_env,
            &secrets,
            true,
            None,
            &env_source,
        )
        .await
        .expect("resolves");
        assert!(env.contains(&("DB_URL".to_string(), "leak-me".to_string())));
    }

    #[tokio::test]
    async fn boatramp_scheme_resolves_from_the_project_scoped_store() {
        use boatramp_core::project::ProjectRef;
        use boatramp_core::secret_store::SecretStore;
        use std::sync::Arc;

        // A reversible test envelope (XOR) so `set` seals and `get` unseals.
        struct XorEnvelope;
        #[async_trait::async_trait]
        impl boatramp_core::envelope::KeyEnvelope for XorEnvelope {
            async fn wrap(
                &self,
                p: &[u8],
            ) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
                Ok(p.iter().map(|b| b ^ 0x5a).collect())
            }
            async fn unwrap(
                &self,
                c: &[u8],
            ) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
                Ok(c.iter().map(|b| b ^ 0x5a).collect())
            }
        }

        let store = SecretStore::new(
            Arc::new(boatramp_core::kv::MemoryKv::new()),
            Arc::new(XorEnvelope),
        );
        store
            .set(ProjectRef::new("acme"), "api-key", b"s3cr3t")
            .await
            .unwrap();

        // No host-env refs in this test (boatramp: store only) — an empty env source.
        let env_source = boatramp_core::env::MapEnv::new();
        let static_env = std::collections::BTreeMap::new();
        let secrets = std::collections::BTreeMap::from([
            ("API_KEY".to_string(), "boatramp:api-key".to_string()),
            ("MISSING".to_string(), "boatramp:not-set".to_string()),
        ]);

        // Resolves under the MULTI-TENANT posture (allow_env_secret_refs = false):
        // the project-scoped store is the multi-tenant-safe path, not gated on it.
        let env = resolve_secret_env(
            "site",
            ProjectRef::new("acme"),
            &static_env,
            &secrets,
            false,
            Some(&store),
            &env_source,
        )
        .await
        .expect("boatramp refs resolve without the host-env gate");
        assert!(env.contains(&("API_KEY".to_string(), "s3cr3t".to_string())));
        // A missing boatramp secret is skipped, never injected empty (like a missing env var).
        assert!(!env.iter().any(|(k, _)| k == "MISSING"));

        // Project isolation: the same ref under a different project does not see acme's secret.
        let other_secrets = std::collections::BTreeMap::from([(
            "API_KEY".to_string(),
            "boatramp:api-key".to_string(),
        )]);
        let other = resolve_secret_env(
            "site",
            ProjectRef::new("globex"),
            &static_env,
            &other_secrets,
            false,
            Some(&store),
            &env_source,
        )
        .await
        .expect("resolves (a foreign project's secret is simply absent → skipped)");
        assert!(
            !other.iter().any(|(k, _)| k == "API_KEY"),
            "a tenant must not read another project's secret"
        );

        // Fail-closed: a boatramp: ref with no store configured errors (does not silently skip).
        let err = resolve_secret_env(
            "site",
            ProjectRef::new("acme"),
            &static_env,
            &other_secrets,
            false,
            None,
            &env_source,
        )
        .await
        .expect_err("no store configured must fail closed");
        assert!(err.contains("no internal secret store"), "{err}");
    }

    fn req() -> Request {
        Request::builder()
            .uri("/")
            .header(header::HOST, "example.com")
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn forwarded_headers_set_standard_triple() {
        let mut request = req();
        set_forwarded_headers(&mut request, "203.0.113.7".parse().unwrap());
        let h = request.headers();
        assert_eq!(h.get("x-forwarded-for").unwrap(), "203.0.113.7");
        assert_eq!(h.get("x-forwarded-host").unwrap(), "example.com");
        assert_eq!(h.get("x-forwarded-proto").unwrap(), "http");
    }

    #[test]
    fn forwarded_for_overwrites_spoofed_value() {
        // A client-supplied X-Forwarded-For must not survive: the host stamps
        // the single resolved address, not an attacker-controlled chain.
        let mut request = Request::builder()
            .uri("/")
            .header(header::HOST, "example.com")
            .header("x-forwarded-for", "10.0.0.1, 1.2.3.4")
            .body(Body::empty())
            .unwrap();
        set_forwarded_headers(&mut request, "203.0.113.7".parse().unwrap());
        let values: Vec<_> = request
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .collect();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0], "203.0.113.7");
    }

    #[test]
    fn forwarded_proto_preserves_upstream_tls() {
        // A TLS-terminating reverse proxy in front already set https; keep it.
        let mut request = Request::builder()
            .uri("/")
            .header(header::HOST, "example.com")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .unwrap();
        set_forwarded_headers(&mut request, "203.0.113.7".parse().unwrap());
        assert_eq!(request.headers().get("x-forwarded-proto").unwrap(), "https");
    }

    #[test]
    fn forwarded_host_absent_when_no_host_header() {
        let mut request = Request::builder().uri("/").body(Body::empty()).unwrap();
        set_forwarded_headers(&mut request, "203.0.113.7".parse().unwrap());
        assert!(request.headers().get("x-forwarded-host").is_none());
        assert_eq!(
            request.headers().get("x-forwarded-for").unwrap(),
            "203.0.113.7"
        );
    }

    // ---- consumer dispatcher (#17) -----------------------------------------

    use boatramp_core::kv::{KvStore, MemoryKv};
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_core::{ByteStream, StorageError};

    const EVENT_CONSUMER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/event-consumer.wasm");

    pub(crate) use crate::test_support::{MemStorage, create_projects};

    /// Seed `storage` with `content` at the raw guest key `hblob/{site}/{container}/{object}` — the
    /// exact key `read_object_through_guest_binding` reads back, so a per-project isolation test can
    /// land a DISTINCT sentinel in each backend at the SAME key.
    #[cfg(feature = "handlers")]
    async fn seed_blob(storage: &Arc<dyn boatramp_core::Storage>, content: &'static [u8]) {
        use futures::StreamExt;
        let body: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(content)) }).boxed();
        storage
            .put(
                "hblob/blog/assets/file",
                body,
                boatramp_core::PutMeta::default(),
            )
            .await
            .expect("seed blob");
    }

    /// BP-2 (PLAN-per-project-blob-backend): the `HandlerRuntime` CARRIES the per-project resolver and
    /// the field the `wasi:blobstore` binding build reads (`inner.blob_backends`) resolves per
    /// HOST-resolved project — project A reads its OWN backend, an unconfigured project (and `default`)
    /// read the GLOBAL default, never another project's. Proven through the REAL guest `wasi:blobstore`
    /// read-path over the resolved backend.
    ///
    /// This covers the runtime-WIRING (that `new_with_backends` stores the resolver and the binding
    /// build consults it). The AUTHORITATIVE, mutation-verified, DECORATED cross-project isolation gate
    /// — `BLOB PER-PROJECT ISOLATION OK` — lives in boatramp-node
    /// (`handlers::perproject_isolation_gate`), where the real `wrap_blob_backend` decoration +
    /// `marker-cache`/`hedged` storage features are reachable (boatramp-server's `handlers` feature
    /// does not pull them). Key-prefix confinement still runs on top (invariant 2).
    #[cfg(feature = "handlers")]
    #[tokio::test]
    async fn blob_backend_runtime_carries_resolver_and_resolves_per_project() {
        use boatramp_core::blob_backends::BlobBackends;
        use boatramp_handlers::{HandlerEngine, Limits};

        let global: Arc<dyn boatramp_core::Storage> = Arc::new(MemStorage::default());
        let backend_a: Arc<dyn boatramp_core::Storage> = Arc::new(MemStorage::default());
        let backend_b: Arc<dyn boatramp_core::Storage> = Arc::new(MemStorage::default());
        seed_blob(&global, b"global-default").await;
        seed_blob(&backend_a, b"backend-A").await;
        seed_blob(&backend_b, b"backend-B").await;

        let mut per_project: std::collections::HashMap<String, Arc<dyn boatramp_core::Storage>> =
            std::collections::HashMap::new();
        per_project.insert("proja".to_string(), backend_a.clone());
        per_project.insert("projb".to_string(), backend_b.clone());
        let composite: Arc<dyn BlobBackends> = Arc::new(
            boatramp_storage::CompositeBlobBackends::new(global.clone(), per_project),
        );

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        // The runtime carries the resolver (BP-2) — the SAME `inner.blob_backends` the `wasi:blobstore`
        // binding build consults per HOST-resolved project (BP-3).
        let rt = HandlerRuntime::new_with_backends(engine, kv, composite, None, None, None);
        let inner = rt.inner.as_ref().unwrap();

        // `project` is the serve's host-resolved project (never guest input). Resolve its backend
        // exactly as the binding build does, then read the sentinel back through the real guest path.
        async fn read_via(inner: &HandlerRuntimeInner, project: &str) -> Vec<u8> {
            let backend = inner
                .blob_backends
                .backend(boatramp_core::project::ProjectRef::new(project));
            boatramp_handlers::read_object_through_guest_binding(backend, "blog", "assets", "file")
                .await
                .expect("guest read-through")
        }

        // Project A reads ITS OWN backend — not B's, not the global's.
        assert_eq!(
            read_via(inner, "proja").await,
            b"backend-A",
            "project A must resolve its OWN backend, never the global or another project's"
        );
        // Project B reads ITS OWN backend.
        assert_eq!(
            read_via(inner, "projb").await,
            b"backend-B",
            "project B must resolve its OWN backend"
        );
        // An UNCONFIGURED project resolves the GLOBAL default — crucially NOT another project's backend
        // (no cross-project leak via a missing entry; fail-closed to the shared default).
        assert_eq!(
            read_via(inner, "projc").await,
            b"global-default",
            "an unconfigured project resolves the GLOBAL default, never another project's backend"
        );
        // The reserved `default` project resolves the global default (back-compat, invariant 5).
        assert_eq!(
            read_via(inner, boatramp_core::project::DEFAULT_PROJECT).await,
            b"global-default",
            "the reserved default project resolves the global default"
        );
        // NOTE: the `BLOB PER-PROJECT ISOLATION OK` CI gate marker is emitted by the authoritative,
        // decorated, mutation-verified gate in boatramp-node — not here (this is the runtime-wiring
        // unit test).
    }

    /// Build an `ObservedInstance` for the wake-from-zero helper tests, owned by
    /// `project` (so the project-scoped resolution can be exercised).
    fn observed_state_in(
        project: &str,
        workload: &str,
        host: &str,
        healthy: bool,
        phase: boatramp_core::compute::ReplicaPhase,
    ) -> boatramp_core::compute::ObservedInstance {
        use boatramp_core::compute::{Endpoint, InstanceHandle, ReplicaPhase, Scheme, Snapshot};
        boatramp_core::compute::ObservedInstance {
            handle: InstanceHandle::new(project.into(), workload.into(), 0, "ref-0".into()),
            node: 1,
            backend: "vmm".into(),
            endpoint: Endpoint::new(Scheme::Http, host.into(), 80),
            region: None,
            healthy,
            started_at: None,
            phase,
            readiness: if healthy && matches!(phase, ReplicaPhase::Running) {
                boatramp_core::compute::Readiness::Provisioned
            } else {
                boatramp_core::compute::Readiness::Starting
            },
            data_dir: None,
            snapshot: matches!(phase, ReplicaPhase::Zero)
                .then(|| Snapshot::new(project.into(), workload.into(), 0, "snap-0".into())),
            active_spec: None,
            binding_key_fp: None,
        }
    }

    /// The default-project helper the wake-from-zero tests use.
    fn observed_state(
        workload: &str,
        healthy: bool,
        phase: boatramp_core::compute::ReplicaPhase,
    ) -> boatramp_core::compute::ObservedInstance {
        observed_state_in("default", workload, "10.0.0.2", healthy, phase)
    }

    /// The empty-pool HOLD decision: a parked (Zero) replica is wakeable; a STARTING one (launched,
    /// not ready yet, inside its startup grace — item 5) is held for; a serving, a long-unready, or a
    /// launch-failed replica is not (a genuinely down workload still `502`s at once).
    #[tokio::test]
    async fn hold_kind_holds_for_a_parked_or_starting_replica_only() {
        use boatramp_core::compute::{Readiness, ReplicaPhase};
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage, kv);
        let set = |state: boatramp_core::compute::ObservedInstance| {
            let deploy = deploy.clone();
            async move {
                deploy
                    .set_replica_state(ProjectRef::DEFAULT, &state)
                    .await
                    .unwrap();
            }
        };

        // Nothing → false.
        assert_eq!(hold_kind(&deploy, "default", "w").await, HoldKind::None);
        // A serving replica → false (nothing to wait for).
        set(observed_state("w", true, ReplicaPhase::Running)).await;
        assert_eq!(hold_kind(&deploy, "default", "w").await, HoldKind::None);
        // Launched just now, not ready yet → true (it is about to serve).
        let now = boatramp_core::time::now_unix();
        let mut starting = observed_state("w", false, ReplicaPhase::Running);
        starting.started_at = Some(now);
        set(starting.clone()).await;
        assert_ne!(hold_kind(&deploy, "default", "w").await, HoldKind::None);
        // Unready long past the (default 30 s) grace → false (down, not starting).
        let mut stuck = starting.clone();
        stuck.started_at = Some(now - 3_600);
        set(stuck).await;
        assert_eq!(hold_kind(&deploy, "default", "w").await, HoldKind::None);
        // A failed launch → false.
        let mut failed = starting;
        failed.readiness = Readiness::LaunchFailed {
            reason: "boom".into(),
        };
        set(failed).await;
        assert_eq!(hold_kind(&deploy, "default", "w").await, HoldKind::None);
        // A parked (Zero) replica → true (wakeable).
        set(observed_state("w", false, ReplicaPhase::Zero)).await;
        assert_eq!(hold_kind(&deploy, "default", "w").await, HoldKind::Parked);

        // M2: a huge startup grace never holds requests past MAX_STARTING_HOLD_SECS.
        let mut spec = boatramp_core::compute::ComputeSpec::builder(
            boatramp_core::compute::RootSource::Image("x".into()),
            1,
            64,
            80,
        )
        .build();
        spec.startup_grace_secs = 3_600;
        let hash = deploy.put_compute_spec(&spec).await.unwrap();
        deploy
            .set_compute_workload(
                ProjectRef::DEFAULT,
                &boatramp_core::compute::ComputeWorkload {
                    version: 1,
                    name: "slowboot".into(),
                    active: hash,
                    replicas: 1,
                    placement: Default::default(),
                    priority: Default::default(),
                },
            )
            .await
            .unwrap();
        let cap = boatramp_core::compute::MAX_STARTING_HOLD_SECS;
        let mut slow = observed_state("slowboot", false, ReplicaPhase::Running);
        slow.started_at = Some(now - (cap - 60));
        set(slow.clone()).await;
        assert_eq!(
            hold_kind(&deploy, "default", "slowboot").await,
            HoldKind::Starting,
            "inside the cap: held"
        );
        slow.started_at = Some(now - (cap + 60));
        set(slow).await;
        assert_eq!(
            hold_kind(&deploy, "default", "slowboot").await,
            HoldKind::None,
            "past the cap, though inside its grace: not held"
        );
    }

    /// The production readiness prober against real sockets: an HTTP probe passes on `200` and
    /// fails on `503`; a TCP probe passes when the peer holds the connection open, and fails when the
    /// peer accepts and drops it at once (docker's userland proxy with nothing listening behind it) or
    /// nothing listens at all.
    #[tokio::test]
    async fn the_readiness_prober_tells_listening_from_not() {
        use boatramp_core::compute::{Endpoint, ReadinessProbe, ReadinessProber, Scheme};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        async fn serve(status: &'static str) -> u16 {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                        )
                        .await;
                }
            });
            port
        }
        let ep = |port| Endpoint::new(Scheme::Http, "127.0.0.1".into(), port);
        let prober = crate::proxy::TokioReadinessProber;
        let inst = boatramp_core::compute::InstanceHandle::new(
            "default".into(),
            "w".into(),
            0,
            "ref-0".into(),
        );
        let ok = serve("200 OK").await;
        let down = serve("503 Service Unavailable").await;
        assert!(
            prober
                .probe(&inst, &ep(ok), &ReadinessProbe::http("/healthz"))
                .await
                == Some(true)
        );
        assert!(
            prober
                .probe(&inst, &ep(down), &ReadinessProbe::http("/healthz"))
                .await
                == Some(false)
        );
        // TCP: a server holding the connection open passes.
        assert!(prober.probe(&inst, &ep(ok), &ReadinessProbe::tcp()).await == Some(true));
        // TCP: accepted then dropped at once (a proxy with nothing behind it) fails.
        let dropper = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let drop_port = dropper.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((s, _)) = dropper.accept().await {
                drop(s);
            }
        });
        assert!(
            prober
                .probe(&inst, &ep(drop_port), &ReadinessProbe::tcp())
                .await
                == Some(false)
        );
        // Nothing listening fails.
        let unused = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        assert!(
            prober
                .probe(&inst, &ep(unused), &ReadinessProbe::tcp())
                .await
                == Some(false)
        );
        assert!(
            prober
                .probe(&inst, &ep(unused), &ReadinessProbe::http("/healthz"))
                .await
                == Some(false)
        );
    }

    /// The fast readiness watch counts CONSECUTIVE passes: a replica is marked ready only after
    /// `success_threshold` of them in a row (a failure resets the count), then the watch ends.
    #[tokio::test]
    async fn the_readiness_watch_marks_ready_after_consecutive_passes() {
        use boatramp_core::compute::{Endpoint, ReadinessProbe, ReadinessProber, ReplicaPhase};
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Flip(AtomicBool);
        #[async_trait::async_trait]
        impl ReadinessProber for Flip {
            async fn probe(
                &self,
                _: &boatramp_core::compute::InstanceHandle,
                _: &Endpoint,
                _: &ReadinessProbe,
            ) -> Option<bool> {
                Some(self.0.load(Ordering::SeqCst))
            }
        }
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage, kv);
        let mut state = observed_state("w", false, ReplicaPhase::Running);
        state.started_at = Some(boatramp_core::time::now_unix());
        deploy
            .set_replica_state(ProjectRef::DEFAULT, &state)
            .await
            .unwrap();
        let mut spec = boatramp_core::compute::ComputeSpec::builder(
            boatramp_core::compute::RootSource::Image("x".into()),
            1,
            64,
            80,
        )
        .readiness(ReadinessProbe::tcp().interval_secs(1).success_threshold(2))
        .build();
        spec.startup_grace_secs = 600;
        let watch_entry = boatramp_core::compute::awaiting_readiness_for("default", &state, &spec)
            .expect("watched");
        let healthy = || {
            let deploy = deploy.clone();
            async move {
                deploy
                    .list_replica_states(ProjectRef::DEFAULT, "w")
                    .await
                    .unwrap()[0]
                    .healthy
            }
        };
        let watch = crate::proxy::ReadinessWatch::new(vec![state.node]);
        watch.track(vec![watch_entry]);
        let flip = Arc::new(Flip(AtomicBool::new(true)));
        let prober: Arc<dyn ReadinessProber> = flip.clone();
        let poll = |watch: &crate::proxy::ReadinessWatch| {
            let tasks = watch.poll(&deploy, Arc::clone(&prober));
            async move {
                for t in tasks {
                    t.await.unwrap();
                }
            }
        };
        poll(&watch).await; // pass 1
        assert!(!healthy().await, "one pass is not two in a row");
        // Not due again until its interval: an early poll changes nothing.
        poll(&watch).await;
        assert!(!healthy().await);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        flip.0.store(false, Ordering::SeqCst);
        poll(&watch).await; // a failure resets the count
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        flip.0.store(true, Ordering::SeqCst);
        poll(&watch).await; // pass 1 again
        assert!(!healthy().await);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        poll(&watch).await; // pass 2
        assert!(healthy().await, "two consecutive passes mark it ready");
    }

    /// H2: one replica's probe that hangs never delays another's — each probe runs on its own task,
    /// and a poll returns at once. A replica on another node is not watched at all (L7).
    #[tokio::test]
    async fn a_hung_probe_never_delays_the_watch() {
        use boatramp_core::compute::{Endpoint, ReadinessProbe, ReadinessProber, ReplicaPhase};
        struct HangOn(u16);
        #[async_trait::async_trait]
        impl ReadinessProber for HangOn {
            async fn probe(
                &self,
                _: &boatramp_core::compute::InstanceHandle,
                ep: &Endpoint,
                _: &ReadinessProbe,
            ) -> Option<bool> {
                if ep.port == self.0 {
                    std::future::pending::<()>().await;
                }
                Some(true)
            }
        }
        let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
        let spec = boatramp_core::compute::ComputeSpec::builder(
            boatramp_core::compute::RootSource::Image("x".into()),
            1,
            64,
            80,
        )
        .readiness(ReadinessProbe::tcp())
        .build();
        let mut entries = Vec::new();
        for (name, port, node) in [("slow", 1u16, 7u64), ("fast", 2, 7), ("remote", 3, 8)] {
            let mut state = observed_state(name, false, ReplicaPhase::Running);
            state.started_at = Some(boatramp_core::time::now_unix());
            state.endpoint.port = port;
            state.node = node;
            deploy
                .set_replica_state(ProjectRef::DEFAULT, &state)
                .await
                .unwrap();
            entries.push(
                boatramp_core::compute::awaiting_readiness_for("default", &state, &spec).unwrap(),
            );
        }
        let watch = crate::proxy::ReadinessWatch::new(vec![7]);
        watch.track(entries);
        let t0 = std::time::Instant::now();
        let tasks = watch.poll(&deploy, Arc::new(HangOn(1)));
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(500),
            "poll never waits"
        );
        assert_eq!(tasks.len(), 2, "the remote replica is not probed");
        let ready = |w: &'static str| {
            let deploy = deploy.clone();
            async move {
                deploy
                    .list_replica_states(ProjectRef::DEFAULT, w)
                    .await
                    .unwrap()[0]
                    .healthy
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !ready("fast").await {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the fast replica is marked ready while the slow probe hangs");
        assert!(!ready("slow").await);
        assert!(!ready("remote").await);
        // The hung probe is still in flight: the next poll doesn't stack another on it.
        assert!(watch.poll(&deploy, Arc::new(HangOn(1))).is_empty());
    }

    /// H2: the reconcile's prober answers from the cache at once — `None` until a background
    /// refresh has a verdict — and a target whose probe hangs never blocks it.
    #[tokio::test]
    async fn the_probe_cache_answers_at_once() {
        use boatramp_core::compute::{Endpoint, ReadinessProbe, ReadinessProber};
        struct HangOn(u16);
        #[async_trait::async_trait]
        impl ReadinessProber for HangOn {
            async fn probe(
                &self,
                _: &boatramp_core::compute::InstanceHandle,
                ep: &Endpoint,
                _: &ReadinessProbe,
            ) -> Option<bool> {
                if ep.port == self.0 {
                    std::future::pending::<()>().await;
                }
                Some(true)
            }
        }
        let cache = crate::proxy::ProbeCache::default();
        let probe = ReadinessProbe::tcp();
        let mut slow =
            observed_state("x", false, boatramp_core::compute::ReplicaPhase::Running).endpoint;
        slow.port = 1;
        let mut fast = slow.clone();
        fast.port = 2;
        let inst = |n: u32| {
            boatramp_core::compute::InstanceHandle::new(
                "default".into(),
                "x".into(),
                n,
                format!("ref-{n}"),
            )
        };
        let (slow_i, fast_i) = (inst(1), inst(2));
        assert_eq!(
            cache.probe(&slow_i, &slow, &probe).await,
            None,
            "no verdict yet"
        );
        assert_eq!(cache.probe(&fast_i, &fast, &probe).await, None);
        let tasks = cache.refresh(Arc::new(HangOn(1)));
        assert_eq!(tasks.len(), 2);
        let mut tasks = tasks.into_iter();
        let _slow_task = tasks.next();
        for t in tasks {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), t).await;
        }
        let t0 = std::time::Instant::now();
        let fast_v = cache.probe(&fast_i, &fast, &probe).await;
        let slow_v = cache.probe(&slow_i, &slow, &probe).await;
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(100),
            "answers at once"
        );
        assert!(
            fast_v == Some(true) || slow_v == Some(true),
            "the target that answered has its verdict"
        );
        assert!(
            fast_v.is_none() || slow_v.is_none(),
            "the hung one still has none"
        );
        // N4: a verdict belongs to its replica — another replica (here: a replacement instance)
        // reusing the same address starts with no verdict, never the old one's.
        let reused = boatramp_core::compute::InstanceHandle::new(
            "other".into(),
            "y".into(),
            0,
            "new-instance".into(),
        );
        let answered = if fast_v == Some(true) { &fast } else { &slow };
        assert_eq!(cache.probe(&reused, answered, &probe).await, None);
    }

    /// M2: a STARTING workload whose hold timed out is not held again for the backoff (a
    /// crash-looping workload doesn't park every request), and a parked one still is.
    #[tokio::test]
    async fn a_failed_starting_hold_is_not_repeated() {
        let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
        let short = std::time::Duration::from_millis(200);
        let t0 = std::time::Instant::now();
        let pool = crate::hold_for_ready(
            &deploy,
            "default",
            "crashloop-m2",
            crate::HoldKind::Starting,
            short,
        )
        .await;
        assert!(pool.is_empty());
        assert!(t0.elapsed() >= short, "the first request is held");
        let t1 = std::time::Instant::now();
        let pool = crate::hold_for_ready(
            &deploy,
            "default",
            "crashloop-m2",
            crate::HoldKind::Starting,
            short,
        )
        .await;
        assert!(pool.is_empty());
        assert!(t1.elapsed() < short, "the next is answered at once");
        let t2 = std::time::Instant::now();
        let _ = crate::hold_for_ready(
            &deploy,
            "default",
            "crashloop-m2",
            crate::HoldKind::Parked,
            short,
        )
        .await;
        assert!(
            t2.elapsed() >= short,
            "a parked replica is still woken and waited for"
        );
    }

    /// A deploy whose route or consumer imports `run` on a node whose posture disables it is
    /// ACCEPTED with an advisory naming each (never refused — posture is node-local); with the
    /// posture on, or no `run` import, there is none.
    #[cfg(feature = "run-streaming")]
    #[tokio::test]
    async fn activation_warns_when_run_is_imported_but_disabled() {
        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "files": {},
            "config": {
                "handlers": [
                    {"route": "/live", "component": "c.wasm", "imports": ["run"]},
                    {"route": "/plain", "component": "c.wasm", "imports": ["wasi:keyvalue"]}
                ],
                "consumers": [{"topic": "jobs", "component": "c.wasm", "imports": ["run"]}]
            }
        }))
        .unwrap();
        let runtime = |posture: bool| {
            let engine =
                boatramp_handlers::HandlerEngine::new(boatramp_handlers::Limits::default(), 16)
                    .unwrap()
                    .with_run_streaming(posture);
            HandlerRuntime::new(
                engine,
                Arc::new(MemoryKv::new()),
                Arc::new(MemStorage::default()),
                None,
                None,
            )
        };
        let warnings = runtime(false).activation_warnings(&manifest);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings[0].contains("route \"/live\"")
                && warnings[0].contains("allow_guest_run_streaming")
        );
        assert!(warnings[1].contains("consumer \"jobs\""));
        assert!(runtime(true).activation_warnings(&manifest).is_empty());
    }

    /// N4: one project can hold at most its share of the probe workers — another project's probe
    /// still gets a worker at once.
    #[tokio::test]
    async fn one_project_cannot_take_every_probe_worker() {
        let slots = crate::proxy::ProbeSlots::default();
        let mut hog = Vec::new();
        for _ in 0..crate::proxy::PROBE_SHARE {
            hog.push(slots.acquire("hog").await.unwrap());
        }
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), slots.acquire("hog"))
                .await
                .is_err(),
            "the hog's share is spent"
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                slots.acquire("other")
            )
            .await
            .is_ok(),
            "another project still gets a worker"
        );
        drop(hog);
    }

    /// N1: a cancelled hold (a client disconnect, an h2 reset) leaves no count behind — a flood of
    /// abandoned requests must never disable holds for the workload.
    #[tokio::test]
    async fn cancelled_holds_leave_nothing_behind() {
        let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
        let mut held = Vec::new();
        for _ in 0..crate::proxy::MAX_HELD_PER_WORKLOAD {
            let deploy = deploy.clone();
            held.push(tokio::spawn(async move {
                crate::hold_for_ready(
                    &deploy,
                    "default",
                    "cancel-n1",
                    crate::HoldKind::Parked,
                    std::time::Duration::from_secs(30),
                )
                .await
            }));
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        for h in &held {
            h.abort();
        }
        for h in held {
            let _ = h.await;
        }
        let wait = std::time::Duration::from_millis(300);
        let t0 = std::time::Instant::now();
        let _ = crate::hold_for_ready(
            &deploy,
            "default",
            "cancel-n1",
            crate::HoldKind::Parked,
            wait,
        )
        .await;
        assert!(
            t0.elapsed() >= wait,
            "a new request is still held after every earlier waiter was cancelled"
        );
    }

    /// M2: at most `MAX_HELD_PER_WORKLOAD` requests wait on one workload; the rest are answered at
    /// once, and all waiters share one poll.
    #[tokio::test]
    async fn holds_per_workload_are_bounded() {
        let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
        let wait = std::time::Duration::from_millis(1500);
        let mut held = Vec::new();
        for _ in 0..crate::proxy::MAX_HELD_PER_WORKLOAD {
            let deploy = deploy.clone();
            held.push(tokio::spawn(async move {
                crate::hold_for_ready(
                    &deploy,
                    "default",
                    "bounded-m2",
                    crate::HoldKind::Parked,
                    wait,
                )
                .await
            }));
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let t0 = std::time::Instant::now();
        let _ = crate::hold_for_ready(
            &deploy,
            "default",
            "bounded-m2",
            crate::HoldKind::Parked,
            wait,
        )
        .await;
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(500),
            "one too many is answered at once"
        );
        for h in held {
            h.await.unwrap();
        }
    }

    #[tokio::test]
    async fn await_warm_returns_immediately_when_healthy_and_times_out_otherwise() {
        use boatramp_core::compute::ReplicaPhase;
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage, kv);

        // No healthy replica → times out with an empty pool (short timeout).
        let empty = crate::proxy::await_warm(
            &deploy,
            "default",
            "w",
            std::time::Duration::from_millis(150),
        )
        .await;
        assert!(empty.is_empty());

        // A healthy replica → returned promptly.
        deploy
            .set_replica_state(
                ProjectRef::DEFAULT,
                &observed_state("w", true, ReplicaPhase::Running),
            )
            .await
            .unwrap();
        let warm =
            crate::proxy::await_warm(&deploy, "default", "w", std::time::Duration::from_secs(5))
                .await;
        assert_eq!(warm, vec!["http://10.0.0.2:80".to_string()]);
    }

    /// The project-scoped compute upstream resolution (v0.3.12): a workload named
    /// `web` exists in BOTH the `acme` project and `default`, on different endpoints.
    /// `compute_endpoints`/`hold_kind` must resolve against the project they
    /// are asked for — a non-default tenant no longer resolves against `default` (the
    /// project-blind bug that 502'd it / never woke it).
    #[tokio::test]
    async fn compute_endpoints_are_project_scoped() {
        use boatramp_core::compute::ReplicaPhase;
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage, kv);

        // Same workload name `web`, one per project, distinct endpoints.
        deploy
            .set_replica_state(
                ProjectRef::new("acme"),
                &observed_state_in("acme", "web", "10.0.0.5", true, ReplicaPhase::Running),
            )
            .await
            .unwrap();
        deploy
            .set_replica_state(
                ProjectRef::DEFAULT,
                &observed_state_in("default", "web", "10.0.0.9", true, ReplicaPhase::Running),
            )
            .await
            .unwrap();

        // Asking for `acme` yields acme's endpoint — NOT default's.
        assert_eq!(
            compute_endpoints(&deploy, "acme", "web").await,
            vec!["http://10.0.0.5:80".to_string()],
            "acme's web resolves against acme, not default"
        );
        // Asking for `default` yields default's endpoint.
        assert_eq!(
            compute_endpoints(&deploy, "default", "web").await,
            vec!["http://10.0.0.9:80".to_string()]
        );
        // A project with no such workload resolves empty (→ 502), not another
        // project's replica.
        assert!(compute_endpoints(&deploy, "beta", "web").await.is_empty());
    }

    /// P2 flow control: `max_ack_pending` caps the claim window (across the per-tick `max_batch`),
    /// so a consumer never holds more than N leased-but-unacked at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn max_ack_pending_caps_the_claim_window() {
        use boatramp_handlers::{Bindings, HandlerEngine, Limits};
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage, kv.clone());
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let hash = boatramp_core::deploy::sha256_hex(EVENT_CONSUMER);
        let bindings = Bindings::new("blog").with_keyvalue("blog", kv.clone());
        let topic = "blog/orders/created";
        for _ in 0..5 {
            mq.publish(topic, b"ok").await.unwrap();
        }
        // max_batch=10 would take all 5 in one tick; max_ack_pending=2 caps the window to 2.
        let acked = dispatch_consumer_batch(
            &engine,
            &mq,
            &metrics::Metrics::default(),
            "blog",
            topic,
            "blog/",
            "",
            boatramp_core::messaging::StartPosition::Latest,
            &hash,
            EVENT_CONSUMER,
            &bindings,
            None,
            // Non-templated exact-match consumer: no bound tenant, no bind-verify (unchanged).
            None,
            None,
            Limits::default(),
            Duration::from_secs(30),
            5,
            10,
            Some(2),
            0,
            None,
        )
        .await;
        assert_eq!(
            acked, 2,
            "MaxAckPending=2 caps the batch to 2 even though max_batch=10 and 5 are queued"
        );
    }

    /// The delivery gate: a consumer receives every published message at-least-once
    /// (acked, counted once each), and a message that keeps failing is
    /// redelivered and then dead-lettered after `max_attempts`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dispatcher_delivers_at_least_once_then_dead_letters() {
        delivery_gate(EVENT_CONSUMER).await;
    }

    /// The SAME delivery gate against the JavaScript build of the consumer
    /// (`examples/handlers/event-consumer-js`, `consumer(...)` on `@boatramp/sdk`, built by
    /// `boatramp function build`): PLAN-first-party-ergonomic-sdk P2 JS acceptance. `#[ignore]`d
    /// (it needs the ~12 MB component built first — see
    /// `boatramp-handlers/tests/common/js_fixture.rs`); CI's `live gate (js-sdk-data-plane)` runs it
    /// with `--include-ignored` and greps the marker.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs the JS SDK components built (BOATRAMP_JS_SDK_FIXTURES)"]
    async fn dispatcher_delivers_at_least_once_then_dead_letters_js_sdk_consumer() {
        let component = crate::js_fixture::js_sdk_fixture("event-consumer-js");
        delivery_gate(&component).await;
        println!("JS SDK EVENT-CONSUMER DELIVERY GATE OK");
    }

    /// At-least-once delivery + dead-lettering through the real dispatcher, for `component`.
    async fn delivery_gate(component: &[u8]) {
        use boatramp_handlers::{Bindings, HandlerEngine, Limits};
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage, kv.clone());
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let hash = boatramp_core::deploy::sha256_hex(component);
        let bindings = Bindings::new("blog").with_keyvalue("blog", kv.clone());
        let topic = "blog/orders/created";

        // Three good messages → each delivered + acked exactly once.
        for _ in 0..3 {
            mq.publish(topic, b"ok").await.unwrap();
        }
        loop {
            let acked = dispatch_consumer_batch(
                &engine,
                &mq,
                &metrics::Metrics::default(),
                "blog",
                topic,
                "blog/",
                "",
                boatramp_core::messaging::StartPosition::Latest,
                &hash,
                component,
                &bindings,
                // No signed_context consumer in this test — reuse the built-once binding.
                None,
                // Non-templated exact-match consumer: no bound tenant, no bind-verify (unchanged).
                None,
                None,
                Limits::default(),
                Duration::from_secs(30),
                5,
                10,
                None,
                0,
                None,
            )
            .await;
            if acked == 0 {
                break;
            }
        }
        assert_eq!(
            kv.get("hkv/blog/delivered/orders/created").await.unwrap(),
            Some(b"3".to_vec())
        );

        // A poison message keeps failing → redelivered, then dead-lettered after
        // max_attempts (zero lease makes redelivery immediate).
        mq.publish(topic, b"fail").await.unwrap();
        for _ in 0..5 {
            dispatch_consumer_batch(
                &engine,
                &mq,
                &metrics::Metrics::default(),
                "blog",
                topic,
                "blog/",
                "",
                boatramp_core::messaging::StartPosition::Latest,
                &hash,
                component,
                &bindings,
                // No signed_context consumer in this test — reuse the built-once binding.
                None,
                // Non-templated exact-match consumer: no bound tenant, no bind-verify (unchanged).
                None,
                None,
                Limits::default(),
                Duration::ZERO,
                2,
                10,
                None,
                0,
                None,
            )
            .await;
        }
        assert_eq!(mq.dead_letter_count(topic).await.unwrap(), 1);
        // The good counter is untouched by the poison message.
        assert_eq!(
            kv.get("hkv/blog/delivered/orders/created").await.unwrap(),
            Some(b"3".to_vec())
        );
    }

    /// Config-driven fan-out through the dispatcher: two consumers with different
    /// **groups** on one topic each receive every message (not one-of-N), each
    /// with its own cursor + ack. The one delivered message increments the
    /// consumer's counter once *per group*.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn consumer_groups_fan_out_through_the_dispatcher() {
        use boatramp_handlers::{Bindings, HandlerEngine, Limits};
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage, kv.clone());
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let hash = boatramp_core::deploy::sha256_hex(EVENT_CONSUMER);
        let bindings = Bindings::new("blog").with_keyvalue("blog", kv.clone());
        let topic = "blog/orders/created";
        let start = boatramp_core::messaging::StartPosition::Latest;

        // Both groups subscribe first (registering them turns on retention), then
        // one event is published — the fabric shape (workers deployed, then events).
        for g in ["billing", "audit"] {
            let n = dispatch_consumer_batch(
                &engine,
                &mq,
                &metrics::Metrics::default(),
                "blog",
                topic,
                "blog/",
                g,
                start,
                &hash,
                EVENT_CONSUMER,
                &bindings,
                // No signed_context consumer in this test — reuse the built-once binding.
                None,
                // Non-templated exact-match consumer: no bound tenant, no bind-verify (unchanged).
                None,
                None,
                Limits::default(),
                Duration::from_secs(30),
                5,
                10,
                None,
                0,
                None,
            )
            .await;
            assert_eq!(n, 0, "no events yet for group {g}");
        }
        mq.publish(topic, b"ok").await.unwrap();

        // Each group independently delivers the one message.
        for g in ["billing", "audit"] {
            let n = dispatch_consumer_batch(
                &engine,
                &mq,
                &metrics::Metrics::default(),
                "blog",
                topic,
                "blog/",
                g,
                start,
                &hash,
                EVENT_CONSUMER,
                &bindings,
                // No signed_context consumer in this test — reuse the built-once binding.
                None,
                // Non-templated exact-match consumer: no bound tenant, no bind-verify (unchanged).
                None,
                None,
                Limits::default(),
                Duration::from_secs(30),
                5,
                10,
                None,
                0,
                None,
            )
            .await;
            assert_eq!(n, 1, "group {g} should receive the message");
        }
        // Delivered once per group ⇒ counted twice (fan-out), not once.
        assert_eq!(
            kv.get("hkv/blog/delivered/orders/created").await.unwrap(),
            Some(b"2".to_vec())
        );
    }

    /// The activation policy: the scheduler runs the **current** deployment's
    /// consumers (production namespace `{site}`), but never a preview's — a
    /// preview-namespaced message is left untouched.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scheduler_runs_current_consumers_not_previews() {
        use boatramp_core::config::{ConsumerConfig, DeployConfig, HandlersSiteConfig, SiteConfig};
        use boatramp_core::deploy::{DeployStore, FileEntry, Manifest};
        use boatramp_handlers::{HandlerEngine, Limits};
        use futures::StreamExt;

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));

        // Store the consumer component + a deployment that subscribes to it.
        let hash = boatramp_core::deploy::sha256_hex(EVENT_CONSUMER);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(EVENT_CONSUMER)) })
                .boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let mut files = std::collections::BTreeMap::new();
        files.insert(
            "consumer.wasm".to_string(),
            FileEntry {
                hash: hash.clone(),
                size: EVENT_CONSUMER.len() as u64,
                content_type: None,
                variants: std::collections::BTreeMap::new(),
            },
        );
        let manifest = Manifest {
            files,
            config: DeployConfig {
                consumers: vec![ConsumerConfig {
                    max_concurrency: None,
                    tenancy: None,
                    token_claims: None,
                    secrets: Vec::new(),
                    backoff_ms: None,
                    retention_ms: None,
                    stats_topics: Vec::new(),
                    tenant_secret_names: Vec::new(),
                    upload_containers: Vec::new(),
                    blobstore_containers: Vec::new(),
                    egress_allowlist: Vec::new(),
                    dynamic_egress_hosts: Vec::new(),
                    dns_publish_zones: Vec::new(),
                    dynamic_dns_zones: Vec::new(),
                    dns_publish_ns_targets: Vec::new(),
                    topic: "orders/created".into(),
                    component: "consumer.wasm".into(),
                    imports: vec!["wasi:keyvalue".into()],
                    group: String::new(),
                    start: Default::default(),
                    lease_ms: None,
                    max_attempts: None,
                    max_batch: None,
                    max_ack_pending: None,
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "blog",
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .allow_imports(vec!["wasi:keyvalue".into()])
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // One message in the production namespace, one in a preview namespace. v0.31.0 Finding 8:
        // the default project's consumer subscribes under the two-segment `default/blog/…` scope, so
        // the published topics must carry it too.
        messaging
            .publish("default/blog/orders/created", b"live")
            .await
            .unwrap();
        messaging
            .publish("default/blog/_preview/abc/orders/created", b"preview")
            .await
            .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage, None, Some(messaging));
        let inner = rt.inner.clone().unwrap();
        let mut cache = std::collections::HashMap::new();
        let mut crons = std::collections::HashMap::new();
        let mut sweep = std::collections::HashMap::new();
        let now = CronNow {
            minute: 0,
            hour: 0,
            dom: 1,
            month: 1,
            dow: 0,
            minute_stamp: 0,
        };
        for _ in 0..3 {
            run_scheduler_tick(
                &inner,
                &deploy,
                &mut cache,
                &mut crons,
                &mut sweep,
                now,
                ConsumerFilter::All,
                AsyncPass::Legacy,
            )
            .await
            .unwrap();
        }

        // The production message was delivered + counted (under the two-segment default scope).
        assert_eq!(
            kv.get("hkv/default/blog/delivered/orders/created")
                .await
                .unwrap(),
            Some(b"1".to_vec())
        );
        // The preview-namespaced message was never claimed (no background work
        // for previews) — its counter doesn't exist.
        assert_eq!(
            kv.get("hkv/default/blog/_preview/abc/delivered/orders/created")
                .await
                .unwrap(),
            None
        );
    }

    // ---- `{tenant}`-template queue-consumer fan-in CI-hard gates (v0.7.1) --------------------------
    //
    // These drive the REAL scheduler dispatch path (`run_scheduler_tick` → the enumerate-per-concrete
    // + `dispatch_consumer_batch`) over a real `LogMessaging` + `event-consumer.wasm`, and the REAL
    // bind-verify quarantine, asserting the whole per-tenant fan-in property. The gate is the set of
    // named `#[test]`s here + the matcher/primitive tests in `boatramp-core::messaging`: the exit code
    // is the gate (no grepped marker, no bash env-loop). The bind-verify gate is anti-hollow (a
    // mutation env var that skips the tenant-match check makes a mismatched message DELIVER instead of
    // quarantine → the gate FAILS), proving the check is load-bearing.

    /// Deploy the `event-consumer.wasm` guest as a consumer subscribed to `topic` (a `bus:…` template
    /// or a plain topic), over the given backends + optional consumer `group`, with a fleet signer
    /// wired (so the bind-verify anchor is present). Returns the runtime (unspawned) + deploy store.
    #[cfg(feature = "handlers")]
    async fn setup_consumer_topic(
        storage: Arc<MemStorage>,
        kv: Arc<dyn KvStore>,
        messaging: Arc<dyn Messaging>,
        topic: &str,
        group: &str,
        signer: Arc<dyn Signer>,
    ) -> (HandlerRuntime, boatramp_core::deploy::DeployStore) {
        use boatramp_core::config::{ConsumerConfig, DeployConfig, HandlersSiteConfig, SiteConfig};
        use boatramp_core::deploy::{DeployStore, FileEntry, Manifest};
        use boatramp_core::tenancy::{AccessMode, Tenancy, TenantSource};
        use boatramp_handlers::{HandlerEngine, Limits};
        use futures::StreamExt;

        let deploy = DeployStore::new(storage.clone(), kv.clone());
        let hash = boatramp_core::deploy::sha256_hex(EVENT_CONSUMER);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(EVENT_CONSUMER)) })
                .boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let mut files = std::collections::BTreeMap::new();
        files.insert(
            "consumer.wasm".to_string(),
            FileEntry {
                hash: hash.clone(),
                size: EVENT_CONSUMER.len() as u64,
                content_type: None,
                variants: std::collections::BTreeMap::new(),
            },
        );
        let manifest = Manifest {
            files,
            config: DeployConfig {
                consumers: vec![ConsumerConfig {
                    max_concurrency: None,
                    // A `signed_context` scoped tenancy — the realistic per-tenant fan-in shape (the
                    // guest imports no sql/orm, so this only exercises the resolve path, not scoping).
                    tenancy: Some(Tenancy::Scoped {
                        column: "tenant_id".into(),
                        sources: vec![TenantSource::SignedContext],
                        read: AccessMode::Own,
                        write: AccessMode::Own,
                        exceed_site_ceiling: false,
                        unscoped_writes: Vec::new(),
                        on_unresolved: boatramp_core::tenancy::OnUnresolved::Deny,
                    }),
                    token_claims: None,
                    secrets: Vec::new(),
                    backoff_ms: None,
                    retention_ms: None,
                    topic: topic.into(),
                    component: "consumer.wasm".into(),
                    imports: vec!["wasi:keyvalue".into()],
                    group: group.into(),
                    // Replay the retained backlog so a published-then-registered grouped consumer
                    // still sees messages (the tests publish before the first tick registers the
                    // group; ignored for the default work-queue).
                    start: boatramp_core::messaging::StartPosition::Earliest,
                    lease_ms: None,
                    max_attempts: None,
                    max_batch: None,
                    max_ack_pending: None,
                    stats_topics: Vec::new(),
                    tenant_secret_names: Vec::new(),
                    upload_containers: Vec::new(),
                    blobstore_containers: Vec::new(),
                    egress_allowlist: Vec::new(),
                    dynamic_egress_hosts: Vec::new(),
                    dns_publish_zones: Vec::new(),
                    dynamic_dns_zones: Vec::new(),
                    dns_publish_ns_targets: Vec::new(),
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "blog",
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .allow_imports(vec!["wasi:keyvalue".into()])
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
        rt.set_session_signer(signer);
        (rt, deploy)
    }

    /// Mint a durable signed-context envelope sealing `tenant`, for a message published under a
    /// `{tenant}` topic (mirrors the host `mint_producer_context` at publish time).
    #[cfg(feature = "handlers")]
    async fn seal_ctx(signer: &Arc<dyn Signer>, tenant: &str) -> String {
        boatramp_core::cose::mint_context(
            tenant,
            None,
            3600,
            boatramp_core::time::now_unix(),
            signer.as_ref(),
        )
        .await
        .unwrap()
    }

    /// Run a bounded number of `All` maintenance ticks (the scheduler's fallback poll — the path that
    /// enumerates concrete topics for a `{tenant}` consumer + does the bind-verify + sweep + orphaned
    /// signal). Returns the total acked.
    #[cfg(feature = "handlers")]
    async fn run_ticks(
        inner: &Arc<HandlerRuntimeInner>,
        deploy: &boatramp_core::deploy::DeployStore,
        ticks: usize,
    ) -> usize {
        let mut cache = std::collections::HashMap::new();
        let mut crons = std::collections::HashMap::new();
        let mut sweep = std::collections::HashMap::new();
        let now = CronNow {
            minute: 0,
            hour: 0,
            dom: 1,
            month: 1,
            dow: 0,
            minute_stamp: 0,
        };
        let mut acked = 0;
        for _ in 0..ticks {
            acked += run_scheduler_tick(
                inner,
                deploy,
                &mut cache,
                &mut crons,
                &mut sweep,
                now,
                ConsumerFilter::All,
                AsyncPass::Legacy,
            )
            .await
            .unwrap()
            .0;
            // The scheduler loop runs the orphan maintenance pass on its own cadence; a test tick
            // runs it after every walk.
            crate::scheduler::run_orphan_maintenance(inner, deploy).await;
        }
        acked
    }

    /// **Gate — fan-in.** ONE `bus:sync/{tenant}/import` consumer services TWO concrete tenant topics
    /// (`bus/sync/acme/import`, `bus/sync/globex/import`): both deliver to the one consumer, each
    /// observed via the guest's per-concrete-topic delivery counter, and each with its OWN independent
    /// group cursor + DLQ (a poison on one tenant dead-letters into THAT tenant's DLQ, the other is
    /// untouched). The concrete topics are enumerated by the scheduler's `All` pass and dispatched
    /// once per concrete — the exact behavior a template segment could never reach before v0.7.1.
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tenant_template_fans_in_over_concrete_topics_each_own_dlq() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        // A work-queue consumer (empty group): each CONCRETE topic keys its own work-queue + DLQ
        // (`mq/{concrete}` / `mqdead/{concrete}`), so per-tenant isolation holds per concrete topic —
        // and a published-then-drained work-queue message needs no group registration (the grouped
        // fan-out cursor is exercised separately by `consumer_groups_fan_out_through_the_dispatcher`).
        let (rt, deploy) = setup_consumer_topic(
            storage,
            kv.clone(),
            messaging.clone(),
            "bus:sync/{tenant}/import",
            "",
            signer.clone(),
        )
        .await;
        let inner = rt.inner.clone().unwrap();

        // Publish a good batch to each tenant's concrete topic, each sealed for its OWN tenant.
        let acme = seal_ctx(&signer, "acme").await;
        let globex = seal_ctx(&signer, "globex").await;
        // v0.31.0 Finding 8: the default project's bus consumer subscribes under the two-segment
        // `default/bus/…` scope, so concrete topics + the per-concrete counter carry `default/`.
        messaging
            .publish_ctx("default/bus/sync/acme/import", b"ok", Some(&acme))
            .await
            .unwrap();
        messaging
            .publish_ctx("default/bus/sync/globex/import", b"ok", Some(&globex))
            .await
            .unwrap();
        run_ticks(&inner, &deploy, 8).await;

        // BOTH tenants delivered — each observed via the guest's per-concrete-topic counter
        // (`hkv/default/blog/delivered/sync/<tenant>/import`), proving the ONE templated consumer
        // fanned in.
        assert_eq!(
            kv.get("hkv/default/blog/delivered/sync/acme/import")
                .await
                .unwrap(),
            Some(b"1".to_vec()),
            "acme's good message delivered to the templated consumer"
        );
        assert_eq!(
            kv.get("hkv/default/blog/delivered/sync/globex/import")
                .await
                .unwrap(),
            Some(b"1".to_vec()),
            "globex's good message delivered to the SAME templated consumer (fan-in)"
        );

        // Independent per-concrete DLQ: publish a poison to acme's concrete topic, claim it, and
        // dead-letter it (the terminal quarantine primitive). It lands ONLY in acme's DLQ; globex's
        // DLQ stays empty — each concrete topic keys its own work-queue + DLQ (Item 4, preserved for
        // free by `claim_grouped(concrete, …)`/`mqdead/{concrete}`).
        messaging
            .publish_ctx("default/bus/sync/acme/import", b"poison", Some(&acme))
            .await
            .unwrap();
        let claimed = messaging
            .claim(
                "default/bus/sync/acme/import",
                Duration::from_secs(30),
                10,
                5,
            )
            .await
            .unwrap();
        let poison = claimed
            .iter()
            .find(|m| m.payload == b"poison")
            .expect("acme's poison claimable on its own concrete work-queue");
        messaging.dead_letter(poison, "test-poison").await.unwrap();
        assert!(
            messaging
                .dead_letter_count("default/bus/sync/acme/import")
                .await
                .unwrap()
                >= 1,
            "acme's poison dead-lettered into acme's OWN DLQ"
        );
        assert_eq!(
            messaging
                .dead_letter_count("default/bus/sync/globex/import")
                .await
                .unwrap(),
            0,
            "globex's DLQ is independent — untouched by acme's poison"
        );
    }

    /// **Gate — non-template unchanged.** A concrete-topic consumer (`bus:orders/created`, no
    /// `{tenant}`) still exact-matches its one literal topic and delivers — the degenerate single case
    /// (`TenantMatch::Exact`, no bind-verify), byte-for-byte the pre-v0.7.1 behavior.
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_template_consumer_still_exact_matches() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let (rt, deploy) = setup_consumer_topic(
            storage,
            kv.clone(),
            messaging.clone(),
            "bus:orders/created",
            String::new().as_str(),
            signer.clone(),
        )
        .await;
        let inner = rt.inner.clone().unwrap();
        // A non-templated consumer has NO bound tenant ⇒ no bind-verify: a message with NO sealed
        // context still delivers (unchanged).
        messaging
            .publish("default/bus/orders/created", b"ok")
            .await
            .unwrap();
        run_ticks(&inner, &deploy, 4).await;
        assert_eq!(
            kv.get("hkv/default/blog/delivered/orders/created")
                .await
                .unwrap(),
            Some(b"1".to_vec()),
            "the non-templated consumer exact-matches its literal topic (unchanged)"
        );
    }

    /// **Gate — bind-verify fail-closed (CRUX), anti-hollow.** A message whose sealed `signed_context`
    /// tenant does NOT equal its concrete topic's `{tenant}` segment is QUARANTINED (dead-lettered,
    /// NOT delivered); an ABSENT sealed context on a templated topic ALSO quarantines. The MUTATION
    /// seam (a test-only thread-local, `with_tenant_seal_check_skipped` — no env var, no production path)
    /// skips the check ⇒ the mismatched message DELIVERS ⇒ the assertion FAILS. Driving `dispatch_consumer_batch` directly with an
    /// `expected_tenant` isolates the crux (the exact call the scheduler makes per concrete topic).
    // Current-thread flavor (default): the mutation seam is a THREAD-LOCAL, so the whole test must
    // run on one thread for the neuter to be observed by the dispatch it wraps (a multi-thread runtime
    // could migrate the future across workers). It is a pure in-memory dispatch — no need for extra
    // workers.
    #[cfg(feature = "handlers")]
    #[tokio::test]
    async fn bind_verify_quarantines_a_tenant_seal_mismatch() {
        use boatramp_handlers::{Bindings, HandlerEngine, Limits};

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage, kv.clone());
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let hash = boatramp_core::deploy::sha256_hex(EVENT_CONSUMER);
        let bindings = Bindings::new("blog").with_keyvalue("blog", kv.clone());
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let anchor = signer.public_key();

        // The concrete topic is `bus/sync/acme/import` → bound tenant `acme`. Reach it via the scope
        // prefix `bus/` so the guest sees `sync/acme/import`.
        let concrete = "bus/sync/acme/import";
        let prefix = "bus/";

        // (1) A message sealed for a DIFFERENT tenant (`globex`) — MISMATCH ⇒ quarantine.
        let wrong = seal_ctx(&signer, "globex").await;
        mq.publish_ctx(concrete, b"ok", Some(&wrong)).await.unwrap();
        // (2) A message with NO sealed context on a templated topic ⇒ quarantine.
        mq.publish_ctx(concrete, b"ok", None).await.unwrap();

        let dispatch = |bindings: Bindings, anchor: boatramp_core::cose::TokenPublicKey| {
            let engine = &engine;
            let hash = &hash;
            let mq = &mq;
            async move {
                dispatch_consumer_batch(
                    engine,
                    mq,
                    &metrics::Metrics::default(),
                    "blog",
                    concrete,
                    prefix,
                    "",
                    boatramp_core::messaging::StartPosition::Latest,
                    hash,
                    EVENT_CONSUMER,
                    &bindings,
                    None,
                    // The concrete topic's bound `{tenant}` segment = `acme`.
                    Some("acme"),
                    Some(&anchor),
                    Limits::default(),
                    Duration::from_secs(30),
                    5,
                    10,
                    None,
                    0,
                    None,
                )
                .await
            }
        };

        // CLEAN lane: both messages quarantine — NEITHER delivered, BOTH dead-lettered.
        let acked = dispatch(bindings.clone(), anchor.clone()).await;
        assert_eq!(
            acked, 0,
            "a tenant-seal mismatch / absent seal must NOT be delivered"
        );
        assert_eq!(
            kv.get("hkv/blog/delivered/sync/acme/import").await.unwrap(),
            None,
            "the mismatched/absent-seal message was NOT delivered to the guest"
        );
        assert_eq!(
            mq.dead_letter_count(concrete).await.unwrap(),
            2,
            "both the mismatch AND the absent-seal message were quarantined into the DLQ"
        );

        // MUTATION lane (anti-hollow): with the tenant-match check SKIPPED (thread-local neuter,
        // scoped to this call — never leaks to a sibling test thread), a NEW mismatched message
        // DELIVERS (the check is neutered). This two-sided property proves the check is load-bearing —
        // if this lane did NOT deliver, the clean lane's quarantine would be vacuous.
        let wrong2 = seal_ctx(&signer, "globex").await;
        mq.publish_ctx(concrete, b"ok", Some(&wrong2))
            .await
            .unwrap();
        let acked_mut =
            crate::handler_dispatch::with_tenant_seal_check_skipped(|| dispatch(bindings, anchor))
                .await;
        assert_eq!(
            acked_mut, 1,
            "MUTATION SKIP_VERIFY: the mismatched message MUST deliver when the check is neutered \
             (proving the bind-verify is load-bearing)"
        );
        assert_eq!(
            kv.get("hkv/blog/delivered/sync/acme/import").await.unwrap(),
            Some(b"1".to_vec()),
            "MUTATION SKIP_VERIFY: the mismatched message was delivered (check neutered)"
        );
    }

    /// **Gate — orphaned signal.** A concrete topic with claimable work that NO active consumer
    /// covers raises the orphaned metric/stat; a topic WITH a matching `{tenant}` consumer does NOT.
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn orphaned_signal_fires_only_for_an_uncovered_topic() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        // One `bus:sync/{tenant}/import` consumer covers the `sync/<tenant>/import` family.
        let (rt, deploy) = setup_consumer_topic(
            storage,
            kv.clone(),
            messaging.clone(),
            "bus:sync/{tenant}/import",
            "loader",
            signer.clone(),
        )
        .await;
        let inner = rt.inner.clone().unwrap();

        // A COVERED topic with work (matched by the `{tenant}` consumer).
        let acme = seal_ctx(&signer, "acme").await;
        messaging
            .publish_ctx("default/bus/sync/acme/import", b"ok", Some(&acme))
            .await
            .unwrap();
        // An UNCOVERED topic with work (no consumer subscription matches it).
        messaging
            .publish("default/bus/nobody/listening", b"stuck")
            .await
            .unwrap();

        // One maintenance pass computes the orphaned set (leader-gated single node = always).
        run_ticks(&inner, &deploy, 1).await;
        let orphaned = inner.metrics.orphaned_topics();

        assert!(
            orphaned.contains_key("default/bus/nobody/listening"),
            "an uncovered topic with claimable work raises the orphaned signal: {orphaned:?}"
        );
        assert!(
            !orphaned.contains_key("default/bus/sync/acme/import"),
            "a topic WITH a matching {{tenant}} consumer does NOT raise the signal: {orphaned:?}"
        );
    }

    /// **Gate — an ephemeral publish never raises the orphaned signal.** An ephemeral publish onto a
    /// topic NO consumer or stream covers stores nothing (the KV keyspace is unchanged), so the
    /// maintenance pass finds no orphaned topic, no orphan gauge and no orphan WARN for it — while a
    /// durable publish onto the same uncovered topic does (the control that proves the pass ran).
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ephemeral_publish_is_never_an_orphan() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let (rt, deploy) = setup_consumer_topic(
            storage,
            kv.clone(),
            messaging.clone(),
            "bus:sync/{tenant}/import",
            "loader",
            signer,
        )
        .await;
        let inner = rt.inner.clone().unwrap();

        let before = kv.list_prefix("").await.unwrap();
        assert_eq!(
            messaging
                .publish_ephemeral("default/bus/nobody/listening", b"typing")
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            kv.list_prefix("").await.unwrap(),
            before,
            "an ephemeral publish writes no KV record"
        );
        run_ticks(&inner, &deploy, 1).await;
        assert!(
            inner.metrics.orphaned_topics().is_empty(),
            "nothing stored, nothing orphaned: {:?}",
            inner.metrics.orphaned_topics()
        );
        assert!(
            !inner
                .metrics
                .render_orphaned_gauges()
                .contains("kind=\"unmatched\"} 1"),
            "no orphan gauge"
        );

        // Control: a DURABLE publish onto the same uncovered topic IS orphaned by the same pass.
        messaging
            .publish("default/bus/nobody/listening", b"stuck")
            .await
            .unwrap();
        run_ticks(&inner, &deploy, 1).await;
        assert!(
            inner
                .metrics
                .orphaned_topics()
                .contains_key("default/bus/nobody/listening")
        );
    }

    /// **Gate — stream-backed vs. mismatched orphans.** A topic that backs a declared `streams:`
    /// endpoint (queueing while no client is attached) is classified `stream`, never as a mismatch;
    /// a topic no declared consumer or stream matches is `unmatched` — both in the per-project gauges.
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stream_backed_orphans_are_not_mismatches() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let (rt, deploy) = setup_consumer_topic(
            storage,
            kv.clone(),
            messaging.clone(),
            "bus:sync/{tenant}/import",
            "loader",
            signer,
        )
        .await;
        // Redeploy the same site with a `streams:` endpoint over `live/{tenant}/events`.
        let id = deploy
            .current_id(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap()
            .unwrap();
        let mut manifest = deploy.get_manifest(&id).await.unwrap().unwrap();
        manifest.config.streams = vec![
            boatramp_core::config::StreamConfig::builder("/live/{tenant}")
                .topics(vec!["live/{tenant}/events".into()])
                .build(),
        ];
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        let inner = rt.inner.clone().unwrap();
        messaging
            .publish("default/blog/live/acme/events", b"queued")
            .await
            .unwrap();
        messaging
            .publish("default/bus/nobody/listening", b"stuck")
            .await
            .unwrap();
        run_ticks(&inner, &deploy, 1).await;
        let gauges = inner.metrics.render_orphaned_gauges();
        assert!(
            gauges.contains("boatramp_orphaned_topics{project=\"default\",kind=\"stream\"} 1"),
            "{gauges}"
        );
        assert!(
            gauges.contains("boatramp_orphaned_topics{project=\"default\",kind=\"unmatched\"} 1"),
            "{gauges}"
        );
        // Only the mismatch is in the WARN throttle: a second look reports nothing new for it, and
        // the stream-backed topic was never entered.
        let unmatched: std::collections::BTreeMap<String, u64> =
            [("default/bus/nobody/listening".to_string(), 1)].into();
        assert!(
            inner
                .metrics
                .orphan_log_events(std::time::Instant::now(), &unmatched)
                .is_empty()
        );
    }

    /// **Gate — retention sweep data-loss guard (v0.77.0, ROADMAP #15/#17b).** The leader's
    /// maintenance retention sweep reclaims an UNCOVERED (true-orphan) topic's no-consumer backlog but
    /// NEVER a COVERED (live-consumer) topic's — the sweep runs over exactly the orphan set. With an
    /// aggressive node retention (1-byte size cap) the orphan drains in one tick; the covered topic is
    /// never even classified as an orphan, so the sweep is never called for it.
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retention_sweep_reclaims_orphan_but_spares_the_covered_topic() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let (rt, deploy) = setup_consumer_topic(
            storage,
            kv.clone(),
            messaging.clone(),
            "bus:sync/{tenant}/import",
            "loader",
            signer.clone(),
        )
        .await;
        let inner = rt.inner.clone().unwrap();
        // Aggressive node retention (1-byte size cap) so the orphan's fresh record is reclaimed in a
        // single tick — the default 7d/256 MiB would (correctly) leave a fresh small record alone.
        rt.set_messaging_retention(boatramp_core::messaging::MessagingRetention {
            retention_ms: None,
            retention_bytes: Some(1),
        });
        // A COVERED topic with work (the `{tenant}` consumer drains it).
        let acme = seal_ctx(&signer, "acme").await;
        messaging
            .publish_ctx("default/bus/sync/acme/import", b"ok", Some(&acme))
            .await
            .unwrap();
        // An UNCOVERED (true-orphan) topic with work.
        messaging
            .publish("default/bus/nobody/listening", b"stuck")
            .await
            .unwrap();

        run_ticks(&inner, &deploy, 1).await;

        // The orphan WAS swept: its no-consumer backlog is reclaimed (size cap 1 hard-drops it).
        assert_eq!(
            messaging
                .backlog("default/bus/nobody/listening")
                .await
                .unwrap(),
            0,
            "the orphan topic's no-consumer backlog is reclaimed by the retention sweep"
        );
        // The covered topic was NEVER classified as an orphan → the sweep was never called for it.
        // (A live-consumer topic is never reclaimed — the data-loss guard.)
        assert!(
            !inner
                .metrics
                .orphaned_topics()
                .contains_key("default/bus/sync/acme/import"),
            "a covered (live-consumer) topic is never an orphan, so the retention sweep never \
             touches it"
        );
    }

    /// **Gate — subscriber-aware orphaned signal.** The orphaned-ready detector must NOT false-flag a
    /// bus work-queue topic that IS consumed, just not by a MANIFEST consumer: a durable registered
    /// consumer GROUP (an external SSE/WS subscriber) or a WEBHOOK SINK (a host-run pseudo-consumer).
    /// It must STILL flag a genuinely-uncovered topic. Purely diagnostic — the signal changes, never
    /// delivery.
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn orphaned_signal_is_subscriber_aware() {
        use boatramp_core::config::WebhookSink;
        use boatramp_core::messaging::StartPosition;
        use boatramp_core::webhook_sink::WebhookSinkStore;

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        // A manifest consumer that covers ONLY `bus:sync/{tenant}/import` — none of the topics below.
        let (rt, deploy) = setup_consumer_topic(
            storage,
            kv.clone(),
            messaging.clone(),
            "bus:sync/{tenant}/import",
            "loader",
            signer.clone(),
        )
        .await;
        let inner = rt.inner.clone().unwrap();

        // (1) Drained by a durable registered GROUP (an external SSE/WS subscriber): publish work,
        // then register the group — backlog > 0, no manifest consumer, but a live group covers it.
        messaging
            .publish("default/bus/grouped-only", b"x")
            .await
            .unwrap();
        assert!(
            messaging
                .claim_grouped(
                    "default/bus/grouped-only",
                    "ext-sub",
                    StartPosition::Earliest,
                    std::time::Duration::from_secs(30),
                    10,
                    5,
                )
                .await
                .unwrap()
                .is_empty()
        );

        // (2) Drained by a WEBHOOK SINK (a host-run pseudo-consumer, never in `manifest.consumers`).
        WebhookSinkStore::new(kv.clone())
            .set(
                "default",
                &WebhookSink {
                    name: "fulfillment".into(),
                    topic: "webhook-drained".into(),
                    group: String::new(),
                    url_secret: "boatramp:url".into(),
                    egress_allow: vec!["example.com:443".into()],
                    sign_secret: "boatramp:sign".into(),
                    lease_ms: None,
                    max_attempts: None,
                    backoff_ms: None,
                    max_ack_pending: None,
                },
            )
            .await
            .unwrap();
        messaging
            .publish("default/bus/webhook-drained", b"y")
            .await
            .unwrap();

        // (3) A truly-orphaned topic: claimable work, NO consumer of any kind.
        messaging
            .publish("default/bus/truly-orphaned", b"z")
            .await
            .unwrap();

        run_ticks(&inner, &deploy, 1).await;
        let orphaned = inner.metrics.orphaned_topics();

        assert!(
            orphaned.contains_key("default/bus/truly-orphaned"),
            "a topic with NO consumer of any kind is still flagged: {orphaned:?}"
        );
        assert!(
            !orphaned.contains_key("default/bus/grouped-only"),
            "a topic with a live registered consumer group is NOT flagged: {orphaned:?}"
        );
        assert!(
            !orphaned.contains_key("default/bus/webhook-drained"),
            "a topic drained by a webhook sink is NOT flagged: {orphaned:?}"
        );
    }

    // ---- event-driven delivery CI-hard gates (Phase A) ---------------------
    //
    // These spin up the REAL spawned scheduler (`spawn_scheduler` → the ready-set drainer) over a
    // real `LogMessaging` + a real `event-consumer.wasm` guest, and assert delivery survives the new
    // failure modes. Delivery is observed via the guest's durable keyvalue write
    // (`hkv/blog/delivered/orders/created` = the count). The gates are the correctness oracle — none
    // of them weakens at-least-once to pass.

    /// Deploy the `event-consumer.wasm` guest as a work-queue consumer on `blog/orders/created`, over
    /// the given backends, and return the runtime (unspawned) + deploy store. Shared by the gates so
    /// each drives the SAME real consumer path the production scheduler uses.
    #[cfg(feature = "handlers")]
    async fn setup_delivery_consumer(
        storage: Arc<MemStorage>,
        kv: Arc<dyn KvStore>,
        messaging: Arc<dyn Messaging>,
    ) -> (HandlerRuntime, boatramp_core::deploy::DeployStore) {
        use boatramp_core::config::{ConsumerConfig, DeployConfig, HandlersSiteConfig, SiteConfig};
        use boatramp_core::deploy::{DeployStore, FileEntry, Manifest};
        use boatramp_handlers::{HandlerEngine, Limits};
        use futures::StreamExt;

        let deploy = DeployStore::new(storage.clone(), kv.clone());
        let hash = boatramp_core::deploy::sha256_hex(EVENT_CONSUMER);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(EVENT_CONSUMER)) })
                .boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let mut files = std::collections::BTreeMap::new();
        files.insert(
            "consumer.wasm".to_string(),
            FileEntry {
                hash: hash.clone(),
                size: EVENT_CONSUMER.len() as u64,
                content_type: None,
                variants: std::collections::BTreeMap::new(),
            },
        );
        let manifest = Manifest {
            files,
            config: DeployConfig {
                consumers: vec![ConsumerConfig {
                    max_concurrency: None,
                    tenancy: None,
                    token_claims: None,
                    secrets: Vec::new(),
                    backoff_ms: None,
                    retention_ms: None,
                    topic: "orders/created".into(),
                    component: "consumer.wasm".into(),
                    imports: vec!["wasi:keyvalue".into()],
                    group: String::new(),
                    start: Default::default(),
                    // A short lease so the restart/lease-expiry gate redelivers within the test window.
                    lease_ms: Some(1000),
                    max_attempts: None,
                    max_batch: None,
                    max_ack_pending: None,
                    stats_topics: Vec::new(),
                    tenant_secret_names: Vec::new(),
                    upload_containers: Vec::new(),
                    blobstore_containers: Vec::new(),
                    egress_allowlist: Vec::new(),
                    dynamic_egress_hosts: Vec::new(),
                    dns_publish_zones: Vec::new(),
                    dynamic_dns_zones: Vec::new(),
                    dns_publish_ns_targets: Vec::new(),
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "blog",
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .allow_imports(vec!["wasi:keyvalue".into()])
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
        (rt, deploy)
    }

    /// Poll `kv` for the consumer's delivery counter to reach `want` within `deadline`, returning
    /// whether it did (so a gate can assert delivery WITHOUT a fixed sleep — the drainer is async).
    #[cfg(feature = "handlers")]
    async fn await_delivered(kv: &Arc<dyn KvStore>, want: &[u8], deadline: Duration) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < deadline {
            if kv
                .get("hkv/default/blog/delivered/orders/created")
                .await
                .unwrap()
                .as_deref()
                == Some(want)
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// **Gate 2 — lost wake.** With the fast-path wake never fired (we publish AFTER the drainer is
    /// already parked, and force a tiny safety-net so the timer is the only thing that can deliver),
    /// the message is STILL delivered by the safety-net reconcile — proving the durable ready-set +
    /// timer, not the notification, is the authority. To make "wake lost" unambiguous we wrap the
    /// backend so its `wake_handle` returns `None` (the drainer has no wake at all).
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gate2_lost_wake_safetynet_still_delivers() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        // A backend that supports the ready-set but offers NO wake — so the ONLY delivery path is the
        // safety-net timer draining the durable ready-set (a maximally-lost wake).
        let messaging: Arc<dyn Messaging> = Arc::new(NoWakeMessaging(LogMessaging::new(
            storage.clone(),
            kv.clone(),
        )));
        let (rt, deploy) = setup_delivery_consumer(storage, kv.clone(), messaging.clone()).await;
        // A tight safety-net so the test is quick; the drainer relies on it entirely (no wake).
        rt.set_delivery_config(DeliveryConfig {
            safetynet_interval: Duration::from_millis(100),
            rebuild_interval: Duration::from_millis(500),
        });
        let handle = rt.spawn_scheduler(deploy).unwrap();
        // Publish AFTER the drainer is spawned/parked — with no wake, only the safety-net can deliver.
        // (v0.31.0 Finding 8: the default project's consumer subscribes under `default/blog/…`.)
        messaging
            .publish("default/blog/orders/created", b"x")
            .await
            .unwrap();
        assert!(
            await_delivered(&kv, b"1", Duration::from_secs(20)).await,
            "gate 2: with the wake dropped, the safety-net still delivers the message"
        );
        handle.abort();
    }

    /// **Gate 3 (end-to-end) — crash between the durable commit and the ready-set.** Publish, then
    /// simulate the crash window by deleting the ready marker out from under the (durable) message.
    /// The safety-net's periodic ready-set REBUILD re-derives the marker from the authoritative index
    /// and the message is delivered — no loss, no operator action.
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gate3_crash_between_commit_and_ready_set_recovers_via_rebuild() {
        use boatramp_core::messaging::ready_key;
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let (rt, deploy) = setup_delivery_consumer(storage, kv.clone(), messaging.clone()).await;
        rt.set_delivery_config(DeliveryConfig {
            safetynet_interval: Duration::from_millis(100),
            // A short rebuild so the lost marker is recovered within the test window.
            rebuild_interval: Duration::from_millis(200),
        });
        // Publish, then DELETE the ready marker (the crash window: index durable, marker not applied).
        messaging
            .publish("default/blog/orders/created", b"x")
            .await
            .unwrap();
        kv.delete(&ready_key("default/blog/orders/created"))
            .await
            .unwrap();
        assert!(
            messaging.ready_topics().await.unwrap().is_empty(),
            "precondition: the ready marker is lost"
        );
        assert_eq!(
            messaging
                .backlog("default/blog/orders/created")
                .await
                .unwrap(),
            1,
            "precondition: the message itself is NOT lost"
        );
        let handle = rt.spawn_scheduler(deploy).unwrap();
        assert!(
            await_delivered(&kv, b"1", Duration::from_secs(20)).await,
            "gate 3: the rebuild re-derives the lost marker and the message is delivered"
        );
        handle.abort();
    }

    /// **Gate 4 — prune-vs-publish race.** Hammer publishes concurrently with the drainer's
    /// claim-drain-prune; every published message must still be delivered (no stranding), WITHOUT
    /// waiting for the rebuild (a long rebuild interval proves the prune guard, not the rebuild,
    /// closes the race).
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn gate4_prune_vs_publish_race_never_strands() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let (rt, deploy) = setup_delivery_consumer(storage, kv.clone(), messaging.clone()).await;
        rt.set_delivery_config(DeliveryConfig {
            safetynet_interval: Duration::from_millis(50),
            // A LONG rebuild so recovery can only come from the prune guard + wake/safety-net, not the
            // rebuild — the gate proves the race is closed directly (B4).
            rebuild_interval: Duration::from_secs(3600),
        });
        let handle = rt.spawn_scheduler(deploy).unwrap();
        // Publish N messages one at a time with the drainer running concurrently, so each publish can
        // race a claim that just drained the topic to empty (the prune window).
        const N: u32 = 40;
        for _ in 0..N {
            messaging
                .publish("default/blog/orders/created", b"x")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Every message must be delivered (the counter reaches N) well before the 1h rebuild.
        assert!(
            await_delivered(&kv, N.to_string().as_bytes(), Duration::from_secs(60)).await,
            "gate 4: no message stranded by a prune racing a publish (delivered without the rebuild)"
        );
        handle.abort();
    }

    /// **Gate — an orphaned topic does not keep the scheduler hot (v0.78.1 hot-loop regression).**
    /// One abandoned per-session topic with a few records and NO consumer keeps its ready marker
    /// forever (only a claim prunes it). It used to be dispatched on every drainer cycle (a full walk
    /// of every deployment, finding no consumer), and the orphan scan + retention sweep + WARN ran on
    /// every 500 ms maintenance tick. Now the drainer parks it on a backoff and the orphan pass runs at
    /// its own cadence — while a covered topic still delivers, and a consumer deployed for the orphan
    /// is served at once.
    ///
    /// Load-tolerant: the window assertions are UPPER bounds on how often the loops ran (a loaded
    /// machine only runs them less); everything that must HAPPEN is awaited with a generous deadline.
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_orphaned_topic_does_not_keep_the_scheduler_hot() {
        use std::sync::atomic::Ordering;
        const ORPHAN: &str = "default/blog/plm/ws_8d061966d5dcc44b/events";
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let (rt, deploy) = setup_delivery_consumer(storage, kv.clone(), messaging.clone()).await;
        // A tight safety-net: unparked, the orphan would be re-dispatched ~50 times a second.
        rt.set_delivery_config(DeliveryConfig {
            safetynet_interval: Duration::from_millis(20),
            rebuild_interval: Duration::from_secs(3600),
        });
        for i in 0..6u8 {
            messaging.publish(ORPHAN, &[i]).await.unwrap();
        }
        let inner = rt.inner.clone().unwrap();
        let handle = rt.spawn_scheduler(deploy.clone()).unwrap();

        // Wait (event-driven) until the orphan pass has flagged it and the drainer has probed it.
        let start = std::time::Instant::now();
        while !(inner.metrics.orphaned_topics().contains_key(ORPHAN)
            && inner
                .scheduler_counters
                .drain_passes
                .load(Ordering::Relaxed)
                > 0)
        {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "precondition: the orphan is detected and probed"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Observe a 3 s window in which a live producer keeps publishing to the orphan (production:
        // a presence event about once a second; here ten a second). Every publish wakes the drainer.
        let load = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
        let passes0 = load(&inner.scheduler_counters.drain_passes);
        let scans0 = load(&inner.scheduler_counters.orphan_scans);
        let window = std::time::Instant::now();
        let mut published = 0u64;
        while window.elapsed() < Duration::from_secs(3) {
            messaging.publish(ORPHAN, b"presence").await.unwrap();
            published += 1;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let passes = load(&inner.scheduler_counters.drain_passes) - passes0;
        let scans = load(&inner.scheduler_counters.orphan_scans) - scans0;
        // Parked with backoff 20, 40, 80 … ms: at most ~8 probes in 3 s, however many publishes woke
        // the drainer (unparked: one full dispatch per publish plus one per 20 ms safety-net tick).
        assert!(
            passes <= 10 && passes * 3 <= published,
            "the drainer dispatched the orphaned topic {passes} times in 3 s ({published} publishes)"
        );
        // The orphan pass (scan, sweep, WARN) runs once a minute, not twice a second.
        assert!(
            scans <= 1,
            "the orphan maintenance pass ran {scans} times in 3 s"
        );
        assert!(
            inner.metrics.orphaned_topics().contains_key(ORPHAN),
            "the orphan is still reported"
        );

        // A covered topic still delivers promptly while the orphan is parked.
        messaging
            .publish("default/blog/orders/created", b"x")
            .await
            .unwrap();
        assert!(
            await_delivered(&kv, b"1", Duration::from_secs(30)).await,
            "a covered topic still delivers"
        );

        // A consumer deployed for the orphan's topic drains its backlog.
        let id = deploy
            .current_id(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap()
            .unwrap();
        let mut manifest = deploy.get_manifest(&id).await.unwrap().unwrap();
        let mut consumer = manifest.config.consumers[0].clone();
        consumer.topic = "plm/ws_8d061966d5dcc44b/events".into();
        manifest.config.consumers.push(consumer);
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        let start = std::time::Instant::now();
        while messaging.backlog(ORPHAN).await.unwrap() > 0 {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "a newly deployed consumer drains the formerly orphaned topic"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        handle.abort();
    }

    /// **Gate 5 — restart / due-heap loss lease-expiry redelivery.** A message is leased (claimed but
    /// its guest run never acks — simulated by a claim we drop), then the drainer is (re)started with
    /// a FRESH due-heap. The startup rebuild + the safety-net's lease-expiry claim must redeliver it
    /// on time — a lost heap costs latency, never a lost redelivery (B6).
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gate5_restart_discards_heap_but_lease_expiry_still_redelivers() {
        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        // Publish + claim-with-a-short-lease OUT OF BAND (no ack), so the message is leased-but-pending
        // — exactly the state a crash leaves behind. Then start the drainer fresh (empty due-heap).
        messaging
            .publish("default/blog/orders/created", b"x")
            .await
            .unwrap();
        let leased = messaging
            .claim(
                "default/blog/orders/created",
                Duration::from_millis(500),
                10,
                5,
            )
            .await
            .unwrap();
        assert_eq!(leased.len(), 1, "the message is leased (unacked)");
        drop(leased); // never acked — the lease will expire and it must redeliver
        let (rt, deploy) = setup_delivery_consumer(storage, kv.clone(), messaging.clone()).await;
        rt.set_delivery_config(DeliveryConfig {
            safetynet_interval: Duration::from_millis(100),
            rebuild_interval: Duration::from_millis(500),
        });
        // Fresh drainer: its due-heap starts empty and is rebuilt from the durable lease state at
        // startup (B6). Once the 500ms lease expires, the safety-net claim redelivers to the guest.
        let handle = rt.spawn_scheduler(deploy).unwrap();
        assert!(
            await_delivered(&kv, b"1", Duration::from_secs(20)).await,
            "gate 5: a fresh (empty) due-heap still redelivers the leased-then-expired message"
        );
        handle.abort();
    }

    /// **A2** — quiesce-before-close: after [`SchedulerHandle::quiesce`], NO scheduler task
    /// (delivery drainer, blob watchers, in-flight crons) issues another KV write, so a subsequent
    /// store `close()` is race-free. A `GuardedKv` records any write that lands AFTER `close()` as a
    /// violation; the gate asserts zero such writes and an `Ok` close.
    ///
    /// Anti-hollow mutation: change `serve_with`'s `handle.quiesce().await` back to a bare
    /// `handle.abort()` (the old contract, which does NOT await the detached drainer/watchers). The
    /// drainer then keeps running past the close and lands a write on the closed store → the
    /// `writes_after_close` counter goes non-zero and this gate fails. (Here we call `quiesce()`
    /// directly, so the equivalent mutation is dropping the child abort+await in the scheduler's
    /// cancel tail — same failure.)
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a2_quiesce_before_close_no_write_races_the_close() {
        use boatramp_core::kv::KvError;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        /// Wraps a `KvStore`; once `close()` is called, every further write increments
        /// `writes_after_close` (and is rejected, modelling SlateDB's post-mark `Closed` error).
        struct GuardedKv {
            inner: Arc<dyn KvStore>,
            closed: AtomicBool,
            writes_after_close: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl KvStore for GuardedKv {
            async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, KvError> {
                self.inner.get(key).await
            }
            async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), KvError> {
                if self.closed.load(Ordering::SeqCst) {
                    self.writes_after_close.fetch_add(1, Ordering::SeqCst);
                    return Err(KvError::backend("store is Closed"));
                }
                self.inner.put(key, value).await
            }
            async fn delete(&self, key: &str) -> Result<(), KvError> {
                if self.closed.load(Ordering::SeqCst) {
                    self.writes_after_close.fetch_add(1, Ordering::SeqCst);
                    return Err(KvError::backend("store is Closed"));
                }
                self.inner.delete(key).await
            }
            async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, KvError> {
                self.inner.list_prefix(prefix).await
            }
            async fn list_from(
                &self,
                prefix: &str,
                after: &str,
                limit: usize,
            ) -> Result<Vec<String>, KvError> {
                self.inner.list_from(prefix, after, limit).await
            }
            fn atomic_write_batch(&self) -> bool {
                self.inner.atomic_write_batch()
            }
            fn supports_cas(&self) -> bool {
                self.inner.supports_cas()
            }
            async fn compare_and_swap(
                &self,
                key: &str,
                expected: Option<&[u8]>,
                new: Vec<u8>,
            ) -> Result<bool, KvError> {
                if self.closed.load(Ordering::SeqCst) {
                    self.writes_after_close.fetch_add(1, Ordering::SeqCst);
                    return Err(KvError::backend("store is Closed"));
                }
                self.inner.compare_and_swap(key, expected, new).await
            }
            async fn write_batch(
                &self,
                ops: Vec<boatramp_core::kv::WriteOp>,
            ) -> Result<(), KvError> {
                if self.closed.load(Ordering::SeqCst) {
                    self.writes_after_close.fetch_add(1, Ordering::SeqCst);
                    return Err(KvError::backend("store is Closed"));
                }
                self.inner.write_batch(ops).await
            }
            async fn close(&self) -> Result<(), KvError> {
                // Mark closed FIRST (like SlateDB's `Db::close`), so any writer still live after the
                // quiesce is observed as a post-close write.
                self.closed.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        let storage = Arc::new(MemStorage::default());
        let backing: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let writes_after_close = Arc::new(AtomicUsize::new(0));
        let guarded: Arc<dyn KvStore> = Arc::new(GuardedKv {
            inner: backing.clone(),
            closed: AtomicBool::new(false),
            writes_after_close: writes_after_close.clone(),
        });
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), guarded.clone()));
        let (rt, deploy) =
            setup_delivery_consumer(storage, guarded.clone(), messaging.clone()).await;
        rt.set_delivery_config(DeliveryConfig {
            safetynet_interval: Duration::from_millis(50),
            rebuild_interval: Duration::from_millis(100),
        });
        let handle = rt.spawn_scheduler(deploy).unwrap();
        // Drive real delivery so the drainer is actively claiming + writing the store.
        for _ in 0..5 {
            messaging
                .publish("default/blog/orders/created", b"x")
                .await
                .unwrap();
        }
        assert!(
            await_delivered(&guarded, b"5", Duration::from_secs(20)).await,
            "A2 setup: the drainer must be actively delivering (writing the store) before we quiesce"
        );

        // The Part-A ordering: quiesce the scheduler tree (abort+await drainer + watchers + crons),
        // THEN close the store.
        handle.quiesce().await;
        guarded.close().await.unwrap();
        // Give any (incorrectly) still-live child a fair window to attempt a post-close write.
        tokio::time::sleep(Duration::from_millis(300)).await;

        assert_eq!(
            writes_after_close.load(Ordering::SeqCst),
            0,
            "A2: NO scheduler write may land after close — quiesce() must have fully stopped the \
             drainer/watchers/crons BEFORE the store was closed"
        );
    }

    /// A `Messaging` wrapper that delegates to an inner [`LogMessaging`] but reports NO wake handle,
    /// so the delivery drainer over it has ONLY the safety-net timer (gate 2: maximally-lost wake).
    #[cfg(feature = "handlers")]
    struct NoWakeMessaging(LogMessaging);
    #[cfg(feature = "handlers")]
    #[async_trait::async_trait]
    impl Messaging for NoWakeMessaging {
        async fn publish(
            &self,
            topic: &str,
            payload: &[u8],
        ) -> Result<(), boatramp_core::messaging::MessagingError> {
            self.0.publish(topic, payload).await
        }
        async fn claim(
            &self,
            topic: &str,
            lease: Duration,
            max_batch: usize,
            max_attempts: u32,
        ) -> Result<
            Vec<boatramp_core::messaging::ClaimedMessage>,
            boatramp_core::messaging::MessagingError,
        > {
            self.0.claim(topic, lease, max_batch, max_attempts).await
        }
        async fn ack(
            &self,
            msg: &boatramp_core::messaging::ClaimedMessage,
        ) -> Result<(), boatramp_core::messaging::MessagingError> {
            self.0.ack(msg).await
        }
        async fn nack(
            &self,
            msg: &boatramp_core::messaging::ClaimedMessage,
        ) -> Result<(), boatramp_core::messaging::MessagingError> {
            self.0.nack(msg).await
        }
        fn supports_ready_set(&self) -> bool {
            self.0.supports_ready_set()
        }
        async fn ready_topics(
            &self,
        ) -> Result<Vec<String>, boatramp_core::messaging::MessagingError> {
            self.0.ready_topics().await
        }
        async fn rebuild_ready_set(
            &self,
        ) -> Result<usize, boatramp_core::messaging::MessagingError> {
            self.0.rebuild_ready_set().await
        }
        async fn due_topics(
            &self,
        ) -> Result<Vec<(String, u64)>, boatramp_core::messaging::MessagingError> {
            self.0.due_topics().await
        }
        // The point of the wrapper: NO wake, so the drainer relies solely on the safety-net timer.
        fn wake_handle(&self) -> Option<boatramp_core::messaging::Wake> {
            None
        }
    }

    // ---- cron driver (#18) -------------------------------------------------

    /// A `wasi:http` handler that increments `hits` per request (`kv-counter`),
    /// used here as a cron target so a fire is observable as a counter bump.
    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    /// The function-to-function invoke resolver (FI): a resolvable target runs on
    /// the real engine and its response is buffered back + metered; an unknown
    /// target is `NotFound`. (The caller-side capability gate — allowlist, depth,
    /// deny-by-default — is unit-tested in `boatramp_handlers::bindings::invoke`.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn function_invoker_runs_target_buffers_and_meters() {
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::function::{Function, FunctionVersion, Lifecycle, Owner};
        use boatramp_handlers::{HandlerEngine, InvokeError, InvokeRequest, Invoker, Limits};
        use futures::StreamExt;

        // The committed `http-200` fixture is the invoke *target* (a wasi:http
        // guest that returns 200); it needs no fixture of its own to be a callee.
        const HTTP_200: &[u8] =
            include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        let hash = boatramp_core::deploy::sha256_hex(HTTP_200);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let function = Function {
            name: "target".into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: Default::default(),
        };
        deploy
            .put_function(ProjectRef::DEFAULT, &function)
            .await
            .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        rt.set_invoker(deploy.clone());
        let invoker = rt.inner.as_ref().unwrap().invoker.get().unwrap().clone();

        let request = || InvokeRequest {
            method: "GET".into(),
            path: "/".into(),
            headers: vec![],
            body: vec![],
        };

        // A resolvable target runs on the engine and returns its 200.
        let response = invoker.invoke("target", request(), 1).await.unwrap();
        assert_eq!(response.status, 200);

        // The call was metered against the target function.
        let metering = deploy
            .get_metering(ProjectRef::DEFAULT, "target")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(metering.invocations, 1);

        // An unknown target is NotFound (never reaches the engine).
        let err = invoker.invoke("ghost", request(), 1).await.unwrap_err();
        assert!(matches!(err, InvokeError::NotFound));
    }

    /// The supergraph runner backing the `graphql` capability, driven end-to-end through a real
    /// runtime: the safelist is the deny-by-default operation floor, and only a safelisted op
    /// reaches planning. (The host-side grant + depth cap are unit-tested in
    /// `boatramp_handlers::bindings::graphql`; stitching + bearer forwarding + depth dispatch in
    /// `graphql_gateway`.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn federation_runner_enforces_the_safelist_before_planning() {
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::project::ProjectRef;
        use boatramp_handlers::{GraphqlRequest, HandlerEngine, Limits, SupergraphRunError};

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
        rt.set_invoker(deploy.clone());
        let runner = rt
            .inner
            .as_ref()
            .unwrap()
            .federation_runner
            .get()
            .unwrap()
            .scoped(ProjectRef::new("default"), Vec::new(), None);

        let req = |query: &str| GraphqlRequest {
            query: Some(query.to_string()),
            persisted_hash: None,
            variables: "{}".to_string(),
            operation_name: None,
            authorization: None,
        };

        // A query that was never registered is refused (deny-by-default) before any planning.
        assert!(matches!(
            runner.run(req("{ me { id } }"), 1).await,
            Err(SupergraphRunError::NotSafelisted)
        ));

        // Register it in the safelist (any writer of the APQ store) — now it passes the floor and
        // reaches planning; against an empty supergraph the plan fails (proving the gate opened).
        let query = "{ me { id } }";
        let hash = crate::graphql_apq::sha256_hex(query);
        kv.put(&format!("hapq/default/{hash}"), query.as_bytes().to_vec())
            .await
            .unwrap();
        assert!(matches!(
            runner.run(req(query), 1).await,
            Err(SupergraphRunError::PlanFailed(_))
        ));

        // A run-persisted with an unregistered hash is refused the same way.
        let persisted = GraphqlRequest {
            query: None,
            persisted_hash: Some("deadbeef".to_string()),
            variables: "{}".to_string(),
            operation_name: None,
            authorization: None,
        };
        assert!(matches!(
            runner.run(persisted, 1).await,
            Err(SupergraphRunError::NotSafelisted)
        ));
    }

    /// **Live gate (v0.4.6, PLAN-async-lane-propagation):** `graphql::run` propagates the caller's
    /// resolved **principal** to a federated sub-fetch, so a subgraph resolver reached over the
    /// supergraph with NO request bearer still resolves its own-tenancy from the inherited principal
    /// (symmetric to `emit::invoke`). Drives the REAL `FederationRunner` → invoke → engine over a REAL
    /// #11 — per-subscriber scoped-stream authz (claim membership), the multi-member isolation gate:
    /// 2 subscribers × 2 mailboxes. Each subscriber authorizes ONLY its own mailbox (resolving its
    /// own scoped topic), is refused (403) for a mailbox it isn't a member of (so a cross-mailbox
    /// event — published to a topic the connection never subscribes — is structurally undeliverable),
    /// and an anonymous connection is refused (401). Claim-based so it needs no libsql (runs in the
    /// normal gate); the SQL method's binding is unit-tested + its end-to-end is the `#[ignore]`d
    /// `scoped_stream_sql_membership_*` gate below.
    #[cfg(feature = "oidc")]
    #[tokio::test]
    async fn scoped_stream_claim_membership_isolates_mailboxes() {
        use base64::Engine;
        use boatramp_core::config::{
            HandlerGraphqlTokenClaims, StreamAuthz, StreamConfig, StreamMembership,
        };
        use boatramp_handlers::{HandlerEngine, Limits};
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let jwks = serde_json::json!({ "keys": [ {
            "kty": "OKP", "crv": "Ed25519", "kid": "app-1",
            "x": b64(key.verifying_key().as_bytes()),
        } ] })
        .to_string();
        let token = |sub: &str, mailboxes: serde_json::Value| -> String {
            use ed25519_dalek::Signer;
            let header = b64(
                serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": "app-1" })
                    .to_string()
                    .as_bytes(),
            );
            let payload = b64(serde_json::json!({
                "iss": "https://idp.example",
                "exp": 4_102_444_800u64, // 2100-01-01
                "sub": sub,
                "mailboxes": mailboxes,
            })
            .to_string()
            .as_bytes());
            let input = format!("{header}.{payload}");
            let sig = key.sign(input.as_bytes());
            format!("{input}.{}", b64(&sig.to_bytes()))
        };

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let storage = Arc::new(MemStorage::default());
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        rt.set_env_source(Arc::new(
            boatramp_core::env::MapEnv::new().with("IDP_JWKS", jwks),
        ));
        let inner = rt.inner.as_ref().unwrap();

        let stream = StreamConfig::builder("/events/shared/:mailbox")
            .topics(vec!["shared/{mailbox}/events".into()])
            .authz(Some(StreamAuthz::Scoped {
                token_claims: HandlerGraphqlTokenClaims {
                    issuer: "https://idp.example".into(),
                    jwks_env: Some("IDP_JWKS".into()),
                    ..Default::default()
                },
                membership: vec![StreamMembership::Claim {
                    param: "mailbox".into(),
                    claim: "mailboxes".into(),
                }],
            }))
            .build();
        let authorize = |path: &'static str, bearer: Option<String>| {
            let stream = stream.clone();
            async move {
                crate::stream::authorize_stream_topics(
                    inner,
                    "default",
                    "console",
                    &stream,
                    path,
                    bearer.as_deref(),
                )
                .await
            }
        };
        let tok_a = token("userA", serde_json::json!(["mbxA"]));
        let tok_b = token("userB", serde_json::json!(["mbxB"]));

        // Each member authorizes ONLY its own mailbox, resolving its own scoped topic.
        assert_eq!(
            authorize("/events/shared/mbxA", Some(tok_a.clone()))
                .await
                .expect("A is a member of mbxA")
                .0,
            vec!["shared/mbxA/events".to_string()]
        );
        assert_eq!(
            authorize("/events/shared/mbxB", Some(tok_b.clone()))
                .await
                .expect("B is a member of mbxB")
                .0,
            vec!["shared/mbxB/events".to_string()]
        );
        // Cross-mailbox is refused (403) — A can't attach to B's mailbox, and vice-versa.
        assert_eq!(
            authorize("/events/shared/mbxB", Some(tok_a))
                .await
                .unwrap_err()
                .status(),
            axum::http::StatusCode::FORBIDDEN
        );
        assert_eq!(
            authorize("/events/shared/mbxA", Some(tok_b))
                .await
                .unwrap_err()
                .status(),
            axum::http::StatusCode::FORBIDDEN
        );
        // An anonymous connection is refused (401).
        assert_eq!(
            authorize("/events/shared/mbxA", None)
                .await
                .unwrap_err()
                .status(),
            axum::http::StatusCode::UNAUTHORIZED
        );
    }

    /// #11 — the SQL-membership end-to-end on a REAL libsql engine (the sibling of the claim gate):
    /// a seeded `mailbox_members(mailbox, subject)` table, 2 subscribers × 2 mailboxes. The
    /// parameterized predicate (`WHERE mailbox=$mailbox AND subject=$sub`, bound from the route param
    /// + the verified `sub` claim) authorizes a member and denies a non-member (403) — proving the
    /// `$name`→positional bind + the managed-DB query path end-to-end. `#[ignore]`d (static-musl
    /// libsql segfault); the CI job runs it on the static-musl target + greps `STREAM SQL-MEMBERSHIP OK`.
    #[cfg(feature = "oidc")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "heavy libsql battery; run on the static-musl target in the CI stream-sql-membership gate (libsql 0.10.0 fixes the former static-musl connection double-free)"]
    async fn scoped_stream_sql_membership_isolates_mailboxes() {
        use base64::Engine;
        use boatramp_core::config::{
            HandlerGraphqlTokenClaims, StreamAuthz, StreamConfig, StreamMembership,
        };
        use boatramp_core::sql::{SqlBackends, SqlValue};
        use boatramp_handlers::{HandlerEngine, Limits};

        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let key = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
        let jwks = serde_json::json!({ "keys": [ {
            "kty": "OKP", "crv": "Ed25519", "kid": "app-1",
            "x": b64(key.verifying_key().as_bytes()),
        } ] })
        .to_string();
        let token = |sub: &str| -> String {
            use ed25519_dalek::Signer;
            let header = b64(
                serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": "app-1" })
                    .to_string()
                    .as_bytes(),
            );
            let payload = b64(serde_json::json!({
                "iss": "https://idp.example", "exp": 4_102_444_800u64, "sub": sub,
            })
            .to_string()
            .as_bytes());
            let input = format!("{header}.{payload}");
            let sig = key.sign(input.as_bytes());
            format!("{input}.{}", b64(&sig.to_bytes()))
        };

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let sql_dir = std::env::temp_dir().join(format!("br-stream-member-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sql_dir);
        let backends = boatramp_storage::LibsqlSqlBackends::local(&sql_dir);
        // Seed the membership table into the SAME database the stream's sql-membership queries:
        // `database(project="default", site="console", name="")`.
        let db = backends.database("default", "console", "").await.unwrap();
        {
            let mut tx = db.begin().await.unwrap();
            tx.execute(
                "CREATE TABLE mailbox_members (mailbox TEXT, subject TEXT)",
                &[],
            )
            .await
            .unwrap();
            for (mbx, sub) in [("mbxA", "userA"), ("mbxB", "userB")] {
                tx.execute(
                    "INSERT INTO mailbox_members (mailbox, subject) VALUES (?1, ?2)",
                    &[SqlValue::Text(mbx.into()), SqlValue::Text(sub.into())],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        let sql: Arc<dyn SqlBackends> = Arc::new(backends);

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
        rt.set_env_source(Arc::new(
            boatramp_core::env::MapEnv::new().with("IDP_JWKS", jwks),
        ));
        let inner = rt.inner.as_ref().unwrap();

        let stream = StreamConfig::builder("/events/shared/:mailbox")
            .topics(vec!["shared/{mailbox}/events".into()])
            .authz(Some(StreamAuthz::Scoped {
                token_claims: HandlerGraphqlTokenClaims {
                    issuer: "https://idp.example".into(),
                    jwks_env: Some("IDP_JWKS".into()),
                    ..Default::default()
                },
                membership: vec![StreamMembership::Sql {
                    source: String::new(),
                    query:
                        "SELECT 1 FROM mailbox_members WHERE mailbox = $mailbox AND subject = $sub"
                            .into(),
                }],
            }))
            .build();
        let authorize = |path: &'static str, bearer: Option<String>| {
            let stream = stream.clone();
            async move {
                crate::stream::authorize_stream_topics(
                    inner,
                    "default",
                    "console",
                    &stream,
                    path,
                    bearer.as_deref(),
                )
                .await
            }
        };

        assert_eq!(
            authorize("/events/shared/mbxA", Some(token("userA")))
                .await
                .expect("A is a member of mbxA")
                .0,
            vec!["shared/mbxA/events".to_string()]
        );
        assert_eq!(
            authorize("/events/shared/mbxB", Some(token("userB")))
                .await
                .expect("B is a member of mbxB")
                .0,
            vec!["shared/mbxB/events".to_string()]
        );
        // Cross-mailbox: A is not a member of mbxB ⇒ no row ⇒ 403 (never A reaching B's topic).
        assert_eq!(
            authorize("/events/shared/mbxB", Some(token("userA")))
                .await
                .unwrap_err()
                .status(),
            axum::http::StatusCode::FORBIDDEN
        );
        assert_eq!(
            authorize("/events/shared/mbxA", Some(token("userB")))
                .await
                .unwrap_err()
                .status(),
            axum::http::StatusCode::FORBIDDEN
        );
        let _ = std::fs::remove_dir_all(&sql_dir);
        println!("STREAM SQL-MEMBERSHIP OK");
    }

    /// stream-authz hardening — the GUEST-MEDIATED stream authorizer end-to-end, over the REAL invoke
    /// runtime + a REAL compiled guest (`stream-authz.wasm`), plus the deploy-order activation gate.
    /// Three properties, all mutation-sensitive:
    ///
    /// 1. **Real resolution + confinement.** `authorize_stream_topics` resolves the stream's
    ///    `handler` (the bare top-level function name) through the invoke runtime, runs the guest,
    ///    and CONFINES the returned topic set to the declared `topics` template. The guest returns
    ///    three topics (`shared/abc/events`, `shared/abc/secret`, `evil/abc/events`); only the first
    ///    matches `shared/{mailbox}/events`, so the grant is EXACTLY `["shared/abc/events"]` — the
    ///    over-broad `secret` tail and `evil` namespace are clamped, never widened. Dropping the
    ///    confinement filter ⇒ three topics ⇒ this assertion goes RED.
    /// 2. **No oracle.** The guest refuses the `deny` scope with a non-2xx ⇒ the host returns the
    ///    SAME `403` + generic body a non-member gets (no existence/authorization oracle). And a
    ///    `token_claims`-bearing stream with NO bearer is `401` before the guest is ever invoked.
    /// 3. **Deploy-order gate (FIX-B).** `precheck_activation` refuses to activate a stream whose
    ///    `handler` names no resolvable top-level function (a typo, or a routed-handler name with no
    ///    function record), with a LOUD, speaking error — not a silent per-subscribe 503. A deployed
    ///    authorizer activates cleanly. Reverting FIX-B ⇒ the missing-authorizer manifest activates
    ///    ⇒ this assertion goes RED.
    ///
    /// Not `#[ignore]`d: no libsql/socket — a wasm-engine `--lib` test runs on the normal merge gate
    /// (and the CI `guest-mediated stream-authz` step greps `GUEST-MEDIATED STREAM-AUTHZ OK`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guest_mediated_stream_authz_resolves_confines_and_gates() {
        use boatramp_core::config::{
            DeployConfig, HandlerGraphqlTokenClaims, StreamAuthz, StreamConfig,
        };
        use boatramp_core::deploy::{DeployStore, Manifest, sha256_hex};
        use boatramp_core::function::{Function, FunctionVersion, Lifecycle, Owner};
        use boatramp_handlers::{HandlerEngine, Limits};
        use futures::StreamExt;

        // A REAL compiled guest authorizer: returns a topics JSON array keyed off the last path
        // segment (the `{mailbox}` capture), or a 403 for the `deny` scope. Built from
        // `examples/handlers/stream-authz` (`cargo build --release --target wasm32-wasip2`), prebuilt
        // + committed so this runs with no wasm toolchain.
        const STREAM_AUTHZ: &[u8] = include_bytes!("../tests/fixtures/stream-authz.wasm");

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        // Deploy the authorizer as a TOP-LEVEL function (the invoke name space — NOT a site route).
        let hash = sha256_hex(STREAM_AUTHZ);
        let blob: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(STREAM_AUTHZ)) })
                .boxed();
        deploy.put_blob(&hash, blob).await.unwrap();
        let function = Function {
            name: "stream-authz".into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: Default::default(),
        };
        deploy
            .put_function(ProjectRef::DEFAULT, &function)
            .await
            .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        rt.set_invoker(deploy.clone());
        let inner = rt.inner.as_ref().unwrap();

        let stream = StreamConfig::builder("/events/shared/:mailbox")
            .topics(vec!["shared/{mailbox}/events".into()])
            .authz(Some(StreamAuthz::GuestMediated {
                token_claims: None,
                handler: "stream-authz".into(),
                max_topics_per_connection: None,
            }))
            .build();

        // (1) Real resolution + confinement: the guest grants three topics; only the one matching the
        // declared template survives. If the confinement filter were dropped, this would be 3 topics.
        let (topics, _params) = crate::stream::authorize_stream_topics(
            inner,
            "default",
            "streamsite",
            &stream,
            "/events/shared/abc",
            None,
        )
        .await
        .expect("guest-mediated authz resolves + grants the in-template topic");
        assert_eq!(
            topics,
            vec!["shared/abc/events".to_string()],
            "the host CONFINES the guest's returned topics to the declared template — the \
             out-of-template `shared/abc/secret` and `evil/abc/events` are clamped, never widened"
        );

        // (2) No oracle: the guest refuses the `deny` scope (non-2xx) ⇒ the SAME 403 + generic body a
        // non-member gets.
        let err = crate::stream::authorize_stream_topics(
            inner,
            "default",
            "streamsite",
            &stream,
            "/events/shared/deny",
            None,
        )
        .await
        .expect_err("a guest refusal (non-2xx) denies");
        assert_eq!(
            err.status(),
            axum::http::StatusCode::FORBIDDEN,
            "a guest refusal maps to 403"
        );
        let body = axum::body::to_bytes(err.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            &body[..],
            b"not authorized for this stream scope\n",
            "the 403 body is the generic non-member message — no existence/authorization oracle"
        );

        // (2b) A `token_claims`-bearing guest-mediated stream with NO bearer is 401 BEFORE the guest
        // is ever invoked (the host verifies the principal first).
        let stream_tok = {
            let mut s = stream.clone();
            s.authz = Some(StreamAuthz::GuestMediated {
                token_claims: Some(HandlerGraphqlTokenClaims {
                    issuer: "https://idp.example".into(),
                    jwks_env: Some("IDP_JWKS".into()),
                    ..Default::default()
                }),
                handler: "stream-authz".into(),
                max_topics_per_connection: None,
            });
            s
        };
        let err = crate::stream::authorize_stream_topics(
            inner,
            "default",
            "streamsite",
            &stream_tok,
            "/events/shared/abc",
            None,
        )
        .await
        .expect_err("no bearer on a token_claims stream is refused");
        assert_eq!(
            err.status(),
            axum::http::StatusCode::UNAUTHORIZED,
            "no bearer ⇒ 401 before the guest runs"
        );

        // (3) Deploy-order gate (FIX-B): activating a guest-mediated stream whose `handler` names no
        // resolvable function is refused LOUDLY — not a silent per-subscribe 503.
        let manifest = |handler: &str| {
            let mut s = stream.clone();
            s.authz = Some(StreamAuthz::GuestMediated {
                token_claims: None,
                handler: handler.into(),
                max_topics_per_connection: None,
            });
            Manifest {
                config: DeployConfig {
                    streams: vec![s],
                    ..Default::default()
                },
                ..Default::default()
            }
        };
        // A missing authorizer (a typo, or a routed-handler name with no function record) ⇒ refusal.
        let refusal = rt
            .precheck_activation(&deploy, &manifest("ghost-authz"), None, "default")
            .await
            .expect_err("activation refuses a stream whose authorizer is not deployed");
        assert!(
            refusal.contains("ghost-authz") && refusal.contains("guest_mediated"),
            "the refusal names the missing function + the cause: {refusal}"
        );
        assert!(
            refusal.contains("function deploy") || refusal.contains("deploy the authorizer"),
            "the refusal carries deploy-order guidance: {refusal}"
        );
        // The deployed authorizer activates cleanly (the check is not a blanket refusal).
        rt.precheck_activation(&deploy, &manifest("stream-authz"), None, "default")
            .await
            .expect("a deployed authorizer passes the activation gate");

        // (3b) Whitespace consistency (review LOW): serve resolves the EXACT stored key, so a
        // leading/trailing-whitespace handler must NOT be precheck-clean-then-serve-503. It is
        // rejected at validate AND refused at precheck (the function is deployed as `stream-authz`,
        // never ` stream-authz `) — the two agree with serve's exact-key lookup.
        let padded = manifest(" stream-authz ");
        assert!(
            padded.config.compile_check().is_err(),
            "a whitespace-padded guest handler is rejected at validate (not stored to 503 at serve)"
        );
        assert!(
            rt.precheck_activation(&deploy, &padded, None, "default")
                .await
                .is_err(),
            "precheck refuses a whitespace-padded handler too (exact-key resolve mirrors serve) — \
             never precheck-clean-then-serve-503"
        );

        // (4) Opt-in per-connection topic cap (review N1): a cap of N enforced AFTER confinement.
        // The guest's `count<N>` mode returns N DISTINCT in-template topics, so the confined set size
        // is exactly N — exercising the cap boundary directly.
        let stream_capped = {
            let mut s = stream.clone();
            s.authz = Some(StreamAuthz::GuestMediated {
                token_claims: None,
                handler: "stream-authz".into(),
                max_topics_per_connection: Some(3),
            });
            s
        };
        // (4a) cap = 3, guest returns 3 confined topics → the stream opens.
        let (capped_ok, _p) = crate::stream::authorize_stream_topics(
            inner,
            "default",
            "streamsite",
            &stream_capped,
            "/events/shared/count3",
            None,
        )
        .await
        .expect("a confined set at the cap (3 of 3) opens");
        assert_eq!(
            capped_ok.len(),
            3,
            "the full in-template set under the cap is granted: {capped_ok:?}"
        );
        // (4b) cap = 3, guest returns 4 confined topics → the connection is REFUSED (loud 502, not a
        // silent truncate). Neutering the cap check would let this OPEN with 4 topics → RED.
        let capped_err = crate::stream::authorize_stream_topics(
            inner,
            "default",
            "streamsite",
            &stream_capped,
            "/events/shared/count4",
            None,
        )
        .await
        .expect_err("an over-cap return (4 > 3) refuses the connection");
        assert_eq!(
            capped_err.status(),
            axum::http::StatusCode::BAD_GATEWAY,
            "over-cap is a loud 502 (authorizer returned too many), not a 403 deny or a truncation"
        );
        // (4c) cap unset (None, the original `stream`) → a many-topic return still opens (back-compat,
        // unlimited — existing deploys unchanged).
        let (uncapped, _p) = crate::stream::authorize_stream_topics(
            inner,
            "default",
            "streamsite",
            &stream,
            "/events/shared/count5",
            None,
        )
        .await
        .expect("cap None = unlimited (back-compat)");
        assert_eq!(
            uncapped.len(),
            5,
            "an unset cap grants the whole confined set: {uncapped:?}"
        );

        println!("GUEST-MEDIATED STREAM-AUTHZ OK");
    }

    /// HOST-AUTHORITY HEADER GATE — `x-boatramp-stream-principal` is HOST-ONLY, across tenants.
    ///
    /// Two tenant projects (`acme`, `globex`) each deploy the REAL `stream-authz` authorizer (which
    /// trusts `x-boatramp-stream-principal` and grants `principal/<sub>/events` for it, so its grant
    /// reveals exactly which principal it saw) plus, in `acme`, a REAL `invoke-caller` guest acting as
    /// a FORGER: it invokes the authorizer in-process (the guest-to-guest lane) carrying a forged
    /// `x-boatramp-stream-principal` naming globex's user.
    ///
    /// 1. **Stream lane delivers the host value.** A `token_claims` guest-mediated stream with a
    ///    verified bearer (`sub=alice` in acme, `sub=bob` in globex) grants EXACTLY that tenant's own
    ///    `principal/<sub>/events` — the host-verified principal reaches the authorizer over the
    ///    trusted `HostAssertions` channel (drop it ⇒ no `principal/` grant ⇒ RED).
    /// 2. **Guest-to-guest forgery is stripped.** acme's forger invoking acme's authorizer with a
    ///    forged `{"sub":"bob","tenant":"globex"}` principal: the authorizer sees NO principal, so the
    ///    grant carries NO `principal/` topic at all (pre-fix it granted `principal/bob/events`).
    /// 3. **No cross-tenant reach.** The forger naming globex's authorizer by its globex-only name is
    ///    `NotFound` (in-project invoke) — zero foreign access.
    #[cfg(feature = "oidc")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stream_principal_is_host_only_across_lanes_and_tenants() {
        use base64::Engine;
        use boatramp_core::config::{HandlerGraphqlTokenClaims, StreamAuthz, StreamConfig};
        use boatramp_core::deploy::{DeployStore, sha256_hex};
        use boatramp_core::function::{Function, FunctionConfig, Lifecycle, Owner};
        use boatramp_handlers::{HandlerEngine, Invoker, Limits};
        use futures::StreamExt;

        const STREAM_AUTHZ: &[u8] = include_bytes!("../tests/fixtures/stream-authz.wasm");
        const INVOKE_CALLER: &[u8] =
            include_bytes!("../../boatramp-handlers/tests/fixtures/invoke-caller.wasm");

        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let key = ed25519_dalek::SigningKey::from_bytes(&[17u8; 32]);
        let jwks = serde_json::json!({ "keys": [ {
            "kty": "OKP", "crv": "Ed25519", "kid": "app-1",
            "x": b64(key.verifying_key().as_bytes()),
        } ] })
        .to_string();
        let token = |sub: &str, tenant: &str| -> String {
            use ed25519_dalek::Signer;
            let header = b64(
                serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": "app-1" })
                    .to_string()
                    .as_bytes(),
            );
            let payload = b64(serde_json::json!({
                "iss": "https://idp.example",
                "exp": 4_102_444_800u64,
                "sub": sub,
                "tenant": tenant,
            })
            .to_string()
            .as_bytes());
            let input = format!("{header}.{payload}");
            format!("{input}.{}", b64(&key.sign(input.as_bytes()).to_bytes()))
        };

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        let put = |project: &'static str, name: &'static str, wasm: &'static [u8], cfg| {
            let deploy = deploy.clone();
            async move {
                let hash = sha256_hex(wasm);
                let blob: ByteStream =
                    futures::stream::once(async move { Ok(bytes::Bytes::from_static(wasm)) })
                        .boxed();
                deploy.put_blob(&hash, blob).await.unwrap();
                let f = Function::new(
                    name,
                    Owner::Project(project.into()),
                    &hash,
                    cfg,
                    Lifecycle::Independent,
                    0,
                );
                deploy
                    .put_function(ProjectRef::new(project), &f)
                    .await
                    .unwrap();
            }
        };
        put(
            "acme",
            "stream-authz",
            STREAM_AUTHZ,
            FunctionConfig::default(),
        )
        .await;
        put(
            "globex",
            "stream-authz",
            STREAM_AUTHZ,
            FunctionConfig::default(),
        )
        .await;
        // A globex-ONLY name, to prove acme's forger cannot reach across the tenant boundary.
        put(
            "globex",
            "globex-authz",
            STREAM_AUTHZ,
            FunctionConfig::default(),
        )
        .await;
        put(
            "acme",
            "forger",
            INVOKE_CALLER,
            FunctionConfig {
                imports: vec!["invoke".into()],
                invoke_targets: vec!["*".into()],
                ..Default::default()
            },
        )
        .await;

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        rt.set_env_source(Arc::new(
            boatramp_core::env::MapEnv::new().with("IDP_JWKS", jwks),
        ));
        rt.set_invoker(deploy.clone());
        let inner = rt.inner.as_ref().unwrap();

        let stream = StreamConfig::builder("/events/shared/:mailbox")
            .topics(vec![
                "shared/{mailbox}/events".into(),
                "principal/{sub}/events".into(),
            ])
            .authz(Some(StreamAuthz::GuestMediated {
                token_claims: Some(HandlerGraphqlTokenClaims {
                    issuer: "https://idp.example".into(),
                    jwks_env: Some("IDP_JWKS".into()),
                    ..Default::default()
                }),
                handler: "stream-authz".into(),
                max_topics_per_connection: None,
            }))
            .build();

        // (1) Stream lane: each tenant's authorizer sees exactly ITS host-verified principal.
        for (project, sub, tenant) in [("acme", "alice", "acme"), ("globex", "bob", "globex")] {
            let (topics, _p) = crate::stream::authorize_stream_topics(
                inner,
                project,
                "streamsite",
                &stream,
                "/events/shared/abc",
                Some(&token(sub, tenant)),
            )
            .await
            .expect("a verified bearer authorizes");
            assert_eq!(
                topics,
                vec![
                    "shared/abc/events".to_string(),
                    format!("principal/{sub}/events")
                ],
                "{project}: the authorizer saw EXACTLY the host-verified principal ({sub})"
            );
        }

        // (2) Guest-to-guest forgery: acme's forger invokes acme's authorizer carrying a forged
        // globex principal. The authorizer must see NO principal (no `principal/` grant at all).
        let acme = inner.invoker.get().unwrap().make_scoped(
            ProjectRef::new("acme"),
            Vec::new(),
            None,
            false,
        );
        let forge = |target: &str| boatramp_handlers::InvokeRequest {
            method: "GET".into(),
            path: "/".into(),
            headers: vec![
                ("x-invoke-target".into(), target.as_bytes().to_vec()),
                ("x-invoke-path".into(), b"/events/shared/abc".to_vec()),
                (
                    "x-invoke-hdr-x-boatramp-stream-principal".into(),
                    br#"{"sub":"bob","tenant":"globex"}"#.to_vec(),
                ),
            ],
            body: Vec::new(),
        };
        let resp = acme
            .invoke("forger", forge("stream-authz"), 0)
            .await
            .expect("the forger runs");
        let body = String::from_utf8_lossy(&resp.body).to_string();
        assert!(
            body.contains("stream-authz said (200)") && body.contains("shared/abc/events"),
            "the forger reached the authorizer: {body}"
        );
        assert!(
            !body.contains("principal/"),
            "a guest-forged stream principal must NEVER reach the authorizer: {body}"
        );
        assert!(
            !body.contains("bob"),
            "no trace of the forged globex principal: {body}"
        );

        // (3) Cross-tenant: a globex-only authorizer is unreachable from acme (in-project invoke).
        let resp = acme
            .invoke("forger", forge("globex-authz"), 0)
            .await
            .expect("the forger runs");
        let body = String::from_utf8_lossy(&resp.body).to_string();
        assert_eq!(resp.status, 500, "the cross-tenant target fails: {body}");
        assert!(
            body.contains("no function named") && !body.contains("principal/"),
            "acme cannot reach globex's authorizer at all — zero foreign access: {body}"
        );

        println!("STREAM-PRINCIPAL HOST-ONLY OK");
    }

    /// libsql-backed subgraph function (`graphql-scope-probe`, whose `items` field is host-scoped via
    /// the `{scope}` marker): running as tenant B returns ONLY B's rows; running with no principal
    /// fails closed (the pre-v0.4.6 behavior — never a leak). `#[ignore]`d (heavy libsql battery;
    /// former static-musl concurrency bug now fixed); the CI job runs it on the static-musl target + greps the marker.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "heavy libsql battery; run on the static-musl target in the CI graphql-propagation gate (libsql 0.10.0 fixes the former static-musl connection double-free)"]
    async fn graphql_run_propagates_caller_principal_to_a_scoped_subfetch() {
        use boatramp_core::deploy::{DeployStore, sha256_hex};
        use boatramp_core::function::{
            Function, FunctionConfig, FunctionVersion, Lifecycle, Owner,
        };
        use boatramp_core::project::ProjectRef;
        use boatramp_core::sql::{SqlBackends, SqlValue};
        use boatramp_core::tenancy::{AccessMode, ScopeAxis, Tenancy, TenantSource};
        use boatramp_handlers::{GraphqlRequest, HandlerEngine, Limits, ScopeFact};

        // The compiled subgraph probe: its one root field `items` is host-tenancy-scoped
        // (`SELECT id FROM items WHERE {scope}`), so its response reveals which tenant the host
        // resolved for it, and it fails closed with no principal.
        const PROBE: &[u8] = include_bytes!("../tests/fixtures/graphql-scope-probe.wasm");

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        // A real per-site libsql backend; seed tenant A + B rows in the probe's OWN function DB
        // (`fn/<name>` — the exact identity `build_function_bindings` opens for `sql_query::open("")`).
        let sql_dir = std::env::temp_dir().join(format!("br-gqlprop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sql_dir);
        let backends = boatramp_storage::LibsqlSqlBackends::local(&sql_dir);
        let db = backends
            .database("default", "fn/scopeprobe", "")
            .await
            .unwrap();
        {
            let mut tx = db.begin().await.unwrap();
            tx.execute(
                "CREATE TABLE items (id TEXT PRIMARY KEY, tenant_id TEXT)",
                &[],
            )
            .await
            .unwrap();
            for (id, tenant) in [("a1", "tenant_A"), ("b1", "tenant_B"), ("b2", "tenant_B")] {
                tx.execute(
                    "INSERT INTO items (id, tenant_id) VALUES (?1, ?2)",
                    &[SqlValue::Text(id.into()), SqlValue::Text(tenant.into())],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        let sql: Arc<dyn SqlBackends> = Arc::new(backends);

        // Deploy the probe as an invocable subgraph function, scoped on `tenant_id` (read own). The
        // declared source is irrelevant on the INHERITED path — the principal comes from the caller.
        let hash = sha256_hex(PROBE);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(PROBE)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let function = Function {
            name: "scopeprobe".into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: FunctionConfig {
                imports: vec!["sql".into()],
                tenancy: Some(Tenancy::Scoped {
                    column: "tenant_id".into(),
                    sources: vec![TenantSource::None],
                    read: AccessMode::Own,
                    write: AccessMode::None,
                    exceed_site_ceiling: false,
                    unscoped_writes: Vec::new(),
                    on_unresolved: boatramp_core::tenancy::OnUnresolved::Deny,
                }),
                ..Default::default()
            },
        };
        deploy
            .put_function(ProjectRef::DEFAULT, &function)
            .await
            .unwrap();

        // Register it as a subgraph (default Function backend) + safelist the op.
        crate::graphql_registry::publish(
            kv.as_ref(),
            "default",
            "scopeprobe",
            "type Query { items: [Item!]! }\ntype Item @key(fields: \"id\") { id: ID! }",
        )
        .await
        .unwrap();
        let query = "{ items { id } }";
        let op_hash = crate::graphql_apq::sha256_hex(query);
        kv.put(
            &format!("hapq/default/{op_hash}"),
            query.as_bytes().to_vec(),
        )
        .await
        .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage, Some(sql), None);
        rt.set_invoker(deploy.clone());
        let fed = rt
            .inner
            .as_ref()
            .unwrap()
            .federation_runner
            .get()
            .unwrap()
            .clone();
        let req = || GraphqlRequest {
            query: Some(query.to_string()),
            persisted_hash: None,
            variables: "{}".to_string(),
            operation_name: None,
            authorization: None,
        };

        // (1) Propagation: run as tenant B → the subgraph inherits B → returns ONLY B's rows.
        let runner_b = fed.scoped(
            ProjectRef::new("default"),
            vec![ScopeFact {
                axis: ScopeAxis::Tenant,
                value: SqlValue::Text("tenant_B".into()),
            }],
            None,
        );
        let body_b = String::from_utf8_lossy(&runner_b.run(req(), 0).await.unwrap()).into_owned();
        assert!(
            body_b.contains("\"b1\"") && body_b.contains("\"b2\"") && !body_b.contains("\"a1\""),
            "graphql::run propagated principal B → the subgraph read ONLY tenant B's rows: {body_b}"
        );

        // (2) Control: run with NO principal → the subgraph's own read fails closed → no rows leak
        // (the pre-v0.4.6 behavior for the empty-caller_tenant path).
        let runner_empty = fed.scoped(ProjectRef::new("default"), Vec::new(), None);
        let body_none =
            String::from_utf8_lossy(&runner_empty.run(req(), 0).await.unwrap()).into_owned();
        assert!(
            !body_none.contains("\"a1\"")
                && !body_none.contains("\"b1\"")
                && !body_none.contains("\"b2\""),
            "with NO propagated principal the subgraph fails closed — no rows leak: {body_none}"
        );

        let _ = std::fs::remove_dir_all(&sql_dir);
        println!(
            "GRAPHQL-RUN PRINCIPAL PROPAGATION OK: graphql::run carried the caller's resolved principal \
             (tenant B) to a federated subgraph sub-fetch, which resolved its own-tenancy from the \
             inherited principal and returned ONLY tenant B's rows over a real libsql engine; with no \
             principal the same sub-fetch failed closed (no rows) — the async lane can drive a \
             tenant-scoped supergraph read/write with no request bearer, symmetric to emit::invoke"
        );
    }

    /// Gap 1 live gate (v0.4.7): the external `/graphql` federation gateway serves a **target-tenant**
    /// field on a **WASM subgraph** — the gateway resolves `B` per fetch (domain source) and FORCES a
    /// `HostTenancy::target` binding onto the subgraph FUNCTION invocation via `invoke_target`, so the
    /// guest's own `sql` is confined to `tenant = B AND <public subset>`. Drives the REAL
    /// `BackendRouter` → `invoke_target` → engine over the REAL libsql-backed probe: a request whose
    /// routed domain resolves tenant B returns ONLY B's PUBLIC rows (never A's, never B's PRIVATE
    /// rows); with no resolved target it fails closed. `#[ignore]`d (heavy libsql battery; former static-musl concurrency bug now fixed); the
    /// CI job runs it on the static-musl target + greps the marker.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "heavy libsql battery; run on the static-musl target in the CI gateway-target gate (libsql 0.10.0 fixes the former static-musl connection double-free)"]
    async fn gateway_forces_target_confinement_onto_a_wasm_subgraph() {
        use boatramp_core::deploy::{DeployStore, sha256_hex};
        use boatramp_core::function::{
            Function, FunctionConfig, FunctionVersion, Lifecycle, Owner,
        };
        use boatramp_core::project::ProjectRef;
        use boatramp_core::sql::{SqlBackends, SqlValue};
        use boatramp_core::tenancy::{
            AccessMode, PublicPredicate, PublicSubset, PublicTerm, TableScope, Tenancy,
            TenancySchema, TenantSource,
        };
        use boatramp_handlers::{HandlerEngine, Limits};

        // The SAME compiled probe as the propagation gate — its `items` field runs
        // `SELECT id FROM items WHERE {scope}`. Under a FORCED TARGET binding the host neutralises
        // `{scope}` to `1=1` and AST-rewrites the statement to confine `items` to `tenant = B AND
        // <public predicate>` — so the probe's own declared tenancy is irrelevant (the gateway forces
        // the target); the fixture needs no change.
        const PROBE: &[u8] = include_bytes!("../tests/fixtures/graphql-scope-probe.wasm");

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        // Seed the probe's OWN function DB with A's row + B's PUBLIC and PRIVATE rows, so the gate
        // proves BOTH the tenant confinement (no A) AND the public-subset confinement (no B-private).
        let sql_dir = std::env::temp_dir().join(format!("br-gwtarget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sql_dir);
        let backends = boatramp_storage::LibsqlSqlBackends::local(&sql_dir);
        let db = backends
            .database("default", "fn/scopeprobe", "")
            .await
            .unwrap();
        {
            let mut tx = db.begin().await.unwrap();
            tx.execute(
                "CREATE TABLE items (id TEXT PRIMARY KEY, tenant_id TEXT, published INTEGER)",
                &[],
            )
            .await
            .unwrap();
            for (id, tenant, published) in [
                ("a_pub", "tenant_A", 1),
                ("b_pub", "tenant_B", 1),
                ("b_priv", "tenant_B", 0),
            ] {
                tx.execute(
                    "INSERT INTO items (id, tenant_id, published) VALUES (?1, ?2, ?3)",
                    &[
                        SqlValue::Text(id.into()),
                        SqlValue::Text(tenant.into()),
                        SqlValue::Integer(published),
                    ],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        let sql: Arc<dyn SqlBackends> = Arc::new(backends);

        // Deploy the probe as a subgraph FUNCTION (its Scoped-own config is bypassed under a forced
        // target — the composed SDL field's target class is the authority).
        let hash = sha256_hex(PROBE);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(PROBE)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let function = Function {
            name: "scopeprobe".into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: FunctionConfig {
                imports: vec!["sql".into()],
                tenancy: Some(Tenancy::Scoped {
                    column: "tenant_id".into(),
                    sources: vec![TenantSource::None],
                    read: AccessMode::Own,
                    write: AccessMode::None,
                    exceed_site_ceiling: false,
                    unscoped_writes: Vec::new(),
                    on_unresolved: boatramp_core::tenancy::OnUnresolved::Deny,
                }),
                ..Default::default()
            },
        };
        deploy
            .put_function(ProjectRef::DEFAULT, &function)
            .await
            .unwrap();

        // Compose a supergraph whose `items` field is a TARGET field (via the routed domain), plan
        // the op, and build a router with the host-trusted target inputs resolving B = "tenant_B".
        let sdl = "type Query { items: [Item!]! @tenant(scope: target, via: [domain], public: \"items\") }\n\
                   type Item @key(fields: \"id\") { id: ID! }";
        let sg = crate::graphql_federation::compose(&[("scopeprobe".into(), sdl.into())]).unwrap();
        let plan = crate::graphql_plan::plan("{ items { id } }", &sg, None).unwrap();

        let mut schema = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: std::collections::BTreeMap::from([("items".into(), TableScope::Tenant)]),
            ..Default::default()
        };
        schema.public_subsets.insert(
            "items".into(),
            PublicSubset {
                predicate: PublicPredicate {
                    terms: vec![PublicTerm::Cmp {
                        column: "published".into(),
                        op: boatramp_core::tenancy::PublicCmp::Eq,
                        value: boatramp_core::tenancy::PublicLiteral::Int(1),
                    }],
                },
                world_public: true,
                listable: true,
            },
        );

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage, Some(sql), None);
        rt.set_invoker(deploy.clone());
        let inner = rt.inner.as_ref().unwrap();
        let invoker = inner.invoker.get().unwrap().clone();

        let make_router = |domain: Option<&str>| {
            crate::graphql_gateway::BackendRouter::new(
                invoker.scoped(ProjectRef::new("default"), Vec::new(), None),
                "default".to_string(),
                inner.sql.clone(),
                std::collections::BTreeMap::new(),
                None,
            )
            .with_target_inputs(Some(crate::graphql_gateway::TargetInputs {
                schema: Arc::new(schema.clone()),
                domain_context: domain.map(str::to_string),
                target_handle: None,
                capability_anchor: None,
                project_incarnation: boatramp_core::project::DEFAULT_INCARNATION.into(),
                honour_unbound: true,
            }))
        };

        // (1) Domain resolves B → the forced target confines the wasm subgraph to B's PUBLIC rows.
        let router_b = make_router(Some("tenant_B"));
        let out_b = crate::graphql_gateway::execute(&plan, &router_b, &serde_json::json!({})).await;
        let body_b = out_b.to_string();
        assert!(
            body_b.contains("\"b_pub\"")
                && !body_b.contains("\"b_priv\"")
                && !body_b.contains("\"a_pub\""),
            "gateway forced target B onto the wasm subgraph → ONLY B's PUBLIC row (b_pub), never B's \
             private row nor A's: {body_b}"
        );

        // (2) No resolved target (no domain, no capability, no handle) → fail closed, no rows.
        let router_none = make_router(None);
        let out_none =
            crate::graphql_gateway::execute(&plan, &router_none, &serde_json::json!({})).await;
        let body_none = out_none.to_string();
        assert!(
            !body_none.contains("\"a_pub\"")
                && !body_none.contains("\"b_pub\"")
                && !body_none.contains("\"b_priv\""),
            "with no resolved target the wasm-subgraph target fetch fails closed — no rows: {body_none}"
        );

        let _ = std::fs::remove_dir_all(&sql_dir);
        println!(
            "GATEWAY WASM-TARGET OK: the /graphql gateway resolved target tenant B from the routed \
             domain and FORCED a HostTenancy::target binding onto the wasm subgraph invocation \
             (invoke_target), confining the guest's own SQL to tenant=B AND published=1 over a real \
             libsql engine — returned ONLY B's public row (b_pub), never B's private row (b_priv) nor \
             tenant A's (a_pub); with no resolved target the fetch failed closed"
        );
    }

    /// **Live gate (v0.4.11):** the EXTERNAL `/graphql` federation gateway propagates the caller's
    /// resolved OWN principal to a WASM subgraph fetch, so a post-P48 host-forced `own` read reached
    /// through the gateway returns the CALLER's tenant rows instead of failing closed (the
    /// production topology: an authed console query fans across `own`-scoped wasm subgraphs). Drives
    /// the REAL `BackendRouter` → invoke → engine over the REAL libsql-backed probe (its `items`
    /// field is `own`-scoped via `{scope}`): caller principal = tenant B ⇒ ONLY B's rows; an EMPTY
    /// principal (anon) ⇒ fail closed (the pre-v0.4.11 bug — every federated `own` read returned
    /// nothing). `#[ignore]`d (heavy libsql battery; former static-musl concurrency bug now fixed); the CI job runs it on the static-musl target
    /// + greps the marker.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "heavy libsql battery; run on the static-musl target in the CI gateway-own-propagation gate (libsql 0.10.0 fixes the former static-musl connection double-free)"]
    async fn gateway_propagates_caller_own_principal_to_a_wasm_subgraph() {
        use boatramp_core::deploy::{DeployStore, sha256_hex};
        use boatramp_core::function::{
            Function, FunctionConfig, FunctionVersion, Lifecycle, Owner,
        };
        use boatramp_core::project::ProjectRef;
        use boatramp_core::sql::{SqlBackends, SqlValue};
        use boatramp_core::tenancy::{AccessMode, ScopeAxis, Tenancy, TenantSource};
        use boatramp_handlers::{HandlerEngine, Limits, ScopeFact};

        // The SAME compiled probe — its `items` field runs `SELECT id FROM items WHERE {scope}`. On
        // the INHERITED (own) path the host injects the caller's principal into `{scope}`, so the
        // response reveals which tenant the gateway propagated (and fails closed with none).
        const PROBE: &[u8] = include_bytes!("../tests/fixtures/graphql-scope-probe.wasm");

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        let sql_dir = std::env::temp_dir().join(format!("br-gwown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sql_dir);
        let backends = boatramp_storage::LibsqlSqlBackends::local(&sql_dir);
        let db = backends
            .database("default", "fn/scopeprobe", "")
            .await
            .unwrap();
        {
            let mut tx = db.begin().await.unwrap();
            tx.execute(
                "CREATE TABLE items (id TEXT PRIMARY KEY, tenant_id TEXT)",
                &[],
            )
            .await
            .unwrap();
            for (id, tenant) in [("a1", "tenant_A"), ("b1", "tenant_B"), ("b2", "tenant_B")] {
                tx.execute(
                    "INSERT INTO items (id, tenant_id) VALUES (?1, ?2)",
                    &[SqlValue::Text(id.into()), SqlValue::Text(tenant.into())],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        let sql: Arc<dyn SqlBackends> = Arc::new(backends);

        // Deploy the probe as an `own`-scoped subgraph FUNCTION (source `None` — on the inherited
        // path the principal comes from the caller, not a declared source).
        let hash = sha256_hex(PROBE);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(PROBE)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let function = Function {
            name: "scopeprobe".into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: FunctionConfig {
                imports: vec!["sql".into()],
                tenancy: Some(Tenancy::Scoped {
                    column: "tenant_id".into(),
                    sources: vec![TenantSource::None],
                    read: AccessMode::Own,
                    write: AccessMode::None,
                    exceed_site_ceiling: false,
                    unscoped_writes: Vec::new(),
                    on_unresolved: boatramp_core::tenancy::OnUnresolved::Deny,
                }),
                ..Default::default()
            },
        };
        deploy
            .put_function(ProjectRef::DEFAULT, &function)
            .await
            .unwrap();

        // A PLAIN (own) supergraph — no `@tenant(scope: target)` — so the fetch takes the ordinary
        // inherited-principal `invoke` path (not `invoke_target`).
        let sdl = "type Query { items: [Item!]! }\ntype Item @key(fields: \"id\") { id: ID! }";
        let sg = crate::graphql_federation::compose(&[("scopeprobe".into(), sdl.into())]).unwrap();
        let plan = crate::graphql_plan::plan("{ items { id } }", &sg, None).unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage, Some(sql), None);
        rt.set_invoker(deploy.clone());
        let inner = rt.inner.as_ref().unwrap();
        let invoker = inner.invoker.get().unwrap().clone();

        // The exact construction `federation_gateway` performs: a BackendRouter over an invoker
        // scoped to the caller's OWN principal (v0.4.11 — previously `Vec::new()`).
        let make_router = |facts: Vec<ScopeFact>| {
            crate::graphql_gateway::BackendRouter::new(
                invoker.scoped(ProjectRef::new("default"), facts, None),
                "default".to_string(),
                inner.sql.clone(),
                std::collections::BTreeMap::new(),
                None,
            )
        };

        // (1) Caller principal = tenant B → the wasm subgraph inherits B → returns ONLY B's rows.
        let router_b = make_router(vec![ScopeFact {
            axis: ScopeAxis::Tenant,
            value: SqlValue::Text("tenant_B".into()),
        }]);
        let body_b = crate::graphql_gateway::execute(&plan, &router_b, &serde_json::json!({}))
            .await
            .to_string();
        assert!(
            body_b.contains("\"b1\"") && body_b.contains("\"b2\"") && !body_b.contains("\"a1\""),
            "gateway propagated principal B → the wasm subgraph read ONLY tenant B's rows: {body_b}"
        );

        // (2) Empty principal (anonymous) → the own fetch fails closed — no rows, anon NOT widened.
        let router_anon = make_router(Vec::new());
        let body_anon =
            crate::graphql_gateway::execute(&plan, &router_anon, &serde_json::json!({}))
                .await
                .to_string();
        assert!(
            !body_anon.contains("\"a1\"")
                && !body_anon.contains("\"b1\"")
                && !body_anon.contains("\"b2\""),
            "with an empty principal the wasm-subgraph own fetch fails closed — no rows: {body_anon}"
        );

        let _ = std::fs::remove_dir_all(&sql_dir);
        println!(
            "GATEWAY OWN-PROPAGATION OK: the /graphql gateway propagated the caller's resolved OWN \
             principal (tenant B) to a wasm subgraph fetch, which scoped its own read to the \
             inherited principal and returned ONLY tenant B's rows over a real libsql engine; with \
             an empty principal the same own fetch failed closed (no rows) — anon is never widened"
        );
    }

    /// v0.4.8 live gate: `scope: target_or_null` on a WASM subgraph reads `B` ⊕ the shared
    /// `NULL`-tenant **base** rows (the funnel inheritance floor), still confined to the public
    /// subset on BOTH — a base-only tenant sees the base floor, never another tenant's rows nor any
    /// private (non-public) row. Drives the REAL gateway → invoke_target → libsql over the probe.
    /// `#[ignore]`d (heavy libsql battery; former static-musl concurrency bug now fixed); the CI job runs it on the static-musl target.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "heavy libsql battery; run on the static-musl target in the CI gateway-target gate (libsql 0.10.0 fixes the former static-musl connection double-free)"]
    async fn gateway_target_or_null_includes_the_shared_base() {
        use boatramp_core::deploy::{DeployStore, sha256_hex};
        use boatramp_core::function::{
            Function, FunctionConfig, FunctionVersion, Lifecycle, Owner,
        };
        use boatramp_core::project::ProjectRef;
        use boatramp_core::sql::{SqlBackends, SqlValue};
        use boatramp_core::tenancy::{
            AccessMode, PublicPredicate, PublicSubset, PublicTerm, TableScope, Tenancy,
            TenancySchema, TenantSource,
        };
        use boatramp_handlers::{HandlerEngine, Limits};

        const PROBE: &[u8] = include_bytes!("../tests/fixtures/graphql-scope-probe.wasm");

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        let sql_dir = std::env::temp_dir().join(format!("br-gwton-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sql_dir);
        let backends = boatramp_storage::LibsqlSqlBackends::local(&sql_dir);
        let db = backends
            .database("default", "fn/scopeprobe", "")
            .await
            .unwrap();
        {
            let mut tx = db.begin().await.unwrap();
            tx.execute(
                "CREATE TABLE items (id TEXT PRIMARY KEY, tenant_id TEXT, published INTEGER)",
                &[],
            )
            .await
            .unwrap();
            // base_pub: shared floor (NULL tenant, public) → visible. base_priv: NULL but NOT public
            // → excluded (the subset conjoins the base too). b_pub: B public → visible. b_priv: B
            // private → excluded. a_pub: another tenant → excluded (never A's rows).
            for (id, tenant, published) in [
                ("base_pub", None, 1),
                ("base_priv", None, 0),
                ("b_pub", Some("tenant_B"), 1),
                ("b_priv", Some("tenant_B"), 0),
                ("a_pub", Some("tenant_A"), 1),
            ] {
                tx.execute(
                    "INSERT INTO items (id, tenant_id, published) VALUES (?1, ?2, ?3)",
                    &[
                        SqlValue::Text(id.into()),
                        tenant
                            .map(|t| SqlValue::Text(t.into()))
                            .unwrap_or(SqlValue::Null),
                        SqlValue::Integer(published),
                    ],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        let sql: Arc<dyn SqlBackends> = Arc::new(backends);

        let hash = sha256_hex(PROBE);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(PROBE)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let function = Function {
            name: "scopeprobe".into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: FunctionConfig {
                imports: vec!["sql".into()],
                tenancy: Some(Tenancy::Scoped {
                    column: "tenant_id".into(),
                    sources: vec![TenantSource::None],
                    read: AccessMode::Own,
                    write: AccessMode::None,
                    exceed_site_ceiling: false,
                    unscoped_writes: Vec::new(),
                    on_unresolved: boatramp_core::tenancy::OnUnresolved::Deny,
                }),
                ..Default::default()
            },
        };
        deploy
            .put_function(ProjectRef::DEFAULT, &function)
            .await
            .unwrap();

        // The funnel field: `scope: target_or_null` — base⊕B.
        let sdl = "type Query { items: [Item!]! @tenant(scope: target_or_null, via: [domain], public: \"items\") }\n\
                   type Item @key(fields: \"id\") { id: ID! }";
        let sg = crate::graphql_federation::compose(&[("scopeprobe".into(), sdl.into())]).unwrap();
        let plan = crate::graphql_plan::plan("{ items { id } }", &sg, None).unwrap();

        let mut schema = TenancySchema {
            default_tenant_key: "tenant_id".into(),
            tables: std::collections::BTreeMap::from([("items".into(), TableScope::Tenant)]),
            ..Default::default()
        };
        schema.public_subsets.insert(
            "items".into(),
            PublicSubset {
                predicate: PublicPredicate {
                    terms: vec![PublicTerm::Cmp {
                        column: "published".into(),
                        op: boatramp_core::tenancy::PublicCmp::Eq,
                        value: boatramp_core::tenancy::PublicLiteral::Int(1),
                    }],
                },
                world_public: true,
                listable: true,
            },
        );

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage, Some(sql), None);
        rt.set_invoker(deploy.clone());
        let inner = rt.inner.as_ref().unwrap();
        let router = crate::graphql_gateway::BackendRouter::new(
            inner.invoker.get().unwrap().clone().scoped(
                ProjectRef::new("default"),
                Vec::new(),
                None,
            ),
            "default".to_string(),
            inner.sql.clone(),
            std::collections::BTreeMap::new(),
            None,
        )
        .with_target_inputs(Some(crate::graphql_gateway::TargetInputs {
            schema: Arc::new(schema),
            domain_context: Some("tenant_B".into()),
            target_handle: None,
            capability_anchor: None,
            project_incarnation: boatramp_core::project::DEFAULT_INCARNATION.into(),
            honour_unbound: true,
        }));

        let out = crate::graphql_gateway::execute(&plan, &router, &serde_json::json!({})).await;
        let body = out.to_string();
        assert!(
            body.contains("\"base_pub\"") && body.contains("\"b_pub\""),
            "target_or_null returned B's public row AND the shared base floor: {body}"
        );
        assert!(
            !body.contains("\"base_priv\"")
                && !body.contains("\"b_priv\"")
                && !body.contains("\"a_pub\""),
            "the public subset confines BOTH B and base (no base_priv, no b_priv), and no other \
             tenant's rows (no a_pub): {body}"
        );

        let _ = std::fs::remove_dir_all(&sql_dir);
        println!(
            "GATEWAY TARGET-OR-NULL OK: scope:target_or_null on a wasm subgraph read tenant B's \
             public row (b_pub) PLUS the shared NULL-tenant base floor (base_pub), each confined to \
             published=1 — never B's private row (b_priv), never a non-public base row (base_priv), \
             never another tenant's row (a_pub); the base-only funnel keeps its inheritance floor"
        );
    }

    /// deploy-resilience #1b/#3 live gate (v0.4.22): the accept-then-validate async deploy path,
    /// exercised over the REAL wasm engine + REAL libsql, proves the load-bearing invariant that a
    /// component which does not fully validate NEVER becomes the served `active` and NEVER serves —
    /// and that the batch compose validates-before-promoting. Concretely:
    ///   A. an async deploy of a component that fails to compile returns `Failed`, leaves the live
    ///      function's `active` pointer untouched, and the previously-active version keeps serving
    ///      real traffic through the gateway; the supergraph still composes.
    ///   B. a valid async deploy reaches `Active` and only THEN is `active` flipped to it.
    ///   C. a batch compose of N staged subgraphs promotes them with exactly ONE version bump; a
    ///      batch that does not compose promotes NOTHING and leaves the live set + version intact.
    /// `#[ignore]`d (formerly segfaulted under the static-musl test binary (now fixed: exec-serialization)); the CI
    /// deploy-resilience gate runs it on the static-musl target and greps the success marker, so a
    /// silent skip fails the job.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "heavy libsql battery; run on the static-musl target in the CI deploy-resilience gate (libsql 0.10.0 fixes the former static-musl connection double-free)"]
    async fn async_deploy_never_activates_or_serves_an_unvalidated_component() {
        use crate::function_api::{DeployStatus, run_async_deploy};
        use boatramp_core::deploy::{DeployStore, sha256_hex};
        use boatramp_core::function::{
            Function, FunctionConfig, FunctionVersion, Lifecycle, Owner,
        };
        use boatramp_core::project::ProjectRef;
        use boatramp_core::sql::{SqlBackends, SqlValue};
        use boatramp_core::tenancy::{AccessMode, ScopeAxis, Tenancy, TenantSource};
        use boatramp_handlers::{GraphqlRequest, HandlerEngine, Limits, ScopeFact};

        // The compiled subgraph probe: `items` runs `SELECT id FROM items WHERE {scope}`, so it both
        // answers `_service { sdl }` (a real subgraph) and, invoked, reveals it actually served.
        const PROBE: &[u8] = include_bytes!("../tests/fixtures/graphql-scope-probe.wasm");
        const SVC_SDL: &str =
            "type Query { items: [Item!]! }\ntype Item @key(fields: \"id\") { id: ID! }";

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        // Real per-site libsql; seed the svc function's OWN DB (`fn/svc`) with tenant B rows.
        let sql_dir = std::env::temp_dir().join(format!("br-deployres-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sql_dir);
        let backends = boatramp_storage::LibsqlSqlBackends::local(&sql_dir);
        let db = backends.database("default", "fn/svc", "").await.unwrap();
        {
            let mut tx = db.begin().await.unwrap();
            tx.execute(
                "CREATE TABLE items (id TEXT PRIMARY KEY, tenant_id TEXT)",
                &[],
            )
            .await
            .unwrap();
            for (id, tenant) in [("b1", "tenant_B"), ("b2", "tenant_B")] {
                tx.execute(
                    "INSERT INTO items (id, tenant_id) VALUES (?1, ?2)",
                    &[SqlValue::Text(id.into()), SqlValue::Text(tenant.into())],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }
        let sql: Arc<dyn SqlBackends> = Arc::new(backends);

        // Deploy the probe as function "svc", active version id "v1" (component = the probe hash).
        let hash = sha256_hex(PROBE);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(PROBE)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let svc_config = || FunctionConfig {
            imports: vec!["sql".into()],
            tenancy: Some(Tenancy::Scoped {
                column: "tenant_id".into(),
                sources: vec![TenantSource::None],
                read: AccessMode::Own,
                write: AccessMode::None,
                exceed_site_ceiling: false,
                unscoped_writes: Vec::new(),
                on_unresolved: boatramp_core::tenancy::OnUnresolved::Deny,
            }),
            ..Default::default()
        };
        let function = Function {
            name: "svc".into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: svc_config(),
        };
        deploy
            .put_function(ProjectRef::DEFAULT, &function)
            .await
            .unwrap();

        // Register it as a subgraph + safelist the gateway op, so we can prove it actually SERVES.
        crate::graphql_registry::publish(kv.as_ref(), "default", "svc", SVC_SDL)
            .await
            .unwrap();
        let query = "{ items { id } }";
        let op_hash = crate::graphql_apq::sha256_hex(query);
        kv.put(
            &format!("hapq/default/{op_hash}"),
            query.as_bytes().to_vec(),
        )
        .await
        .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = Arc::new(HandlerRuntime::new(
            engine,
            kv.clone(),
            storage,
            Some(sql),
            None,
        ));
        rt.set_invoker(deploy.clone());
        let fed = rt
            .inner
            .as_ref()
            .unwrap()
            .federation_runner
            .get()
            .unwrap()
            .clone();
        let serve_svc = || {
            let fed = fed.clone();
            async move {
                let runner = fed.scoped(
                    ProjectRef::new("default"),
                    vec![ScopeFact {
                        axis: ScopeAxis::Tenant,
                        value: SqlValue::Text("tenant_B".into()),
                    }],
                    None,
                );
                let req = GraphqlRequest {
                    query: Some(query.to_string()),
                    persisted_hash: None,
                    variables: "{}".to_string(),
                    operation_name: None,
                    authorization: None,
                };
                String::from_utf8_lossy(&runner.run(req, 0).await.unwrap()).into_owned()
            }
        };

        // Good baseline: the active v1 serves tenant B's rows through the real gateway.
        let before = serve_svc().await;
        assert!(
            before.contains("\"b1\"") && before.contains("\"b2\""),
            "baseline: the active version serves through the gateway: {before}"
        );
        let version_good =
            crate::graphql_registry::composition_version(kv.as_ref(), "default").await;
        assert!(
            crate::graphql_registry::supergraph(kv.as_ref(), "default")
                .await
                .is_ok(),
            "baseline supergraph composes"
        );

        // (A) A component that FAILS TO COMPILE must never activate nor serve. Store a blob with the
        // wasm-component preamble but junk body, then async-deploy it as a new version of "svc".
        let garbage: Vec<u8> = vec![
            0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00, 0xff, 0xff, 0xde, 0xad,
        ];
        let garbage_hash = sha256_hex(&garbage);
        let g = garbage.clone();
        let gstream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from(g)) }).boxed();
        deploy.put_blob(&garbage_hash, gstream).await.unwrap();
        let status = run_async_deploy(
            deploy.clone(),
            rt.clone(),
            "default",
            "svc",
            &garbage_hash,
            svc_config(),
            Lifecycle::Independent,
            Some(false),
            false,
            0,
        )
        .await;
        assert!(
            matches!(status, DeployStatus::Failed { .. }),
            "an uncompilable component must fail validation, got {status:?}"
        );
        // active pointer untouched...
        let f = deploy
            .get_function(ProjectRef::DEFAULT, "svc")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            f.active, "v1",
            "the failed deploy must NOT flip `active` (still the validated v1), got {}",
            f.active
        );
        assert!(
            !f.versions.iter().any(|v| v.id == garbage_hash),
            "the failed component must not even be persisted as a version"
        );
        // ...the old version still serves real traffic...
        let after = serve_svc().await;
        assert!(
            after.contains("\"b1\"") && after.contains("\"b2\""),
            "the previously-active version must keep serving after a failed deploy: {after}"
        );
        // ...and the supergraph still composes, at the unchanged version.
        assert!(
            crate::graphql_registry::supergraph(kv.as_ref(), "default")
                .await
                .is_ok(),
            "the live supergraph must still compose after a failed deploy"
        );
        assert_eq!(
            crate::graphql_registry::composition_version(kv.as_ref(), "default").await,
            version_good,
            "a failed deploy must not touch the composition version"
        );

        // (B) A VALID async deploy reaches Active and only THEN flips `active` to the validated
        // version (id == component hash). register=false keeps the already-registered subgraph.
        let status = run_async_deploy(
            deploy.clone(),
            rt.clone(),
            "default",
            "svc",
            &hash,
            svc_config(),
            Lifecycle::Independent,
            Some(false),
            false,
            0,
        )
        .await;
        assert!(
            matches!(status, DeployStatus::Active),
            "a valid component must validate to Active, got {status:?}"
        );
        let f = deploy
            .get_function(ProjectRef::DEFAULT, "svc")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            f.active, hash,
            "a valid deploy flips `active` to the validated version only after Active"
        );

        // (C) Batch compose (#3) validate-before-promote, on a fresh project.
        const ACCOUNTS: &str =
            "type Query { me: User }\ntype User @key(fields: \"id\") { id: ID! name: String }";
        const REVIEWS: &str = "type Query { topReviews: [Review] }\ntype Review { id: ID! body: String author: User }\nextend type User @key(fields: \"id\") { id: ID! @external reviews: [Review] }";
        assert_eq!(
            crate::graphql_registry::composition_version(kv.as_ref(), "batchproj").await,
            0
        );
        crate::graphql_registry::stage_subgraph(
            kv.as_ref(),
            "batchproj",
            "accounts",
            ACCOUNTS,
            "h1",
        )
        .await
        .unwrap();
        crate::graphql_registry::stage_subgraph(kv.as_ref(), "batchproj", "reviews", REVIEWS, "h2")
            .await
            .unwrap();
        // Staging alone promotes nothing.
        assert!(
            crate::graphql_registry::subgraph_names(kv.as_ref(), "batchproj")
                .await
                .is_empty()
        );
        let sg = crate::graphql_registry::compose_batch(kv.as_ref(), "batchproj")
            .await
            .unwrap();
        assert!(
            sg.entities.contains_key("User"),
            "the batch composed as a whole"
        );
        assert_eq!(
            crate::graphql_registry::subgraph_names(kv.as_ref(), "batchproj").await,
            vec!["accounts".to_string(), "reviews".to_string()]
        );
        assert_eq!(
            crate::graphql_registry::composition_version(kv.as_ref(), "batchproj").await,
            1,
            "a batch of N subgraphs bumps the composition version exactly ONCE"
        );
        // A non-composing batch promotes nothing and leaves the live set + version intact.
        crate::graphql_registry::stage_subgraph(
            kv.as_ref(),
            "batchproj",
            "clash",
            "type Review { id: ID! body: String }",
            "h3",
        )
        .await
        .unwrap();
        assert!(matches!(
            crate::graphql_registry::compose_batch(kv.as_ref(), "batchproj").await,
            Err(crate::graphql_registry::PublishError::Composition(_))
        ));
        assert_eq!(
            crate::graphql_registry::subgraph_names(kv.as_ref(), "batchproj").await,
            vec!["accounts".to_string(), "reviews".to_string()],
            "a non-composing batch must promote NOTHING"
        );
        assert_eq!(
            crate::graphql_registry::composition_version(kv.as_ref(), "batchproj").await,
            1,
            "a non-composing batch must not bump the version"
        );

        let _ = std::fs::remove_dir_all(&sql_dir);
        println!(
            "DEPLOY-RESILIENCE ASYNC/BATCH OK: over a real wasm engine + real libsql, an async \
             deploy of an uncompilable component returned Failed WITHOUT flipping `active` (the \
             validated v1 kept serving tenant B's rows through the gateway and the supergraph still \
             composed); a valid async deploy reached Active and only then flipped `active`; and a \
             batch compose promoted N staged subgraphs with exactly ONE version bump while a \
             non-composing batch promoted nothing and left the live set + version intact"
        );
    }

    /// Tenant isolation (Step 7a): the background scheduler fans out over every
    /// project, so a **non-default** project's queued async invocation is drained
    /// and metered **within that project** — never leaking into `default`. Before
    /// the fan-out the tick only ever scanned `default`, so an `acme` function's
    /// queue would never drain at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scheduler_drains_a_non_default_projects_invocation_in_its_own_tenant() {
        use crate::scheduler::{AsyncPass, ConsumerFilter, CronNow, run_scheduler_tick};
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::function::{
            Function, FunctionVersion, Invocation, InvocationStatus, InvokeMode, Lifecycle, Owner,
        };
        use boatramp_handlers::{HandlerEngine, Limits};
        use futures::StreamExt;

        const HTTP_200: &[u8] =
            include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        let hash = boatramp_core::deploy::sha256_hex(HTTP_200);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();

        // A function + a queued async invocation, both under project `acme`.
        let acme = ProjectRef::new("acme");
        let function = Function {
            name: "worker".into(),
            owner: Owner::Project("acme".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: Default::default(),
        };
        deploy.put_function(acme, &function).await.unwrap();
        let inv = Invocation {
            id: "inv1".into(),
            function: "worker".into(),
            version: "v1".into(),
            mode: InvokeMode::Async,
            status: InvocationStatus::Queued,
            idempotency_key: None,
            attempts: 0,
            lease_expires: None,
            request_b64: None,
            request_content_type: None,
            result: None,
            created: 0,
            updated: 0,
        };
        deploy.put_invocation(acme, &inv).await.unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage.clone(), None, None);
        let inner = rt.inner.as_ref().unwrap();

        // One tick: `discover_projects()` yields `["acme"]`, so the drain runs
        // under `acme`. A fixed `CronNow` (no cron to match) keeps it deterministic.
        let mut wasm_cache = std::collections::HashMap::new();
        let mut cron_state = std::collections::HashMap::new();
        let mut sweep = std::collections::HashMap::new();
        let now = CronNow {
            minute: 0,
            hour: 0,
            dom: 1,
            month: 1,
            dow: 0,
            minute_stamp: 0,
        };
        run_scheduler_tick(
            inner,
            &deploy,
            &mut wasm_cache,
            &mut cron_state,
            &mut sweep,
            now,
            ConsumerFilter::All,
            AsyncPass::Legacy,
        )
        .await
        .unwrap();

        // The drain claims + spawns the run off the tick, so poll for the
        // terminal transition rather than assuming synchronous settlement.
        let settled = poll_invocation_settled(&deploy, acme, "worker", "inv1").await;
        // The invocation settled Succeeded **in `acme`** …
        assert_eq!(settled.status, InvocationStatus::Succeeded);
        // … metered in `acme` … The drain meters only AFTER its settle CAS wins (a stale outcome is
        // never metered), so the metering write trails the observable `Succeeded` by a scheduling
        // gap that widens under contention: poll for it (same hang-guard as the settle poll).
        let mut metering = None;
        for _ in 0..600 {
            metering = deploy.get_metering(acme, "worker").await.unwrap();
            if metering.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let metering = metering.expect("the settled invocation is metered in `acme`");
        assert_eq!(metering.invocations, 1);
        // … and nothing leaked into `default` (no record, no metering there).
        assert!(
            deploy
                .get_invocation(ProjectRef::DEFAULT, "worker", "inv1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            deploy
                .get_metering(ProjectRef::DEFAULT, "worker")
                .await
                .unwrap()
                .is_none()
        );
    }

    /// Poll a durable invocation until it leaves the in-flight states — the drain
    /// spawns the run off the tick, so settlement is asynchronous. Panics on
    /// timeout so a stuck run fails the test rather than hanging it.
    #[cfg(feature = "handlers")]
    pub(crate) async fn poll_invocation_settled(
        deploy: &boatramp_core::deploy::DeployStore,
        project: ProjectRef<'_>,
        function: &str,
        id: &str,
    ) -> boatramp_core::function::Invocation {
        use boatramp_core::function::InvocationStatus;
        // Convergence hang-guard widened for the shared/contended lane (was 0..200 ≈ 10 s): a
        // CPU-bound guest run can settle well past 10 s under heavy contention — 0..600 ≈ 30 s.
        for _ in 0..600 {
            if let Some(inv) = deploy.get_invocation(project, function, id).await.unwrap()
                && matches!(
                    inv.status,
                    InvocationStatus::Succeeded | InvocationStatus::Failed
                )
            {
                return inv;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("invocation {function}/{id} never settled");
    }

    /// A `Running` invocation whose **lease has elapsed** (the node holding it
    /// crashed mid-run) is reclaimed by a later drain and runs to completion; one
    /// whose lease is still in the future is left untouched (no double-run). This
    /// is the crash-recovery guarantee that makes a large async ceiling safe.
    #[cfg(feature = "handlers")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drain_reclaims_an_expired_lease_and_skips_a_live_one() {
        use crate::scheduler::{AsyncPass, ConsumerFilter, CronNow, run_scheduler_tick};
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::function::{
            Function, FunctionVersion, Invocation, InvocationStatus, InvokeMode, Lifecycle, Owner,
        };
        use boatramp_handlers::{HandlerEngine, Limits};
        use futures::StreamExt;

        const HTTP_200: &[u8] =
            include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        let hash = boatramp_core::deploy::sha256_hex(HTTP_200);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();

        let function = Function {
            name: "worker".into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: Default::default(),
        };
        deploy
            .put_function(ProjectRef::DEFAULT, &function)
            .await
            .unwrap();

        // Two `Running` records: one already claimed by a now-dead node (lease in
        // the past), one held by a live node (lease far in the future).
        let base = Invocation {
            id: String::new(),
            function: "worker".into(),
            version: "v1".into(),
            mode: InvokeMode::Async,
            status: InvocationStatus::Running,
            idempotency_key: None,
            attempts: 1,
            lease_expires: None,
            request_b64: None,
            request_content_type: None,
            result: None,
            created: 0,
            updated: 0,
        };
        let orphan = Invocation {
            id: "orphan".into(),
            lease_expires: Some(1),
            ..base.clone()
        };
        deploy
            .put_invocation(ProjectRef::DEFAULT, &orphan)
            .await
            .unwrap();
        let live = Invocation {
            id: "live".into(),
            lease_expires: Some(u64::MAX),
            ..base.clone()
        };
        deploy
            .put_invocation(ProjectRef::DEFAULT, &live)
            .await
            .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage.clone(), None, None);
        let inner = rt.inner.as_ref().unwrap();

        let now = CronNow {
            minute: 0,
            hour: 0,
            dom: 1,
            month: 1,
            dow: 0,
            minute_stamp: 0,
        };
        let mut wasm_cache = std::collections::HashMap::new();
        let mut cron_state = std::collections::HashMap::new();
        let mut sweep = std::collections::HashMap::new();
        run_scheduler_tick(
            inner,
            &deploy,
            &mut wasm_cache,
            &mut cron_state,
            &mut sweep,
            now,
            ConsumerFilter::All,
            AsyncPass::Legacy,
        )
        .await
        .unwrap();

        // The orphan was reclaimed and ran to completion, its attempt advanced …
        let settled =
            poll_invocation_settled(&deploy, ProjectRef::DEFAULT, "worker", "orphan").await;
        assert_eq!(settled.status, InvocationStatus::Succeeded);
        assert_eq!(settled.attempts, 2, "a reclaim counts as another attempt");
        assert_eq!(
            settled.lease_expires, None,
            "a settled invocation drops its lease"
        );
        // … while the live-lease invocation was left exactly as it was.
        let live_after = deploy
            .get_invocation(ProjectRef::DEFAULT, "worker", "live")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(live_after.status, InvocationStatus::Running);
        assert_eq!(live_after.attempts, 1, "a live lease is never reclaimed");
        assert_eq!(live_after.lease_expires, Some(u64::MAX));
    }

    /// BR-TEN-1 (Critical) gate: a same-named **function** in two tenant
    /// projects must NOT share one guest kv namespace. Two functions both named
    /// `store` — one in `acme`, one in `globex` — each writes to guest kv key
    /// `hits` (via the committed `kv-counter` fixture, whose default bucket key
    /// is `hits`). We assert the writes land under DISTINCT host kv keys
    /// (`hkv/acme/fn/store/hits` vs `hkv/globex/fn/store/hits`) and that neither
    /// aliases the bare pre-project key (`hkv/fn/store/hits`). A third `store`
    /// under the reserved `default` project is asserted to keep exactly that bare
    /// key (back-compat: no data migration for a pre-project store).
    ///
    /// This is a real end-to-end kv-isolation assertion driven through the live
    /// engine (`execute_function`) with the existing `kv-counter` fixture — the
    /// preferred form over unit-testing scope construction — because that
    /// exercises the actual `build_function_bindings` scope path a guest sees.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn guest_kv_is_isolated_between_same_named_functions_in_two_projects() {
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::function::{
            Function, FunctionConfig, FunctionVersion, Lifecycle, Owner,
        };
        use boatramp_handlers::{HandlerEngine, Limits};
        use futures::StreamExt;

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        // The `kv-counter` fixture increments a "hits" counter in its default kv
        // bucket, so a single invocation writes `<scope>/hits`.
        let hash = boatramp_core::deploy::sha256_hex(KV_COUNTER);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();

        // A single `store` function definition (imports `wasi:keyvalue`); the
        // guest binding scope comes from the `project` passed to
        // `execute_function`, not from the function's `owner`, so one definition
        // suffices to prove per-tenant scoping.
        let store = Function {
            name: "store".into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.clone(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: FunctionConfig {
                imports: vec!["wasi:keyvalue".into()],
                ..Default::default()
            },
        };
        let acme = ProjectRef::new("acme");
        let globex = ProjectRef::new("globex");

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
        let inner = rt.inner.as_ref().unwrap();

        let request = || {
            axum::http::Request::builder()
                .method("GET")
                .uri("/")
                .body(axum::body::Body::empty())
                .unwrap()
        };

        // Invoke `store` in each of the two non-default projects, plus once in
        // `default`, all named identically.
        let component = store.resolve(&store.active).unwrap().to_owned();
        for project in [acme, globex, ProjectRef::DEFAULT] {
            let (response, _) = execute_function(
                inner,
                &deploy,
                project,
                &store,
                &component,
                request(),
                0,
                boatramp_handlers::Lane::Sync,
                crate::function_runtime::FnTenant::Request,
            )
            .await;
            assert!(response.status().is_success(), "invocation should succeed");
        }

        // The three writes landed under THREE distinct host kv keys — EVERY project is
        // project-qualified, including the reserved `default` (v0.31.0 Finding 8: `default/fn/…`).
        assert_eq!(
            kv.get("hkv/acme/fn/store/hits").await.unwrap(),
            Some(b"1".to_vec()),
            "acme's write must be tenant-qualified"
        );
        assert_eq!(
            kv.get("hkv/globex/fn/store/hits").await.unwrap(),
            Some(b"1".to_vec()),
            "globex's write must be tenant-qualified"
        );
        assert_eq!(
            kv.get("hkv/default/fn/store/hits").await.unwrap(),
            Some(b"1".to_vec()),
            "the default project is now the two-segment `default/…` scope, disjoint from the others"
        );
        // Sanity: had the fix regressed, all three would have collided on the
        // bare key and it would read "3", not "1".
    }

    /// The cron driver: a due cron fires its route (loopback), once per
    /// matching minute (dedup), and with `overlap: Skip` a fire is skipped while
    /// a previous one is still running.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scheduler_fires_crons_with_dedup_and_overlap_skip() {
        use boatramp_core::config::{
            CronConfig, DeployConfig, HandlerConfig, HandlersSiteConfig, Overlap, SiteConfig,
        };
        use boatramp_core::deploy::{DeployStore, FileEntry, Manifest};
        use boatramp_handlers::{HandlerEngine, Limits};
        use futures::StreamExt;
        use std::sync::atomic::Ordering;

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        let hash = boatramp_core::deploy::sha256_hex(KV_COUNTER);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let mut files = std::collections::BTreeMap::new();
        files.insert(
            "counter.wasm".to_string(),
            FileEntry {
                hash: hash.clone(),
                size: KV_COUNTER.len() as u64,
                content_type: None,
                variants: std::collections::BTreeMap::new(),
            },
        );
        let manifest = Manifest {
            files,
            config: DeployConfig {
                handlers: vec![HandlerConfig {
                    verify_caller: None,
                    no_secrets: false,
                    tenancy: None,
                    token_claims: None,
                    route: "/".into(),
                    methods: Vec::new(),
                    component: "counter.wasm".into(),
                    imports: vec!["wasi:keyvalue".into()],
                    streaming: false,
                    limits: None,
                    env: std::collections::BTreeMap::new(),
                    secrets: Vec::new(),
                    invoke_targets: Vec::new(),
                    stats_topics: Vec::new(),
                    tenant_secret_names: Vec::new(),
                    upload_containers: Vec::new(),
                    blobstore_containers: Vec::new(),
                    egress_allowlist: Vec::new(),
                    dynamic_egress_hosts: Vec::new(),
                    dns_publish_zones: Vec::new(),
                    dynamic_dns_zones: Vec::new(),
                    dns_publish_ns_targets: Vec::new(),
                }],
                crons: vec![CronConfig {
                    schedule: "* * * * *".into(),
                    route: "/".into(),
                    overlap: Overlap::Skip,
                    run_as: boatramp_core::config::CronRunAs::Unauthenticated,
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "blog",
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .allow_imports(vec!["wasi:keyvalue".into()])
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
        let inner = rt.inner.clone().unwrap();
        let mut wasm = std::collections::HashMap::new();
        let mut crons = std::collections::HashMap::new();
        let mut sweep = std::collections::HashMap::new();
        let at = |stamp| CronNow {
            minute: 0,
            hour: 0,
            dom: 1,
            month: 1,
            dow: 0,
            minute_stamp: stamp,
        };

        // Fires once for the minute.
        let (_, handles) = run_scheduler_tick(
            &inner,
            &deploy,
            &mut wasm,
            &mut crons,
            &mut sweep,
            at(100),
            ConsumerFilter::All,
            AsyncPass::Legacy,
        )
        .await
        .unwrap();
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(
            kv.get("hkv/default/blog/hits").await.unwrap(),
            Some(b"1".to_vec())
        );

        // Same minute → deduped (no fire).
        let (_, handles) = run_scheduler_tick(
            &inner,
            &deploy,
            &mut wasm,
            &mut crons,
            &mut sweep,
            at(100),
            ConsumerFilter::All,
            AsyncPass::Legacy,
        )
        .await
        .unwrap();
        assert!(handles.is_empty());
        assert_eq!(
            kv.get("hkv/default/blog/hits").await.unwrap(),
            Some(b"1".to_vec())
        );

        // Next minute → fires again.
        let (_, handles) = run_scheduler_tick(
            &inner,
            &deploy,
            &mut wasm,
            &mut crons,
            &mut sweep,
            at(101),
            ConsumerFilter::All,
            AsyncPass::Legacy,
        )
        .await
        .unwrap();
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(
            kv.get("hkv/default/blog/hits").await.unwrap(),
            Some(b"2".to_vec())
        );

        // overlap=Skip: a previous fire still running → the next minute is skipped.
        // The cron dedup key is `{project}|{qualified-scope}|cron|{idx}`; v0.31.0 Finding 8 makes the
        // default project's scope the two-segment `default/blog`, so the key is
        // `default|default/blog|cron|0` (still disjoint from any other project's same-named site).
        crons
            .get("default|default/blog|cron|0")
            .unwrap()
            .running
            .store(true, Ordering::Release);
        let (_, handles) = run_scheduler_tick(
            &inner,
            &deploy,
            &mut wasm,
            &mut crons,
            &mut sweep,
            at(102),
            ConsumerFilter::All,
            AsyncPass::Legacy,
        )
        .await
        .unwrap();
        assert!(handles.is_empty());
        assert_eq!(
            kv.get("hkv/default/blog/hits").await.unwrap(),
            Some(b"2".to_vec())
        );
    }

    /// Cluster cron single-firing: with a leader gate that
    /// returns `false` (this node is not the leader), the scheduler fires **no**
    /// crons — so a cron fires on exactly one node cluster-wide.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cron_leader_gate_suppresses_crons_off_leader() {
        use boatramp_core::config::{
            CronConfig, DeployConfig, HandlerConfig, HandlersSiteConfig, Overlap, SiteConfig,
        };
        use boatramp_core::deploy::{DeployStore, FileEntry, Manifest};
        use boatramp_handlers::{HandlerEngine, Limits};
        use futures::StreamExt;

        let storage = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        let hash = boatramp_core::deploy::sha256_hex(KV_COUNTER);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let mut files = std::collections::BTreeMap::new();
        files.insert(
            "counter.wasm".to_string(),
            FileEntry {
                hash: hash.clone(),
                size: KV_COUNTER.len() as u64,
                content_type: None,
                variants: std::collections::BTreeMap::new(),
            },
        );
        let manifest = Manifest {
            files,
            config: DeployConfig {
                handlers: vec![HandlerConfig {
                    verify_caller: None,
                    no_secrets: false,
                    tenancy: None,
                    token_claims: None,
                    route: "/".into(),
                    methods: Vec::new(),
                    component: "counter.wasm".into(),
                    imports: vec!["wasi:keyvalue".into()],
                    streaming: false,
                    limits: None,
                    env: std::collections::BTreeMap::new(),
                    secrets: Vec::new(),
                    invoke_targets: Vec::new(),
                    stats_topics: Vec::new(),
                    tenant_secret_names: Vec::new(),
                    upload_containers: Vec::new(),
                    blobstore_containers: Vec::new(),
                    egress_allowlist: Vec::new(),
                    dynamic_egress_hosts: Vec::new(),
                    dns_publish_zones: Vec::new(),
                    dynamic_dns_zones: Vec::new(),
                    dns_publish_ns_targets: Vec::new(),
                }],
                crons: vec![CronConfig {
                    schedule: "* * * * *".into(),
                    route: "/".into(),
                    overlap: Overlap::Skip,
                    run_as: boatramp_core::config::CronRunAs::Unauthenticated,
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "blog",
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .allow_imports(vec!["wasi:keyvalue".into()])
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
        // This node is "not the leader" — gate returns false.
        rt.set_cron_leader_gate(Arc::new(|| false));
        let inner = rt.inner.clone().unwrap();
        let mut wasm = std::collections::HashMap::new();
        let mut crons = std::collections::HashMap::new();
        let mut sweep = std::collections::HashMap::new();
        let now = CronNow {
            minute: 0,
            hour: 0,
            dom: 1,
            month: 1,
            dow: 0,
            minute_stamp: 100,
        };

        let (_, handles) = run_scheduler_tick(
            &inner,
            &deploy,
            &mut wasm,
            &mut crons,
            &mut sweep,
            now,
            ConsumerFilter::All,
            AsyncPass::Legacy,
        )
        .await
        .unwrap();
        // No cron fired (a follower); the counter was never written.
        assert!(handles.is_empty(), "a non-leader must not fire crons");
        assert_eq!(kv.get("hkv/default/blog/hits").await.unwrap(), None);
    }

    /// Gap 4a: `project_tenancy_knobs` returns the operator's per-project override for a listed
    /// project and falls back to the node base for any unlisted project — the runtime half of
    /// per-project posture (the resolution half is `security::per_project_override_*`).
    #[tokio::test]
    async fn project_tenancy_knobs_override_wins_else_node_base() {
        use boatramp_core::security::ResolvedProjectTenancy;
        use boatramp_handlers::{HandlerEngine, Limits};

        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        let storage: Arc<dyn boatramp_core::Storage> = Arc::new(MemStorage::default());
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        // Node base: strict multi-tenant (declaration required, no cross-tenant `all`).
        rt.set_tenancy_posture(true, false);
        // One project relaxes cross-tenant (its `all` twins) while KEEPING strict declaration.
        let mut overrides = std::collections::BTreeMap::new();
        overrides.insert(
            "preview".to_string(),
            ResolvedProjectTenancy {
                require_tenancy_declaration: true,
                allow_cross_tenant_db: true,
                capability_max_ttl_secs: Some(1800),
            },
        );
        rt.set_project_tenancy_overrides(overrides);
        let inner = rt.inner.as_ref().unwrap();

        // Listed project → the override.
        let p = inner.project_tenancy_knobs("preview");
        assert!(p.require_tenancy_declaration);
        assert!(p.allow_cross_tenant_db);
        assert_eq!(p.capability_max_ttl_secs, Some(1800));
        // Unlisted project → the node base (strict, no cross-tenant, no minting wired).
        let b = inner.project_tenancy_knobs("prod");
        assert!(b.require_tenancy_declaration);
        assert!(!b.allow_cross_tenant_db);
        assert_eq!(b.capability_max_ttl_secs, None);
    }

    /// Named SQL binding dispatch through the real `build_bindings` + a real (libsql) provider:
    /// the granted databases in the resulting `Bindings` are exactly what the per-handler grant
    /// grammar allows, with the site as the ceiling. This is the config→dispatch→backends half of
    /// the tenant-isolation story (the guest-open half is the binding layer's
    /// `two_named_databases_are_independent`; a full guest `open("named")` e2e needs a wasm
    /// fixture and is a live-validation follow-up).
    #[tokio::test]
    async fn build_bindings_dispatches_named_sql_databases_with_least_privilege() {
        use boatramp_core::config::HandlersSiteConfig;
        use boatramp_core::project::ProjectRef;
        use boatramp_handlers::{HandlerEngine, Limits};

        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        let storage: Arc<dyn boatramp_core::Storage> = Arc::new(MemStorage::default());
        // A real per-site libsql provider (opens a distinct database per name).
        let sql_dir =
            std::env::temp_dir().join(format!("boatramp-named-sql-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sql_dir);
        let sql: Arc<dyn boatramp_core::sql::SqlBackends> =
            Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
        let inner = rt.inner.as_ref().unwrap();

        // The site exposes the default + two named databases — the ceiling. It declares tenancy
        // Disabled (this test is about named-sql dispatch, not tenancy) so the fail-closed
        // default posture (require a declaration) admits it.
        let site = HandlersSiteConfig::builder()
            .enabled(true)
            .allow_imports(vec![
                "sql".into(),
                "sql:product".into(),
                "sql:privileged".into(),
            ])
            .tenancy(Some(boatramp_core::tenancy::Tenancy::Disabled))
            .build();
        let env = std::collections::BTreeMap::new();
        let build = |imports: &[&str]| {
            let imports: Vec<String> = imports.iter().copied().map(String::from).collect();
            let site = &site;
            let env = &env;
            async move {
                crate::handler_dispatch::build_bindings(
                    inner,
                    ProjectRef::new("default"),
                    "shop",
                    "shop",
                    None,
                    &imports,
                    site,
                    env,
                    &[],
                    &[],
                    // Tenant-secret name allowlist (task #493): empty ⇒ deny-all.
                    &[],
                    // Blob-upload container allowlist (S3 ingress): empty ⇒ deny-all.
                    &[],
                    // Plain-`wasi:blobstore` container allowlist (tenant confinement): empty ⇒ permissive here.
                    &[],
                    // Outbound-TCP `egress_allowlist` (gated `wasi:sockets`): empty ⇒ deny-all.
                    &[],
                    // DYNAMIC egress host allowlist (BR-REQ-2): empty ⇒ runtime-host path deny-all.
                    &[],
                    // `dns-publish` writable-zone allowlist (cap-req #24 WS3): empty ⇒ deny-all.
                    &[],
                    // runtime-registerable zone-root allowlist (cap-req #31): empty ⇒ deny-all.
                    &[],
                    // `dns-publish` NS-target allowlist (MEDIUM-3): empty ⇒ deny-all under `allowlist`.
                    &[],
                    // Per-guest secret allowlist (task #492): empty ⇒ the whole site pool.
                    &[],
                    // no_secrets (Ask B-3 B): false ⇒ unchanged.
                    false,
                    0,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    false,
                    None,
                    None,
                    None,
                    None,
                    crate::handler_dispatch::InvocationOrigin::route(""),
                )
                .await
                .expect("no secrets → resolves")
                .sql_database_names()
            }
        };

        // Least-privilege: a handler asking only for the default + product gets exactly those —
        // never `privileged`, even though the site exposes it.
        assert_eq!(build(&["sql", "sql:product"]).await, vec!["", "product"]);
        // A wildcard handler gets every name the site exposes (default via bare `sql` + all named).
        assert_eq!(
            build(&["sql", "sql:*"]).await,
            vec!["", "privileged", "product"]
        );
        // Fail-closed: requesting a name the site does not expose grants nothing.
        assert!(build(&["sql:secret"]).await.is_empty());
        // No bare `sql` → the default `""` database is not granted either.
        assert_eq!(build(&["sql:product"]).await, vec!["product"]);

        let _ = std::fs::remove_dir_all(&sql_dir);
    }

    /// **Managed-dependency readiness gate (v0.4.19).** A component whose required host-managed
    /// database is still starting must NOT run into a confusing `orm: sql database "" not granted`
    /// (the post-mortem). Driven through the real `build_bindings` with a fake `SqlBackends`:
    ///   * a MANAGED db that is not ready (`SqlError::Unavailable`) → `BindingsError::NotReady` (the
    ///     caller renders a retryable 503 + `Retry-After`), fail-closed — the guest never runs;
    ///   * a db that is only a moment from ready (Unavailable then Ok) → the short readiness retry
    ///     catches it → the binding is granted (no 503);
    ///   * an external/local db down (`SqlError::Other`) → logged + SKIPPED, the request still runs
    ///     (per-DB resilience preserved — NOT gated);
    ///   * `sql_starting_response` is a 503 carrying `Retry-After`.
    #[tokio::test]
    async fn managed_dependency_not_ready_gates_with_a_retryable_503() {
        use crate::handler_dispatch::{BindingsError, build_bindings};
        use boatramp_core::config::HandlersSiteConfig;
        use boatramp_core::project::ProjectRef;
        use boatramp_core::sql::{SqlBackend, SqlBackends, SqlError};
        use boatramp_handlers::{HandlerEngine, Limits};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // What the fake provider's `database()` yields (per call, in order for the retry case).
        enum Outcome {
            Unavailable,       // managed DB still starting → gate
            Other,             // external/local DB down → skip (resilience)
            Ready,             // opens fine
            UnavailableThenOk, // transient: not-ready once, then ready (exercises the retry)
        }
        struct FakeSql {
            outcome: Outcome,
            calls: AtomicUsize,
            real: Arc<dyn SqlBackend>,
        }
        #[async_trait::async_trait]
        impl SqlBackends for FakeSql {
            async fn database(
                &self,
                _project: &str,
                _site: &str,
                _name: &str,
            ) -> Result<Arc<dyn SqlBackend>, SqlError> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                match self.outcome {
                    Outcome::Unavailable => {
                        Err(SqlError::unavailable("workload has no replica yet"))
                    }
                    Outcome::Other => Err(SqlError::other("external db connection refused")),
                    Outcome::Ready => Ok(Arc::clone(&self.real)),
                    Outcome::UnavailableThenOk if n == 0 => {
                        Err(SqlError::unavailable("still initializing"))
                    }
                    Outcome::UnavailableThenOk => Ok(Arc::clone(&self.real)),
                }
            }
        }

        // A real libsql backend to hand back for the "ready" cases (never queried here).
        let sql_dir =
            std::env::temp_dir().join(format!("boatramp-readiness-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sql_dir);
        let real = boatramp_storage::LibsqlSqlBackends::local(&sql_dir)
            .database("default", "shop", "")
            .await
            .unwrap();

        // Build bindings for a handler granting the default `sql` database, tenancy Disabled (this
        // test is about the readiness gate, not tenancy), against a provider with `outcome`.
        async fn build_with(
            outcome: Outcome,
            real: &Arc<dyn SqlBackend>,
        ) -> (Result<boatramp_handlers::Bindings, BindingsError>, usize) {
            let kv: Arc<dyn boatramp_core::kv::KvStore> =
                Arc::new(boatramp_core::kv::MemoryKv::new());
            let storage: Arc<dyn boatramp_core::Storage> = Arc::new(MemStorage::default());
            let fake = Arc::new(FakeSql {
                outcome,
                calls: AtomicUsize::new(0),
                real: Arc::clone(real),
            });
            let sql: Arc<dyn SqlBackends> = fake.clone();
            let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
            let rt = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
            let inner = rt.inner.as_ref().unwrap();
            let site = HandlersSiteConfig::builder()
                .enabled(true)
                .allow_imports(vec!["sql".into()])
                .tenancy(Some(boatramp_core::tenancy::Tenancy::Disabled))
                .build();
            let imports = vec!["sql".to_string()];
            let env = std::collections::BTreeMap::new();
            let r = build_bindings(
                inner,
                ProjectRef::new("default"),
                "shop",
                "shop",
                None,
                &imports,
                &site,
                &env,
                &[],
                &[],
                // Tenant-secret name allowlist (task #493): empty ⇒ deny-all.
                &[],
                // Blob-upload container allowlist (S3 ingress): empty ⇒ deny-all.
                &[],
                // Plain-`wasi:blobstore` container allowlist (tenant confinement): empty ⇒ permissive here.
                &[],
                // Outbound-TCP `egress_allowlist` (gated `wasi:sockets`): empty ⇒ deny-all.
                &[],
                // DYNAMIC egress host allowlist (BR-REQ-2): empty ⇒ runtime-host path deny-all.
                &[],
                // `dns-publish` writable-zone allowlist (cap-req #24 WS3): empty ⇒ deny-all.
                &[],
                // runtime-registerable zone-root allowlist (cap-req #31): empty ⇒ deny-all.
                &[],
                // `dns-publish` NS-target allowlist (MEDIUM-3): empty ⇒ deny-all under `allowlist`.
                &[],
                // Per-guest secret allowlist (task #492): empty ⇒ the whole site pool.
                &[],
                // no_secrets (Ask B-3 B): false ⇒ unchanged.
                false,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
                None,
                crate::handler_dispatch::InvocationOrigin::route(""),
            )
            .await;
            (r, fake.calls.load(Ordering::SeqCst))
        }

        // (1) Managed not-ready → NotReady (retryable 503 + Retry-After). Fail-closed.
        let (r, _) = build_with(Outcome::Unavailable, &real).await;
        match r {
            Err(BindingsError::NotReady {
                retry_after_secs, ..
            }) => {
                assert!(retry_after_secs >= 1, "advertises a Retry-After");
            }
            Err(BindingsError::Refused(m)) => {
                panic!("a not-ready managed DB must gate with NotReady, got Refused({m})")
            }
            Ok(_) => panic!("a not-ready managed DB must gate, but bindings were built"),
        }

        // (2) External/local down → skipped, request still builds (per-DB resilience, NOT gated).
        let (r, _) = build_with(Outcome::Other, &real).await;
        let bindings = r.expect("a non-managed DB outage must NOT gate the whole request");
        assert!(
            !bindings.sql_database_names().contains(&String::new()),
            "the broken default DB is left ungranted (skipped), not gated"
        );

        // (3) Ready → the binding is granted.
        let (r, _) = build_with(Outcome::Ready, &real).await;
        let bindings = r.expect("a ready DB builds");
        assert!(bindings.sql_database_names().contains(&String::new()));

        // (4) Transient (not-ready then ready) → the short readiness retry catches it: granted, and
        // the provider was called twice (one retry).
        let (r, calls) = build_with(Outcome::UnavailableThenOk, &real).await;
        let bindings = r.expect("the readiness retry catches a DB a moment from ready");
        assert!(bindings.sql_database_names().contains(&String::new()));
        assert_eq!(calls, 2, "one bounded retry on Unavailable");

        // (5) The gate response is a 503 carrying Retry-After.
        let resp = crate::sql_starting_response(2);
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("2"),
            "the readiness 503 advertises Retry-After"
        );

        let _ = std::fs::remove_dir_all(&sql_dir);
        println!(
            "MANAGED-DEP READINESS GATE OK: a required managed database that is still starting gates \
             the invocation with a retryable 503 + Retry-After (fail-closed, guest never runs); a \
             brief startup blip is caught by the bounded readiness retry; an external/local DB \
             outage is skipped (per-DB resilience), never gating the whole request."
        );
    }

    /// **Consumer signed-context dispatch live gate (v0.4.17).** The site-`consumers` async lane
    /// now resolves EACH claimed message's host-sealed `signed_context` into that message's binding
    /// — the fix for the R1 producer-stamp the consumer never read (`dispatch_consumer_batch` built
    /// its bindings once, contextless). Exercised through the exact new seam
    /// (`ConsumerRebuild::bindings_for`, which every claimed message flows through) on a REAL libsql
    /// engine:
    ///   * a message carrying a VALID fleet-signed envelope for tenant `acme` resolves `acme` as the
    ///     consumer's own principal → a scoped read returns ONLY acme's row (never globex);
    ///   * an UNSEALED message (a plain background drain) resolves NO principal → the same scoped op
    ///     fails closed (`NoSource`), never runs unscoped;
    ///   * a FORGED (stranger-signed) envelope also resolves NO principal → fail closed;
    ///   * the resolved principal is the SAME value `build_bindings` threads onto an
    ///     `invoke`/`graphql::run` caller principal, so a signed-context worker drives an `own`
    ///     supergraph write on the async lane (the v0.4.6 propagation mechanism).
    #[tokio::test]
    async fn consumer_signed_context_dispatch_resolves_per_message_tenant_on_a_real_engine() {
        use crate::handler_dispatch::ConsumerRebuild;
        use boatramp_core::config::HandlersSiteConfig;
        use boatramp_core::cose::{Signer, mint_context};
        use boatramp_core::orm::{Expr, Select, SelectItem};
        use boatramp_core::sql::{Dialect, SqlBackends, SqlValue};
        use boatramp_core::tenancy::{AccessMode, Tenancy, TenantSource};
        use boatramp_handlers::{HandlerEngine, Limits, TenantAxis, TenantDenied};

        // A real per-site libsql provider; seed `notes` with an acme row and a globex row.
        let sql_dir =
            std::env::temp_dir().join(format!("boatramp-consumer-sctx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sql_dir);
        let backends = boatramp_storage::LibsqlSqlBackends::local(&sql_dir);
        let db = backends.database("default", "worker", "").await.unwrap();
        {
            let mut tx = db.begin().await.unwrap();
            tx.execute(
                "CREATE TABLE notes (id TEXT PRIMARY KEY, tenant_id TEXT, body TEXT)",
                &[],
            )
            .await
            .unwrap();
            for (id, tenant, body) in [("n1", "acme", "acme-note"), ("n2", "globex", "globex-note")]
            {
                tx.execute(
                    "INSERT INTO notes (id, tenant_id, body) VALUES (?1, ?2, ?3)",
                    &[
                        SqlValue::Text(id.into()),
                        SqlValue::Text(tenant.into()),
                        SqlValue::Text(body.into()),
                    ],
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();
        }

        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        let storage: Arc<dyn boatramp_core::Storage> = Arc::new(MemStorage::default());
        let sql: Arc<dyn boatramp_core::sql::SqlBackends> =
            Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
        // Strict multi-tenant posture: the consumer must resolve its tenant from the SIGNATURE alone
        // (the async lane carries no bearer/domain/session), and undeclared tenancy is refused.
        rt.set_tenancy_posture(true, false);
        // The fleet signer's public half is BOTH the mint key and the consumer's verify anchor.
        let signer: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        rt.set_session_signer(signer.clone());
        let stranger: Arc<dyn Signer> = Arc::new(LocalSigner::generate(TokenAlg::Es256));
        let inner = rt.inner.as_ref().unwrap();

        // The consumer declares `sources: [signed_context]` (own read+write) — the async-lane keystone.
        let tenancy = Tenancy::Scoped {
            column: "tenant_id".into(),
            sources: vec![TenantSource::SignedContext],
            read: AccessMode::Own,
            write: AccessMode::Own,
            exceed_site_ceiling: false,
            unscoped_writes: Vec::new(),
            on_unresolved: boatramp_core::tenancy::OnUnresolved::Deny,
        };
        let site = HandlersSiteConfig::builder()
            .enabled(true)
            .allow_imports(vec!["sql".into()])
            .build();
        let imports = vec!["sql".to_string()];
        let rebuild = ConsumerRebuild {
            inner,
            project: ProjectRef::new("default"),
            site: "worker",
            scope: "worker",
            imports: &imports,
            site_handlers: &site,
            tenancy: Some(&tenancy),
            token_claims: None,
            stats_topics: &[],
            tenant_secret_names: &[],
            upload_containers: &[],
            blobstore_containers: &[],
            egress_allowlist: &[],
            dns_publish_zones: &[],
            dynamic_dns_zones: &[],
            dns_publish_ns_targets: &[],
            secret_allowlist: &[],
        };

        // Force the resolved own-read scope onto a SELECT and run it on the real engine.
        async fn read_bodies(
            db: &dyn boatramp_core::sql::SqlBackend,
            scope: &boatramp_core::orm::Scope,
        ) -> Vec<String> {
            let mut q = Select {
                columns: vec![SelectItem {
                    expr: Expr::col("body"),
                    alias: None,
                }],
                ..Select::from("notes")
            };
            q.force_scope(scope).unwrap();
            let (sql, params) = q.compile(Dialect::Sqlite).unwrap();
            let mut tx = db.begin().await.unwrap();
            let rows = tx.query(&sql, &params).await.expect("query runs");
            tx.commit().await.unwrap();
            let mut out: Vec<String> = rows
                .rows
                .into_iter()
                .flatten()
                .filter_map(|v| match v {
                    SqlValue::Text(s) => Some(s),
                    _ => None,
                })
                .collect();
            out.sort();
            out
        }

        let now = boatramp_core::time::now_unix();

        // (1) SEALED: a valid fleet-signed envelope for `acme` → the consumer resolves `acme`.
        let env = mint_context("acme", None, 3600, now, signer.as_ref())
            .await
            .unwrap();
        let sealed = rebuild.bindings_for(Some(&env)).await.unwrap();
        let ht = sealed
            .resolved_tenancy()
            .expect("a signed-context consumer resolves a tenancy");
        assert_eq!(
            ht.value(),
            Some(&SqlValue::Text("acme".into())),
            "the sealed envelope's tenant is the consumer's own principal"
        );
        // The same principal `build_bindings` threads onto the invoke/graphql caller principal.
        assert!(
            ht.facts()
                .iter()
                .any(|f| f.value == SqlValue::Text("acme".into())),
            "the resolved fact carries acme (this is the graphql::run caller principal too)"
        );
        let read_scope = ht.orm_scope(TenantAxis::Read).unwrap().unwrap();
        assert_eq!(
            read_bodies(db.as_ref(), &read_scope).await,
            vec!["acme-note".to_string()],
            "the resolved tenant scopes a real engine to acme's row ONLY (never globex)"
        );
        // The write axis resolves acme too (a signed-context worker lands an `own` write on it).
        assert!(
            ht.orm_scope(TenantAxis::Write).unwrap().is_some(),
            "the write axis resolves the sealed tenant"
        );

        // (2) UNSEALED: a plain background drain carries no envelope → NO principal → fail closed.
        let plain = rebuild.bindings_for(None).await.unwrap();
        let ht = plain
            .resolved_tenancy()
            .expect("the tenancy decision is present (but factless)");
        assert!(
            ht.value().is_none(),
            "an unsealed message resolves no own tenant"
        );
        assert!(
            matches!(ht.orm_scope(TenantAxis::Read), Err(TenantDenied::NoSource)),
            "a scoped op with no resolved tenant fails closed (never runs unscoped)"
        );

        // (3) FORGED: a stranger-signed envelope fails verification → NO principal → fail closed.
        let forged = mint_context("globex", None, 3600, now, stranger.as_ref())
            .await
            .unwrap();
        let forged_b = rebuild.bindings_for(Some(&forged)).await.unwrap();
        let ht = forged_b
            .resolved_tenancy()
            .expect("the tenancy decision is present (but factless)");
        assert!(
            ht.value().is_none(),
            "a stranger-signed envelope resolves no own tenant (never masquerades as globex)"
        );
        assert!(
            matches!(ht.orm_scope(TenantAxis::Read), Err(TenantDenied::NoSource)),
            "a forged envelope fails the scoped op closed"
        );

        // (4) EXPIRED: a valid fleet signature whose envelope has already expired → NO principal →
        // fail closed (a stale producer stamp can never keep scoping the consumer past its TTL).
        let expired = mint_context(
            "acme",
            None,
            3600,
            now.saturating_sub(7200),
            signer.as_ref(),
        )
        .await
        .unwrap();
        let expired_b = rebuild.bindings_for(Some(&expired)).await.unwrap();
        let ht = expired_b
            .resolved_tenancy()
            .expect("the tenancy decision is present (but factless)");
        assert!(
            ht.value().is_none()
                && matches!(ht.orm_scope(TenantAxis::Read), Err(TenantDenied::NoSource)),
            "an expired envelope resolves no own tenant and fails the scoped op closed"
        );

        // (5) INTERLEAVING (per-message isolation across a batch): rebuild message A (acme) then a
        // DIFFERENT sealed message B (globex), and confirm each resolves to ITS OWN tenant and scopes
        // the engine to only that tenant's row — the resolve carries no state between messages, so a
        // batch mixing tenants can never cross-attribute (acme's binding is never reused for globex).
        let env_b = mint_context("globex", None, 3600, now, signer.as_ref())
            .await
            .unwrap();
        let a = rebuild.bindings_for(Some(&env)).await.unwrap();
        let b = rebuild.bindings_for(Some(&env_b)).await.unwrap();
        let ht_a = a.resolved_tenancy().unwrap();
        let ht_b = b.resolved_tenancy().unwrap();
        assert_eq!(ht_a.value(), Some(&SqlValue::Text("acme".into())));
        assert_eq!(ht_b.value(), Some(&SqlValue::Text("globex".into())));
        assert_eq!(
            read_bodies(
                db.as_ref(),
                &ht_a.orm_scope(TenantAxis::Read).unwrap().unwrap()
            )
            .await,
            vec!["acme-note".to_string()],
            "message A stays scoped to acme"
        );
        assert_eq!(
            read_bodies(
                db.as_ref(),
                &ht_b.orm_scope(TenantAxis::Read).unwrap().unwrap()
            )
            .await,
            vec!["globex-note".to_string()],
            "message B (interleaved) scopes to globex ONLY — no bleed from A's binding"
        );

        println!(
            "CONSUMER SIGNED-CONTEXT DISPATCH OK: the site-consumers async lane resolves each \
             claimed message's host-sealed signed_context per message; a valid fleet-signed \
             envelope scopes a real libsql engine to the originator's tenant ONLY, while an \
             unsealed or forged message resolves no principal and fails an own op closed (never \
             cross-tenant, never unscoped). The resolved principal is the same value that \
             propagates onto a graphql::run sub-fetch."
        );

        let _ = std::fs::remove_dir_all(&sql_dir);
    }
}

/// B10 — async-lane sharding: the CI-hard gate battery (mirrors the #478 delivery battery). Each gate
/// exercises one invariant with an injectable shard gate ([`HandlerRuntime::set_async_shard_gate`]) over
/// the atomic-CAS `MemoryKv`, so the ownership behaviors are proven deterministically without a full
/// Raft cluster (the RaftKv CAS itself is gated in `boatramp-cluster::raft` tests). The live/cluster
/// analogue prints `ASYNC-SHARD NODE-LOSS OK` (the node-loss gate below).
#[cfg(all(test, feature = "handlers"))]
mod b10_async_shard_tests {
    use super::*;
    use crate::scheduler::{AsyncPass, ConsumerFilter, CronNow, run_scheduler_tick};
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::function::{
        Function, FunctionConfig, FunctionTrigger, FunctionVersion, Invocation, InvocationStatus,
        InvokeMode, Lifecycle, Owner, TriggerKind,
    };
    use boatramp_core::kv::{KvStore, MemoryKv};
    use boatramp_core::project::ProjectRef;
    use boatramp_handlers::{HandlerEngine, Limits};
    use futures::StreamExt;
    use std::collections::HashMap;
    use std::sync::Arc;

    /// The `kv-counter` fixture increments `<scope>/hits` on each RUN — so the KV counter is an
    /// exact cluster-wide execution count (the double-execution detector).
    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    fn fixed_now() -> CronNow {
        CronNow {
            minute: 0,
            hour: 0,
            dom: 1,
            month: 1,
            dow: 0,
            minute_stamp: 0,
        }
    }

    /// A function importing `wasi:keyvalue` so each run bumps a shared, observable counter.
    fn counter_function(name: &str, hash: &str) -> Function {
        Function {
            name: name.into(),
            owner: Owner::Project("default".into()),
            versions: vec![FunctionVersion {
                id: "v1".into(),
                component: hash.to_string(),
                created: 0,
                lifecycle: Lifecycle::Independent,
            }],
            active: "v1".into(),
            aliases: Default::default(),
            config: FunctionConfig {
                imports: vec!["wasi:keyvalue".into()],
                ..Default::default()
            },
        }
    }

    fn queued(id: &str, function: &str) -> Invocation {
        Invocation {
            id: id.into(),
            function: function.into(),
            version: "v1".into(),
            mode: InvokeMode::Async,
            status: InvocationStatus::Queued,
            idempotency_key: None,
            attempts: 0,
            lease_expires: None,
            request_b64: None,
            request_content_type: None,
            result: None,
            created: 0,
            updated: 0,
        }
    }

    /// Build a runtime over a SHARED (project, storage, kv) with an explicit shard gate. Returns the
    /// runtime; the caller drives `run_scheduler_tick` against it. Multiple runtimes over ONE kv model
    /// a cluster (a shared applied store) whose ownership is dictated by each node's gate.
    async fn runtime_with_gate(
        kv: Arc<dyn KvStore>,
        storage: Arc<super::tests::MemStorage>,
        gate: crate::AsyncShardGate,
    ) -> HandlerRuntime {
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, None);
        rt.set_async_shard_gate(gate);
        rt
    }

    async fn tick(
        rt: &HandlerRuntime,
        deploy: &DeployStore,
        pass: AsyncPass,
        consumers: ConsumerFilter<'_>,
    ) {
        let inner = rt.inner.as_ref().unwrap();
        let mut wasm = HashMap::new();
        let mut crons = HashMap::new();
        let mut sweep = HashMap::new();
        run_scheduler_tick(
            inner,
            deploy,
            &mut wasm,
            &mut crons,
            &mut sweep,
            fixed_now(),
            consumers,
            pass,
        )
        .await
        .unwrap();
    }

    async fn seed_counter_function(deploy: &DeployStore, name: &str) -> String {
        let hash = boatramp_core::deploy::sha256_hex(KV_COUNTER);
        let stream: boatramp_core::ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        deploy
            .put_function(ProjectRef::DEFAULT, &counter_function(name, &hash))
            .await
            .unwrap();
        hash
    }

    async fn poll_hits(kv: &Arc<dyn KvStore>, key: &str, want: &[u8]) -> bool {
        // Convergence hang-guard widened for the shared/contended lane (was 0..200 ≈ 5 s): the guest
        // run is CPU-bound, so under heavy contention apply can lag well past 5 s — 0..1200 ≈ 30 s.
        for _ in 0..1200 {
            if kv.get(key).await.unwrap().as_deref() == Some(want) {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        false
    }

    /// GATE 1 — single-node unchanged: an unset / owns-all gate drains every function exactly as the
    /// legacy leader-gate did. (The 304 existing lib tests all run under `AsyncPass::Legacy`, so this
    /// asserts the Sharded pass with an owns-all gate is byte-for-byte equivalent — one run per queued.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gate1_single_node_owns_all_drains_normally() {
        let storage = Arc::new(super::tests::MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        seed_counter_function(&deploy, "worker").await;
        deploy
            .put_invocation(ProjectRef::DEFAULT, &queued("inv1", "worker"))
            .await
            .unwrap();

        let owns_all: crate::AsyncShardGate = Arc::new(|_key: &str| true);
        let rt = runtime_with_gate(kv.clone(), storage, owns_all).await;
        tick(&rt, &deploy, AsyncPass::Sharded, ConsumerFilter::Skip).await;

        assert!(
            poll_hits(&kv, "hkv/default/fn/worker/hits", b"1").await,
            "an owns-all shard gate drains the queued invocation exactly once (== legacy)"
        );
    }

    /// GATE 2 — CAS claim race: two racing `claim_invocation` calls on the SAME `Queued` invocation
    /// yield exactly one winner (the atomic `MemoryKv` CAS). This is the primary new mechanism.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn gate2_cas_claim_has_exactly_one_winner() {
        let storage = Arc::new(super::tests::MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        let observed = queued("inv1", "worker");
        deploy
            .put_invocation(ProjectRef::DEFAULT, &observed)
            .await
            .unwrap();

        // Whole-record-CAS invariant (B10 MEDIUM guard): `claim_invocation` compares `to_vec(observed)`
        // against the stored bytes, so the claim is sound only if an `Invocation` round-trips
        // byte-identically. Assert it here — a future non-canonical field (a map/float/`flatten`) would
        // otherwise silently make every claim's compare mismatch and starve the drain.
        let stored = serde_json::to_vec(&observed).unwrap();
        let reparsed: boatramp_core::function::Invocation =
            serde_json::from_slice(&stored).unwrap();
        assert_eq!(
            serde_json::to_vec(&reparsed).unwrap(),
            stored,
            "Invocation must serialize byte-stably for the whole-record CAS claim"
        );

        // 16 nodes all observed the same Queued record and race to claim it Running.
        let mut set = tokio::task::JoinSet::new();
        for node in 0..16u64 {
            let deploy = deploy.clone();
            let observed = observed.clone();
            set.spawn(async move {
                let mut claimed = observed.clone();
                claimed.status = InvocationStatus::Running;
                claimed.attempts = 1;
                claimed.lease_expires = Some(1_000 + node); // distinct bytes per node
                claimed.updated = 1_000 + node;
                deploy
                    .claim_invocation(ProjectRef::DEFAULT, &observed, &claimed)
                    .await
                    .unwrap()
            });
        }
        let mut wins = 0;
        while let Some(r) = set.join_next().await {
            if r.unwrap() {
                wins += 1;
            }
        }
        assert_eq!(
            wins, 1,
            "exactly one node wins the CAS claim; the rest re-scan"
        );
        let final_rec = deploy
            .get_invocation(ProjectRef::DEFAULT, "worker", "inv1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(final_rec.status, InvocationStatus::Running);
        assert_eq!(
            final_rec.attempts, 1,
            "the attempt was counted exactly once"
        );
    }

    /// GATE 3 — node-loss transition (THE gate): a function's owner "dies" and a new node takes over.
    /// Model the double-owner + no-owner windows over ONE shared kv (a shared applied store):
    ///   * double-owner: BOTH nodes' gates own the function → both drain the SAME queue → the CAS
    ///     admits exactly one run (no double-execution).
    ///   * no-owner: NEITHER node owns it (the transition gap) → the sharded fast path drains nothing,
    ///     but the UNSHARDED safety-net pass on either node still drains it (no stranding).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn gate3_node_loss_no_double_execution_and_no_stranding() {
        let storage = Arc::new(super::tests::MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        seed_counter_function(&deploy, "worker").await;

        let owns_all: crate::AsyncShardGate = Arc::new(|_| true);
        let owns_none: crate::AsyncShardGate = Arc::new(|_| false);

        // --- Double-owner window: two nodes both think they own `worker`. ---
        deploy
            .put_invocation(ProjectRef::DEFAULT, &queued("inv-a", "worker"))
            .await
            .unwrap();
        let node_a = runtime_with_gate(kv.clone(), storage.clone(), owns_all.clone()).await;
        let node_b = runtime_with_gate(kv.clone(), storage.clone(), owns_all.clone()).await;
        // Both drain the same queue concurrently — the CAS must admit exactly one run.
        let (ra, rb) = tokio::join!(
            tick(&node_a, &deploy, AsyncPass::Sharded, ConsumerFilter::Skip),
            tick(&node_b, &deploy, AsyncPass::Sharded, ConsumerFilter::Skip),
        );
        let _ = (ra, rb);
        assert!(
            poll_hits(&kv, "hkv/default/fn/worker/hits", b"1").await,
            "double-owner window: the CAS admits EXACTLY ONE execution (hits == 1)"
        );
        // Harden the detector (gate2 is the direct CAS proof; this guards the integration path): the
        // loser's CAS failed so it never spawned a run — confirm the counter STAYS exactly 1. A broken
        // claim that admitted both drainers would advance it toward 2.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert_eq!(
            kv.get("hkv/default/fn/worker/hits")
                .await
                .unwrap()
                .as_deref(),
            Some(b"1".as_ref()),
            "double-owner window: exactly one execution — the counter never reaches 2"
        );

        // --- No-owner window: neither node owns `worker` (the transition gap). ---
        deploy
            .put_invocation(ProjectRef::DEFAULT, &queued("inv-b", "worker"))
            .await
            .unwrap();
        let orphan_a = runtime_with_gate(kv.clone(), storage.clone(), owns_none.clone()).await;
        // The sharded fast path drains nothing (no owner) …
        tick(&orphan_a, &deploy, AsyncPass::Sharded, ConsumerFilter::Skip).await;
        let mid = deploy
            .get_invocation(ProjectRef::DEFAULT, "worker", "inv-b")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            mid.status,
            InvocationStatus::Queued,
            "no-owner window: the sharded fast path correctly drains nothing"
        );
        // … but the UNSHARDED safety-net pass rescues it (no stranding).
        tick(
            &orphan_a,
            &deploy,
            AsyncPass::UnshardedSafetyNet,
            ConsumerFilter::Skip,
        )
        .await;
        assert!(
            poll_hits(&kv, "hkv/default/fn/worker/hits", b"2").await,
            "no-owner window: the unsharded safety-net drains the orphaned invocation (hits now 2)"
        );

        println!(
            "ASYNC-SHARD NODE-LOSS OK: across a simulated owner handoff over a shared applied store, \
             the double-owner window admitted EXACTLY ONE execution (the CAS claim serialized two \
             concurrent drainers), and the no-owner window stranded NOTHING (the sharded fast path \
             skipped the unowned function, but the unsharded safety-net pass drained it) — no \
             double-execution and no stranding across the membership transition."
        );
    }

    /// GATE 4 — lease-expiry reclaim under sharding: a crashed owner's `Running` invocation whose
    /// lease has elapsed is reclaimed by a DIFFERENT node's drain exactly once (never double-run,
    /// never stranded). The CAS claims the expired-`Running`→`Running` transition atomically.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn gate4_lease_expiry_reclaimed_exactly_once() {
        let storage = Arc::new(super::tests::MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        seed_counter_function(&deploy, "worker").await;
        // A `Running` record whose lease elapsed long ago (owner crashed mid-run).
        let mut stuck = queued("inv1", "worker");
        stuck.status = InvocationStatus::Running;
        stuck.attempts = 1;
        stuck.lease_expires = Some(1); // unix second 1 — long past
        deploy
            .put_invocation(ProjectRef::DEFAULT, &stuck)
            .await
            .unwrap();

        // Two survivor nodes both own the function and both try to reclaim the expired lease.
        let owns_all: crate::AsyncShardGate = Arc::new(|_| true);
        let a = runtime_with_gate(kv.clone(), storage.clone(), owns_all.clone()).await;
        let b = runtime_with_gate(kv.clone(), storage.clone(), owns_all.clone()).await;
        tokio::join!(
            tick(&a, &deploy, AsyncPass::Sharded, ConsumerFilter::Skip),
            tick(&b, &deploy, AsyncPass::Sharded, ConsumerFilter::Skip),
        );
        assert!(
            poll_hits(&kv, "hkv/default/fn/worker/hits", b"1").await,
            "the expired lease is reclaimed and run EXACTLY once (hits == 1), never double-run"
        );
        let settled =
            super::tests::poll_invocation_settled(&deploy, ProjectRef::DEFAULT, "worker", "inv1")
                .await;
        assert_eq!(settled.status, InvocationStatus::Succeeded);
        assert_eq!(
            settled.attempts, 2,
            "the reclaim counted exactly one further attempt"
        );
    }

    /// GATE 5 — blob-watcher single-fire AND no-resurrection: (a) two watchers observing the SAME
    /// change (the double-owner window) enqueue exactly ONE invocation (deterministic id); (b) a
    /// re-observed change must NEVER resurrect an in-flight (`Running`) invocation back to `Queued`
    /// (the blind-`put` double-execution bug — `refire_invocation` overwrites only a terminal record);
    /// (c) after the run settles, a later change still re-fires (terminal → `Queued`), so a change is
    /// not silently dropped forever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gate5_blob_change_enqueue_is_idempotent() {
        let storage = Arc::new(super::tests::MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        seed_counter_function(&deploy, "onblob").await;
        let function = deploy
            .get_function(ProjectRef::DEFAULT, "onblob")
            .await
            .unwrap()
            .unwrap();
        let change = boatramp_core::BlobChange {
            key: "hblob/fn/onblob/data.csv".into(),
            kind: boatramp_core::BlobChangeKind::Created,
        };
        // Two watchers (old + new owner) fire the identical change concurrently.
        tokio::join!(
            crate::scheduler::enqueue_blob_invocation(
                &deploy,
                ProjectRef::DEFAULT,
                &function,
                &change,
                "hblob/fn/onblob/",
            ),
            crate::scheduler::enqueue_blob_invocation(
                &deploy,
                ProjectRef::DEFAULT,
                &function,
                &change,
                "hblob/fn/onblob/",
            ),
        );
        let invs = deploy
            .list_invocations(ProjectRef::DEFAULT, "onblob")
            .await
            .unwrap();
        assert_eq!(
            invs.len(),
            1,
            "two watchers on the same change enqueue exactly ONE invocation (deterministic id)"
        );
        let id = invs[0].id.clone();

        // (b) NO RESURRECTION (the CRITICAL fix): the invocation is CLAIMED (Running); a re-observed
        // change — a duplicate watcher event, or the other owner mid-transition — must NOT reset it to
        // `Queued`. With the old blind `put_invocation` it did (re-arming a second run); `refire_invocation`
        // overwrites only a terminal record, so an in-flight one is left untouched.
        let mut running = invs[0].clone();
        running.status = InvocationStatus::Running;
        running.attempts = 1;
        running.lease_expires = Some(u64::MAX); // never-expiring ⇒ unambiguously in-flight
        deploy
            .put_invocation(ProjectRef::DEFAULT, &running)
            .await
            .unwrap();
        crate::scheduler::enqueue_blob_invocation(
            &deploy,
            ProjectRef::DEFAULT,
            &function,
            &change,
            "hblob/fn/onblob/",
        )
        .await;
        let after = deploy
            .get_invocation(ProjectRef::DEFAULT, "onblob", &id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            after.status,
            InvocationStatus::Running,
            "a re-observed change must NOT resurrect an in-flight (Running) invocation back to Queued"
        );
        assert_eq!(
            after.attempts, 1,
            "the in-flight record is left untouched (attempts not reset)"
        );
        assert_eq!(
            deploy
                .list_invocations(ProjectRef::DEFAULT, "onblob")
                .await
                .unwrap()
                .len(),
            1,
            "still exactly one record — no duplicate enqueued"
        );

        // (c) LEGITIMATE RE-FIRE: once the run settled (`Succeeded`), a later change to the same key
        // re-fires it (terminal → `Queued`) — the change is not dropped forever.
        let mut done = after.clone();
        done.status = InvocationStatus::Succeeded;
        deploy
            .put_invocation(ProjectRef::DEFAULT, &done)
            .await
            .unwrap();
        crate::scheduler::enqueue_blob_invocation(
            &deploy,
            ProjectRef::DEFAULT,
            &function,
            &change,
            "hblob/fn/onblob/",
        )
        .await;
        let refired = deploy
            .get_invocation(ProjectRef::DEFAULT, "onblob", &id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            refired.status,
            InvocationStatus::Queued,
            "a change after the previous run settled re-fires (Succeeded → Queued)"
        );
        assert_eq!(
            refired.attempts, 0,
            "the re-fire is a fresh invocation (attempts reset)"
        );
    }

    /// GATE 6 — cron single-fire under sharding: a function-bound cron enqueues exactly one invocation
    /// across a skew pair — the OWNER fires it; the NON-OWNER (and the safety-net pass) never does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gate6_cron_fires_owner_only_never_double() {
        let storage = Arc::new(super::tests::MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        seed_counter_function(&deploy, "ticker").await;
        // A function cron that fires every minute (matches the fixed `CronNow`).
        deploy
            .put_trigger(
                ProjectRef::DEFAULT,
                "ticker",
                &FunctionTrigger {
                    id: "c0".into(),
                    kind: TriggerKind::Cron {
                        schedule: "* * * * *".into(),
                        overlap: Default::default(),
                    },
                    last_fired_minute: None,
                },
            )
            .await
            .unwrap();

        let owns_all: crate::AsyncShardGate = Arc::new(|_| true);
        let owns_none: crate::AsyncShardGate = Arc::new(|_| false);
        let owner = runtime_with_gate(kv.clone(), storage.clone(), owns_all).await;
        let nonowner = runtime_with_gate(kv.clone(), storage.clone(), owns_none).await;

        // The non-owner's sharded pass must NOT fire the cron (enqueue nothing) …
        tick(&nonowner, &deploy, AsyncPass::Sharded, ConsumerFilter::Skip).await;
        // … the safety-net pass must NOT fire crons either (no cross-node firing dedup) …
        tick(
            &owner,
            &deploy,
            AsyncPass::UnshardedSafetyNet,
            ConsumerFilter::Skip,
        )
        .await;
        assert_eq!(
            deploy
                .list_invocations(ProjectRef::DEFAULT, "ticker")
                .await
                .unwrap()
                .len(),
            0,
            "neither a non-owner nor the safety-net pass fires a cron"
        );
        // … only the OWNER's sharded pass fires it, exactly once.
        tick(&owner, &deploy, AsyncPass::Sharded, ConsumerFilter::Skip).await;
        let after_owner = deploy
            .list_invocations(ProjectRef::DEFAULT, "ticker")
            .await
            .unwrap()
            .len();
        assert_eq!(after_owner, 1, "the owner fires the cron exactly once");

        // Double-owner window: two owners both fire the SAME cron in the SAME minute (racing before
        // either persists `last_fired_minute`). The deterministic per-minute id collapses them to one
        // invocation record — so a transient double-owner never double-enqueues a scheduled fire.
        let function = deploy
            .get_function(ProjectRef::DEFAULT, "ticker")
            .await
            .unwrap()
            .unwrap();
        let before = deploy
            .list_invocations(ProjectRef::DEFAULT, "ticker")
            .await
            .unwrap()
            .len();
        // A distinct minute (99) so this fire has its own deterministic id, independent of the
        // earlier minute-0 fire; both concurrent enqueues share that id.
        tokio::join!(
            crate::function_runtime::enqueue_scheduled_invocation(
                &deploy,
                ProjectRef::DEFAULT,
                &function,
                99
            ),
            crate::function_runtime::enqueue_scheduled_invocation(
                &deploy,
                ProjectRef::DEFAULT,
                &function,
                99
            ),
        );
        let after = deploy
            .list_invocations(ProjectRef::DEFAULT, "ticker")
            .await
            .unwrap()
            .len();
        assert_eq!(
            after - before,
            1,
            "two concurrent same-minute cron fires add EXACTLY ONE invocation (deterministic id)"
        );

        // NO RESURRECTION: mark every existing cron invocation in-flight (Running), then a same-minute
        // re-fire (the double-owner window) must be a create-if-absent no-op — never resetting a claimed
        // record back to `Queued`. With the old blind `put_invocation` the minute-99 record would reset
        // to `Queued` and re-run; `enqueue_invocation_if_absent` leaves it alone.
        for mut inv in deploy
            .list_invocations(ProjectRef::DEFAULT, "ticker")
            .await
            .unwrap()
        {
            inv.status = InvocationStatus::Running;
            inv.attempts = 1;
            inv.lease_expires = Some(u64::MAX);
            deploy
                .put_invocation(ProjectRef::DEFAULT, &inv)
                .await
                .unwrap();
        }
        let n_before = deploy
            .list_invocations(ProjectRef::DEFAULT, "ticker")
            .await
            .unwrap()
            .len();
        crate::function_runtime::enqueue_scheduled_invocation(
            &deploy,
            ProjectRef::DEFAULT,
            &function,
            99, // same minute ⇒ same deterministic id as the record now marked Running
        )
        .await;
        let ticker_after = deploy
            .list_invocations(ProjectRef::DEFAULT, "ticker")
            .await
            .unwrap();
        assert_eq!(
            ticker_after.len(),
            n_before,
            "a same-minute cron re-fire creates no new record"
        );
        assert!(
            ticker_after
                .iter()
                .all(|i| i.status == InvocationStatus::Running),
            "no in-flight cron invocation was resurrected to Queued"
        );
    }

    /// GATE 7 — transparent upgrade (B18): an OLD node behaves as owns-all (leader-gated, `Legacy`)
    /// while a NEW node is `Sharded`. During the skew NO function is unowned: the old node drains
    /// everything (owns-all), the new node's CAS makes its redundant owned drains safe → exactly one
    /// execution cluster-wide, never a stranding.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn gate7_transparent_upgrade_skew_no_double_no_unowned() {
        let storage = Arc::new(super::tests::MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        seed_counter_function(&deploy, "worker").await;
        deploy
            .put_invocation(ProjectRef::DEFAULT, &queued("inv1", "worker"))
            .await
            .unwrap();

        // OLD node: no shard gate, no messaging ⇒ `async_shard_owns` = own-all; runs `Legacy`.
        let engine_old = HandlerEngine::new(Limits::default(), 16).unwrap();
        let old = HandlerRuntime::new(engine_old, kv.clone(), storage.clone(), None, None);
        // NEW node: sharded, and it happens to OWN the function too (worst case: both drain it).
        let owns_all: crate::AsyncShardGate = Arc::new(|_| true);
        let new = runtime_with_gate(kv.clone(), storage.clone(), owns_all).await;

        tokio::join!(
            tick(&old, &deploy, AsyncPass::Legacy, ConsumerFilter::Skip),
            tick(&new, &deploy, AsyncPass::Sharded, ConsumerFilter::Skip),
        );
        assert!(
            poll_hits(&kv, "hkv/default/fn/worker/hits", b"1").await,
            "old(owns-all) ⊕ new(sharded) skew: exactly one execution, no function unowned"
        );
    }

    /// GATE 8 — a stale settle never clobbers a reclaimer (MEDIUM-1): node A claims an invocation
    /// (Running); its lease elapses and node B reclaims it (Running, attempts+1); A finishes its
    /// stale run and settles via CAS on its OLD claimed bytes → the CAS LOSES (the record is now
    /// B's), so A drops its outcome and B's live claim is intact. With the old blind `put_invocation`
    /// settle, A would reset the record to a claimable state and re-arm a second execution.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gate8_stale_settle_never_clobbers_a_reclaimer() {
        let storage = Arc::new(super::tests::MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        seed_counter_function(&deploy, "worker").await;

        // Node A's claim: Running with an elapsed lease (attempts=1).
        let mut claimed_a = queued("inv1", "worker");
        claimed_a.status = InvocationStatus::Running;
        claimed_a.attempts = 1;
        claimed_a.lease_expires = Some(1); // unix second 1 — long past
        deploy
            .put_invocation(ProjectRef::DEFAULT, &claimed_a)
            .await
            .unwrap();

        // Node B reclaims the elapsed lease via the drain's claim CAS (Running, attempts=2).
        let mut claimed_b = claimed_a.clone();
        claimed_b.attempts = 2;
        claimed_b.lease_expires = Some(u64::MAX);
        assert!(
            deploy
                .claim_invocation(ProjectRef::DEFAULT, &claimed_a, &claimed_b)
                .await
                .unwrap(),
            "node B reclaims the elapsed lease"
        );

        // Node A finishes its stale run and tries to settle to a retryable `Queued` (the dangerous
        // resurrection case) on its OLD claimed bytes → must LOSE the CAS.
        let mut settled_a = claimed_a.clone();
        settled_a.status = InvocationStatus::Queued;
        settled_a.lease_expires = None;
        let won = deploy
            .settle_invocation(ProjectRef::DEFAULT, &claimed_a, &settled_a)
            .await
            .unwrap();
        assert!(
            !won,
            "A's stale settle loses the CAS (the stored record is now B's claim)"
        );

        // The stored record is STILL B's live claim — never reset to a claimable Queued.
        let rec = deploy
            .get_invocation(ProjectRef::DEFAULT, "worker", "inv1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            rec.status,
            InvocationStatus::Running,
            "B's live claim is intact — A's stale settle did not resurrect it"
        );
        assert_eq!(
            rec.attempts, 2,
            "still B's claim (attempts=2); the stale settle was dropped"
        );
    }
}

/// **Per-pass cost of an idle maintenance pass.** A realistic idle fleet (several projects and
/// sites, deployments with real-size manifests, functions with a long settled-invocation history,
/// a few hundred live work-queue records) behind a KV that counts what each pass reads. The guard
/// asserts on WORK (keys listed, records fetched/decoded), never wall time, so it is stable under
/// CI load. Seen live on v0.78.1: an idle node's 500 ms maintenance pass cost ~800 ms of CPU.
#[cfg(all(test, feature = "handlers"))]
mod scheduler_pass_cost_tests {
    use super::*;
    use crate::test_support::MemStorage;
    use boatramp_core::ByteStream;
    use boatramp_core::deploy::{DeployStore, FileEntry, Manifest};
    use boatramp_core::function::{
        Function, FunctionVersion, Invocation, InvocationStatus, InvokeMode, Lifecycle, Owner,
    };
    use boatramp_core::kv::{Guard, KvError, KvStore, MemoryKv, WriteOp, WriterModel};
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_core::project::ProjectRef;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    const EVENT_CONSUMER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/event-consumer.wasm");

    /// What one pass read, by key family: (list_prefix calls, keys listed, gets).
    #[derive(Debug, Default, Clone)]
    pub(super) struct Reads {
        pub(super) by_family: BTreeMap<String, (u64, u64, u64)>,
    }

    impl Reads {
        pub(super) fn listed(&self, family: &str) -> u64 {
            self.by_family.get(family).map_or(0, |r| r.1)
        }
        pub(super) fn gets(&self, family: &str) -> u64 {
            self.by_family.get(family).map_or(0, |r| r.2)
        }
        fn total_listed(&self) -> u64 {
            self.by_family.values().map(|r| r.1).sum()
        }
        fn total_gets(&self) -> u64 {
            self.by_family.values().map(|r| r.2).sum()
        }
    }

    /// The family a key belongs to: `project/*/<kind>` (one level deeper under `functions`),
    /// `manifests`, or the key's first segment.
    fn family(key: &str) -> String {
        let parts: Vec<&str> = key.split('/').collect();
        match parts.as_slice() {
            ["project", _, "functions", _, sub, ..] => format!("project/*/functions/*/{sub}"),
            ["project", _, kind, ..] => format!("project/*/{kind}"),
            ["project", ..] => "project".into(),
            [first, ..] => (*first).to_string(),
            [] => String::new(),
        }
    }

    /// A KV that counts reads per key family (writes pass straight through).
    pub(super) struct CountingKv {
        inner: MemoryKv,
        reads: Mutex<Reads>,
        /// When set, every listing fails (a backend error part-way through a walk).
        pub(super) fail_lists: std::sync::atomic::AtomicBool,
    }

    impl CountingKv {
        fn new() -> Self {
            Self {
                inner: MemoryKv::new(),
                reads: Mutex::new(Reads::default()),
                fail_lists: std::sync::atomic::AtomicBool::new(false),
            }
        }
        pub(super) fn take(&self) -> Reads {
            std::mem::take(&mut *self.reads.lock().unwrap())
        }
        fn note_list(&self, prefix: &str, n: usize) {
            let mut r = self.reads.lock().unwrap();
            let e = r.by_family.entry(family(prefix)).or_default();
            e.0 += 1;
            e.1 += n as u64;
        }
        fn note_get(&self, key: &str) {
            self.reads
                .lock()
                .unwrap()
                .by_family
                .entry(family(key))
                .or_default()
                .2 += 1;
        }
    }

    #[async_trait::async_trait]
    impl KvStore for CountingKv {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, KvError> {
            self.note_get(key);
            self.inner.get(key).await
        }
        async fn get_fresh(&self, key: &str) -> Result<Option<Vec<u8>>, KvError> {
            self.note_get(key);
            self.inner.get_fresh(key).await
        }
        async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), KvError> {
            self.inner.put(key, value).await
        }
        async fn delete(&self, key: &str) -> Result<(), KvError> {
            self.inner.delete(key).await
        }
        async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, KvError> {
            if self.fail_lists.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(KvError::backend("injected listing failure"));
            }
            let keys = self.inner.list_prefix(prefix).await?;
            self.note_list(prefix, keys.len());
            Ok(keys)
        }
        async fn list_from(
            &self,
            prefix: &str,
            after: &str,
            limit: usize,
        ) -> Result<Vec<String>, KvError> {
            if self.fail_lists.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(KvError::backend("injected listing failure"));
            }
            let keys = self.inner.list_from(prefix, after, limit).await?;
            self.note_list(prefix, keys.len());
            Ok(keys)
        }
        async fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, KvError> {
            let rows = self.inner.scan_prefix(prefix).await?;
            self.note_list(prefix, rows.len());
            for (k, _) in &rows {
                self.note_get(k);
            }
            Ok(rows)
        }
        fn seeks_natively(&self) -> bool {
            self.inner.seeks_natively()
        }
        fn atomic_write_batch(&self) -> bool {
            self.inner.atomic_write_batch()
        }
        async fn write_batch(&self, ops: Vec<WriteOp>) -> Result<(), KvError> {
            self.inner.write_batch(ops).await
        }
        // `write_batch_relaxed` is deliberately NOT forwarded: the trait default routes it through
        // the durable `write_batch` above, and only the core decorators may call the relaxed path
        // (CI's relaxed-durability sole-caller guard).
        fn supports_cas(&self) -> bool {
            self.inner.supports_cas()
        }
        fn writer_model(&self) -> WriterModel {
            self.inner.writer_model()
        }
        async fn compare_and_swap(
            &self,
            key: &str,
            expected: Option<&[u8]>,
            new: Vec<u8>,
        ) -> Result<bool, KvError> {
            self.inner.compare_and_swap(key, expected, new).await
        }
        async fn write_batch_if(
            &self,
            guards: &[Guard],
            ops: Vec<WriteOp>,
        ) -> Result<bool, KvError> {
            self.inner.write_batch_if(guards, ops).await
        }
        fn atomic_batch_if(&self) -> bool {
            self.inner.atomic_batch_if()
        }
    }

    pub(super) struct Fleet {
        pub(super) kv: Arc<CountingKv>,
        pub(super) deploy: DeployStore,
        pub(super) rt: HandlerRuntime,
        pub(super) messaging: Arc<dyn Messaging>,
    }

    /// `projects` projects × `sites` sites, each with a `files`-file manifest, a consumer and a cron;
    /// `functions` functions per project with `invocations` settled invocations each; `mq` live
    /// work-queue records on a covered topic.
    pub(super) async fn idle_fleet(
        projects: usize,
        sites: usize,
        files: usize,
        functions: usize,
        invocations: usize,
        mq: usize,
    ) -> Fleet {
        use boatramp_core::config::{
            ConsumerConfig, CronConfig, DeployConfig, HandlersSiteConfig, SiteConfig,
        };
        use futures::StreamExt;
        let storage = Arc::new(MemStorage::default());
        let counting = Arc::new(CountingKv::new());
        let kv: Arc<dyn KvStore> = counting.clone();
        let messaging: Arc<dyn Messaging> =
            Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        let hash = boatramp_core::deploy::sha256_hex(EVENT_CONSUMER);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(EVENT_CONSUMER)) })
                .boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        for p in 0..projects {
            let project_name = if p == 0 {
                "default".to_string()
            } else {
                format!("proj{p}")
            };
            let project = ProjectRef::new(&project_name);
            for s in 0..sites {
                let site = format!("site{s}");
                let mut file_map = BTreeMap::new();
                file_map.insert(
                    "consumer.wasm".to_string(),
                    FileEntry {
                        hash: hash.clone(),
                        size: EVENT_CONSUMER.len() as u64,
                        content_type: None,
                        variants: BTreeMap::new(),
                    },
                );
                for f in 0..files {
                    file_map.insert(
                        format!("assets/static/build/{s}/chunk-{f:05}-0123456789abcdef.js"),
                        FileEntry {
                            // Every entry references the one stored blob (a manifest must reference
                            // stored blobs); the decode cost is per entry either way.
                            hash: hash.clone(),
                            size: 1024 + f as u64,
                            content_type: Some("application/javascript".into()),
                            variants: BTreeMap::new(),
                        },
                    );
                }
                let mut consumer: ConsumerConfig = serde_json::from_value(serde_json::json!({
                    "topic": "orders/created",
                    "component": "consumer.wasm",
                    "imports": ["wasi:keyvalue"],
                }))
                .unwrap();
                consumer.lease_ms = Some(30_000);
                let cron: CronConfig = serde_json::from_value(serde_json::json!({
                    "schedule": "0 3 * * *",
                    "route": "/nightly",
                }))
                .unwrap();
                let manifest = Manifest {
                    files: file_map,
                    config: DeployConfig {
                        consumers: vec![consumer],
                        crons: vec![cron],
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let id = deploy.put_manifest(&manifest).await.unwrap();
                deploy.activate(project, &site, &id).await.unwrap();
                deploy
                    .set_site_config(
                        project,
                        &site,
                        &SiteConfig {
                            handlers: Some(
                                HandlersSiteConfig::builder()
                                    .enabled(true)
                                    .allow_imports(vec!["wasi:keyvalue".into()])
                                    .build(),
                            ),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
            }
            for f in 0..functions {
                let name = format!("fn{f}");
                let function = Function {
                    name: name.clone(),
                    owner: Owner::Project(project_name.clone()),
                    versions: vec![FunctionVersion {
                        id: "v1".into(),
                        component: hash.clone(),
                        created: 0,
                        lifecycle: Lifecycle::Independent,
                    }],
                    active: "v1".into(),
                    aliases: Default::default(),
                    config: Default::default(),
                };
                deploy.put_function(project, &function).await.unwrap();
                for i in 0..invocations {
                    let inv = Invocation {
                        id: format!("inv-{i:08}"),
                        function: name.clone(),
                        version: "v1".into(),
                        mode: InvokeMode::Async,
                        status: InvocationStatus::Succeeded,
                        idempotency_key: None,
                        attempts: 1,
                        lease_expires: None,
                        request_b64: Some("eyJrZXkiOiJ2YWx1ZSJ9".into()),
                        request_content_type: Some("application/json".into()),
                        result: None,
                        created: 1_700_000_000 + i as u64,
                        updated: 1_700_000_000 + i as u64,
                    };
                    deploy.put_invocation(project, &inv).await.unwrap();
                }
            }
            // A workflow with a settled run history as long as each function's.
            if functions > 0 {
                let workflow: boatramp_core::workflow::Workflow =
                    serde_json::from_value(serde_json::json!({
                        "name": "wf",
                        "steps": [{"id": "s1", "function": "fn0"}],
                    }))
                    .unwrap();
                deploy.put_workflow(project, &workflow).await.unwrap();
                for i in 0..invocations {
                    let mut run = boatramp_core::workflow::WorkflowRun::start(
                        &workflow,
                        format!("run-{i:08}"),
                        None,
                        0,
                    );
                    run.status = boatramp_core::workflow::WorkflowStatus::Succeeded;
                    deploy.put_workflow_run(project, &run).await.unwrap();
                }
            }
        }
        // A covered topic with live records LEASED far into the future (in flight, nothing to do).
        for i in 0..mq {
            messaging
                .publish("default/site0/orders/created", format!("m{i}").as_bytes())
                .await
                .unwrap();
        }
        if mq > 0 {
            let _leased = messaging
                .claim(
                    "default/site0/orders/created",
                    Duration::from_secs(3600),
                    mq,
                    5,
                )
                .await
                .unwrap();
        }
        let engine =
            boatramp_handlers::HandlerEngine::new(boatramp_handlers::Limits::default(), 16)
                .unwrap();
        let rt = HandlerRuntime::new(engine, kv, storage, None, Some(messaging.clone()));
        Fleet {
            kv: counting,
            deploy,
            rt,
            messaging,
        }
    }

    /// One maintenance pass exactly as the scheduler loop runs it on a ready-set backend: the
    /// `Skip` walk (crons, async lane, workflows, sweeps), the blob-watcher reconcile, and (when
    /// `orphan`) the orphan maintenance pass.
    pub(super) async fn maintenance_pass(
        fleet: &Fleet,
        state: &mut crate::scheduler::MaintenanceState,
        orphan: bool,
    ) {
        let inner = fleet.rt.inner.clone().unwrap();
        crate::scheduler::run_maintenance_pass(&inner, &fleet.deploy, state, orphan).await;
    }

    /// **Gate — an idle maintenance pass does O(changed) work, not O(history).** After a first pass
    /// (which reads everything once, including the full invocation scans), an idle pass:
    /// - decodes no manifest (they are cached per deployment id);
    /// - reads no invocation record and lists no invocation key (the drain reads pending markers);
    /// - discovers projects and functions by seeking, not by listing every key under them;
    /// so its total reads stay far below the fleet's history (here 2 × 3 × 500 invocations and
    /// 3 × 3 manifests of 1 500 files). The orphan pass, too, decodes no manifest. And a pending
    /// invocation enqueued after warm-up is still found by the next idle pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_maintenance_pass_does_no_history_proportional_work() {
        use boatramp_core::function::{Invocation, InvocationStatus, InvokeMode};
        let fleet = idle_fleet(3, 3, 1500, 2, 500, 100).await;
        let mut state = crate::scheduler::MaintenanceState::default();
        maintenance_pass(&fleet, &mut state, true).await;
        fleet.kv.take();

        maintenance_pass(&fleet, &mut state, false).await;
        let idle = fleet.kv.take();
        let invocation_reads = idle.listed("project/*/functions/*/invocations")
            + idle.gets("project/*/functions/*/invocations");
        // Workflow definitions are found by seeking; no run is read (all are settled).
        assert!(
            idle.listed("project/*/workflows") + idle.gets("project/*/workflows") <= 3 * 4,
            "workflow run history read: {idle:#?}"
        );
        assert_eq!(idle.gets("manifests"), 0, "manifests re-read: {idle:#?}");
        assert_eq!(invocation_reads, 0, "invocation history read: {idle:#?}");
        // Project discovery seeks (one key per seek, a few seeks per project, twice a pass), never
        // the whole `project/` keyspace.
        assert!(idle.listed("project") <= 2 * 3 * 3, "{idle:#?}");
        // Function discovery seeks too, instead of listing every key under `functions/`.
        assert!(
            idle.listed("project/*/functions") <= 3 * 2 * 3 * 3,
            "{idle:#?}"
        );
        let total = idle.total_listed() + idle.total_gets();
        assert!(
            total < 300,
            "an idle pass read {total} keys/records: {idle:#?}"
        );

        maintenance_pass(&fleet, &mut state, true).await;
        let orphan = fleet.kv.take();
        assert_eq!(orphan.gets("manifests"), 0, "{orphan:#?}");
        assert_eq!(
            orphan.listed("project/*/functions/*/invocations")
                + orphan.gets("project/*/functions/*/invocations"),
            0,
            "{orphan:#?}"
        );

        // Still correct: an invocation queued now is claimed by the next idle pass.
        let queued = Invocation {
            id: "fresh".into(),
            function: "fn0".into(),
            version: "v1".into(),
            mode: InvokeMode::Async,
            status: InvocationStatus::Queued,
            idempotency_key: None,
            attempts: 0,
            lease_expires: None,
            request_b64: None,
            request_content_type: None,
            result: None,
            created: 0,
            updated: 0,
        };
        let p = ProjectRef::new("proj1");
        fleet.deploy.put_invocation(p, &queued).await.unwrap();
        maintenance_pass(&fleet, &mut state, false).await;
        let after = fleet
            .deploy
            .get_invocation(p, "fn0", "fresh")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            after.status,
            InvocationStatus::Queued,
            "the pending invocation was claimed"
        );
        assert_eq!(after.attempts, 1);
    }

    /// **Gate — the manifest cache fits the active set.** With more active deployments than the
    /// cache's starting capacity (300 sites), the walk sizes the cache to hold them all, so a
    /// second idle pass decodes no manifest (a fixed-size LRU or clear-all would miss on every one).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_manifest_cache_holds_more_active_deployments_than_its_start_size() {
        let fleet = idle_fleet(1, 300, 1, 0, 0, 0).await;
        let mut state = crate::scheduler::MaintenanceState::default();
        maintenance_pass(&fleet, &mut state, true).await;
        fleet.kv.take();
        maintenance_pass(&fleet, &mut state, false).await;
        let idle = fleet.kv.take();
        assert_eq!(idle.gets("manifests"), 0, "{idle:#?}");
        let (entries, capacity) = fleet.deploy.manifest_cache_usage();
        assert!(entries >= 300 && capacity >= 600, "{entries}/{capacity}");
    }

    /// **Gate — a failed walk drops stale coverage.** A walk that errors part-way publishes no
    /// coverage; the last one is forgotten so the drainer stops parking topics on it (a consumer
    /// deployed since must not wait out a backoff). The next complete walk publishes it again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_walk_forgets_the_coverage() {
        use std::sync::atomic::Ordering;
        let fleet = idle_fleet(1, 1, 1, 0, 0, 0).await;
        let inner = fleet.rt.inner.clone().unwrap();
        let mut state = crate::scheduler::MaintenanceState::default();
        maintenance_pass(&fleet, &mut state, false).await;
        let (generation, coverage) = crate::scheduler::coverage_snapshot(&inner);
        assert!(coverage.is_some());
        fleet.kv.fail_lists.store(true, Ordering::Relaxed);
        maintenance_pass(&fleet, &mut state, false).await;
        let (after, coverage) = crate::scheduler::coverage_snapshot(&inner);
        assert!(
            coverage.is_none(),
            "stale coverage kept after a failed walk"
        );
        assert_ne!(
            after, generation,
            "the drainer must see a change (its parks clear)"
        );
        fleet.kv.fail_lists.store(false, Ordering::Relaxed);
        maintenance_pass(&fleet, &mut state, false).await;
        assert!(crate::scheduler::coverage_snapshot(&inner).1.is_some());
    }

    /// **Gate — separate full-scan clocks.** A function's full invocation scan does not satisfy
    /// a same-named workflow's full run scan (or the reverse).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn function_and_workflow_full_scans_keep_separate_clocks() {
        use crate::function_runtime::{full_scan_due, record_full_scan};
        let fleet = idle_fleet(1, 0, 0, 0, 0, 0).await;
        let inner = fleet.rt.inner.clone().unwrap();
        let p = ProjectRef::new("default");
        record_full_scan(&inner.invocation_full_scans, p, "same");
        assert!(!full_scan_due(
            &inner,
            &inner.invocation_full_scans,
            p,
            "same"
        ));
        assert!(full_scan_due(&inner, &inner.workflow_full_scans, p, "same"));
    }

    /// Report (not a gate): per-pass reads and wall time on a production-sized idle fleet. Run with
    /// `cargo test -p boatramp-server --all-features --release --lib -- --ignored --nocapture
    /// idle_maintenance_pass_cost_report`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "report, not a gate"]
    async fn idle_maintenance_pass_cost_report() {
        let fleet = idle_fleet(4, 4, 3000, 3, 3000, 300).await;
        let mut state = crate::scheduler::MaintenanceState::default();
        // Warm-up pass (first sight of everything), then measure steady-state idle passes.
        maintenance_pass(&fleet, &mut state, true).await;
        fleet.kv.take();
        let n = 10;
        let start = std::time::Instant::now();
        for _ in 0..n {
            maintenance_pass(&fleet, &mut state, false).await;
        }
        let per_pass = start.elapsed() / n;
        let reads = fleet.kv.take();
        println!("IDLE MAINTENANCE PASS: {per_pass:?} per pass (avg of {n})");
        println!(
            "  per pass: {} keys listed, {} records fetched",
            reads.total_listed() / n as u64,
            reads.total_gets() / n as u64
        );
        for (family, (lists, listed, gets)) in &reads.by_family {
            println!(
                "  {family:<40} lists {:>6}  keys {:>8}  gets {:>8}",
                lists / n as u64,
                listed / n as u64,
                gets / n as u64
            );
        }
        let start = std::time::Instant::now();
        maintenance_pass(&fleet, &mut state, true).await;
        let first_orphan_pass = start.elapsed();
        fleet.kv.take();
        let start = std::time::Instant::now();
        maintenance_pass(&fleet, &mut state, true).await;
        let orphan_pass = start.elapsed();
        println!("FIRST ORPHAN PASS (after warm-up): {first_orphan_pass:?}");
        let reads = fleet.kv.take();
        println!(
            "WITH ORPHAN PASS: {orphan_pass:?}; {} keys listed, {} records fetched",
            reads.total_listed(),
            reads.total_gets()
        );
        let _ = &fleet.messaging;
    }
}
