//! Node assembly for boatramp.
//!
//! The `boatramp` binary was historically the only place that turned parsed
//! configuration into a running node (store + backends + handler runtime +
//! reconcile loops + router). That assembly is not reachable as a library, so an
//! embedder — or an in-process fidelity test — can't exercise the same wiring the
//! `boatramp serve` binary runs (see `PLAN-node-library`).
//!
//! This crate is the extraction target. It starts with the parsed **config model**
//! ([`config`]) and grows, incrementally and behaviour-preservingly, to host the
//! `assemble(config) -> RunningNode` path. The binary re-exports [`config`] under
//! its own `crate::config`, so moving the module here changes no call site.
//!
//! It depends on the concrete backend crates (Docker, storage, …) that
//! `boatramp-server` deliberately does not, keeping `boatramp-server` a
//! backend-agnostic library while this crate is the batteries-included assembler.

pub mod auth;
pub mod backends;
/// The `BLOB FALLBACK ZERO-GAP OK` mutation-verified gate (blob-backend migration Part 2). Compiled
/// ONLY under the `blob-fallback-gate-mutation` feature (the CI gate lane): it drives the real
/// [`FallbackStorage`](boatramp_storage::FallbackStorage) composite over real `FsStorage` tempdir
/// backends + a real `DeployStore` for the GC-refusal invariant, and prints the marker only on a
/// clean run.
#[cfg(feature = "blob-fallback-gate-mutation")]
pub mod blob_fallback;
/// Offline, node-local blob-backend migration (`boatramp blob migrate`) — the copy engine over
/// the [`Storage`](boatramp_core::Storage) primitives. Relocated into `boatramp-storage` in
/// v0.6.3 (so the daemon-mediated `POST /api/blob-drain` can drive it too); re-exported here so
/// the offline CLI + `build_blobs` callers keep compiling unchanged (`boatramp_node::blob_migrate`).
/// Gated on the exact set of node features that activate the optional `boatramp-storage` dep (every
/// blob backend implies `fallback`; `cloudflare-kv`/`slatedb`/`sql`/`handlers` pull it directly), so the
/// re-export exists precisely when `boatramp_storage` is linkable — which is exactly when the offline
/// `blob migrate` / `blob drain` client path (which needs a real backend) is reachable. A truly lean
/// node (no storage) compiles fine with the re-export absent (nothing references it there).
#[cfg(any(
    feature = "fallback",
    feature = "cloudflare-kv",
    feature = "slatedb",
    feature = "sql",
    feature = "handlers"
))]
pub use boatramp_storage::blob_migrate;
pub mod blobs;

/// The cluster peer-mesh assembly (PLAN-node-library N4): the mesh mutual-TLS listener config
/// ([`cluster::mesh_server_config`]) + the non-loopback-empty-trust fail-closed guard
/// ([`cluster::mesh_trust_fails_closed`]), lifted out of the binary's `run_cluster` so the mesh
/// TLS posture + the fail-closed invariant are unit-testable in-process. The binary keeps the Raft
/// store open, join/dial, `build_node`, the `MeshTransport` construction, and the serve loop.
/// Behaviour-preserving (a pure move). `cluster` implies `tls` (the shared RPK crypto core).
#[cfg(feature = "cluster")]
pub mod cluster;
pub mod compute;
/// Tenant-scoped snapshot store for cross-node scale-to-zero (U14): exports/imports a parked
/// replica's snapshot artifact to/from the project's own blob backend under a project-scoped key.
pub mod compute_snapshot_store;
pub mod config;
mod config_strict;
/// Serve-time guards for the dedicated control-surface listener (`[serve.control_listen]`): the
/// unauthenticated-bind guard applied where the control surface actually lives (H1) and the
/// wildcard-aware listener-collision check against the resolved addresses (L5).
pub mod control_listen;
/// Substrate-complete default-scope readiness detectors (v0.31.0 Finding 8): observe whether the
/// default project's BLOB + LIBSQL data is still un-re-homed, so the serve guard + `boatramp migrate
/// --finalize` reach the same bar as the KV version-guard.
pub mod default_scope;
/// `type:value` config-pointer resolution for the per-zone DNS providers (`[serve.dns_providers]`,
/// cap-req #27). Ungated — the core DNS-provider config + resolver must compile in the lean lane.
pub mod dns_provider_ref;
/// Ownership-safe per-replica DYNAMIC managed-database credentials (PLAN-compute-managed-db
/// phase 2): mint-on-launch / revoke-on-stop lifecycle for a compute workload's dynamic DB
/// role, scoped to the workload's own tenant database. The pure SQL + its live ownership
/// proof live in `boatramp_storage::tenant_provision`.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub mod dynamic_creds;
pub mod error;
pub use error::Error;
pub mod handlers;
/// Joiner-side dynamic cluster join (PLAN-cluster-join CJ-2), lifted out of the binary in the
/// N4-B increment (PLAN-node-library N4): redeem a root-anchored **join ticket** against a seed's
/// control plane, prove possession of the node's mesh key, and adopt only root-verified members.
/// The `cluster::bootstrap` run-entry drives it; the binary re-exports it as `crate::join` so the
/// Kubernetes operator's membership executor keeps reaching [`pinned_client`](join::pinned_client).
/// Behaviour-preserving (a pure file move) — the cluster-join trust decisions are byte-identical.
#[cfg(feature = "cluster")]
pub mod join;
/// The shared managed-env template engine + unified render stage (PLAN-compute-managed-resources
/// Phase 3): the `{{key}}` expander every surface resolver's vars are rendered against, and the
/// [`RenderStageResolver`](managed_env_template::RenderStageResolver) the node wraps the binding
/// chain with. Surface-independent, so it is available on a node with no sqlx engine (kv/blob/
/// messaging shims still get the unified render).
pub mod managed_env_template;
// The managed-SQL module carries the Postgres/MySQL operator-SQL + credential machinery (sqlx) AND
// the migration substrate. It compiles whenever a sqlx engine OR `migrate` (⇒ the embedded libsql
// migration runner) is on, so the libsql migrate parity is reachable on a node with no external sqlx
// engine. The sqlx-specific items inside the module stay gated on the sqlx features.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql", feature = "migrate"))]
pub mod managed_sql;
// The project-scoped declarative managed-database front door (#501 Stage B): lowering
// + the two-source merge point + the `ManagedDbDeclare` capability. Needs a sqlx engine
// (it provisions a Postgres/MySQL managed DB).
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub mod managed_db_declare;
// The compute managed-DB DSN binding resolver (PLAN-compute-managed-db-dsn Phase 1): injects
// a real `postgres://`/`mysql://` DSN (operator-templatable) into a compute workload bound to
// a managed co-located pg/mysql database, delegating libsql/external bindings to the sql-shim.
pub mod db_relay;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub mod managed_db_dsn;
// The node's compute-shim token key, persisted sealed so a running replica's shim tokens survive a
// node restart.
pub mod shim_secret;
// The serve-time bridge that wires a project-DECLARED (apply-managed) database as a runtime
// `sql` binding (cap-req #28 B): a `DeclaredDbResolver` the composite consults for a name it
// has no static binding for, so a handler's `sql.open("")` reaches the declared managed
// Postgres instead of falling through to the built-in libsql default.
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub mod declared_sql;
pub mod node;
/// Pure builders for the Postgres export/import client invocation (argv + `PG*` env);
/// the credential non-leak rule (password in env, never argv) lives here.
pub mod pg_client;
/// The BRPROJ project export/import bundle format (tar + JSON MANIFEST + per-member
/// SHA-256). Dependency-light + testable in every build; the driver that fills it is
/// feature-gated.
pub mod project_bundle;
/// The node's purge of a deleted project's blob objects and per-site SQL databases.
#[cfg(feature = "handlers")]
pub mod project_data;
/// The project export/import DRIVER (env-clone orchestration) — `boatramp-node`'s impl
/// of `boatramp_core::project_export::ProjectExport`, behind the `project-export` feature.
#[cfg(feature = "project-export")]
pub mod project_export;
/// The `apply` reconcile core (node-library N3): the control-plane reconcile logic
/// (`ensure_project`/`apply_site`/… driving config-before-activate) lifted out of the
/// `boatramp` binary behind the [`ControlPlane`](reconcile::ControlPlane) +
/// [`SiteBuilder`](reconcile::SiteBuilder) seams, so it is unit-testable in-process
/// against a mock instead of only through `boatramp apply` (PLAN-node-library N3). The
/// binary keeps manifest parsing, arg handling, output rendering, and the concrete
/// HTTP/filesystem impls.
pub mod reconcile;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub mod repair;
/// Node-level base S3 credential sourcing from the `[secrets]` sealed store (#505).
pub mod s3_credential;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub mod tenant_sql;
#[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
pub mod tenant_tombstone;
/// The static-identity TLS listener config assembly (PLAN-node-library N4): the rustls
/// `ServerConfig` builders for the `--tls custom` / `--tls rpk` listeners (+ the HTTP/3 variant)
/// and the shared cert-PEM / ACME extra-CA-trust helpers, lifted out of the `boatramp` binary's
/// `serve.rs` so the ALPN / client-auth / trust-anchor assembly is unit-testable in-process. The
/// binary keeps the file reads, the RPK-identity load/generate, the ACME renewal loop, and the
/// serve loop; it calls these to BUILD the config. Behaviour-preserving (a pure move).
#[cfg(feature = "tls")]
pub mod tls;
pub use node::{NodeInput, RunningNode, assemble};
