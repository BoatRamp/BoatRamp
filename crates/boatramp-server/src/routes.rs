//! The application router: assemble the axum `Router` that wires every
//! control-plane and data-plane endpoint (deployments, sites, functions,
//! tokens, cluster, gateway, previews, host routing) together with the auth,
//! CORS, access-log, and rate-limit middleware. `router` is the public entry;
//! `router_with` takes explicit `ServerOptions`. Pulls the handlers and
//! middleware in via `use super::*`.

use super::*;

/// Build the application router around a [`DeployStore`], [`Auth`] config, and
/// the WebAssembly handler runtime ([`HandlerRuntime::disabled`] for none), with
/// default [`ServerOptions`] (unlimited, live probe).
pub fn router(deploy: DeployStore, auth: Auth, handlers: HandlerRuntime) -> Router {
    router_with(deploy, auth, handlers, ServerOptions::default())
}

/// [`router`] with explicit [`ServerOptions`] — lets a caller set request limits
/// or inject a custom domain-ownership probe. Returns just the axum [`Router`];
/// the serve loop uses [`router_with_fast`] to also obtain the hot-path handle.
pub fn router_with(
    deploy: DeployStore,
    auth: Auth,
    handlers: HandlerRuntime,
    options: ServerOptions,
) -> Router {
    router_with_fast(deploy, auth, handlers, options).0
}

/// Like [`router_with`] but also returns the [`FastServe`](crate::serve_pipeline::FastServe)
/// hot-path handle, so the serve loop can dispatch eligible requests directly to
/// `serve_by_host` and bypass the axum router/middleware composition tax. The handle is
/// opaque; a caller only passes it (with the router) into a serve loop
/// ([`serve_tls`](crate::serve_tls) / [`serve_plaintext`](crate::serve_plaintext) / the
/// splice loop) via [`ServeInput`](crate::ServeInput).
///
/// This is the DEFAULT (merged) build: the control-plane `/api` sub-router is merged onto the one
/// returned public router, reachable (token-gated) on the public listener — byte-for-byte the historical
/// behaviour. For the opt-in SPLIT build (serve `/api` on a dedicated control listener, removed from the
/// public router) use [`router_with_fast_split`].
pub fn router_with_fast(
    deploy: DeployStore,
    auth: Auth,
    handlers: HandlerRuntime,
    options: ServerOptions,
) -> (Router, crate::serve_pipeline::FastServe) {
    let (public, _control, fast) = build_app_routers(deploy, auth, handlers, options, None);
    debug_assert!(
        _control.is_none(),
        "the merged build returns no separate control router"
    );
    (public, fast)
}

/// Like [`router_with_fast`] but builds the SPLIT control-plane deployment (PLAN-control-listener):
/// the returned PUBLIC router has the WHOLE control surface **removed** — `/api`, the embedded console,
/// and the in-serve `/mcp` endpoint (a request to any of them gets a fixed terminal 404 from the
/// control-surface tombstone and never reaches `serve_by_host`) — and the returned CONTROL router
/// carries ALL THREE (plus `/.well-known/boatramp-bootstrap-identity`): the
/// standalone, SELF-SUFFICIENT `/api` router (every shared extension replicated onto it directly), its
/// own `/healthz` + `/readyz`, the console mount, and `/mcp`. The [`FastServe`] handle belongs to the
/// PUBLIC router (the `serve_by_host` hot path); the control router is a plain axum router served
/// without a fast path.
///
/// Serving the public router alone is exactly the merged build minus the control surface, so a
/// deployment that sets `[serve.control_listen]` serves the control surface on a SEPARATE listener with
/// no other behavioural change. See [`router_with_fast`] for the default (merged) build.
///
/// (A browser cannot reach a console served over a unix-domain control socket, so with a `Unix`
/// control listener the console is effectively not browser-reachable — an accepted consequence; use a
/// `Tcp` control listener for a browsable console on the split listener.)
///
/// `control` is WHERE the control router will be served; it fixes the control router's own
/// [`ServedOverTls`] (a unix socket is plaintext even on a TLS node — see [`control_served_over_tls`]).
pub fn router_with_fast_split(
    deploy: DeployStore,
    auth: Auth,
    handlers: HandlerRuntime,
    options: ServerOptions,
    control: &crate::ControlListenTarget,
) -> (Router, Router, crate::serve_pipeline::FastServe) {
    let split = ControlSplit {
        served_over_tls: control_served_over_tls(control, options.served_over_tls),
    };
    let (public, control, fast) = build_app_routers(deploy, auth, handlers, options, Some(split));
    (
        public,
        control.expect("the split build always returns a control router"),
        fast,
    )
}

/// The shared router builder behind [`router_with_fast`] (merged, `split_control = false`) and
/// [`router_with_fast_split`] (`split_control = true`). It builds the public `app` and the
/// self-sufficient control `api` router once; `split_control` decides whether the whole control surface
/// (`/api` + the console + `/mcp`) is merged onto the public router (and no separate control router is
/// returned) or assembled onto a separate control router (returned as the second element). The
/// `FastServe` handle, the daemon-reload task, and the `project_scope`/`access_log` outer wrap are
/// identical on both builds; only WHERE the control surface mounts differs.
fn build_app_routers(
    deploy: DeployStore,
    auth: Auth,
    handlers: HandlerRuntime,
    options: ServerOptions,
    split: Option<ControlSplit>,
) -> (Router, Option<Router>, crate::serve_pipeline::FastServe) {
    let split_control = split.is_some();
    // Opt-in CORS allowlist for the control-plane API; empty ⇒ CORS off.
    // Captured before `options` is partially moved below.
    let cors_origins = options.cors_allowed_origins.clone();
    // The resolved security posture rides as an extension for the gateway /
    // proxy / domain-verify / upload paths (the hardening knobs).
    let posture = options.posture;
    // Process readiness/drain flag (PLAN-anycast AC-1): `/readyz` reads it via
    // `Extension` and returns 503 once draining. Cloned before `options` is consumed.
    let readiness = options.readiness.clone();
    // Operator capabilities the node wires (managed-DB SQL + workload exec). Cheap
    // `Option<Arc>` clones; they ride as `api` extensions read by the admin handlers.
    // (`_cap` suffix so they don't shadow the `sql_exec`/`compute_exec` handler fns.)
    let operator_sql_cap = options.operator_sql.clone();
    let migration_substrate_cap = options.migration_substrate.clone();
    let tenant_repair_cap = options.tenant_repair.clone();
    let managed_db_declare_cap = options.managed_db_declare.clone();
    let tenant_deprovisioner_cap = options.tenant_deprovisioner.clone();
    let compute_exec_cap = options.compute_exec.clone();
    let dev_blob_bind_cap = options.dev_blob_bind.clone();
    let dev_messaging_bind_cap = DevMessagingBind(options.dev_messaging_bind.clone());
    let project_export_cap = options.project_export.clone();
    let compute_volumes_cap = options.compute_volumes.clone();
    let compute_control_cap = options.compute_control.clone();
    // U14: the cross-node snapshot store — the project force-delete cascade uses it to sweep a
    // purged tenant's parked snapshots (`csnap/<project>/`). `None` ⇒ no sweep (nothing parked).
    let snapshot_store_cap = options.snapshot_store.clone();
    // The orphaned-replica reaper (node-health-alerting Stage 2) — `None` ⇒ the reap
    // endpoint fails closed with a 501. Backs `POST /api/compute/maintenance/reap`.
    let compute_reaper_cap = options.compute_reaper.clone();
    // The managed-database leftover verbs — `None` ⇒ the endpoints fail closed with a 501.
    let db_leftovers_cap = options.managed_db_leftovers.clone();
    // The project-scoped internal secret store (`None` when no `[secrets]` envelope
    // is configured — the admin secrets endpoints then fail closed with a clear 501).
    // Rides as an `api` extension read by the secrets handlers; not handlers-gated.
    let secret_store_cap = options.secret_store.clone();
    // The per-tenant sealed secret store (task #493) — `None` when no `[secrets]` envelope, so the
    // tenant-secret endpoints fail closed with a clear 501. Rides as an `api` extension read by the
    // tenant-secret handlers; not handlers-gated.
    let tenant_secret_store_cap = options.tenant_secret_store.clone();
    // The project-scoped SMTP email-profile store (`None` when no `[secrets]`
    // envelope is configured — the admin email endpoints then fail closed with a
    // clear 501). Rides as an `api` extension read by the email handlers.
    let email_store_cap = options.email_profile_store.clone();
    // Bind the auth layer's per-request PoP enforcement: the fleet's canonical
    // origin (the proof's required `aud`) and whether every token must be
    // holder-bound (`require_pop`). A holder-bound (`cnf`) token always requires a
    // valid proof regardless of the knob (enforced in `Auth::authorize`).
    let auth = auth.with_pop(options.pop_origin.clone(), posture.require_pop);
    // Bind the Stage-5 channel-binding posture (`require_channel_bound_tokens`): when
    // on, a holder-bound token must be presented over a mutual-RPK TLS channel whose
    // client key equals the token's `cnf`, and a plain bearer is refused (no
    // downgrade). Additive to `with_pop`; order-independent (it carries the PoP
    // posture forward). Enforced in `Auth::authorize` against the presented channel
    // key the serving stack surfaces.
    let auth = auth.with_channel_binding(posture.require_channel_bound_tokens);
    // Whether a pre-0.78 role token (no project incarnation bindings) keeps its grants on a project
    // created before 0.78 (`honour_unbound_tokens`; on by default — turn it off once every such
    // token has been re-minted, see `boatramp_unbound_token_uses_total`).
    let auth = auth.with_unbound_tokens(posture.honour_unbound_tokens);
    // The listener's own scheme, for deriving the request scheme when
    // `X-Forwarded-Proto` isn't from a trusted proxy.
    let served_over_tls = ServedOverTls(options.served_over_tls);
    // The dynamic daemon-config runtime: file baseline ⊕ stored overrides. When
    // `serve` supplies one (so it can wake it on SIGHUP/changelog) we use it; else
    // (tests, embedders) we build one from the options' baseline.
    let daemon = options
        .daemon_runtime
        .clone()
        .unwrap_or_else(|| Arc::new(DaemonRuntime::new(config_baseline(&options))));
    // A deploy handle for the daemon-config startup reload, captured before
    // `deploy` is moved into the router state below.
    let daemon_init_deploy = deploy.clone();
    let implicit_routing = ImplicitRouting(options.implicit_routing);
    let preview_policy = PreviewPolicy {
        protect: options.protect_previews,
    };
    // Clone for the preview gate before `auth` is moved into the API middleware.
    let preview_auth = auth.clone();
    // The token issuing signer + OIDC verifier ride as extensions for the token
    // and exchange handlers.
    let issuer = Issuer(options.issuer.clone());
    let bootstrap = BootstrapGate::new(options.bootstrap_secret.as_deref());
    let bootstrap_attestation = options.bootstrap_attestation.clone();
    // Boot snapshot of the KV degraded state for `GET /api/kv-status` (v0.9.0 KV-recovery, C6).
    let kv_degraded = KvDegraded(options.kv_degraded.clone());
    // Backend + derived-coordination description for `GET /api/kv-status` (kv-sql WS4, C7).
    let kv_coord = KvCoord(options.kv_coordination.clone());
    // The mesh join admitter, for `POST /api/cluster/join`.
    let mesh_control = MeshControlHandle(options.mesh_control.clone());
    // The overlay forward-flow directory, for `/api/overlay/*` (resolve + dial-mint).
    let overlay_directory = options.overlay_directory.clone();
    // The overlay-enrollment admit hook, for `POST /api/overlay/enroll`.
    let overlay_enroll_hook = OverlayEnrollHandle(options.overlay_enroll.clone());
    #[cfg(feature = "oidc")]
    let oidc_state = OidcState(options.oidc_verifier.clone());
    let probe = options.probe.unwrap_or_else(|| {
        Arc::new(domain_verify::ServerDomainProbe::new(
            posture.domain_verify_allow_private,
        ))
    });
    // The generic DNS record-verifier probe (`verify-records`). Built ONCE here so
    // its DoH resolver + positive/negative cache are reused for the server's life.
    let record_probe: Arc<dyn boatramp_core::record_verify::RecordProbe> = options
        .record_probe
        .unwrap_or_else(|| Arc::new(domain_verify::ServerRecordProbe::new()));
    // Apply the node-wide gateway request-buffering concurrency cap (HIGH-2) to the process-wide
    // buffering semaphore ONCE here at router build, before any request is served (read before
    // `options.limits` is moved into the upload guard below). `None` keeps the built-in default.
    crate::proxy::set_buffering_concurrency_limit(options.limits.max_concurrent_buffering);
    let upload_guard = Arc::new(UploadGuard::new(options.limits));
    // Rate-limit backend: a cluster-wide KV fixed-window when configured, else
    // the per-node in-process token buckets.
    let rate_limiter: Arc<dyn RateLimitStore> = match options.cluster_rate_limit_kv {
        Some(kv) => Arc::new(KvRateLimiter::new(kv, posture.ratelimit_fail_open)),
        None => Arc::new(RateLimiter::new()),
    };
    // Control-plane API — gated by the auth middleware.
    let api = Router::new()
        .route("/api/sites", get(list_sites))
        // Projects (0.2.0): the owning Workspace. Entity CRUD; the per-resource
        // `/api/projects/{proj}/sites/…` surface is served by the site/function/…
        // handlers via the `project_scope` rewrite layer added below.
        .route("/api/projects", get(list_projects).post(create_project))
        .route(
            "/api/projects/{proj}",
            get(get_project).delete(delete_project),
        )
        .route("/api/functions", get(list_functions))
        .route(
            "/api/functions/{name}",
            put(deploy_function).delete(remove_function),
        )
        .route("/api/functions/{name}/rollback", post(rollback_function))
        // Poll an async (`?wait=false`) deploy's outcome (deploy-resilience #1b).
        .route(
            "/api/functions/{name}/deploys/{version}",
            get(get_deploy_status),
        )
        .route("/api/functions/{name}/aliases/{label}", put(alias_function))
        .route(
            "/api/sites/{site}/deployments",
            post(create_deployment).get(list_deployments),
        )
        .route("/api/blobs/{hash}", put(put_blob))
        .route(
            "/api/sites/{site}/deployments/{id}/activate",
            post(activate_deployment),
        )
        .route("/api/sites/{site}/deployments/{id}", get(get_deployment))
        .route("/api/sites/{site}/current", get(current_deployment))
        .route(
            "/api/sites/{site}/config",
            get(get_site_config).put(put_site_config),
        )
        .route("/api/sites/{site}", axum::routing::delete(delete_site))
        .route(
            "/api/sites/{site}/domains/{host}/verification",
            get(domain_verify::get_domain_verification)
                .post(domain_verify::start_domain_verification)
                .delete(domain_verify::remove_domain_verification),
        )
        // Atomic DETACH (`boatramp domain rm`): clear the host from routing + drop its verification
        // record under ONE lock, so a still-verified host is never silently re-preserved by the
        // config write. Site-scoped `Config·Write` via the `domains/*` authz mapping.
        .route(
            "/api/sites/{site}/domains/{host}",
            axum::routing::delete(domain_verify::detach_domain),
        )
        .route(
            "/api/sites/{site}/domains/{host}/verification/check",
            post(domain_verify::check_domain_verification),
        )
        .route(
            "/api/sites/{site}/domain-verifications",
            get(domain_verify::list_domain_verifications),
        )
        .route(
            "/api/sites/{site}/domain-ondemand",
            get(domain_verify::domain_ondemand_usage),
        )
        // Admin-only: attach a host WITHOUT an ownership proof (`domain add
        // --unverified`). Gated at `system·admin` in `authz::Right::required`.
        .route(
            "/api/sites/{site}/domains/{host}/attach-unverified",
            post(domain_verify::attach_domain_unverified),
        )
        // Operator-only generic multi-record DNS verifier (record-set verify, Phase 1).
        // Read-only (attaches/persists nothing); gated at `system·admin` in
        // `authz::Right::required` — it resolves arbitrary record names, so a
        // site-scoped publisher must never reach it (the `attach-unverified` precedent).
        .route(
            "/api/sites/{site}/domains/{host}/verify-records",
            post(domain_verify::verify_records),
        )
        .route("/api/sites/{site}/aliases", get(list_aliases))
        .route(
            "/api/sites/{site}/aliases/{name}",
            put(set_alias).delete(remove_alias),
        )
        // Project-scoped internal secret store. The admin surface the client hits
        // is `/api/projects/{proj}/secrets{,/{name}}`; `project_scope` rewrites it
        // onto these global routes (tagging the request with its `ProjectContext`),
        // exactly like sites/functions/compute. Set (seal) + list (names + metadata
        // only) + delete; there is deliberately **no value-GET** — a value leaves the
        // store only into a guest at instantiation, never over the API. Authorized as
        // `Secrets·Read`/`Secrets·Write` against the original project-scoped path.
        // Bound the request body explicitly on the secrets route (rather than relying
        // on axum's 2 MB default): a secret value is capped at 64 KiB in the store, so
        // 512 KiB leaves headroom for JSON-escaping the value + the name/framing while
        // keeping the transiently-buffered body small — a project admin can't buffer a
        // large body before the store's size check runs.
        .route(
            "/api/secrets",
            post(set_secret)
                .get(list_secrets)
                .layer(axum::extract::DefaultBodyLimit::max(512 * 1024)),
        )
        .route("/api/secrets/{name}", axum::routing::delete(delete_secret))
        // The per-tenant sealed secret store (task #493), rewritten from
        // `/api/projects/<proj>/tenant-secrets/<tenant>{,/<name>}`. Value in the JSON body (64 KiB
        // capped in the store); the `<tenant>`/`<name>` path segments are validated fail-closed in
        // the store. `list` is per-tenant + value-free. Same 512 KiB body headroom as `/api/secrets`.
        .route(
            "/api/tenant-secrets/{tenant}",
            axum::routing::get(list_tenant_secrets),
        )
        .route(
            "/api/tenant-secrets/{tenant}/{name}",
            axum::routing::put(set_tenant_secret)
                .delete(delete_tenant_secret)
                .layer(axum::extract::DefaultBodyLimit::max(512 * 1024)),
        )
        // The project's tenancy schema (rewritten from `/api/projects/<proj>/tenancy`).
        // The per-table tenant-key map the scope injector consults; read with
        // `Project·Read`, replace/clear with `Project·Admin` (see `authz::Right::required`
        // — mutation is gated above the general project mapping so a publisher can't
        // redraw the isolation boundary). A small JSON singleton, so the ambient body
        // limit is fine.
        .route(
            "/api/tenancy",
            get(get_project_tenancy)
                .put(put_project_tenancy)
                .delete(delete_project_tenancy),
        )
        // Project-scoped SMTP email profiles (rewritten from
        // `/api/projects/<proj>/email/profiles{,/{name}}`). The `PUT` body is a small
        // profile config; bound it like the secrets route. Same `Resource::Secrets`
        // authz (credential config); the store returns only the redacted view.
        .route(
            "/api/email/profiles",
            axum::routing::get(list_email_profiles),
        )
        .route(
            "/api/email/profiles/{name}",
            axum::routing::put(set_email_profile)
                .get(show_email_profile)
                .delete(delete_email_profile)
                .layer(axum::extract::DefaultBodyLimit::max(512 * 1024)),
        )
        .route("/api/tokens", post(create_token).get(list_tokens))
        // First-token bootstrap: RBAC-exempt (`Right::required` → None for exactly
        // this path); the handler verifies a single-use operator-set secret. The
        // static segment takes precedence over the `/:id` route below.
        .route("/api/tokens/bootstrap", post(bootstrap_token))
        .route("/api/tokens/{id}", axum::routing::delete(revoke_token))
        // Mint a single-use mesh join token. Admin-scoped via the
        // deny-safe `Right::required` default for `/api/cluster/*`.
        .route("/api/cluster/join-token", post(create_join_token))
        // Admit a joining node presenting a join token. Gated only by the token
        // itself (`Right::required` returns `None` for exactly this path), not an
        // admin bearer — the handler verifies the join token.
        .route("/api/cluster/join", post(cluster_join))
        // Overlay forward-flow discovery: resolve a service to its topology + mint a dial
        // capability (`Overlay·Write`), and list the service directory (`Overlay·Read`).
        .route("/api/overlay/dial", post(overlay_dial))
        .route(
            "/api/overlay/services",
            axum::routing::get(overlay_services),
        )
        // Overlay reverse-ingress self-serve publish: mint an overlay-PUBLISH capability + return the
        // ingress relay topology (`Overlay·Admin`, strictly above dial's `Overlay·Write`).
        .route("/api/overlay/expose", post(overlay_expose))
        // Overlay enrollment: mint a single-use `overlay-enroll` invitation (`Overlay·Admin`, the
        // owner-grade tier — redeeming it admits a new identity into the overlay trust set) and redeem
        // one (`/enroll`, token-gated like `/api/cluster/join` — the handler verifies the invitation +
        // a possession proof, then trusts the key in the relay's live set).
        .route("/api/overlay/invite", post(overlay_invite))
        .route("/api/overlay/enroll", post(overlay_enroll))
        // Overlay pairing rendezvous (follow-up #2 inc2): mint a single-use, short-TTL `bropair1`
        // code so two NAT'd peers meet through the ingress relay, bridged blind (`Overlay·Admin`,
        // the owner-grade tier — standing up a rendezvous at the relay). Redemption is unauthenticated
        // by design (the SAS backstops it) and happens at the relay, not the control plane.
        .route("/api/overlay/pair-code", post(overlay_pair_code))
        // Pairing SHORT-CODE relay-topology lookup (overlay follow-up #2 inc3): UNAUTHENTICATED (see
        // `authz::Right::required` — a short-code dialer presents no credential yet), returns only
        // `{relay, relay_id}` — the same non-secret topology every authenticated mint already hands
        // back. SECURITY REVIEW: flagged as a NEW unauthenticated endpoint.
        .route("/api/overlay/pair-relay", get(overlay_pair_relay))
        // Overlay flow-policy administration (overlay follow-up #3): the operator-authored Cedar
        // policy that gates the dial/publish-cap mint (deny-or-shrink-TTL). GET/PUT the policy and
        // dry-run `test` it — ALL gated `System·Admin` in `authz::Right::required` (the GET/test
        // surfaces are a policy-enumeration oracle, so they sit with PUT at the top tier) AND
        // re-checked defense-in-depth in each handler (`assert_overlay_policy_is_system_admin`).
        .route(
            "/api/overlay/policy",
            get(get_overlay_policy).put(put_overlay_policy),
        )
        .route("/api/overlay/policy/test", post(test_overlay_policy))
        // Rotate this node's mesh key (make-before-break). Admin-scoped via the
        // deny-safe `Right::required` default for `/api/cluster/*`.
        .route("/api/cluster/rotate-key", post(cluster_rotate_key))
        // Revoke a node from the mesh. Admin-scoped (deny-safe default).
        .route("/api/cluster/revoke", post(cluster_revoke))
        // List the Raft membership + promote a caught-up learner (the Kubernetes
        // operator's scale reconciler). Admin-scoped (deny-safe default).
        .route("/api/cluster/members", get(cluster_members))
        .route(
            "/api/cluster/protocol",
            get(cluster_protocol).post(cluster_protocol_pin),
        )
        .route(
            "/api/cluster/protocol/compact",
            post(cluster_protocol_compact),
        )
        .route("/api/cluster/promote", post(cluster_promote))
        .route("/api/prune", get(prune_report).post(prune_delete))
        .route("/api/scrub", post(scrub_blobs))
        // Relocate a libsql database (`(project, site, from)` → `to`), data intact —
        // a destructive, node-level maintenance op like prune/scrub, so gated at
        // `system·admin` in `authz::Right::required`. Local single-node only; a
        // remote/sqld backend is refused with a typed error.
        .route("/api/sql-move", post(sql_move))
        // Daemon-mediated blob drain (v0.6.3): the running node drains its OWN configured
        // `[serve.blob_fallback]` secondary → primary over the control plane (no local/SSH), streaming
        // NDJSON progress. A NODE-level maintenance op like prune/scrub/sql-move, so gated at
        // `system·admin` in `authz::Right::required` (the SINGULAR hyphen path can't collide with the
        // `/api/blobs/` Blobs·Deploy matcher) AND re-checked defense-in-depth in the handler. The body
        // names no source/dest — the daemon drains only its own configured pair.
        .route("/api/blob-drain", post(blob_drain_handler))
        // General blob purge (v0.6.4): reclaim a PROVABLY-SAFE object set — `unreferenced` GC (blobs
        // no live manifest points at; refused 409 while a read-fallback secondary is attached) or the
        // `drained_source` decommission (delete a migration-source key ONLY once it is byte-confirmed
        // in the primary; 422 with no fallback). Dry-run by default; a NODE-level destructive op like
        // prune/scrub/drain, so gated at `system·admin` in `authz::Right::required` (the SINGULAR
        // hyphen path can't collide with the `/api/blobs/` Blobs·Deploy matcher) AND re-checked
        // defense-in-depth in the handler.
        .route("/api/blob-purge", post(blob_purge_handler))
        // Structured blob transition-mode state (v0.6.4): whether a read-fallback secondary is
        // attached (the node is mid-migration). A READ-only node status, gated `system·read` in
        // `authz::Right::required` (the same grade as `/api/sites`/`/api/metrics`); the hyphen path
        // again avoids the `/api/blobs/` matcher.
        .route("/api/blob-status", get(blob_status_handler))
        // Dead content-addressed references: blobs a live deployment/function references but that are
        // MISSING from the backend (would 404 on invoke/serve). Read-only node status → System·Read
        // in `authz::Right::required` (same grade as /api/blob-status); the hyphen path avoids the
        // /api/blobs/ matcher.
        .route("/api/blob-verify", get(blob_verify_handler))
        // Guarded blob reconcile (PLAN-clone-robustness #4): repair an index↔object size drift by
        // blessing the stored bytes. MUTATES blob data → System·Admin in `authz::Right::required`
        // (the hyphen path avoids the `/api/blobs/` matcher) + re-checked defense-in-depth in the
        // handler. Default-scoped to re-generable der/ derivatives; a baseline/primary reconcile is
        // the explicit, audited `include_primary` opt-in.
        .route("/api/blob-reconcile", post(blob_reconcile_handler))
        // Control-plane STORE-layout migration (the default-scope re-home) — the console wizard's back
        // end. `status` is System·Read; `arm` (persist the operator's answers for the next boot-time
        // stage) and `abort` (un-arm / roll back a dual-soak) are node-destructive → System·Admin,
        // gated EXPLICITLY in `authz::Right::required` at a SINGULAR-HYPHEN path that can't collide with
        // the per-project `/api/migrate/` matcher, and re-checked defense-in-depth in each handler.
        // (The destructive FINALIZE stays the explicit post-restart `boatramp migrate --finalize` CLI
        // step — not exposed online.)
        .route(
            "/api/store-migrate/status",
            get(store_migrate_status_handler),
        )
        .route("/api/store-migrate/arm", post(store_migrate_arm_handler))
        .route(
            "/api/store-migrate/abort",
            post(store_migrate_abort_handler),
        )
        // The running node's boatramp version (v0.7.4): the exact package version of the binary
        // serving this request. On the AUTHED `/api` router (NOT the public `/healthz`/`/readyz`
        // router), gated `system·read` in `authz::Right::required` — an operator-only read, so a
        // client can't fingerprint the release without an operator token.
        .route("/api/version", get(node_version))
        // The control-plane KV degraded state (v0.9.0 KV-recovery, C6): whether a self-heal-on-open
        // quarantined a torn WAL tail this boot. On the AUTHED router, gated `system·read` — no
        // secrets, just the quarantined ids + loss window. (The recovery-mode listener serves its
        // OWN unauth `/api/kv-status` when the store is DOWN; this is the store-UP degraded surface.)
        .route("/api/kv-status", get(kv_status))
        // On-demand LIVE control-plane KV checkpoint (v0.9.0 KV-recovery, #3): freeze WAL→L0 without
        // stopping the writer, so an operator can snapshot a bootable volume of the running node.
        // `System·Admin` (mutating, node-level), re-checked defense-in-depth in the handler.
        .route("/api/kv-checkpoint", post(kv_checkpoint))
        // Portable control-plane KV dump/restore (kv-sql WS7): `GET /api/kv-export` streams a
        // LOGICAL dump (content, not the physical LSM) and `POST /api/kv-import` restores one. It is
        // the WHOLE control plane (sealed secrets, config, RBAC), so BOTH are gated `System·Admin`
        // EXPLICITLY in `authz::Right::required` (node-global — NOT inherited from a per-project
        // `/api/<family>/*` mapping; the hyphen path can't collide with a project matcher), and
        // re-checked defense-in-depth in each handler.
        .route("/api/kv-export", get(kv_export))
        .route("/api/kv-import", post(kv_import))
        .route("/api/certs", get(cert_status))
        .route("/api/cache/invalidate", post(invalidate_cache))
        .route(
            "/api/authz/policy",
            get(get_authz_policy).put(put_authz_policy),
        )
        // The replicated **root-anchor set** — make-before-break root rotation
        // (`auth rotate-root`). Admin-scoped (deny-safe `Right::required` default).
        .route(
            "/api/auth/root",
            get(list_root_anchors).put(add_root_anchor),
        )
        .route(
            "/api/auth/root/{pubkey}",
            axum::routing::delete(remove_root_anchor),
        )
        // Dynamic daemon config — validated + committed on the leader, replicated,
        // hot-swapped without a restart. Admin-scoped (deny-safe `Right::required`).
        .route(
            "/api/daemon/config",
            get(get_daemon_config).put(put_daemon_config),
        )
        .route("/api/daemon/config/rollback", post(rollback_daemon_config))
        // Self-identity: any valid token may read its own roles.
        .route("/api/auth/whoami", get(auth_whoami))
        // Compute workloads — the control plane is uniform; only
        // *execution* needs KVM. Admin-scoped (deny-safe `Right::required`).
        .route("/api/compute", get(list_compute))
        // Persistent-volume management — registered BEFORE `/api/compute/{name}` so the
        // literal `volumes` segment wins over the `{name}` param. NODE-GLOBAL (lists/
        // removes volumes across every tenant), so `Right::required` gates it at
        // `system·admin` explicitly — NOT the per-project right the general
        // `/api/compute/*` mapping gives, which a project-scoped token would satisfy.
        // List flags in-use vs orphaned; DELETE refuses a still-referenced volume
        // (`409`) unless `?force=true`.
        .route("/api/compute/volumes", get(list_compute_volumes))
        .route(
            "/api/compute/volumes/{name}",
            axum::routing::delete(delete_compute_volume),
        )
        // Compute maintenance / diagnostics — the operator "maneuvering" surface, also
        // registered BEFORE `/api/compute/{name}` so the reserved `status`/`ipam`/
        // `maintenance` segments win over the `{name}` param. NODE-GLOBAL: they read and
        // override the reconcile plane across every tenant, so `Right::required` gates
        // them at `system·admin` (`is_compute_maintenance_path`) — never the per-project
        // right the general `/api/compute/*` mapping gives.
        .route("/api/compute/status", get(compute_status))
        .route("/api/compute/ipam", get(compute_ipam))
        .route("/api/compute/dns", get(compute_dns))
        .route("/api/compute/dns/resolve", post(compute_dns_resolve))
        .route("/api/compute/reconcile", post(compute_reconcile))
        .route(
            "/api/compute/maintenance/set-health",
            post(compute_set_health),
        )
        .route("/api/compute/maintenance/restart", post(compute_restart))
        .route("/api/compute/maintenance/netdiag", post(compute_netdiag))
        // DESTRUCTIVE orphaned-replica reaper (node-health-alerting Stage 2). System·Admin
        // (node-global, `is_compute_maintenance_path`), re-asserted defense-in-depth in the
        // handler; dry-run by default. `maintenance/reap` is swept by the existing
        // `maintenance/*` matcher, so authz needs no new arm.
        .route("/api/compute/maintenance/reap", post(compute_reap))
        // Managed-database leftovers (soft-deleted databases + failed teardowns, bound to the
        // incarnation that left them): list / reap / recover / forget. System·Admin via the same
        // `maintenance/*` matcher, re-asserted in the handlers.
        .route(
            "/api/compute/maintenance/db-leftovers",
            get(db_leftovers_list),
        )
        .route(
            "/api/compute/maintenance/db-leftovers/{action}",
            post(db_leftover_action),
        )
        // Operator acknowledgements of undecodable records (prune / reaper / force-delete stop
        // holding an acknowledged one). System·Admin via `maintenance/*`, re-asserted + audited.
        .route(
            "/api/compute/maintenance/undecodable-acks",
            get(undecodable_acks_list).post(undecodable_ack),
        )
        .route(
            "/api/compute/maintenance/undecodable-acks/withdraw",
            post(undecodable_ack_withdraw),
        )
        .route(
            "/api/compute/{name}",
            get(get_compute).put(put_compute).delete(delete_compute),
        )
        // Run a command inside a running workload replica (docker-exec style).
        // Admin-scoped (deny-safe `Right::required` default for `/api/compute/*`)
        // AND gated at the handler by the `allow_compute_exec` posture.
        .route("/api/compute/{name}/exec", post(compute_exec))
        // Dev/CI blob-shim affordance: mint a BOATRAMP_BLOB_URL + token for a non-managed
        // local process. System·Admin (node-global, `is_compute_maintenance_path`) AND
        // gated at the handler by the `allow_dev_blob_bind` posture (off outside `dev`).
        .route("/api/compute/dev-bind-blob", post(compute_dev_bind_blob))
        // Dev/CI messaging-shim affordance: mint a BOATRAMP_MESSAGING_URL + token for a
        // non-managed local process. System·Admin (node-global, `is_compute_maintenance_path`)
        // AND gated at the handler by the `allow_dev_messaging_bind` posture (off outside `dev`).
        .route(
            "/api/compute/dev-bind-messaging",
            post(compute_dev_bind_messaging),
        )
        // Operator node-wide registry pull credentials (PLAN-compute-registry-auth):
        // set/list/remove a sealed `{username,password}` referenced by host from
        // `[compute].registry_auth`. Registered BEFORE `/api/compute/{name}` so the literal
        // `registry-auth` segment wins over the `{name}` param. NODE-GLOBAL operator
        // authority: `Right::required` gates it `System·Admin` (`is_compute_maintenance_path`)
        // — never the per-project right the general `/api/compute/*` mapping gives. The
        // project-scoped sibling uses the ordinary `/api/projects/<p>/secrets` surface.
        .route(
            "/api/compute/registry-auth",
            get(list_operator_registry_auth).post(set_operator_registry_auth),
        )
        .route(
            "/api/compute/registry-auth/{name}",
            axum::routing::delete(delete_operator_registry_auth),
        )
        // Per-project operator BACKEND POLICY (v0.67.0 PLAN-backend-policy-dx): set/get/clear
        // a project's allow/forbid/prefer backend triple, composed (operator-first) with the
        // node `[compute.policy]` at placement. Registered BEFORE `/api/compute/{name}` so the
        // literal `policy` segment wins over the `{name}` param. NODE-GLOBAL operator
        // authority: `Right::required` gates it `System·Admin` (`is_compute_maintenance_path`
        // `policy/` arm) — never the per-project right the general `/api/compute/*` mapping
        // gives, so a tenant can never set its own backend policy (operator policy is the
        // outer bound).
        .route(
            "/api/compute/policy/{project}",
            get(get_project_backend_policy)
                .put(set_project_backend_policy)
                .delete(delete_project_backend_policy),
        )
        // Per-project guest-log REDACTION opt-out (v0.70.0 two-tier opt-out): set/get/clear a
        // project's `{opt_out}`, honored by a backend only under the node-global admission gate
        // (`[compute].allow_per_project_redaction_override`). Registered BEFORE
        // `/api/compute/{name}` so the literal `log-redaction` segment wins over `{name}`.
        // NODE-GLOBAL operator authority: `Right::required` gates it `System·Admin`
        // (`is_compute_maintenance_path` `log-redaction/` arm) — never the per-project right the
        // general `/api/compute/*` mapping gives, so a tenant can never flip its own redaction.
        .route(
            "/api/compute/log-redaction/{project}",
            get(get_project_log_redaction)
                .put(set_project_log_redaction)
                .delete(delete_project_log_redaction),
        )
        // Native project export/import (env-clone): stream a project's BRPROJ bundle out,
        // or import one in. `Project·Admin` on the `?project=` target (scoped via the query in
        // `Right::required_for`, uniform with the `clone` family — NOT node-global System·Admin)
        // + re-checked defense-in-depth at the handler.
        .route("/api/project-export", post(project_export))
        .route("/api/project-import", post(project_import))
        // `boatramp project prune` (owner-requested): GC a project's PROVABLY-orphaned control-plane
        // state — the stale per-site routing/config leftovers + foreign-domain verification/auto-DNS
        // records a `--force` clone commingle leaves. `Project·Admin` on the `?project=` target
        // (uniform with export/import/clone — NOT node-global System·Admin), re-checked
        // defense-in-depth at the handler. GET = dry-run report (mutates nothing); POST = apply.
        .route(
            "/api/project-prune",
            get(project_prune_report).post(project_prune_apply),
        )
        // `project sync` selective control-plane KV transport (PLAN-project-sync): carry the
        // NON-SECRET KV strata (settings / graphql / history) one named project + piece at a time.
        // `GET` = SOURCE read of the `?project=`+`?piece=` slice; `POST` = DEST write of a slice onto
        // the `?project=` target. `Project·Admin` on the `?project=` target (scoped THROUGH `query`,
        // uniform with the export/import/prune/clone family — NEVER node-global `System·Admin`,
        // NEVER another tenant), re-checked defense-in-depth at the handler. The read/write prefixes
        // are built from the AUTHENTICATED project binding + the piece taxonomy, never a client key
        // path; sealed-secret families can never cross (the `secrets` piece is refused).
        .route(
            "/api/project-kv-stratum",
            get(kv_stratum_read).post(kv_stratum_write),
        )
        // Streaming project CLONE (PLAN-project-clone, increment 1): the SOURCE manifest + filtered
        // member stream, and the TARGET orchestrator. Reached as `/api/projects/<proj>/clone/…`
        // (project-scoped, rewritten here by `project_scope`), so authz gates the family at
        // `Project·Admin` — self-serve for a Project Admin, NO node-global `System·Admin`.
        .route("/api/clone/manifest", get(clone_manifest))
        .route("/api/clone/stream", post(clone_stream))
        .route("/api/clone/from", post(clone_from))
        // Operator SQL to a managed co-located database: run a migration script or a
        // single query via the sealed managed credential (resolved server-side).
        // Admin-scoped (deny-safe `Right::required` default for `/api/sql/*`).
        .route("/api/sql/{db}/exec", post(sql_exec))
        .route("/api/sql/{db}/query", post(sql_query))
        // Active per-replica reachability probe (bypasses the stored-health gate).
        // Same project-owned `sql`-family right (`/api/sql/*` → Project·Deploy).
        .route("/api/sql/{db}/ping", post(sql_ping))
        // The single authoritative readiness signal (PLAN-managed-dependency-readiness
        // WS4) — "starting" vs "ready" vs "misconfigured" for EITHER a node-static or a
        // project-declared managed binding, in the SAME vocabulary `db status` uses.
        // Same `sql`-family right (`/api/sql/*` → Project·Deploy); GET, read-only.
        .route("/api/sql/{db}/status", get(sql_status))
        // Owner-gated schema migrations: apply an ordered set / dry-run the plan / read the
        // ledger, run as the project's non-superuser OWNER role. `/api/migrate/*` is gated at
        // `Project·Admin` for the mutating verbs (never the deploy-grade publisher), `Project·Read`
        // for status — see `Right::required`.
        .route("/api/migrate/{db}/apply", post(migrate_apply))
        .route("/api/migrate/{db}/dry-run", post(migrate_dry_run))
        // Baseline: record a prefix as already-applied WITHOUT running it (adopt a populated DB).
        // `Project·Admin` (an owner assertion of applied-state), audited — matched by the `/apply`
        // POST prefix in `Right::required`.
        .route("/api/migrate/{db}/baseline", post(migrate_baseline))
        .route("/api/migrate/{db}/status", get(migrate_status))
        // Owner-gated provisioning DRIFT-REPAIR (owner-model retrofit / reconcile): converge a
        // shared managed tenant's provisioning against spec (create/seal the owner role, re-own the
        // db + objects + ledger to it) — idempotent, data-preserving. Deliberately NOT under
        // `/api/sql/` (whose catch-all resolves to `Project·Deploy`, which a ship-only publisher
        // satisfies — an escalation); its own `/api/repair/*` prefix gates at `Project·Admin` for
        // BOTH the apply and the dry-run (see `Right::required`). `POST /api/repair/{db}` = apply,
        // `POST /api/repair/{db}/dry-run` = report-only (the default posture the CLI uses).
        .route("/api/repair/{db}", post(repair_apply))
        .route("/api/repair/{db}/dry-run", post(repair_dry_run))
        // Project-scoped declarative managed-database front door (#501 Stage B): `PUT
        // /api/databases/{name}` persists a manifest `databases:` entry (the typed
        // `ApplyDatabase` body) + eagerly provisions it; `POST /api/databases/{name}/ensure`
        // re-provisions an already-declared DB idempotently. Both are `Project·Admin` (they
        // mint owner-role identities) — gated at their OWN `/api/databases/*` prefix, ABOVE
        // the `Some(_)`/`/api/…` project-deploy catch-all in `Right::required`, so a
        // publisher/deployer/project_publisher can NEVER reach them (the migrate/repair
        // placement). The `GET`/`GET/{name}` reads are `Project·Read`. The rewritten
        // `/api/projects/{proj}/databases/…` form is served here via the `project_scope`
        // layer. The `PUT` body is a small typed record; the ambient body limit is fine.
        .route("/api/databases", get(list_databases))
        // GET reads the declaration (`Project·Read`); PUT declares+provisions, DELETE HARD-DROPs the
        // managed database (both `Project·Admin` — the `(&"databases", _)` family gate covers every
        // method at this prefix). The DELETE (`boatramp db drop database`) is the IRREVERSIBLE
        // orphan-recovery verb, additionally guarded by a typed `?confirm=<name>` inside the handler.
        .route(
            "/api/databases/{name}",
            get(get_database)
                .put(declare_database)
                .delete(drop_database),
        )
        .route("/api/databases/{name}/status", get(database_status))
        .route("/api/databases/{name}/ensure", post(ensure_database))
        // Restart a managed database: stop its workload's running replica(s) so the
        // reconcile loop relaunches it, applying any restart-requiring config change
        // staged on the declaration in the process (PLAN-sql-true-delta Stage 1b —
        // e.g. a flipped `delta_capture`). Same `/api/databases/*` prefix ⇒ the SAME
        // `Project·Admin` gate as declare/ensure (`Right::required`'s `databases`
        // family rule covers this deeper path too; the project-scoped
        // `/api/projects/{proj}/databases/{name}/restart` form rewrites here).
        .route("/api/databases/{name}/restart", post(restart_database))
        // Ensure a login role on a declared managed database (Project·Admin — the
        // `(&"databases", _)` family rule gates this deeper path too; the project-scoped
        // `/api/projects/{proj}/databases/{db}/users/{user}/ensure` form rewrites here).
        .route(
            "/api/databases/{name}/users/{user}/ensure",
            post(ensure_user),
        )
        // Drop that login role (Project·Admin — same `(&"databases", _)` family gate; the
        // project-scoped DELETE form rewrites here). Idempotent.
        .route(
            "/api/databases/{name}/users/{user}",
            axum::routing::delete(drop_user),
        );
    // Operator S3 upload-credential minting (`POST /api/blob-mint-upload`, PLAN-blob-s3-ingress §6):
    // mint a short-lived, scoped S3 upload credential for a project+site's blob container. Its OWN
    // prefix, gated at `BlobUpload·Write` (`Right::required`) — deliberately NOT under `/api/blobs`
    // (whose `Blobs·Deploy` a ship-only publisher holds; nesting there would let a publisher mint
    // upload credentials — an escalation, cf. the repair/migrate placement). Only with the
    // `blob-upload` feature (the minter is wired at startup when the local S3 face is up).
    #[cfg(feature = "blob-upload")]
    let api = api.route("/api/blob-mint-upload", post(blob_mint_upload));
    // OIDC → token exchange: validate the IdP JWT (presented as
    // the Bearer; `Right::required` returns None so the auth middleware lets it
    // through) and mint a short-TTL token. Only with the `oidc` feature.
    #[cfg(feature = "oidc")]
    let api = api.route("/api/auth/exchange", post(auth_exchange));
    // The admin-scoped Prometheus exporter is **always** available: it reports
    // the always-on serving + lifecycle metrics, so an operator
    // gets request/deploy/cert telemetry even on a build without handlers;
    // per-handler + consumer metrics are appended when the handlers feature is on.
    let api = api.route("/api/metrics", get(prometheus_metrics));
    // Per-site observability/ops endpoints, behind the same
    // auth: operator stats + captured logs. Only meaningful with handlers.
    #[cfg(feature = "handlers")]
    let api = api
        .route(
            "/api/sites/{site}/_boatramp/handlers",
            get(operator_handler_stats),
        )
        // Node-global wasm instance-lifecycle + memory observability (an
        // instance-observability request). NOT per-site — the engine is shared node-wide; authz gates
        // it `System·Read`.
        .route("/api/instance-stats", get(node_instance_stats))
        // Node-global health snapshot (a node-health-alerting request): `/data` filesystem headroom
        // (the disk-full incident signal) + later managed-SQL health. NOT per-site; authz gates it
        // `System·Read` in `authz::Right::required`.
        .route("/api/node-health", get(node_health))
        .route("/api/sites/{site}/_boatramp/logs", get(operator_logs))
        .route(
            "/api/sites/{site}/_boatramp/logs/stream",
            get(operator_logs_stream),
        )
        .route(
            "/api/sites/{site}/_boatramp/dlq",
            get(operator_dlq_list).post(operator_dlq),
        )
        .route(
            "/api/sites/{site}/_boatramp/queue/peek",
            get(operator_queue_peek),
        )
        .route(
            "/api/sites/{site}/_boatramp/queue/replay",
            get(operator_queue_replay),
        )
        .route(
            "/api/sites/{site}/_boatramp/queue/groups",
            get(operator_queue_groups),
        )
        .route(
            "/api/sites/{site}/_boatramp/queue/group",
            post(operator_queue_group),
        )
        .route(
            "/api/sites/{site}/_boatramp/queue/pause",
            post(operator_queue_pause),
        )
        .route(
            "/api/sites/{site}/_boatramp/queue/policy",
            post(operator_queue_policy),
        )
        // Work-queue RECOVERY purge (destructive): drop every live record on an ungrouped work-queue
        // topic with no consumer. Gated `Site·Write` (the `_boatramp`+`queue` POST arm), like pause/policy.
        .route(
            "/api/sites/{site}/_boatramp/queue/purge",
            post(operator_queue_purge),
        )
        // Project-BUS operator surface: the same DLQ/queue ops as the per-site surface
        // above, but for the SHARED project bus (`{project}/bus/{topic}`, the keyspace a
        // `bus:<topic>` publish routes to across every site in the project) rather than a
        // single site's queues. Registered under the literal `/api/projects/{project}/…`
        // form — `_boatramp` is deliberately NOT a `PROJECT_SCOPED_FAMILIES` member, so the
        // `project_scope` layer tags the request with its `ProjectContext` but does NOT
        // rewrite the path; these handlers read that context to namespace the bus. Authz
        // grades GET at `Project·Read` and the destructive POSTs at `Project·Admin` (see
        // `authz::Right::required`'s `_boatramp` arm) — stronger than the site surface's
        // `Site·Write`, because the bus is a project-wide shared resource. The `{project}`
        // path segment is the tenant boundary: a token scoped to project P reaches only P's
        // bus.
        .route(
            "/api/projects/{project}/_boatramp/bus/dlq",
            get(operator_bus_dlq_list).post(operator_bus_dlq),
        )
        .route(
            "/api/projects/{project}/_boatramp/bus/queue/peek",
            get(operator_bus_queue_peek),
        )
        .route(
            "/api/projects/{project}/_boatramp/bus/queue/replay",
            get(operator_bus_queue_replay),
        )
        .route(
            "/api/projects/{project}/_boatramp/bus/queue/groups",
            get(operator_bus_queue_groups),
        )
        .route(
            "/api/projects/{project}/_boatramp/bus/queue/group",
            post(operator_bus_queue_group),
        )
        .route(
            "/api/projects/{project}/_boatramp/bus/queue/pause",
            post(operator_bus_queue_pause),
        )
        .route(
            "/api/projects/{project}/_boatramp/bus/queue/policy",
            post(operator_bus_queue_policy),
        )
        // Project-bus work-queue RECOVERY purge (destructive): gated `Project·Admin` (the `_boatramp`
        // project arm) — stronger than the per-site `Site·Write`, as the bus is a project-wide resource.
        .route(
            "/api/projects/{project}/_boatramp/bus/queue/purge",
            post(operator_bus_queue_purge),
        )
        // The EXTERNAL project-bus CONSUMER surface (PLAN-messaging-consumer-delivery): an
        // authenticated off-node client consumes its own project's `{project}/bus/<topic>` topics
        // over THIS control-plane router (never the in-cluster messaging-shim). DISTINCT from the
        // `_boatramp/bus` OPERATOR surface above — gated by the dedicated `Resource::Messaging` right
        // (`authz::Right::required`'s `bus` arm): `Messaging·Read` on `<project>/<topic>` for
        // claim/ack/nack (NOT a project admin), so a routine data-plane consumer stays least-
        // privilege. Like `_boatramp`, `bus` is NOT a `PROJECT_SCOPED_FAMILIES` member, so
        // `project_scope` tags the request with its `ProjectContext` but does NOT rewrite the path;
        // the handlers namespace the bus from that trusted context, and authz sees the original
        // project-qualified path. Verb-prefixed `{*topic}` tail (mirroring the shim) so a topic with
        // `/` rides the path without colliding with the `ack`/`nack` verbs.
        // (a) long-poll claim; (b) durable streaming subscription (SSE by default, WebSocket on
        // `Upgrade`); the shared ack/nack side-channel is reused by both and by increment d. `subscribe`
        // carries the topic in the PATH tail, mapped to `Messaging·Read` on the exact `<project>/<topic>`
        // by `required_for`'s `bus` arm (enforced before the first byte) — same per-topic grain as claim.
        .route(
            "/api/projects/{project}/bus/claim/{*topic}",
            post(bus_claim),
        )
        .route(
            "/api/projects/{project}/bus/subscribe/{*topic}",
            get(bus_subscribe),
        )
        .route("/api/projects/{project}/bus/ack", post(bus_ack))
        .route("/api/projects/{project}/bus/nack", post(bus_nack))
        // (d) webhook sink registration (PLAN-messaging-consumer-delivery): register/remove a
        // host-run pseudo-consumer that delivers a project-bus topic as a signed, SSRF-confined POST.
        // The `sinks` verb is an EGRESS grant → `Messaging·Admin` on `<project>` (the keystone's authz
        // arm — strictly higher than the `Messaging·Read` the claim/ack/nack verbs need). The `{name}`
        // tail names the sink; the record converges with the config-declared `routing.webhook_sinks`.
        .route(
            "/api/projects/{project}/bus/sinks/{name}",
            put(bus_sink_put).delete(bus_sink_delete),
        )
        // Captured guest logs for a function — symmetric to the per-site logs endpoint,
        // reading the same store under the function's project-qualified scope. Project-
        // owned read (the `/api/functions/*` authz mapping), so a project token reaches
        // only its own functions' logs.
        .route(
            "/api/functions/{name}/_boatramp/logs",
            get(operator_function_logs),
        )
        .route(
            "/api/functions/{name}/_boatramp/logs/stream",
            get(operator_function_logs_stream),
        )
        // The function **invoke** surface (FA-3) needs the engine, so it is
        // registered only with the handlers feature.
        .route("/api/functions/{name}/invoke", post(invoke_function))
        .route(
            "/api/functions/{name}/invocations/{id}",
            get(get_invocation_record),
        )
        .route("/api/functions/{name}/usage", get(get_function_usage))
        // Function triggers (scheduled + event sources): cron + queue triggers the
        // scheduler dispatches. Needs the engine, so behind the handlers feature.
        .route("/api/functions/{name}/triggers", get(list_triggers_handler))
        .route(
            "/api/functions/{name}/triggers/{id}",
            put(put_trigger_handler).delete(delete_trigger_handler),
        )
        // Workflow orchestration (FA-6): definitions + runs. The executor drain
        // needs the engine, so the surface is registered with the handlers feature.
        .route("/api/workflows", get(list_workflows_handler))
        .route(
            "/api/workflows/{name}",
            put(define_workflow)
                .get(get_workflow_handler)
                .delete(delete_workflow_handler),
        )
        .route("/api/workflows/{name}/runs", post(start_workflow_run))
        .route(
            "/api/workflows/{name}/runs/{id}",
            get(get_workflow_run_handler),
        )
        // GraphQL subgraph schema registry: publish a subgraph's SDL (recomposes +
        // validates the supergraph) and read the composed supergraph. Parses SDL, so
        // it is behind the handlers feature.
        .route(
            "/api/graphql/subgraphs/{name}",
            put(put_graphql_subgraph).delete(delete_graphql_subgraph),
        )
        // Batch-compose the staged subgraphs (deploy-resilience #3): an apply that deployed with
        // `?compose=defer` calls this once to validate + promote the whole set in one version bump.
        .route("/api/graphql/compose", post(post_graphql_compose))
        // Register a SQL-backed federation subgraph: introspect the named site's database,
        // generate its `@key` SDL, and record the SQL backend.
        .route(
            "/api/graphql/subgraphs/{name}/sql",
            put(put_graphql_sql_subgraph),
        )
        // Register a function-backed federation subgraph by introspection: invoke the deployed
        // function's `_service { sdl }` and publish the returned SDL (no hand-written SDL).
        .route(
            "/api/graphql/subgraphs/{name}/function",
            put(put_graphql_function_subgraph),
        )
        // The GraphQL operation safelist (the guest/agent allowlist): register (returns the
        // hash) + list trusted operations, and delete one by hash. Guest runs are deny-by-default.
        .route(
            "/api/graphql/safelist",
            post(register_graphql_safelist).get(list_graphql_safelist),
        )
        .route(
            "/api/graphql/safelist/{hash}",
            axum::routing::delete(delete_graphql_safelist),
        )
        // Read-only listing of the project's registered subgraph NAMES (empty-safe `[]`, unlike
        // the composed `supergraph` read). `project sync` reads it to detect a carried site config
        // whose `graphql.subgraphs` names an unregistered subgraph and DEFER it to `deploy:apply`.
        .route("/api/graphql/subgraphs", get(list_graphql_subgraphs))
        .route("/api/graphql/supergraph", get(get_graphql_supergraph));
    // The EXTERNAL run front door (PLAN-run-streaming P2): START (`POST …/runs`, authorized
    // `Project·Deploy` — invoke rights on the target — by the project-scoped `runs` arm of
    // `Right::required_for`); ATTACH (`GET …/runs/{id}/events`, SSE/WS/long-poll, resumable) and
    // CANCEL (`POST …/runs/{id}/cancel`), both authenticated by the RUN-SCOPED capability token the
    // handler verifies (ungated at the RBAC layer — `required_for` returns `None` for them, exactly
    // like `/api/cluster/join`). The whole surface is OFF-by-default (the `allow_guest_run_streaming`
    // posture, checked in the handlers) and registered only with the `run-streaming` feature (which
    // pulls the engine + the host run binding). The `project_scope` layer tags the request with its
    // trusted `ProjectContext` but does NOT rewrite these paths (like the `bus` surface), so authz
    // sees the original project-qualified path.
    #[cfg(feature = "run-streaming")]
    let api = api
        .route("/api/projects/{project}/runs", post(run_start))
        .route(
            "/api/projects/{project}/runs/{run_id}/events",
            get(run_events),
        )
        .route(
            "/api/projects/{project}/runs/{run_id}/cancel",
            post(run_cancel),
        );
    // An `Auth` clone for the `/mcp` channel gate (captured before `auth` is moved
    // into the API's `require_auth` layer below) + the node's canonical origin, for
    // scoping the `/mcp` anti-DNS-rebinding host allowlist to the operator's domain.
    #[cfg(feature = "mcp")]
    let mcp_auth = auth.clone();
    #[cfg(feature = "mcp")]
    let mcp_origin = options.pop_origin.clone();
    let api = api
        // Added BEFORE require_auth so it is the INNER layer (require_auth runs first):
        // only an already-authorized request reaches the project-existence guard, so a
        // 404 "no project" is never an existence oracle for an unauthorized caller.
        .route_layer(axum::middleware::from_fn_with_state(
            deploy.clone(),
            crate::project_scope::require_project_exists,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            auth,
            auth::require_auth,
        ))
        .with_state(deploy.clone());
    // Opt-in CORS, layered OUTSIDE the auth route-layer so a preflight `OPTIONS`
    // (which carries no `Authorization` header) is answered here before auth
    // runs. An empty allowlist leaves the API untouched (same-origin only),
    // preserving the default dogfood behavior.
    let api = if cors_origins.is_empty() {
        api
    } else {
        api.layer(axum::middleware::from_fn_with_state(
            CorsState(Arc::new(cors_origins)),
            cors,
        ))
    };
    // Extensions only the control-plane API reads are layered on the `api`
    // sub-router here — before the merge below — so they wrap only the API routes,
    // not the `serve_by_host` fallback whose matched route axum clones on every
    // served request. Keeping these off the hot-path route shortens that
    // per-request boxed-service clone (profiled at a few percent of proxy CPU under
    // load). The extensions the serving / well-known / webhook routes actually read
    // stay app-level, added after the merge.
    let api = api
        .layer(Extension(issuer))
        .layer(Extension(bootstrap))
        .layer(Extension(mesh_control))
        .layer(Extension(overlay_directory))
        .layer(Extension(overlay_enroll_hook))
        .layer(Extension(probe))
        .layer(Extension(record_probe))
        .layer(Extension(operator_sql_cap))
        .layer(Extension(migration_substrate_cap))
        .layer(Extension(tenant_repair_cap))
        .layer(Extension(managed_db_declare_cap))
        .layer(Extension(tenant_deprovisioner_cap))
        .layer(Extension(compute_exec_cap))
        .layer(Extension(dev_blob_bind_cap))
        .layer(Extension(dev_messaging_bind_cap))
        .layer(Extension(project_export_cap))
        .layer(Extension(compute_volumes_cap))
        .layer(Extension(compute_control_cap))
        .layer(Extension(snapshot_store_cap))
        .layer(Extension(compute_reaper_cap))
        .layer(Extension(db_leftovers_cap))
        .layer(Extension(secret_store_cap))
        .layer(Extension(tenant_secret_store_cap))
        .layer(Extension(email_store_cap))
        .layer(Extension(kv_degraded))
        .layer(Extension(kv_coord))
        .layer(Extension(upload_guard));
    #[cfg(feature = "oidc")]
    let api = api.layer(Extension(oidc_state));

    // Public routes (never authenticated by token): health + serving +
    // immutable deploy-by-id previews. A deployment id is a SHA-256 of content,
    // so the `/_deploy/<id>/…` URL is an unguessable capability. Visitor access
    // control (basic auth / IP rules / rate limit) is applied per-site inside
    // the serving handlers via the shared [`RateLimiter`] extension.
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        // Explicit by-name admin/testing route: `/_sites/<name>/…`.
        .route("/_sites/{*rest}", any(serve_sites))
        .route("/_deploy/{*rest}", get(serve_preview))
        // Domain-ownership self-serve: serve a pending HTTP challenge token
        // before host routing, so an unattached host can verify itself. An
        // explicit route, so it wins over the `serve_by_host` fallback.
        .route(
            "/.well-known/boatramp-domain-verification/{token}",
            get(serve_domain_challenge),
        )
        // Bootstrap-TLS identity: the root-key-signed attestation of this node's
        // `--tls rpk` control-plane TLS key, so a client pinning only the root key
        // can learn + pin the TLS identity. `404` when no attestation is set.
        .route(
            "/.well-known/boatramp-bootstrap-identity",
            get(serve_bootstrap_identity),
        );
    // Signed inbound-webhook ingress (FA-5): a **public** (signature-gated, not
    // token-gated) route that verifies the request signature before invoking the
    // function. Needs the engine, so it is registered only with the handlers
    // feature.
    #[cfg(feature = "handlers")]
    let app = app.route("/_webhooks/{name}", post(webhook_ingress));
    // Bundle the serve deps for the hot-path bypass (`FastServe`) before they move into
    // the router's Extension layers below — cloned so the fast path and the axum path serve
    // from identical state. `handlers` is bound as its `Arc` here so the layer below and the
    // bypass share one runtime.
    let handlers = Arc::new(handlers);
    // The per-site guest SQL data-plane provider (the libsql/managed `SqlBackends`),
    // for the operator `sql move` maintenance op. Only present with the handlers
    // runtime (no guest SQL ⇒ nothing to relocate); a lean static server leaves it
    // `None`, and the move handler then fails closed with a clear 501. Rides as an
    // app-level extension so it reaches the control-plane API.
    #[cfg(feature = "handlers")]
    let sql_backends_cap: Option<Arc<dyn boatramp_core::sql::SqlBackends>> =
        handlers.sql_backends();
    #[cfg(not(feature = "handlers"))]
    let sql_backends_cap: Option<Arc<dyn boatramp_core::sql::SqlBackends>> = None;
    let fast = crate::serve_pipeline::FastServe {
        deploy: deploy.clone(),
        limiter: rate_limiter.clone(),
        handlers: handlers.clone(),
        daemon: daemon.clone(),
        implicit: implicit_routing,
        preview_auth: preview_auth.clone(),
        // Same values as `Extension(posture)` / `Extension(served_over_tls)` below, so the
        // bypass re-inserts identical per-request extensions.
        posture,
        served_over_tls: served_over_tls.0,
        // Set later by `FastServe::advertise_http3` where the router gets the Alt-Svc layer.
        alt_svc: None,
    };

    // === Make the control-plane `/api` router SELF-SUFFICIENT ===
    // Replicate onto `api` EXACTLY the shared extensions the `/api` handlers read — the ones the
    // historical single-listener code layered on the merged app AFTER `.merge(api)`, so they reached
    // the api routes: the handler runtime, the guest-SQL provider, implicit-routing, the preview policy
    // + the `Auth` handle (`whoami` et al. read `Extension<Auth>`), the security posture, the listener
    // scheme, and the daemon runtime. (`readiness` / `rate_limiter` / `BootstrapAttestation` were layered
    // PRE-merge — read only by the PUBLIC serving/health/attestation routes (`serve_by_host`, `/readyz`,
    // `/.well-known/boatramp-bootstrap-identity`) — so they are NOT replicated onto `api`; the dedicated
    // control listener's own `/healthz`+`/readyz` get their own `readiness`+`daemon`+state below.)
    // Replicating the SAME values makes the default merged build byte-equivalent (the merge just layers
    // identical values on both sub-routers; proved by `control_listen_none_merge_is_byte_equivalent`) and
    // lets `api` stand alone on a dedicated listener. A MISSING extension here would be a runtime 500 on
    // that `/api` endpoint — the split test asserts a representative endpoint returns 401-not-500.
    let api = api
        .layer(Extension(handlers.clone()))
        .layer(Extension(sql_backends_cap.clone()))
        .layer(Extension(implicit_routing))
        .layer(Extension(preview_policy))
        .layer(Extension(preview_auth.clone()))
        .layer(Extension(posture))
        .layer(Extension(daemon.clone()));
    // The listener scheme (`ServedOverTls`) is the one shared extension whose VALUE depends on the
    // listener: merged ⇒ the node's transport (exactly as before); split ⇒ the control listener's own
    // transport (L6 — a unix control socket is plaintext even on a TLS node).
    let api = match split {
        None => api.layer(Extension(served_over_tls)),
        Some(ControlSplit {
            served_over_tls: control_tls,
        }) => api.layer(Extension(ServedOverTls(control_tls))),
    };

    // Clones for the SPLIT control listener's OWN health probes (readyz needs `deploy` state, healthz
    // the `daemon`, readyz the `readiness` flag). Captured BEFORE `deploy`/`readiness` move into the
    // public app below. `None` in the merged build — the public listener keeps the probes it already has.
    let control_health_deploy = split_control.then(|| deploy.clone());
    let control_health_readiness = split_control.then(|| readiness.clone());
    let control_health_daemon = split_control.then(|| daemon.clone());
    // The bootstrap-TLS identity attestation is ALSO served on the control listener in the split build
    // (M3): `cluster join` and the `auth` pin fetch read `/.well-known/boatramp-bootstrap-identity` from
    // the SAME base URL as `/api`, so a split seed must answer it where `/api` lives.
    let control_bootstrap_attestation = split_control.then(|| bootstrap_attestation.clone());
    // The live daemon runtime for the PUBLIC listener's control-surface tombstone (M3), which needs the
    // live console mount to recognise the console path.
    let public_tombstone_daemon = split_control.then(|| daemon.clone());

    // The PUBLIC app: health + serving + previews + webhooks + the `serve_by_host` fallback, carrying
    // the extensions those routes read. Applied directly here (rather than post-merge on one combined
    // app, as the historical code did) so they wrap exactly the public routes; the control `api` carries
    // its own identical copies of the shared ones, so `app.merge(api)` below reproduces the old
    // single-listener router exactly.
    let app = app
        .fallback(serve_by_host)
        .with_state(deploy)
        .layer(Extension(BootstrapAttestation(bootstrap_attestation)))
        // Readiness/drain flag read by `/readyz` (AC-1) + rate limiter read by the serving path. These
        // are PUBLIC-serving-only (the historical pre-merge layers), not replicated onto `api`.
        .layer(Extension(readiness))
        .layer(Extension(rate_limiter))
        .layer(Extension(handlers.clone()))
        .layer(Extension(sql_backends_cap))
        .layer(Extension(implicit_routing))
        .layer(Extension(preview_policy))
        .layer(Extension(preview_auth))
        .layer(Extension(posture))
        .layer(Extension(served_over_tls))
        .layer(Extension(daemon.clone()));

    // The dynamic daemon-config runtime reload task. Convergence is notification-driven: an immediate
    // reload at startup, then on every `notify_reload()` (SIGHUP / changelog / local write), with a long
    // backstop tick for the Raft-follower path that isn't hooked to a notification. Spawned ONCE.
    tokio::spawn({
        let daemon = daemon.clone();
        let deploy = daemon_init_deploy;
        async move {
            loop {
                if let Err(err) = daemon.reload(&deploy).await {
                    tracing::debug!(%err, "daemon-config reload failed; keeping current");
                }
                tokio::select! {
                    _ = daemon.reload.notified() => {}
                    _ = tokio::time::sleep(DAEMON_RELOAD_BACKSTOP) => {}
                }
            }
        }
    });
    // Handles for the console middleware + the `/mcp` live enable/disable kill-switch (live reads of the
    // daemon config). `daemon` itself is already carried as an Extension on both `api` and `app` above.
    #[cfg(feature = "console")]
    let console_daemon = daemon.clone();
    #[cfg(feature = "mcp")]
    let mcp_daemon = daemon.clone();

    // Assemble the WHOLE control surface (`/api` + the embedded console + the in-serve `/mcp`) onto a
    // base router and finalize it into a served router. The console is a middleware that intercepts its
    // configured host+path (a disabled console is a pass-through); `/mcp` is an in-serve endpoint whose
    // tools dispatch in-process into `mcp_backend` (`None` ⇒ the console-mounted app itself). The result
    // is wrapped in the `project_scope` → `access_log` outer middleware (see [`wrap_control_surface`]).
    //
    // In the DEFAULT (merged) build this is called ONCE on `public.merge(api)`, so `/api`, the console
    // and `/mcp` all ride the one public listener — byte-for-byte the historical behaviour. In the SPLIT
    // build it is called ONCE on the CONTROL base (`/api` + health), so the console and `/mcp` follow
    // `/api` onto the dedicated control listener; the public listener gets the plain outer wrap only
    // (no `/api`, no console, no `/mcp`).
    let assemble_control_surface = |app: Router, mcp_backend_override: Option<Router>| -> Router {
        #[cfg(feature = "console")]
        let app = console::mount(app, console_daemon.clone());
        #[cfg(feature = "mcp")]
        let app = {
            let backend = mcp_backend_override.unwrap_or_else(|| app.clone());
            let mcp = crate::mcp_http::mcp_router(
                backend,
                mcp_auth.clone(),
                mcp_origin.clone(),
                mcp_daemon.clone(),
            );
            app.merge(mcp)
        };
        #[cfg(not(feature = "mcp"))]
        let _ = mcp_backend_override;
        wrap_control_surface(app)
    };

    if split_control {
        // SPLIT: the WHOLE control surface (`/api` + console + `/mcp`) is served ONLY on the dedicated
        // control listener. The public router serves the public vhosts + its own health and NOTHING of
        // the control surface. A request to `/api[/…]`, `/mcp[/…]`, or the live console path on the
        // public listener gets a fixed terminal 404 from the control-surface TOMBSTONE (M3) — it never
        // falls through to `serve_by_host`, so a stale client's bearer token / PoP proof / bootstrap
        // secret / join token can never reach tenant guest code or a proxied upstream. The tombstone
        // runs inside `access_log` (so it is logged) and BEFORE `project_scope` (no control-plane path
        // rewriting on the public edge).
        let public = Router::new()
            .fallback_service(app)
            .layer(axum::middleware::from_fn(project_scope))
            .layer(axum::middleware::from_fn_with_state(
                ControlSurfaceTombstone(
                    public_tombstone_daemon.expect("split build captures the tombstone daemon"),
                ),
                control_surface_tombstone,
            ))
            .layer(axum::middleware::from_fn(access_log));
        // The control listener's OWN health probes (the public listener keeps its own). `readyz` needs
        // `deploy` state + the `readiness` flag; `healthz` needs the `daemon` runtime. A separate
        // sub-router merged in, so these carry their own extensions distinct from `api`'s.
        // Plus the bootstrap-TLS identity attestation (M3): `cluster join` / the `auth` pin fetch read it
        // from the same base URL as `/api`, so a split seed answers it on the control listener too.
        let health = Router::new()
            .route("/healthz", get(healthz))
            .route("/readyz", get(readyz))
            .route(
                "/.well-known/boatramp-bootstrap-identity",
                get(serve_bootstrap_identity),
            )
            .with_state(control_health_deploy.expect("split build captures the control deploy"))
            .layer(Extension(
                control_health_readiness.expect("split build captures the control readiness"),
            ))
            .layer(Extension(
                control_health_daemon.expect("split build captures the control daemon"),
            ))
            .layer(Extension(BootstrapAttestation(
                control_bootstrap_attestation.expect("split build captures the attestation"),
            )));
        // The control router = `/api` (self-sufficient) + health + console + `/mcp`. `/mcp`'s backend
        // (`None`) is the console-mounted control app, which carries the full auth-gated `/api`. Give it
        // an explicit 404 fallback (the control listener serves the control surface + health and nothing
        // else): a CUSTOM fallback is what the console-intercept layer wraps and what survives the later
        // `/mcp` merge — the public merged build gets this for free from its `serve_by_host` fallback,
        // but the control base has no such catch-all, so without this the console path 404s.
        let control_base = api.merge(health).fallback(control_not_found);
        let control = assemble_control_surface(control_base, None);
        (public, Some(control), fast)
    } else {
        // DEFAULT (merged): `/api` + console + `/mcp` all merged onto the public router — byte-for-byte
        // the historical single-listener build. `mcp_backend_override = None` ⇒ `/mcp`'s backend is the
        // console-mounted merged app itself, exactly as before.
        let router = assemble_control_surface(app.merge(api), None);
        (router, None, fast)
    }
}

/// Wrap a fully-assembled control/public app in the `project_scope` → `access_log` outer middleware,
/// as the `fallback_service` of a thin outer router. `project_scope` must run BEFORE routing (so
/// `/api/projects/{proj}/…` is rewritten + tagged before the route is chosen), and a `Router::layer`
/// runs AFTER routing — so every request hits the wrapped app via the outer router's fallback, which
/// runs the outer layers first. `access_log` stays outermost (it logs the original client path).
fn wrap_control_surface(app: Router) -> Router {
    Router::new()
        .fallback_service(app)
        .layer(axum::middleware::from_fn(project_scope))
        .layer(axum::middleware::from_fn(access_log))
}

/// The split-build parameters [`build_app_routers`] needs about the dedicated control listener.
#[derive(Clone, Copy)]
struct ControlSplit {
    /// The control router's own [`ServedOverTls`] (its transport, not the public listener's).
    served_over_tls: bool,
}

/// The listener scheme the CONTROL router must report (L6): a `Tcp` control listener uses the node's
/// transport (TLS iff the node serves TLS — it shares the node's reloadable cert); a `Unix` control
/// socket is ALWAYS plaintext, even on a TLS node, so it must not inherit `ServedOverTls(true)`.
/// (Consequence: with `require_channel_bound_tokens`, holder-bound tokens are refused over the socket —
/// there is no TLS client key to bind.)
pub(crate) fn control_served_over_tls(
    control: &crate::ControlListenTarget,
    node_served_over_tls: bool,
) -> bool {
    match control {
        crate::ControlListenTarget::Tcp(_) => node_served_over_tls,
        crate::ControlListenTarget::Unix { .. } => false,
    }
}

/// Middleware state for the public listener's control-surface tombstone: the live daemon runtime (the
/// console mount is a live `DaemonConfig` value).
#[derive(Clone)]
struct ControlSurfaceTombstone(Arc<DaemonRuntime>);

/// The PUBLIC listener's terminal guard in the split build (M3): `/api`, `/api/*`, `/mcp`, `/mcp/*`, and
/// the live console path (+ its subpaths, using the SAME predicate the console middleware and the
/// fast-path classifier use) answer a fixed `404` WITHOUT consulting `serve_by_host`. Before the split,
/// `/api` never reached tenant code; this keeps it that way when the control surface moves elsewhere —
/// a stale client's credentials sent to the old base URL are dropped here, not handed to a guest
/// handler, a default site, or a proxied upstream.
async fn control_surface_tombstone(
    axum::extract::State(state): axum::extract::State<ControlSurfaceTombstone>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = request.uri().path();
    let host = request
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(crate::strip_port)
        .unwrap_or("");
    let eff = state.0.effective();
    if crate::control_surface::is_control_surface_path(Some(&eff), host, path) {
        return (axum::http::StatusCode::NOT_FOUND, "not found\n").into_response();
    }
    next.run(request).await
}

/// The dedicated control listener's catch-all: anything that is not the control surface (`/api`,
/// `/mcp`, the console) or a health probe → `404`. Set as an EXPLICIT fallback on the control router so
/// the console-intercept layer wraps it (a default fallback is reset by the later `/mcp` merge, losing
/// the layer) — the public merged build gets the same behaviour from its `serve_by_host` fallback.
async fn control_not_found() -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_FOUND
}

#[cfg(test)]
mod secrets_api_tests {
    //! Stage-3 admin secrets API, driven through the full router (project-scope
    //! rewrite + auth layer + handlers). Asserts the value-free contract end to end:
    //! set (201, seals) → list (names + metadata, **no values**) → delete (204/404),
    //! plus that the no-envelope wiring fails closed with a clear 501 rather than a
    //! panic. Auth is disabled (`Auth::disabled()`), so `ProjectContext` defaults to
    //! `default` and the request flows straight through.
    use std::sync::Arc;

    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request, StatusCode};
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::kv::MemoryKv;
    use boatramp_core::secret_store::{SecretMeta, SecretStore};
    use tower::ServiceExt as _;

    use crate::{Auth, HandlerRuntime, ServerOptions};

    /// A reversible XOR test envelope: `set` seals, so a value is visibly different at
    /// rest, yet round-trips (mirrors the store's own unit tests).
    struct XorEnvelope;
    #[async_trait::async_trait]
    impl boatramp_core::envelope::KeyEnvelope for XorEnvelope {
        async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
            Ok(p.iter().map(|b| b ^ 0x5a).collect())
        }
        async fn unwrap(
            &self,
            c: &[u8],
        ) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
            Ok(c.iter().map(|b| b ^ 0x5a).collect())
        }
    }

    /// Build the router with (or without) a secret store wired, over a fresh in-memory
    /// deploy store. (Sealing-at-rest is proved by the store's own unit tests and the
    /// resolver test; here we assert the API contract — including that no value ever
    /// crosses the wire.)
    fn router_with_store(store: Option<Arc<SecretStore>>) -> axum::Router {
        // The secrets flow only touches the KV; blobs are irrelevant here, so a
        // temp-dir FsStorage (as in the hot-path tests) is enough for the deploy store.
        let deploy = DeployStore::new(
            Arc::new(boatramp_storage::FsStorage::new(std::env::temp_dir())),
            Arc::new(MemoryKv::new()),
        );
        let options = ServerOptions {
            secret_store: store,
            ..Default::default()
        };
        crate::router_with_fast(
            deploy,
            Auth::disabled(),
            HandlerRuntime::disabled(),
            options,
        )
        .0
    }

    async fn body_bytes(resp: axum::response::Response) -> Vec<u8> {
        to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec()
    }

    #[tokio::test]
    async fn set_list_delete_round_trips_and_never_returns_values() {
        let store = Arc::new(SecretStore::new(
            Arc::new(MemoryKv::new()),
            Arc::new(XorEnvelope),
        ));
        let app = router_with_store(Some(store));

        // POST /api/projects/default/secrets {name, value} → 201 + SecretMeta.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/projects/default/secrets")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"db-pw","value":"hunter2"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let created = body_bytes(resp).await;
        let meta: SecretMeta = serde_json::from_slice(&created).unwrap();
        assert_eq!(meta.name, "db-pw");
        assert_eq!(meta.revision, 1);
        // Even the 201 create response is value-free — it echoes metadata, not the value.
        let created_text = String::from_utf8(created).unwrap();
        assert!(
            !created_text.contains("hunter2"),
            "the create response must never echo the value: {created_text}"
        );

        // GET → the metadata (name + revision + timestamps), never a value.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/projects/default/secrets")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let raw = body_bytes(resp).await;
        let metas: Vec<SecretMeta> = serde_json::from_slice(&raw).unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].name, "db-pw");
        // The value never crosses the API: the serialized list must not carry it, and
        // the value-free `SecretMeta` has no field that could.
        let text = String::from_utf8(raw).unwrap();
        assert!(
            !text.contains("hunter2") && !text.to_ascii_lowercase().contains("value"),
            "the secrets list must never carry a value: {text}"
        );

        // DELETE the secret → 204 first time, 404 the second (idempotent existence).
        let del = || {
            app.clone().oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/projects/default/secrets/db-pw")
                    .body(Body::empty())
                    .unwrap(),
            )
        };
        assert_eq!(del().await.unwrap().status(), StatusCode::NO_CONTENT);
        assert_eq!(del().await.unwrap().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn no_envelope_wiring_fails_closed_with_a_clear_501() {
        // No secret store injected (no `[secrets]` envelope): every endpoint returns a
        // clear 501, never a 500 or a panic.
        let app = router_with_store(None);
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/projects/default/secrets")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"x","value":"y"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
        let text = String::from_utf8(body_bytes(resp).await).unwrap();
        assert!(
            text.contains("no [secrets] key envelope configured"),
            "{text}"
        );
    }

    fn router_with_email_store(
        store: Option<Arc<boatramp_core::email_config::EmailProfileStore>>,
    ) -> axum::Router {
        let deploy = DeployStore::new(
            Arc::new(boatramp_storage::FsStorage::new(std::env::temp_dir())),
            Arc::new(MemoryKv::new()),
        );
        let options = ServerOptions {
            email_profile_store: store,
            ..Default::default()
        };
        crate::router_with_fast(
            deploy,
            Auth::disabled(),
            HandlerRuntime::disabled(),
            options,
        )
        .0
    }

    #[tokio::test]
    async fn email_profiles_round_trip_and_never_return_the_password() {
        use boatramp_core::email_config::{EmailProfileInfo, EmailProfileStore};
        let store = Arc::new(EmailProfileStore::new(
            Arc::new(MemoryKv::new()),
            Arc::new(XorEnvelope),
        ));
        let app = router_with_email_store(Some(store));

        // PUT a profile → 201 + redacted EmailProfileInfo (no password).
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/projects/default/email/profiles/default")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"host":"smtp.example.com","port":587,"security":"starttls","username":"apikey","password":"s3cr3t","from":"no-reply@example.com"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let created = body_bytes(resp).await;
        let info: EmailProfileInfo = serde_json::from_slice(&created).unwrap();
        assert_eq!(info.name, "default");
        assert_eq!(info.host, "smtp.example.com");
        assert!(info.has_password);
        assert!(
            !String::from_utf8(created).unwrap().contains("s3cr3t"),
            "the create response must never echo the password"
        );

        // PARTIAL update: PUT only the host — everything else (incl. the sealed password) is
        // kept, so a one-field edit can't silently wipe auth.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/projects/default/email/profiles/default")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"host":"smtp2.example.com"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let patched: EmailProfileInfo = serde_json::from_slice(&body_bytes(resp).await).unwrap();
        assert_eq!(patched.host, "smtp2.example.com"); // changed
        assert_eq!(patched.from, "no-reply@example.com"); // kept
        assert!(
            patched.has_password,
            "a host-only edit must keep the password"
        );
        assert_eq!(patched.revision, 2);

        // GET list → one redacted profile, password-free.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/projects/default/email/profiles")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let raw = body_bytes(resp).await;
        let infos: Vec<EmailProfileInfo> = serde_json::from_slice(&raw).unwrap();
        assert_eq!(infos.len(), 1);
        assert!(
            !String::from_utf8(raw).unwrap().contains("s3cr3t"),
            "the email profile list must never carry the password"
        );

        // GET one → redacted; a missing one → 404.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/projects/default/email/profiles/default")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // DELETE → 204 first, 404 second (idempotent existence).
        let del = || {
            app.clone().oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/projects/default/email/profiles/default")
                    .body(Body::empty())
                    .unwrap(),
            )
        };
        assert_eq!(del().await.unwrap().status(), StatusCode::NO_CONTENT);
        assert_eq!(del().await.unwrap().status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn email_no_envelope_wiring_fails_closed_with_a_clear_501() {
        let app = router_with_email_store(None);
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/projects/default/email/profiles/default")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"host":"h","security":"starttls","from":"a@b.com"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
    }
}

#[cfg(test)]
mod readyz_drain_tests {
    //! AC-1 (PLAN-anycast): `/readyz` reflects the drain flag. On graceful
    //! drain the probe flips to `503` (so an Anycast/ECMP LB withdraws the node)
    //! while `/healthz` stays `200` (so a liveness probe does NOT restart it).
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::kv::MemoryKv;
    use tower::ServiceExt as _;

    use crate::{Auth, HandlerRuntime, Readiness, ServerOptions};

    fn router_with_readiness(readiness: Readiness) -> axum::Router {
        let deploy = DeployStore::new(
            Arc::new(boatramp_storage::FsStorage::new(std::env::temp_dir())),
            Arc::new(MemoryKv::new()),
        );
        let options = ServerOptions {
            readiness,
            ..Default::default()
        };
        crate::router_with_fast(
            deploy,
            Auth::disabled(),
            HandlerRuntime::disabled(),
            options,
        )
        .0
    }

    async fn status(app: &axum::Router, path: &str) -> StatusCode {
        app.clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn readyz_flips_to_503_on_drain_while_healthz_stays_200() {
        let readiness = Readiness::new();
        let app = router_with_readiness(readiness.clone());

        // Not draining: ready (the KV backend answers) and healthy.
        assert_eq!(status(&app, "/readyz").await, StatusCode::OK);
        assert_eq!(status(&app, "/healthz").await, StatusCode::OK);

        // Drain begins (what `drain_aware_shutdown` does on SIGTERM).
        readiness.begin_drain();
        assert!(readiness.is_draining());

        // `/readyz` now fails (503) so the LB withdraws the route; `/healthz`
        // stays 200 so a liveness probe does not restart the draining node.
        assert_eq!(
            status(&app, "/readyz").await,
            StatusCode::SERVICE_UNAVAILABLE,
            "a draining node must fail readiness (AC-1)"
        );
        assert_eq!(
            status(&app, "/healthz").await,
            StatusCode::OK,
            "liveness must stay green while draining (AC-1)"
        );
    }
}

#[cfg(test)]
mod control_listen_split_tests {
    //! PLAN-control-listener: the opt-in configurable split of the WHOLE control surface (`/api` + the
    //! embedded console + the in-serve `/mcp`) onto a dedicated listener. These prove the routing split
    //! in-process (no full node bind):
    //!
    //! 1. SPLIT removal — with the split build, `/api`, `/mcp`, and the console path are PRESENT on the
    //!    control router and ABSENT on the public router (each is a terminal 404 from the tombstone,
    //!    REMOVED not filtered), while both routers keep their own `/healthz` + `/readyz`.
    //! 2. Extension completeness — a representative `/api` endpoint that reads the MOST-replicated shared
    //!    extension (`Extension<Arc<HandlerRuntime>>`, the `handlers` runtime) runs to a NON-500 response
    //!    on the standalone control router with auth disabled. A 500 ("Missing request extension") is
    //!    exactly what an incomplete replication would produce, so this is the decisive check.
    //! 3. Control-surface gating — with auth ENABLED (and the console enabled), the control router serves
    //!    `/api` (401 auth challenge, NOT 500), `/mcp` (401 token gate, present — NOT 404), and the
    //!    console path (200), while the public router has all three REMOVED (404).
    //! 4. Merge equivalence — with the DEFAULT merged build, the whole control surface rides the one
    //!    public router exactly as before (`/api` 401, `/mcp` 401, console 200, and handlers run to 200).
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use boatramp_core::cose::Signer as _;
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::kv::MemoryKv;
    use tower::ServiceExt as _;

    use crate::{Auth, HandlerRuntime, ServerOptions};

    /// A TCP control target (the transport only fixes the control router's `ServedOverTls`).
    fn tcp_target() -> crate::ControlListenTarget {
        crate::ControlListenTarget::Tcp("127.0.0.1:0".parse().unwrap())
    }

    /// The console mount path the tests enable (via [`opts_with_console`]).
    #[cfg_attr(not(feature = "console"), allow(dead_code))]
    const CONSOLE_PATH: &str = "/_console";

    fn deploy() -> DeployStore {
        DeployStore::new(
            Arc::new(boatramp_storage::FsStorage::new(std::env::temp_dir())),
            Arc::new(MemoryKv::new()),
        )
    }

    /// A real (verify-capable) auth config, so an unauthenticated `/api` request is CHALLENGED (401)
    /// by `require_auth` rather than let straight through.
    fn enabled_auth() -> Auth {
        let signer =
            boatramp_core::cose::LocalSigner::generate(boatramp_core::cose::TokenAlg::Es256);
        Auth::with_key(signer.public_key(), Arc::new(MemoryKv::new()))
    }

    /// Options with the embedded console ENABLED at `*` + [`CONSOLE_PATH`], so the console mount is
    /// present (and can be observed following the control surface). A no-op without the `console`
    /// feature (there is nothing to mount), so the console assertions are feature-gated to match.
    fn opts_with_console() -> ServerOptions {
        #[cfg(feature = "console")]
        {
            ServerOptions {
                console: Some(crate::console::ConsoleMount::resolve(
                    Some("*".to_string()),
                    Some(CONSOLE_PATH.to_string()),
                )),
                ..Default::default()
            }
        }
        #[cfg(not(feature = "console"))]
        {
            ServerOptions::default()
        }
    }

    async fn status(app: &axum::Router, path: &str) -> StatusCode {
        // Seed a peer `ConnectInfo` the way a real connection does — the `serve_by_host` fallback
        // extracts `ConnectInfo<SocketAddr>`, so a public-listener fall-through (`/api` removed) reaches
        // it properly instead of 500-ing on a missing extractor in this in-process `oneshot`.
        let mut req = Request::builder().uri(path).body(Body::empty()).unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            "127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap(),
        ));
        app.clone().oneshot(req).await.unwrap().status()
    }

    /// (1) + (2): with the split build and auth DISABLED, `/api/*` endpoints RUN on the standalone
    /// control router (proving the extension replication is complete — no 500), and are GONE from the
    /// public router (a `/api/...` request there is a terminal 404). Both routers
    /// keep health.
    #[tokio::test]
    async fn split_removes_api_from_public_and_control_extensions_are_complete() {
        let (public, control, _fast) = crate::router_with_fast_split(
            deploy(),
            Auth::disabled(),
            HandlerRuntime::disabled(),
            ServerOptions::default(),
            &tcp_target(),
        );

        // CONTROL: `/api/sites` runs (State<DeployStore> + Extension<ProjectContext> present) → 200,
        // never a 500 from a missing extension / un-tagged ProjectContext.
        assert_eq!(
            status(&control, "/api/sites").await,
            StatusCode::OK,
            "the standalone control router must serve /api/sites (state + ProjectContext replicated)"
        );
        // CONTROL: the control listener carries its OWN health probes.
        assert_eq!(status(&control, "/healthz").await, StatusCode::OK);
        assert_eq!(status(&control, "/readyz").await, StatusCode::OK);

        // PUBLIC: `/api/sites` is REMOVED — the control-surface tombstone answers a terminal 404
        // (an unmatched host) → 404. Crucially it does NOT reach `list_sites` (which would be 200).
        let public_api = status(&public, "/api/sites").await;
        assert_ne!(
            public_api,
            StatusCode::OK,
            "/api must NOT be served on the public listener in the split build"
        );
        assert_eq!(
            public_api,
            StatusCode::NOT_FOUND,
            "a /api request on the public listener is a terminal 404"
        );
        // PUBLIC: keeps its own health + serving fallback.
        assert_eq!(status(&public, "/healthz").await, StatusCode::OK);
        assert_eq!(status(&public, "/readyz").await, StatusCode::OK);
    }

    /// The three places that must agree on what the control surface is — the public tombstone, the
    /// `serve_by_host` hot-path classifier (`FastServe::eligible`) and the splice fast path
    /// (`router_owns_path`) — all use THE one predicate (`control_surface::is_control_surface_path`).
    /// Driven over the same live daemon config: every control path is tombstoned on the public
    /// listener, never fast-served, and always deferred to the router; near-miss paths (`/apix`,
    /// `/mcpx`) are none of those.
    #[tokio::test]
    async fn control_surface_call_sites_agree() {
        let (public, _control, fast) = crate::router_with_fast_split(
            deploy(),
            Auth::disabled(),
            HandlerRuntime::disabled(),
            opts_with_console(),
            &tcp_target(),
        );
        let eff = fast.daemon.effective();
        let get = |path: &str| {
            Request::builder()
                .method("GET")
                .uri(path)
                .header(axum::http::header::HOST, "site.test")
                .body(Body::empty())
                .unwrap()
        };
        #[allow(unused_mut)]
        let mut control = vec!["/api", "/api/sites", "/mcp", "/mcp/x"];
        #[cfg(feature = "console")]
        control.extend([CONSOLE_PATH, "/_console/assets/app.js"]);
        for path in control {
            assert!(
                crate::control_surface::is_control_surface_path(Some(&eff), "site.test", path),
                "{path}"
            );
            assert!(
                !fast.eligible(&get(path)),
                "{path}: never fast-served as site content"
            );
            assert!(
                crate::splice::router_owns_path(Some(&eff), "site.test", path),
                "{path}: never spliced to a gateway upstream"
            );
            assert_eq!(
                status(&public, path).await,
                StatusCode::NOT_FOUND,
                "{path}: tombstoned on the public listener"
            );
        }
        for path in ["/apix", "/mcpx", "/index.html"] {
            assert!(
                !crate::control_surface::is_control_surface_path(Some(&eff), "site.test", path),
                "{path}"
            );
            assert!(fast.eligible(&get(path)), "{path}: ordinary site content");
            assert!(
                !crate::splice::router_owns_path(Some(&eff), "site.test", path),
                "{path}: not a router path"
            );
        }
    }

    /// (1): the WHOLE control surface — `/api`, `/mcp`, AND the console path — is REMOVED from the public
    /// listener in the split build (each → 404 via `serve_by_host`). Console enabled so its path would
    /// otherwise be served; `/mcp` and the console assertions are feature-gated.
    #[tokio::test]
    async fn split_removes_mcp_and_console_from_public_too() {
        let (public, _control, _fast) = crate::router_with_fast_split(
            deploy(),
            Auth::disabled(),
            HandlerRuntime::disabled(),
            opts_with_console(),
            &tcp_target(),
        );
        assert_eq!(
            status(&public, "/api/sites").await,
            StatusCode::NOT_FOUND,
            "/api is removed from the public listener"
        );
        #[cfg(feature = "mcp")]
        assert_eq!(
            status(&public, "/mcp").await,
            StatusCode::NOT_FOUND,
            "/mcp is removed from the public listener (moved to the control listener)"
        );
        #[cfg(feature = "console")]
        assert_eq!(
            status(&public, CONSOLE_PATH).await,
            StatusCode::NOT_FOUND,
            "the console is removed from the public listener (moved to the control listener)"
        );
        // The public listener still serves its own health.
        assert_eq!(status(&public, "/healthz").await, StatusCode::OK);
    }

    /// (2) decisive: the control router's `handlers` extension (the most-consumed replicated extension,
    /// read by `node_instance_stats` at `/api/instance-stats`) is present — the endpoint runs to a 200,
    /// NOT a 500 "Missing request extension". Only meaningful with the `handlers` feature (the route +
    /// the `Arc<HandlerRuntime>` extension both exist then).
    #[cfg(feature = "handlers")]
    #[tokio::test]
    async fn control_router_has_the_replicated_handlers_extension() {
        let (_public, control, _fast) = crate::router_with_fast_split(
            deploy(),
            Auth::disabled(),
            HandlerRuntime::disabled(),
            ServerOptions::default(),
            &tcp_target(),
        );
        // `node_instance_stats` extracts `Extension<Arc<HandlerRuntime>>`. A missing extension ⇒ axum
        // returns 500. Present (disabled runtime) ⇒ 200 with `{"handlers": false}`.
        assert_eq!(
            status(&control, "/api/instance-stats").await,
            StatusCode::OK,
            "the replicated `handlers` extension must reach the control /api handlers (no 500)"
        );
    }

    /// (3): with auth ENABLED and the console enabled, the CONTROL router serves the whole control
    /// surface — `/api` (401 auth challenge, NOT 500), `/mcp` (401 token gate, present — NOT 404), and
    /// the console path (200) — while the PUBLIC router has all three removed (404). `/mcp` + console
    /// assertions are feature-gated.
    #[tokio::test]
    async fn split_serves_whole_control_surface_on_control_not_public() {
        let (public, control, _fast) = crate::router_with_fast_split(
            deploy(),
            enabled_auth(),
            HandlerRuntime::disabled(),
            opts_with_console(),
            &tcp_target(),
        );

        // CONTROL serves the whole control surface.
        assert_eq!(
            status(&control, "/api/sites").await,
            StatusCode::UNAUTHORIZED,
            "an unauthenticated /api request on the control router must be 401, not 500"
        );
        #[cfg(feature = "mcp")]
        assert_eq!(
            status(&control, "/mcp").await,
            StatusCode::UNAUTHORIZED,
            "/mcp is present on the control router and token-gated (401, not 404)"
        );
        #[cfg(feature = "console")]
        assert_eq!(
            status(&control, CONSOLE_PATH).await,
            StatusCode::OK,
            "the console is served on the control router"
        );
        assert_eq!(status(&control, "/healthz").await, StatusCode::OK);

        // PUBLIC has all three REMOVED.
        assert_eq!(
            status(&public, "/api/sites").await,
            StatusCode::NOT_FOUND,
            "the public router must not serve /api — removed, not present-and-gated"
        );
        #[cfg(feature = "mcp")]
        assert_eq!(status(&public, "/mcp").await, StatusCode::NOT_FOUND);
        #[cfg(feature = "console")]
        assert_eq!(status(&public, CONSOLE_PATH).await, StatusCode::NOT_FOUND);
    }

    /// Send `GET path` with an explicit `Host` (+ optional `Authorization`) and a peer `ConnectInfo`.
    async fn status_host(
        app: &axum::Router,
        host: &str,
        path: &str,
        bearer: Option<&str>,
    ) -> StatusCode {
        let mut req = Request::builder()
            .uri(path)
            .header(axum::http::header::HOST, host)
            .body(Body::empty())
            .unwrap();
        if let Some(b) = bearer {
            req.headers_mut()
                .insert(axum::http::header::AUTHORIZATION, b.parse().unwrap());
        }
        req.extensions_mut().insert(axum::extract::ConnectInfo(
            "127.0.0.1:40000".parse::<std::net::SocketAddr>().unwrap(),
        ));
        app.clone().oneshot(req).await.unwrap().status()
    }

    /// M3 regression: in the split build, a stale client sending a control-plane credential to the
    /// PUBLIC listener's `/api`, `/mcp`, or console path must hit a terminal 404 — it must NEVER fall
    /// through to `serve_by_host` and reach tenant code. The fixture is a gateway site on `gw.local`
    /// proxying `/**` to a recording upstream: before the tombstone, `GET /api/sites` with
    /// `Host: gw.local` was proxied there, bearer token and all.
    #[tokio::test]
    async fn m3_public_control_paths_never_reach_tenant_code() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use boatramp_core::config::{DomainConfig, SiteConfig};
        use boatramp_core::deploy::Manifest;
        use boatramp_core::gateway::{GatewayConfig, GatewayRoute, Upstream};
        use boatramp_core::project::ProjectRef;
        use boatramp_core::security::SecurityProfile;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // A recording upstream: counts every connection that reaches it.
        let hits = Arc::new(AtomicUsize::new(0));
        let up = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up.local_addr().unwrap();
        {
            let hits = hits.clone();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = up.accept().await {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let _ = s.read(&mut buf).await;
                        let body = b"from-upstream";
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(head.as_bytes()).await;
                        let _ = s.write_all(body).await;
                    });
                }
            });
        }

        // A gateway site on `gw.local` proxying everything to the upstream.
        let deploy = deploy();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "gw",
                &SiteConfig {
                    domains: DomainConfig {
                        primary: Some("gw.local".into()),
                        ..Default::default()
                    },
                    gateway: Some(GatewayConfig {
                        upstreams: std::iter::once((
                            "backend".to_string(),
                            Upstream {
                                target: format!("http://{up_addr}"),
                                ..Default::default()
                            },
                        ))
                        .collect(),
                        routes: vec![GatewayRoute {
                            matches: "/**".into(),
                            upstream: "backend".into(),
                        }],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let id = deploy.put_manifest(&Manifest::default()).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "gw", &id)
            .await
            .unwrap();

        // Permissive Dev posture so the private loopback upstream is reachable (the strict default
        // would refuse it — we need the leak path to be REAL for the test to mean anything).
        let opts = ServerOptions {
            posture: SecurityProfile::Dev.preset(),
            ..opts_with_console()
        };
        let (public, _control, _fast) = crate::router_with_fast_split(
            deploy,
            enabled_auth(),
            HandlerRuntime::disabled(),
            opts,
            &tcp_target(),
        );

        // Sanity: an ordinary site path IS proxied (the fixture leaks if consulted).
        assert_eq!(
            status_host(&public, "gw.local", "/hello", None).await,
            StatusCode::OK
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Every control-surface path on the public listener is a terminal 404, never proxied.
        #[cfg_attr(not(feature = "console"), allow(unused_mut))]
        let mut paths = vec![
            "/api",
            "/api/sites",
            "/api/tokens/bootstrap",
            "/mcp",
            "/mcp/x",
        ];
        #[cfg(feature = "console")]
        paths.extend([CONSOLE_PATH, "/_console/assets/x.js"]);
        for path in paths {
            assert_eq!(
                status_host(
                    &public,
                    "gw.local",
                    path,
                    Some("Bearer stale-control-token")
                )
                .await,
                StatusCode::NOT_FOUND,
                "{path} on the public listener must be a terminal 404"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "a control-surface request on the public listener reached the proxied upstream"
        );
    }

    /// M3: the bootstrap-TLS identity attestation is served on the CONTROL listener too (cluster join /
    /// the auth pin fetch read it from the same base URL as `/api`), and stays on the public listener.
    #[tokio::test]
    async fn m3_bootstrap_identity_served_on_control_listener() {
        let opts = ServerOptions {
            bootstrap_attestation: Some("attestation-xyz".to_string()),
            ..Default::default()
        };
        let (public, control, _fast) = crate::router_with_fast_split(
            deploy(),
            enabled_auth(),
            HandlerRuntime::disabled(),
            opts,
            &tcp_target(),
        );
        for (name, router) in [("control", &control), ("public", &public)] {
            let mut req = Request::builder()
                .uri("/.well-known/boatramp-bootstrap-identity")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut().insert(axum::extract::ConnectInfo(
                "127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap(),
            ));
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{name} listener");
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(&body[..], b"attestation-xyz", "{name} listener");
        }
    }

    /// L6: the control router's listener scheme follows ITS transport — a unix control socket is
    /// plaintext even on a TLS node; a TCP control listener shares the node's transport.
    #[test]
    fn l6_control_router_served_over_tls_follows_its_transport() {
        let unix = crate::ControlListenTarget::Unix {
            path: "/run/boatramp/api.sock".into(),
            mode: 0o600,
            group: None,
        };
        assert!(!super::control_served_over_tls(&unix, true));
        assert!(!super::control_served_over_tls(&unix, false));
        assert!(super::control_served_over_tls(&tcp_target(), true));
        assert!(!super::control_served_over_tls(&tcp_target(), false));
    }

    /// (4): the DEFAULT (merged, `control_listen = None`) build is unchanged — the WHOLE control surface
    /// (`/api` + `/mcp` + console) rides the one public router exactly as before (401 / 401 / 200 with
    /// auth enabled), and the replicated extensions reach the merged api routes (handler runs to 200
    /// with auth disabled).
    #[tokio::test]
    async fn none_merge_is_byte_equivalent() {
        // With auth enabled + console enabled, the whole control surface is present + gated on the one
        // public (merged) router, exactly as before the split existed.
        let (merged, _fast) = crate::router_with_fast(
            deploy(),
            enabled_auth(),
            HandlerRuntime::disabled(),
            opts_with_console(),
        );
        assert_eq!(
            status(&merged, "/api/sites").await,
            StatusCode::UNAUTHORIZED,
            "the merged (default) build keeps /api reachable + auth-gated on the public listener"
        );
        #[cfg(feature = "mcp")]
        assert_eq!(
            status(&merged, "/mcp").await,
            StatusCode::UNAUTHORIZED,
            "the merged build keeps /mcp on the public listener (token-gated)"
        );
        #[cfg(feature = "console")]
        assert_eq!(
            status(&merged, CONSOLE_PATH).await,
            StatusCode::OK,
            "the merged build keeps the console on the public listener"
        );
        assert_eq!(status(&merged, "/healthz").await, StatusCode::OK);

        // With auth disabled, the merged api routes still carry their extensions (handler runs → 200),
        // exactly as the split control router does — the same replicated values on both builds.
        let (merged, _fast) = crate::router_with_fast(
            deploy(),
            Auth::disabled(),
            HandlerRuntime::disabled(),
            ServerOptions::default(),
        );
        assert_eq!(status(&merged, "/api/sites").await, StatusCode::OK);
        #[cfg(feature = "handlers")]
        assert_eq!(
            status(&merged, "/api/instance-stats").await,
            StatusCode::OK,
            "the merged build's api routes also carry the handlers extension"
        );
    }
}
