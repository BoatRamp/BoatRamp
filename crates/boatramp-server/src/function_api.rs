//! The function management API (FA-1/FA-2): list function summaries and
//! deploy, version, alias, roll back, and remove function definitions. This is
//! the always-on control surface (no wasm engine required); the runtime that
//! invokes functions lives in `function_runtime`. Pulls the serve-pipeline
//! scope in via `use super::*`.

use super::*;

use boatramp_core::function::FunctionSummary;

/// `?site=` filter for the functions view.
#[derive(serde::Deserialize)]
pub(super) struct FunctionQuery {
    site: Option<String>,
}

/// `GET /api/functions[?site=…]` — the derived, **read-only** site-scoped function
/// view (FA-1): desugar each site's active manifest into functions + triggers and
/// resolve component paths to their blob-hash version ids. A pure projection of the
/// manifests — the serve path is untouched, so a site's handlers are unchanged.
/// `system·read`.
pub(super) async fn list_functions(
    State(deploy): State<DeployStore>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    axum::extract::Query(query): axum::extract::Query<FunctionQuery>,
) -> Response {
    use boatramp_core::function;
    let sites = match &query.site {
        Some(s) => vec![s.clone()],
        None => match deploy.all_sites(project.as_ref()).await {
            Ok(s) => s,
            Err(err) => return deploy_error_response(err),
        },
    };
    let mut out: Vec<FunctionSummary> = Vec::new();
    for site in sites {
        let manifest = match deploy.current_manifest(project.as_ref(), &site).await {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(err) => return deploy_error_response(err),
        };
        let (specs, triggers) = function::desugar(&manifest.config);
        // The EFFECTIVE tenancy of a site-derived route is its own declared tenancy when present,
        // else the site-level fallback — mirroring the serve path's route-vs-site selection — so the
        // reported `on_unresolved` matches what gets bound. One extra store read per site.
        // An unreadable site config is an error here too (never a silently weaker report that
        // omits the site-level tenancy fallback).
        let site_cfg = match deploy.get_site_config(project.as_ref(), &site).await {
            Ok(c) => c,
            Err(err) => return deploy_error_response(err),
        };
        let site_tenancy = site_cfg
            .as_ref()
            .and_then(|c| c.handlers.as_ref())
            .and_then(|h| h.tenancy.as_ref());
        for f in function::materialize(&specs, &site, &manifest.files, 0) {
            let trigs = triggers
                .iter()
                .filter(|t| t.target.as_ref().map(|r| r.name.as_str()) == Some(f.name.as_str()))
                .map(std::string::ToString::to_string)
                .collect();
            out.push(FunctionSummary {
                name: format!("{site}/{}", f.name),
                owner: format!("site:{site}"),
                runtime: f.config.runtime.as_str().to_string(),
                version: f.active,
                triggers: trigs,
                // Surface the EFFECTIVE tenancy (route decl, else the site fallback) so pass-vs-deny
                // is confirmable without probing. `None` ⇒ neither the route nor the site declares a
                // tenancy (the serve path then applies the project/node posture).
                tenancy: f
                    .config
                    .tenancy
                    .as_ref()
                    .or(site_tenancy)
                    .map(boatramp_core::function::TenancySummary::of),
            });
        }
    }
    // Top-level (independently-stored) functions — FA-2. A `?site=` filter is
    // site-scoped only, so it excludes these.
    if query.site.is_none() {
        match deploy.list_stored_functions(project.as_ref()).await {
            Ok(stored) => {
                for f in stored {
                    out.push(FunctionSummary {
                        name: f.name.clone(),
                        owner: f.owner.to_string(),
                        runtime: f.config.runtime.as_str().to_string(),
                        version: f.active,
                        // A top-level function has a stable invoke URL (FA-3).
                        triggers: vec![format!("invoke {}", f.name)],
                        // ASYMMETRY vs site-derived routes: a top-level function has NO site ceiling
                        // to fall back to, so this is its DECLARED tenancy only; `None` ⇒ its
                        // undeclared effective tenancy is the project/node posture, not a site.
                        tenancy: f
                            .config
                            .tenancy
                            .as_ref()
                            .map(boatramp_core::function::TenancySummary::of),
                    });
                }
            }
            Err(err) => return deploy_error_response(err),
        }
    }
    Json(out).into_response()
}

/// Body of `PUT /api/functions/:name` — deploy a version of a top-level function.
#[derive(serde::Deserialize)]
pub(super) struct FunctionUpsert {
    /// The component blob hash (uploaded first via `PUT /api/blobs/<hash>`).
    pub(super) component: String,
    /// Binding/capability config.
    #[serde(default)]
    pub(super) config: boatramp_core::function::FunctionConfig,
    /// Version lifecycle (defaults to `deploy-pinned`; top-level functions choose
    /// `independent`).
    #[serde(default)]
    pub(super) lifecycle: boatramp_core::function::Lifecycle,
}

/// Query for `PUT /api/functions/:name`.
#[derive(serde::Deserialize, Default)]
pub(super) struct DeployFunctionQuery {
    /// When this function is an **already-registered** federation subgraph, whether to refresh
    /// its registered SDL from the new version and block the deploy if the new schema no longer
    /// composes (default `true`). Set `false` to deploy without touching the registry — the
    /// escape hatch for a coordinated multi-subgraph migration.
    #[serde(default)]
    register_subgraph: Option<bool>,
    /// `?compose=defer` (deploy-resilience #3): for a subgraph function, introspect + **stage** the
    /// new SDL without recomposing the supergraph — an apply deploying many subgraphs stages each
    /// (O(1) per deploy), then calls `POST /api/graphql/compose` **once** to validate + promote the
    /// whole set (O(N) total instead of O(N²)). Absent ⇒ compose immediately (per-deploy, default).
    #[serde(default)]
    compose: Option<String>,
    /// `?wait=false` (deploy-resilience #1b): **accept-then-validate**. Return `202` immediately
    /// and run the slow validation (compile + subgraph introspect/compose) in the background,
    /// flipping the served `active` version ONLY after it fully validates — so a slow-but-valid
    /// deploy never blocks the client/proxy into a `502`, and a component that fails to
    /// compile/compose NEVER serves. Poll `GET /api/functions/{name}/deploys/{version}` for the
    /// outcome. Absent/`true` ⇒ synchronous (back-compat; now fast thanks to #1a/#2/#3/#4).
    /// Acted on only under the `handlers` feature (the async validate/serve path); still always
    /// deserialized so the query shape is uniform, hence the no-engine-build dead-code allowance.
    #[serde(default)]
    #[cfg_attr(not(feature = "handlers"), allow(dead_code))]
    wait: Option<bool>,
}

/// Invoke `f` with the bytes of every `boatramp:function-manifest` custom section in a
/// component — descending into its embedded core module(s), where the guest's `#[link_section]`
/// manifest lives. Best-effort: a malformed component just yields nothing. (One parser for the
/// in-memory and the streamed form: [`crate::manifest_scan`].)
#[cfg(feature = "handlers")]
fn scan_manifest_sections(bytes: &[u8], f: &mut impl FnMut(&[u8])) {
    for section in crate::manifest_scan::manifest_sections(bytes) {
        f(&section);
    }
}

/// Whether a component **self-declares** a GraphQL federation subgraph: any NDJSON line of its
/// `boatramp:function-manifest` section carries `"subgraph": true` (the shim's
/// `#[graphql_subgraph]` emits this). This is the intent signal that lets a first deploy
/// auto-register the subgraph — a function that does not declare it is never touched.
#[cfg(feature = "handlers")]
fn component_declares_subgraph(component: &[u8]) -> bool {
    let mut declared = false;
    scan_manifest_sections(component, &mut |data| {
        for line in data.split(|&b| b == b'\n') {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(line)
                && v.get("subgraph").and_then(serde_json::Value::as_bool) == Some(true)
            {
                declared = true;
            }
        }
    });
    declared
}

/// Whether an explicit `PUT …/graphql/subgraphs/{name}/function` may introspect `name` WITH the
/// host's `subgraph-introspection` provenance marker — the same gate deploy-time
/// auto-registration applies ([`maybe_register_subgraph`]): the function is already a registered
/// subgraph, or its ACTIVE component self-declares one ([`component_declares_subgraph`]). Any other
/// function is introspected as a plain anonymous invoke, so the marker never reaches a function
/// that has not opted in to being a subgraph.
#[cfg(feature = "handlers")]
pub(crate) async fn subgraph_introspection_permitted(
    deploy: &DeployStore,
    project: boatramp_core::project::ProjectRef<'_>,
    name: &str,
) -> bool {
    if crate::graphql_registry::is_registered_subgraph(deploy.kv().as_ref(), project.as_str(), name)
        .await
    {
        return true;
    }
    let Ok(Some(function)) = deploy.get_function(project, name).await else {
        return false;
    };
    let Some(active) = function.versions.iter().find(|v| v.id == function.active) else {
        return false;
    };
    matches!(
        crate::handler_dispatch::read_blob_fully(deploy, &active.component).await,
        Ok(blob) if component_declares_subgraph(&blob)
    )
}

/// Whether a component's `boatramp:function-manifest` self-declares that the route with request
/// path `route` is a **streaming** handler (`#[handler(stream)]` emits `"streaming": true` on that
/// function's manifest line). Matches by the http trigger's path (the part after an optional
/// `METHOD `), so a multi-route component reports per route. Returns `false` when no line matches
/// or none declares streaming — including for a guest built before the flag existed. (The
/// activation pre-check runs [`sections_declare_streaming_route`] over the streamed sections.)
#[cfg(all(test, feature = "handlers"))]
pub(crate) fn component_declares_streaming_route(component: &[u8], route: &str) -> bool {
    sections_declare_streaming_route(&crate::manifest_scan::manifest_sections(component), route)
}

/// [`component_declares_streaming_route`] over already-extracted manifest sections.
#[cfg(feature = "handlers")]
pub(crate) fn sections_declare_streaming_route(sections: &[Vec<u8>], route: &str) -> bool {
    let mut declared = false;
    for data in sections {
        for line in data.split(|&b| b == b'\n') {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
                continue;
            };
            if v.get("streaming").and_then(serde_json::Value::as_bool) != Some(true) {
                continue;
            }
            // This line is streaming — does one of its http triggers target `route`?
            let Some(triggers) = v.get("triggers").and_then(serde_json::Value::as_array) else {
                continue;
            };
            for t in triggers {
                if t.get("on").and_then(serde_json::Value::as_str) != Some("http") {
                    continue;
                }
                if let Some(r) = t.get("route").and_then(serde_json::Value::as_str) {
                    // `route` is `"METHOD /path"` or `"/path"`; compare the path portion.
                    let path = r.rsplit(char::is_whitespace).next().unwrap_or(r);
                    if path == route {
                        declared = true;
                    }
                }
            }
        }
    }
    declared
}

/// The stability of a capability feature — an honest, present-tense signal to operators and
/// guest authors, and the seam the future deprecation clock extends (a deprecated capability is
/// just this with a removal target). `Experimental` = new or off-by-default surface whose shape
/// or behaviour may still change; `Stable` = safe to build on. Not a quality judgement — a
/// stable capability isn't "better", it's *settled*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Lifecycle {
    Stable,
    Experimental,
}

impl Lifecycle {
    /// Lowercase label for human output (matches the JSON serialization).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Experimental => "experimental",
        }
    }
}

/// A capability feature this host implements, paired with its stability. The `name` is the token
/// a guest names in its manifest `requires`; admission checks the name, and `boatramp
/// capabilities` shows the name + lifecycle so operators can see what's settled vs. provisional.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CapabilityFeature {
    pub name: &'static str,
    pub lifecycle: Lifecycle,
}

/// The capability **features** this host build implements, with lifecycle — what a guest's
/// manifest `requires` is checked against. The base grantable capabilities are always present
/// with the handler engine (the `KNOWN_IMPORTS` tokens, all settled); the granular surface
/// features are always-on in 0.3.0 except the correlated roll-up, which is cargo-gated. This is
/// the admission side of the contract: availability lives in metadata, not the linkable WIT
/// (PLAN v2).
#[cfg(feature = "handlers")]
pub fn host_capability_features_detailed() -> Vec<CapabilityFeature> {
    use Lifecycle::{Experimental, Stable};
    // Base grantable capabilities (the KNOWN_IMPORTS tokens) — the established interface grants.
    let mut f: Vec<CapabilityFeature> = boatramp_core::config::known_imports()
        .iter()
        // `wasi:sockets` (gated outbound-TCP, PLAN-handler-tcp-egress), `tcp-listener` (host-owned
        // inbound-TCP listeners, PLAN-handler-tcp-inbound), `dns-resolve` (the resolver half of the
        // egress story, #20), and `dns-publish` (the zone-WRITE capability, cap-req #24) are
        // KNOWN_IMPORTS so a deploy may DECLARE them offline, but all are advertised as Experimental
        // below (not Stable) — new, posture-gated, off-by-default surfaces. `dns-publish` is ALSO
        // cargo-gated below (advertised iff the `dns-publish` feature is on), so a lean host that cannot
        // serve it does not advertise it and a `requires = ["dns-publish"]` deploy fails loud. Filtered
        // here so none is ALSO advertised Stable (and, for `dns-publish`, unconditionally).
        .filter(|&&name| {
            name != "wasi:sockets"
                && name != "tcp-listener"
                && name != "dns-resolve"
                && name != "dns-publish"
                // `egress-register` (guest egress self-register, PLAN-egress-runtime-authz #12 Surface 2)
                // is likewise Experimental + cargo-gated below (advertised iff the `egress-register`
                // feature is on) — not Stable, and not advertised unconditionally.
                && name != "egress-register"
                // `run` (the durable RUN capability, PLAN-run-streaming P1) is likewise Experimental +
                // cargo-gated below (advertised iff the `run-streaming` feature is on) — not Stable.
                && name != "run"
        })
        .map(|&name| CapabilityFeature {
            name,
            lifecycle: Stable,
        })
        .collect();
    // Surface features beyond the base grants.
    f.push(CapabilityFeature {
        name: "sql-json",
        lifecycle: Stable,
    });
    // pgvector `distance` / `vector-literal` (Postgres-only, fail-closed elsewhere). GRADUATED to
    // Stable (v0.75.0): the metric set (cosine `<=>` / L2 `<->`) and the value round-trip
    // (`vector-literal(string)`) are settled. The typed `ddl` builder emits matching `vector(N)`
    // columns + hnsw/ivfflat opclass indexes on the owner-role migration seam.
    f.push(CapabilityFeature {
        name: "orm-vector",
        lifecycle: Stable,
    });
    // The `is_own()` / `own_first()` own-vs-base ranking (base-vs-override reads). Always compiled
    // (a pure AST lowering into CASE, no deps); experimental until the shape settles.
    f.push(CapabilityFeature {
        name: "orm-own-pref",
        lifecycle: Experimental,
    });
    // The `count-distinct` aggregate (`count(DISTINCT col)`) — the APPEND-ONLY sixth variant of the
    // `orm.agg` enum (see `world.wit`). The host's `to_core_agg` lowers it unconditionally (no cargo
    // gate, a pure AST render), so — like `orm-vector` / `orm-own-pref` — it is advertised whenever
    // the handler engine is compiled. Registering the token is what lets a guest that emits the
    // variant declare `requires = ["count-distinct"]` and have a host *predating* the variant refuse
    // the deploy cleanly (via `unmet_requires`), instead of the guest misreading the unknown enum
    // ordinal at runtime. Its ABSENCE was the gap: the variant shipped with no advertised token, so
    // the append-only comment's "checked at deploy" promise could not actually engage. Purely
    // additive — advertising a token forces no requirement on anyone (the gate is opt-in via the
    // guest's own `requires`), exactly like its siblings. Experimental until the shape settles.
    f.push(CapabilityFeature {
        name: "count-distinct",
        lifecycle: Experimental,
    });
    f.push(CapabilityFeature {
        name: "streaming",
        lifecycle: Stable,
    });
    // The duplex/resumable session capability (`boatramp:handlers/session`, PLAN-session-primitive).
    // Cargo-gated on `session`; experimental until the shape settles. A guest declares
    // `requires = ["session"]` and a deploy against a host without it is refused cleanly.
    if cfg!(feature = "session") {
        f.push(CapabilityFeature {
            name: "session",
            lifecycle: Experimental,
        });
    }
    // The `tenancy` (`present-token`) capability (Gap 3): an in-guest-verified emitter host-seals a
    // tenant onto the async lane. Available whenever handlers are compiled (which pulls the
    // messaging binding it rides); experimental until the shape settles. A guest declares
    // `requires = ["tenancy"]`; a deploy against a host without it is refused cleanly.
    if cfg!(feature = "handlers") {
        f.push(CapabilityFeature {
            name: "tenancy",
            lifecycle: Experimental,
        });
    }
    // The async-lane PERSONA propagation capability (`current-principal()` on the `tenancy` interface,
    // PLAN-async-persona): a consumer's `graphql::run` sub-fetch reads the host-verified sealed
    // `{tenant, persona}` so a `role(…)`-gated field authorizes off the async lane. Gated separately
    // from `tenancy` so a `present_token`-only guest is NOT forced onto this host — the shim imports
    // `current-principal` only under its `tenancy-persona` feature and then declares
    // `requires = ["tenancy-persona"]`, which THIS advertisement satisfies (a deploy against a host
    // predating it is refused cleanly rather than the guest failing to instantiate). Experimental
    // until the shape settles.
    if cfg!(feature = "handlers") {
        f.push(CapabilityFeature {
            name: "tenancy-persona",
            lifecycle: Experimental,
        });
    }
    // Issuer-bound personas (`current-principal-issuer()` on the `tenancy` interface, 0.17.0): the
    // verified issuer a sealed principal came from and whether its roles are unambiguous. The SDKs'
    // async-lane caller reads it (a `role(x)` there is honoured only from a `single`-trust issuer, or
    // a policy-named one), so an SDK consumer requires it; a host predating it refuses the deploy.
    if cfg!(feature = "handlers") {
        f.push(CapabilityFeature {
            name: "tenancy-persona-issuer",
            lifecycle: Experimental,
        });
    }
    // The EPHEMERAL publish (`messaging-producer.publish-ephemeral`, 0.18.0): fan a message out to the
    // live subscribers attached right now and store nothing (presence / live-typing data). A new
    // function on the existing `messaging-producer` interface, riding the same `wasi:messaging` grant,
    // so it is available whenever handlers are compiled. A guest importing it declares
    // `requires = ["messaging-ephemeral"]`; a host predating it refuses the deploy cleanly instead of
    // failing to link the import. Experimental until the shape settles.
    if cfg!(feature = "handlers") {
        f.push(CapabilityFeature {
            name: "messaging-ephemeral",
            lifecycle: Experimental,
        });
    }
    // The read-only `messaging-stats` capability: surface the already-computed per-topic bus gauges
    // (dead-letter/backlog/in-flight + per-group depth) to a granted guest, tenant-scoped by a
    // host-filled `{tenant}` template. Available whenever handlers are compiled (which pulls in the
    // messaging binding it rides); experimental until the shape settles. A guest declares
    // `requires = ["messaging-stats"]`; a deploy against a host without it is refused cleanly.
    if cfg!(feature = "handlers") {
        f.push(CapabilityFeature {
            name: "messaging-stats",
            lifecycle: Experimental,
        });
    }
    // The `blob-upload` capability (S3-compatible external blob ingress, PLAN-blob-s3-ingress): a guest
    // mints a short-lived, scoped S3 upload credential (single-shot presigned PUT / resumable multipart)
    // for one of its OWN project+site's blob containers — bytes upload DIRECTLY to the backing store,
    // never transiting the sandbox. Cargo-gated on `blob-upload` (which pulls the binding + minters it
    // rides); experimental until the shape settles. A guest declares `requires = ["blob-upload"]` (and the
    // write/multipart right in `imports`); a deploy against a host without it is refused cleanly.
    // Registering it here is what makes it appear in `boatramp capabilities` and pass `capabilities
    // --check` — its ABSENCE was a presigned-ingress gap.
    if cfg!(feature = "blob-upload") {
        f.push(CapabilityFeature {
            name: "blob-upload",
            lifecycle: Experimental,
        });
    }
    // The `blob-list` capability (a blob-list-prefix request): a server-side prefix filter + a
    // bounded, resumable page over a blob container (the scaling complement to `wasi:blobstore`
    // `list-objects`, which drains the whole container). Rides the SAME `wasi:blobstore` grant +
    // per-container confinement, so it is available whenever the handler engine is compiled (like
    // `messaging-stats`/`tenancy`); experimental until the shape settles. A guest declares
    // `requires = ["blob-list"]` so a deploy against a pre-v0.12.9 host is refused cleanly (instead of
    // failing to instantiate at runtime). Registering it here is what makes it pass that admission and
    // appear in `boatramp capabilities`.
    if cfg!(feature = "handlers") {
        f.push(CapabilityFeature {
            name: "blob-list",
            lifecycle: Experimental,
        });
    }
    if cfg!(feature = "orm-subquery") {
        // Correlated roll-ups ship off-by-default (the riskiest query surface) — experimental
        // until the shape settles.
        f.push(CapabilityFeature {
            name: "orm-subquery",
            lifecycle: Experimental,
        });
    }
    // The gated `wasi:sockets` outbound-TCP capability (PLAN-handler-tcp-egress): connect-only,
    // per-handler-allowlisted, posture-gated (`allow_guest_tcp_egress`, off under multi-tenant). The
    // socket host is ALWAYS linked when the engine is compiled (`wasmtime_wasi::p2::add_to_linker_async`),
    // so host SUPPORT is advertised whenever handlers are — the posture/allowlist are a separate
    // RUNTIME decision, exactly like `wasi:http` egress is advertised yet SSRF-gated at runtime. A
    // guest declares `requires = ["wasi:sockets"]` so a deploy against a host predating it is refused
    // cleanly (instead of failing to instantiate). Experimental until the shape (incl. the deferred
    // inbound bind/listen epic) settles.
    if cfg!(feature = "handlers") {
        f.push(CapabilityFeature {
            name: "wasi:sockets",
            lifecycle: Experimental,
        });
    }
    // The host-owned inbound-TCP **listener** capability (PLAN-handler-tcp-inbound): the node binds +
    // listens + accepts on an operator-declared `[serve.listeners.<name>]` and re-enters a guest's
    // `tcp-connection-handler` export per accepted connection, handing it only `wasi:io` streams (NEVER
    // `wasi:sockets`). Cargo-gated on `tcp-listener` (which pulls the WIT world + conn-lane dispatch);
    // posture-gated (`allow_guest_tcp_listener`, off under multi-tenant) + operator-declared at RUNTIME.
    // A guest declares `requires = ["tcp-listener"]` so a deploy against a host predating it is refused
    // cleanly (instead of failing to instantiate). Experimental until the shape (incl. deferred host-TLS)
    // settles.
    if cfg!(feature = "tcp-listener") {
        f.push(CapabilityFeature {
            name: "tcp-listener",
            lifecycle: Experimental,
        });
        // The host-owned-listener connection-context capability (mailroom cap-req #16): a listener
        // guest imports `tcp-connection-context` to read its connection's CURRENT wire security (so it
        // can refuse AUTH over plaintext / advertise STARTTLS only pre-upgrade). Rides the SAME
        // `tcp-listener` grant (no new grant kind — see `capability_token`), but is advertised as its
        // OWN feature so a guest declaring `requires = ["tcp-connection-context"]` is refused cleanly
        // on a pre-#16 host (which has `tcp-listener` but not this interface) instead of failing to
        // instantiate. Experimental until the shape settles.
        f.push(CapabilityFeature {
            name: "tcp-connection-context",
            lifecycle: Experimental,
        });
    }
    // The host-terminated outbound-TLS egress capability (`PLAN-handler-tcp-egress` Build A, mailroom
    // #15): the host dials + terminates TLS on a guest-named `host:port`/`sni` and hands back
    // plaintext `wasi:io` streams (the guest does zero crypto, never receives `wasi:sockets` for this
    // surface). Cargo-gated on `tcp-egress` (which pulls the WIT interface + the `TcpEgressHost`
    // binding); REUSES the `wasi:sockets` grant + per-handler `egress_allowlist` (no new grant kind —
    // see `capability_token`). A guest declares `requires = ["tcp-egress"]` so a deploy against a host
    // predating it is refused cleanly (instead of failing to instantiate). Experimental until the shape
    // (incl. the deferred Build B STARTTLS/`opportunistic` relay path) settles.
    if cfg!(feature = "tcp-egress") {
        f.push(CapabilityFeature {
            name: "tcp-egress",
            lifecycle: Experimental,
        });
        // The host-side DNS resolver (mailroom cap-req #20, the resolver half of the egress story):
        // resolve MX / addresses host-side, gated by the SAME posture as a dial + SSRF-floored. Rides
        // the `tcp-egress` cargo feature; its OWN grant token (`dns-resolve`) + `requires` name, so a
        // guest declaring `requires = ["dns-resolve"]` is refused cleanly on a pre-#20 host.
        f.push(CapabilityFeature {
            name: "dns-resolve",
            lifecycle: Experimental,
        });
        // The host-mediated HTTP-request-to-a-runtime-host capability (BR-REQ-3): the ergonomic sibling
        // of `connect-tls` — the host owns the HTTP/1 framing + strict TLS and returns a buffered
        // response. Rides the `tcp-egress` cargo feature + REUSES the `wasi:sockets` grant + the SAME
        // `dynamic_egress_hosts` allowlist + `allow_guest_dynamic_egress` posture (no new grant kind).
        // Its OWN `requires` name (`http-egress`) so a guest declaring `requires = ["http-egress"]` is
        // refused cleanly on a pre-BR-REQ-3 host rather than failing to link the unknown import.
        f.push(CapabilityFeature {
            name: "http-egress",
            lifecycle: Experimental,
        });
    }
    // The host-side DNS **publish** (write) capability (cap-req #24, the WRITE counterpart to
    // `dns-resolve`): a granted guest NAMES a zone/record and the host performs the mutation through a
    // host-held provider credential (the guest never holds a zone-write token). Cargo-gated on
    // `dns-publish` (which pulls the `boatramp-handlers/dns-publish` host binding + the provider-source
    // wiring); deny-by-default at every layer at RUNTIME — the node posture `allow_guest_dns_publish`
    // (OFF by default) AND a per-handler `dns_publish_zones` writable-zone allowlist (empty ⇒ deny-all).
    // Its OWN grant token (`dns-publish`, a KNOWN_IMPORT — declarable offline like `dns-resolve`), but
    // advertised ONLY when the feature is compiled: a guest declares `requires = ["dns-publish"]` so a
    // deploy against a host that cannot serve it (feature off, or predating #24) is refused cleanly
    // instead of failing to instantiate. Registering it here is what makes it appear in `boatramp
    // capabilities` and pass `capabilities --check`/`sync` admission — its absence (WS3 wired only the
    // runtime host gate) left the capability unreachable end-to-end. Experimental until the shape
    // settles.
    if cfg!(feature = "dns-publish") {
        f.push(CapabilityFeature {
            name: "dns-publish",
            lifecycle: Experimental,
        });
    }
    // The host-mediated egress SELF-REGISTER capability (PLAN-egress-runtime-authz #12, Surface 2): a
    // granted guest REPLACE-SETs the `host:port`s its OWN workload may dial, written to the SAME
    // `handlers.egress_allow` overlay the control-plane `HandlerPolicy·Write` PUT edits. Cargo-gated on
    // `egress-register` (which pulls the `boatramp-handlers/egress-register` host binding + the server
    // writer/`maybe_attach` wiring); deny-by-default at RUNTIME — the node posture
    // `allow_guest_egress_register` (OFF by default) + the per-workload host-forced scope. Its OWN grant
    // token (`egress-register`, a KNOWN_IMPORT — declarable offline), but advertised ONLY when the
    // feature is compiled: a guest declares `requires = ["egress-register"]` (mailroom's fetch.wasm) so a
    // deploy against a host that cannot serve it (feature off, or predating #12) is refused cleanly
    // instead of failing to instantiate. Registering it here is what makes it appear in `boatramp
    // capabilities` and pass `capabilities --check`/`sync` admission. Experimental until the shape settles.
    if cfg!(feature = "egress-register") {
        f.push(CapabilityFeature {
            name: "egress-register",
            lifecycle: Experimental,
        });
    }
    // The durable RUN capability (PLAN-run-streaming P1): a granted guest creates / emits-to /
    // attaches-to / cancels a correlation-scoped, resumable run event stream on the v0.74
    // consumer-delivery core. Cargo-gated on `run-streaming` (which pulls the server run ENGINE +
    // the `boatramp-handlers/run` host binding); deny-by-default at RUNTIME — the node posture
    // `allow_guest_run_streaming` (OFF by default) + the host-forced per-tenant scope. Its OWN grant
    // token (`run`, a KNOWN_IMPORT — declarable offline), advertised ONLY when the feature is compiled:
    // a guest declares `requires = ["run"]` so a deploy against a host that cannot serve it (feature
    // off, or predating P1) is refused cleanly instead of failing to instantiate. Registering it here
    // is what makes it appear in `boatramp capabilities` and pass `capabilities --check`/`sync`
    // admission. Experimental until the shape settles (P2 adds the external front door + run-scoped token).
    if cfg!(feature = "run-streaming") {
        f.push(CapabilityFeature {
            name: "run",
            lifecycle: Experimental,
        });
    }
    f
}

/// The capability feature **names** this host implements — what a guest manifest `requires` is
/// checked against. Names only; [`host_capability_features_detailed`] pairs them with lifecycle.
#[cfg(feature = "handlers")]
pub fn host_capability_features() -> Vec<&'static str> {
    host_capability_features_detailed()
        .into_iter()
        .map(|c| c.name)
        .collect()
}

/// The capability features a component's `boatramp:function-manifest` **requires** (any NDJSON
/// line's `"requires": [...]`), deduped. A guest that uses a capability whose availability varies
/// by host build declares it here so the deploy can fail loud on a host that lacks it.
#[cfg(feature = "handlers")]
pub fn component_requires(component: &[u8]) -> Vec<String> {
    let mut sections = Vec::new();
    scan_manifest_sections(component, &mut |data| sections.push(data.to_vec()));
    requires_of_sections(&sections)
}

/// The deduped `requires` tokens over a component's manifest sections (NDJSON lines).
#[cfg(feature = "handlers")]
pub(crate) fn requires_of_sections(sections: &[Vec<u8>]) -> Vec<String> {
    let mut reqs = Vec::new();
    for data in sections {
        for line in data.split(|&b| b == b'\n') {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(line)
                && let Some(arr) = v.get("requires").and_then(serde_json::Value::as_array)
            {
                reqs.extend(arr.iter().filter_map(|r| r.as_str().map(str::to_string)));
            }
        }
    }
    reqs.sort();
    reqs.dedup();
    reqs
}

/// The capability features a component `requires` that this host does **not** implement — empty
/// when the host can satisfy the component. A non-empty result is a fail-loud deploy rejection.
#[cfg(feature = "handlers")]
pub fn unmet_requires(component: &[u8]) -> Vec<String> {
    let host = host_capability_features();
    component_requires(component)
        .into_iter()
        .filter(|r| !host.contains(&r.as_str()))
        .collect()
}

/// [`unmet_requires`] for the component blob `hash` in the store, **streamed**: only the
/// manifest sections are kept in memory (bounded by [`crate::manifest_scan::MAX_MANIFEST_BYTES`]),
/// never the whole blob. The one admission every activation path runs — a top-level function's
/// deploy, rollback and alias, and a site deploy's activation and alias.
#[cfg(feature = "handlers")]
pub(crate) async fn blob_unmet_requires(
    deploy: &DeployStore,
    hash: &str,
) -> Result<Vec<String>, crate::manifest_scan::ManifestScanError> {
    let sections = crate::manifest_scan::blob_manifest_sections(deploy, hash).await?;
    Ok(unmet_of_sections(&sections))
}

/// The `requires` tokens over `sections` that this host does not implement.
#[cfg(feature = "handlers")]
fn unmet_of_sections(sections: &[Vec<u8>]) -> Vec<String> {
    let host = host_capability_features();
    requires_of_sections(sections)
        .into_iter()
        .filter(|r| !host.contains(&r.as_str()))
        .collect()
}

/// The `requires` admission of one component of a SITE deploy (`label` names the route or
/// consumer): `Ok(manifest sections)` — streamed, bounded — when this host implements everything
/// it requires (or the component is not in the deploy: the activation pre-check reports that),
/// else the refusal reason.
#[cfg(feature = "handlers")]
pub(crate) async fn site_component_requires(
    deploy: &DeployStore,
    manifest: &boatramp_core::deploy::Manifest,
    component: &str,
    label: &str,
) -> Result<Vec<Vec<u8>>, String> {
    let Some(entry) = manifest.files.get(component) else {
        return Ok(Vec::new());
    };
    let sections = crate::manifest_scan::blob_manifest_sections(deploy, &entry.hash)
        .await
        .map_err(|err| format!("{label}: {err}"))?;
    let unmet = unmet_of_sections(&sections);
    // Handler-declared triggers are registered only by a top-level FUNCTION deploy (deploy-granted);
    // a site route's triggers are its site config. Refuse rather than silently ignore them.
    match boatramp_core::declared_trigger::parse_declared(&sections) {
        Ok((declared, _)) if !declared.is_empty() => {
            return Err(format!(
                "{label} declares triggers ({}): a site route's triggers are its site config \
                 ([[handlers]] crons, [[consumers]]); deploy the component with `boatramp function \
                 deploy … --grant-trigger …` to have its declared triggers registered",
                declared
                    .iter()
                    .map(boatramp_core::declared_trigger::DeclaredTrigger::label)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        Ok(_) => {}
        Err(err) => return Err(format!("{label}: {err}")),
    }
    if unmet.is_empty() {
        Ok(sections)
    } else {
        Err(format!(
            "{label} requires capabilities this host does not implement: {}. Upgrade boatramp or \
             enable those features — see `boatramp capabilities`.",
            unmet.join(", ")
        ))
    }
}

/// [`site_component_requires`] over every route handler and consumer of a site deploy — the
/// admission a site ALIAS runs (an alias serves its deploy's handlers, so it must not point at
/// components this host cannot run, exactly like activation).
#[cfg(feature = "handlers")]
pub(crate) async fn site_manifest_requires(
    deploy: &DeployStore,
    manifest: &boatramp_core::deploy::Manifest,
) -> Result<(), String> {
    for handler in &manifest.config.handlers {
        let label = format!("route {:?} [{}]", handler.route, handler.methods.join(","));
        site_component_requires(deploy, manifest, &handler.component, &label).await?;
    }
    for consumer in &manifest.config.consumers {
        let label = format!("consumer {:?}", consumer.topic);
        site_component_requires(deploy, manifest, &consumer.component, &label).await?;
    }
    Ok(())
}

/// The unmet `requires` tokens over every route handler and consumer of a site deploy, with no
/// route / topic labels — what a refusal may tell a caller who does not own the deploy (manifests
/// are content-addressed and global, so an alias can name another project's deploy id). `Err`
/// when a component's manifest cannot be read.
#[cfg(feature = "handlers")]
pub(crate) async fn site_manifest_unmet_tokens(
    deploy: &DeployStore,
    manifest: &boatramp_core::deploy::Manifest,
) -> Result<Vec<String>, crate::manifest_scan::ManifestScanError> {
    let mut unmet = std::collections::BTreeSet::new();
    let components = manifest
        .config
        .handlers
        .iter()
        .map(|h| &h.component)
        .chain(manifest.config.consumers.iter().map(|c| &c.component));
    for component in components {
        if let Some(entry) = manifest.files.get(component) {
            unmet.extend(blob_unmet_requires(deploy, &entry.hash).await?);
        }
    }
    Ok(unmet.into_iter().collect())
}

/// The `requires` admission of a top-level function `version` (its component `hash`): `None` to
/// proceed, or the refusal response — 422 naming the unmet tokens (or an unreadable manifest), the
/// store's error otherwise. Only a wasm component carries a function-manifest; a microvm/container
/// blob is not read for it.
#[cfg(feature = "handlers")]
async fn refuse_unmet_requires(
    deploy: &DeployStore,
    runtime: &boatramp_core::function::Runtime,
    name: &str,
    hash: &str,
) -> Option<Response> {
    use crate::manifest_scan::ManifestScanError;
    if !matches!(runtime, boatramp_core::function::Runtime::Wasm) {
        return None;
    }
    match blob_unmet_requires(deploy, hash).await {
        Ok(unmet) if unmet.is_empty() => None,
        Ok(unmet) => Some(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "function {name:?} requires capabilities this host does not implement: {}. \
                     Upgrade boatramp or enable those features — see `boatramp capabilities`.\n",
                    unmet.join(", ")
                ),
            )
                .into_response(),
        ),
        Err(ManifestScanError::Store(err)) => Some(deploy_error_response(err)),
        Err(err @ (ManifestScanError::TooLarge | ManifestScanError::TooDeep)) => Some(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("function {name:?}: {err}\n"),
            )
                .into_response(),
        ),
    }
}

/// Keep the project's GraphQL supergraph correct across a function deploy. The function is a
/// subgraph to (re)register when it is **already registered** *or* its component
/// **self-declares** one (the shim marker); in either case introspect the **pending** version's
/// `_service { sdl }` before its activation flips and **block** the deploy (an error response) if
/// the new schema does not compose. So a subgraph auto-registers on first deploy, refreshes on
/// each later deploy, and can never leave the supergraph stale or broken. An ordinary function
/// (no registry entry, no marker) is untouched, `?register_subgraph=false` opts out, and a node
/// with no engine degrades to a skip. `Ok(())` ⇒ proceed with the deploy.
#[cfg(feature = "handlers")]
#[allow(clippy::too_many_arguments)]
async fn maybe_register_subgraph(
    deploy: &DeployStore,
    handlers: &HandlerRuntime,
    project: boatramp_core::project::ProjectRef<'_>,
    name: &str,
    function: &boatramp_core::function::Function,
    component: &str,
    register: Option<bool>,
    defer: bool,
) -> Result<(), (StatusCode, String)> {
    if register == Some(false) {
        return Ok(()); // explicit opt-out (the coordinated-migration escape hatch)
    }
    let kv = deploy.kv().as_ref();
    if !crate::graphql_registry::is_registered_subgraph(kv, project.as_str(), name).await {
        // First deploy: only auto-register a component that declares itself a subgraph; any
        // ordinary function (or an unreadable blob) deploys untouched.
        match crate::handler_dispatch::read_blob_fully(deploy, component).await {
            Ok(blob) if component_declares_subgraph(&blob) => {}
            _ => return Ok(()),
        }
    }
    // #4 (deploy-resilience): skip the expensive introspection + recompose when this exact
    // component hash's SDL is already published — a redeploy of an unchanged component (e.g. an
    // idempotent re-run of an apply, or a function whose hash a shim bump did NOT change) is a
    // no-op for the registry. The hash sidecar is only written by this path (below), so a match
    // means the currently-published SDL came from exactly this component — never a false skip.
    if crate::graphql_registry::subgraph_hash(kv, project.as_str(), name)
        .await
        .as_deref()
        == Some(component)
    {
        return Ok(());
    }
    let sdl = match handlers
        .introspect_subgraph_sdl(deploy, project, function, component)
        .await
    {
        Ok(sdl) => sdl,
        // No engine on this node — skip rather than block; the SDL simply isn't (re)published.
        Err(crate::function_runtime::SubgraphSdlError::Unavailable) => return Ok(()),
        Err(crate::function_runtime::SubgraphSdlError::NotASubgraph) => {
            return Err((
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "subgraph `{name}` does not answer `{{ _service {{ sdl }} }}`; deploy with \
                     `?register_subgraph=false` to skip subgraph registration\n"
                ),
            ));
        }
        Err(crate::function_runtime::SubgraphSdlError::InvokeFailed(msg)) => {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("could not introspect subgraph `{name}`: {msg}\n"),
            ));
        }
    };
    // #3: with `?compose=defer`, stage the SDL for a batched compose instead of recomposing now.
    // The whole apply's subgraphs are validated + promoted together by `POST /api/graphql/compose`.
    if defer {
        return crate::graphql_registry::stage_subgraph(
            kv,
            project.as_str(),
            name,
            &sdl,
            component,
        )
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("registry stage error: {e}\n"),
            )
        });
    }
    match crate::graphql_registry::publish(kv, project.as_str(), name, &sdl).await {
        Ok(_) => {
            // Record the component hash whose SDL is now published, so an unchanged redeploy skips
            // the introspection + recompose above (best-effort — a write failure only costs a
            // redundant re-introspect next time, never correctness).
            let _ =
                crate::graphql_registry::put_subgraph_hash(kv, project.as_str(), name, component)
                    .await;
            Ok(())
        }
        Err(crate::graphql_registry::PublishError::Composition(e)) => Err((
            StatusCode::BAD_REQUEST,
            format!(
                "subgraph `{name}` does not compose: {e}\n(deploy with `?register_subgraph=false` \
                 to skip, or unregister a conflicting subgraph first)\n"
            ),
        )),
        Err(crate::graphql_registry::PublishError::Store(e)) => Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("registry store error: {e}\n"),
        )),
    }
}

/// No wasm engine in this build → no subgraph registry to maintain; the deploy proceeds unchanged.
#[cfg(not(feature = "handlers"))]
#[allow(clippy::too_many_arguments)]
async fn maybe_register_subgraph(
    _deploy: &DeployStore,
    _handlers: &HandlerRuntime,
    _project: boatramp_core::project::ProjectRef<'_>,
    _name: &str,
    _function: &boatramp_core::function::Function,
    _component: &str,
    _register: Option<bool>,
    _defer: bool,
) -> Result<(), (StatusCode, String)> {
    Ok(())
}

/// `PUT /api/functions/:name` (FA-2) — deploy a version of a top-level function.
/// The component blob must already be uploaded. Creates the function if new;
/// otherwise appends + activates the version (idempotent per component hash).
/// `system·admin`.
pub(super) async fn deploy_function(
    State(deploy): State<DeployStore>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    axum::extract::Query(q): axum::extract::Query<DeployFunctionQuery>,
    Path(name): Path<String>,
    Json(body): Json<FunctionUpsert>,
) -> Response {
    use boatramp_core::function::{Function, Owner};
    if let Some(resp) = reject_invalid_name("function", &name) {
        return resp;
    }
    // BR-REQ-2 INFO-2: fail loud at deploy on a malformed `dynamic_egress_hosts` entry (the standalone
    // function lane HONORS the field), so a typo'd `host-glob:port` is a clear 400 now, not a silent
    // never-match at runtime. Same lint the handler/consumer lanes run in `DeployConfig::compile_check`.
    if let Err(err) =
        boatramp_core::config::validate_dynamic_egress_hosts(&body.config.dynamic_egress_hosts)
    {
        return (StatusCode::BAD_REQUEST, format!("function egress: {err}\n")).into_response();
    }
    // Fail loud at deploy on a `secrets` map the posture forbids: under the
    // multi-tenant posture a bare / `env:` ref reads the operator's environment
    // (cross-tenant host-env exfiltration). Refuse here with the same message the
    // resolution-time backstop raises, so the tenant sees it now, not at first
    // invocation. (Falls back to the fail-closed `false` on a no-op runtime.)
    // Handlers-gated: without a wasm engine a function can't run, so there is no
    // resolution-time path to guard at deploy.
    #[cfg(feature = "handlers")]
    if let Some(webhook) = &body.config.webhook
        && let Err(err) = crate::handler_dispatch::admit_webhook_secret(
            &webhook.secret_env,
            handlers.allow_env_secret_refs(),
        )
    {
        // The webhook's secret is a tenant-authored ref like any other: a host-env ref reads the
        // OPERATOR's environment, refused under the multi-tenant posture (delivery refuses it too).
        return (
            StatusCode::BAD_REQUEST,
            format!("function webhook: {err}\n"),
        )
            .into_response();
    }
    // Where the secret already resolves, an EMPTY value is refused now (delivery refuses it too,
    // with the uniform 401): an empty HMAC key makes every delivery forgeable. An unset secret is
    // fine here — it may be set after the deploy.
    #[cfg(feature = "handlers")]
    if let (Some(webhook), Some(inner)) = (&body.config.webhook, handlers.inner.as_deref())
        && let Err(crate::function_runtime::WebhookSecretUnavailable::Empty) =
            crate::function_runtime::resolve_webhook_secret(
                inner,
                project.as_ref(),
                &webhook.secret_env,
            )
            .await
    {
        return (
            StatusCode::BAD_REQUEST,
            format!(
                "function webhook: the secret {:?} is empty — set a non-empty value\n",
                webhook.secret_env
            ),
        )
            .into_response();
    }
    #[cfg(feature = "handlers")]
    if let Err(err) = crate::handler_dispatch::admit_secret_refs(
        &body.config.secrets,
        handlers.allow_env_secret_refs(),
    ) {
        return (
            StatusCode::BAD_REQUEST,
            format!("function secrets: {err}\n"),
        )
            .into_response();
    }
    match deploy.has_blob(&body.component).await {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::BAD_REQUEST,
                format!("component blob {} not uploaded\n", body.component),
            )
                .into_response();
        }
        Err(err) => return deploy_error_response(err),
    }
    // Fail loud at deploy if the component's function-manifest `requires` a capability feature this
    // host build does not implement — the same admission a site route gets at activation
    // (`unmet_requires`), now also on the top-level function lane, so a function that needs (say)
    // `orm-subquery` is refused cleanly here instead of failing on its first query. Checked before
    // the `?wait=false` branch so the async path is covered too. Only a wasm component carries a
    // function-manifest; a microvm/container blob is not read for it.
    #[cfg(feature = "handlers")]
    if let Some(refused) =
        refuse_unmet_requires(&deploy, &body.config.runtime, &name, &body.component).await
    {
        return refused;
    }
    // Handler-declared triggers, deploy-granted: refuse unless the config grants every trigger the
    // component declares (per kind + target). Before the `?wait=false` branch, so an async deploy
    // is refused up front too (its background promotion re-checks).
    #[cfg(feature = "handlers")]
    let declared = match crate::declared_triggers::admit_declared(
        &handlers,
        &deploy,
        project.as_ref(),
        &name,
        &body.config,
        &body.component,
    )
    .await
    {
        Ok(declared) => declared,
        Err(refused) => return refused,
    };
    let now = now_unix();
    // #1b: `?wait=false` accepts the deploy and validates it in the background, flipping `active`
    // only on success — so a slow-but-valid compile/compose never 502s and an invalid one never
    // serves. The live function is left entirely untouched until validation promotes the new
    // version. Needs the engine; without it, fall through to the synchronous path.
    #[cfg(feature = "handlers")]
    if matches!(q.wait, Some(false)) {
        let version = body.component.clone();
        let status_key = deploy_status_key(project.as_ref().as_str(), &name, &version);
        // Record "validating" up front so a poll right after the 202 sees it.
        let _ = deploy
            .kv()
            .put(
                &status_key,
                serde_json::to_vec(&DeployStatus::Validating).unwrap_or_default(),
            )
            .await;
        let (deploy2, handlers2, project_id, name2, component2, config2, lifecycle) = (
            deploy.clone(),
            handlers.clone(),
            project.as_ref().as_str().to_string(),
            name.clone(),
            version.clone(),
            body.config.clone(),
            body.lifecycle,
        );
        let (register, defer) = (
            q.register_subgraph,
            matches!(q.compose.as_deref(), Some("defer")),
        );
        tokio::spawn(async move {
            let status = run_async_deploy(
                deploy2.clone(),
                handlers2,
                &project_id,
                &name2,
                &component2,
                config2,
                lifecycle,
                register,
                defer,
                now,
            )
            .await;
            let key = deploy_status_key(&project_id, &name2, &component2);
            let _ = deploy2
                .kv()
                .put(&key, serde_json::to_vec(&status).unwrap_or_default())
                .await;
        });
        return (
            StatusCode::ACCEPTED,
            [(
                axum::http::header::LOCATION,
                format!("/api/functions/{name}/deploys/{version}"),
            )],
            Json(DeployStatus::Validating),
        )
            .into_response();
    }
    let f = match deploy.get_function(project.as_ref(), &name).await {
        Ok(Some(mut existing)) => {
            existing.config = body.config;
            existing.upsert_version(&body.component, body.lifecycle, now);
            existing
        }
        // A brand-new top-level function is owned by the (single, for now) default
        // project; per-tenant ownership arrives with FA-4.
        Ok(None) => Function::new(
            name.clone(),
            Owner::Project("default".to_string()),
            &body.component,
            body.config,
            body.lifecycle,
            now,
        ),
        Err(err) => return deploy_error_response(err),
    };
    // Before the new version becomes active: if this function is (or self-declares) a federation
    // subgraph, (re)register its SDL and refuse the deploy if the new schema does not compose with
    // the project's supergraph (a deploy must never leave the supergraph invalid or stale).
    if let Err(resp) = maybe_register_subgraph(
        &deploy,
        &handlers,
        project.as_ref(),
        &name,
        &f,
        &body.component,
        q.register_subgraph,
        matches!(q.compose.as_deref(), Some("defer")),
    )
    .await
    {
        return resp.into_response();
    }
    // BEFORE activation: unregister the triggers this version / config drops (fail closed).
    #[cfg(feature = "handlers")]
    if let Err(err) = crate::declared_triggers::prune(
        handlers.inner.as_deref(),
        &deploy,
        project.as_ref(),
        &name,
        &declared,
        &f.config,
    )
    .await
    {
        return crate::declared_triggers::prune_failed(&name, &err);
    }
    if let Err(err) = deploy.put_function(project.as_ref(), &f).await {
        return deploy_error_response(err);
    }
    // Active: register the triggers it adds.
    #[cfg(feature = "handlers")]
    if let Err(err) = crate::declared_triggers::register_missing(
        handlers.inner.as_deref(),
        &deploy,
        project.as_ref(),
        &name,
        &declared,
        &f.config,
    )
    .await
    {
        return crate::declared_triggers::reconcile_failed(&name, &err);
    }
    Json(f).into_response()
}

/// The status of an async (`?wait=false`) deploy (#1b), polled via
/// `GET /api/functions/{name}/deploys/{version}`.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
#[serde(tag = "status", rename_all = "lowercase")]
pub(crate) enum DeployStatus {
    /// Compiling + composing in the background; `active` is unchanged (the old version still serves).
    Validating,
    /// Validated + promoted — this version is now the served `active`.
    Active,
    /// Validation failed; `active` is unchanged (the old version still serves).
    Failed { reason: String },
}

/// KV key for an async deploy's status record.
pub(crate) fn deploy_status_key(project: &str, name: &str, version: &str) -> String {
    format!("functions/{project}/{name}/deploys/{version}")
}

/// Background validation for an async deploy (#1b): compile the component, run the **same** subgraph
/// register/compose the synchronous path does, and ONLY on full success promote the new version to
/// the served `active` (atomically with the new config). Any failure leaves the live function
/// entirely untouched, so an unvalidated component can never serve (the load-bearing invariant).
#[cfg(feature = "handlers")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_async_deploy(
    deploy: DeployStore,
    handlers: Arc<HandlerRuntime>,
    project_id: &str,
    name: &str,
    component: &str,
    config: boatramp_core::function::FunctionConfig,
    lifecycle: boatramp_core::function::Lifecycle,
    register: Option<bool>,
    defer: bool,
    now: u64,
) -> DeployStatus {
    use boatramp_core::function::{Function, Owner};
    let project = boatramp_core::project::ProjectRef::new(project_id);
    // The persisted `reason` is a COARSE category only — the polling client (unauthenticated to the
    // deploy's internals) never needs the raw compile/store/introspection error, which can carry
    // internal paths, SQL, or schema detail. The full error is logged server-side for the operator.
    // 1) Compile-validate: a component that does not compile must never become active.
    match crate::handler_dispatch::read_blob_bytes(&deploy, component).await {
        Ok(wasm) => {
            if let Err(e) = handlers.precompile_component(component, &wasm).await {
                tracing::warn!(%project_id, %name, %component, error = %e, "async deploy: component failed to compile");
                return DeployStatus::Failed {
                    reason: "component failed to compile".to_string(),
                };
            }
        }
        Err(e) => {
            tracing::warn!(%project_id, %name, %component, error = %e, "async deploy: could not read component blob");
            return DeployStatus::Failed {
                reason: "could not read component blob".to_string(),
            };
        }
    }
    // 1b) The declared-trigger admission (the request path checked it before the 202; re-checked
    //     here against the exact config this promotion persists).
    let declared = match crate::declared_triggers::admit_declared(
        &handlers, &deploy, project, name, &config, component,
    )
    .await
    {
        Ok(declared) => declared,
        Err(_) => {
            tracing::warn!(%project_id, %name, %component, "async deploy: declared triggers not admitted");
            return DeployStatus::Failed {
                reason: "declared triggers not admitted".to_string(),
            };
        }
    };
    // 2) The target function (live + the new pending version, or brand-new) — needed both to
    //    introspect its subgraph SDL and to activate on success. `active` is NOT flipped here.
    let mut f = match deploy.get_function(project, name).await {
        Ok(Some(mut existing)) => {
            existing.config = config;
            existing.add_version(component, lifecycle, now);
            existing
        }
        Ok(None) => Function::new(
            name.to_string(),
            Owner::Project("default".to_string()),
            component,
            config,
            lifecycle,
            now,
        ),
        Err(e) => {
            tracing::warn!(%project_id, %name, error = %e, "async deploy: could not load function");
            return DeployStatus::Failed {
                reason: "could not load function".to_string(),
            };
        }
    };
    // 3) The same subgraph validation the sync path runs (introspect + compose/stage). A
    //    non-composing schema fails here — before any activation.
    if let Err((_, msg)) = maybe_register_subgraph(
        &deploy, &handlers, project, name, &f, component, register, defer,
    )
    .await
    {
        tracing::warn!(%project_id, %name, detail = %msg.trim(), "async deploy: subgraph schema did not validate");
        return DeployStatus::Failed {
            reason: "subgraph schema did not validate".to_string(),
        };
    }
    // 4) Promote: flip `active` to the now-validated version (a brand-new function is already active
    //    on it) and persist — the SINGLE point where the served version changes, reached only after
    //    every validation above passed.
    let _ = f.rollback(component);
    // Before the flip: unregister the triggers this version / config drops (fail closed).
    if let Err(err) = crate::declared_triggers::prune(
        handlers.inner.as_deref(),
        &deploy,
        project,
        name,
        &declared,
        &f.config,
    )
    .await
    {
        tracing::warn!(%project_id, %name, %component, error = %err, "async deploy: unregistering dropped triggers failed");
        return DeployStatus::Failed {
            reason: "unregistering the triggers this version drops failed".to_string(),
        };
    }
    if let Err(e) = deploy.put_function(project, &f).await {
        tracing::warn!(%project_id, %name, %component, error = %e, "async deploy: could not persist activation");
        return DeployStatus::Failed {
            reason: "could not persist activation".to_string(),
        };
    }
    // 5) Active: register the triggers it adds (a failure leaves one missing, never extra; the
    //    scheduler's resync registers it).
    if let Err(err) = crate::declared_triggers::register_missing(
        handlers.inner.as_deref(),
        &deploy,
        project,
        name,
        &declared,
        &f.config,
    )
    .await
    {
        tracing::warn!(%project_id, %name, %component, error = %err, "async deploy: registering declared triggers failed after activation");
        return DeployStatus::Failed {
            reason:
                "activated, but registering its declared triggers failed (the scheduler retries)"
                    .to_string(),
        };
    }
    DeployStatus::Active
}

/// `GET /api/functions/{name}/deploys/{version}` (#1b) — poll an async deploy's outcome.
pub(super) async fn get_deploy_status(
    State(deploy): State<DeployStore>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Path((name, version)): Path<(String, String)>,
) -> Response {
    let key = deploy_status_key(project.as_ref().as_str(), &name, &version);
    match deploy.kv().get(&key).await {
        Ok(Some(bytes)) => match serde_json::from_slice::<DeployStatus>(&bytes) {
            Ok(status) => Json(status).into_response(),
            Err(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "corrupt deploy status\n").into_response()
            }
        },
        Ok(None) => (StatusCode::NOT_FOUND, "no such deploy\n").into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("deploy status read failed: {err}\n"),
        )
            .into_response(),
    }
}

/// Body of `POST /api/functions/:name/rollback`.
#[derive(serde::Deserialize)]
pub(super) struct RollbackBody {
    pub(super) to: String,
}

/// `POST /api/functions/:name/rollback` (FA-2) — point active at a prior version.
pub(super) async fn rollback_function(
    State(deploy): State<DeployStore>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Path(name): Path<String>,
    Json(body): Json<RollbackBody>,
) -> Response {
    match deploy.get_function(project.as_ref(), &name).await {
        Ok(Some(mut f)) => {
            #[cfg(feature = "handlers")]
            if let Some(refused) = refuse_version_requires(&deploy, &f, &body.to).await {
                return refused;
            }
            // The target version's declared triggers must be granted by the function's CURRENT
            // config (a rollback re-applies that version's declarations, never a stale grant).
            #[cfg(feature = "handlers")]
            let declared = match f.versions.iter().find(|v| v.id == body.to) {
                Some(v) => match crate::declared_triggers::admit_declared(
                    &handlers,
                    &deploy,
                    project.as_ref(),
                    &name,
                    &f.config,
                    &v.component,
                )
                .await
                {
                    Ok(declared) => declared,
                    Err(refused) => return refused,
                },
                None => Vec::new(), // unknown version: `rollback` below reports it
            };
            #[cfg(not(feature = "handlers"))]
            let _ = &handlers;
            match f.rollback(&body.to) {
                Ok(()) => {
                    #[cfg(feature = "handlers")]
                    if let Err(err) = crate::declared_triggers::prune(
                        handlers.inner.as_deref(),
                        &deploy,
                        project.as_ref(),
                        &name,
                        &declared,
                        &f.config,
                    )
                    .await
                    {
                        return crate::declared_triggers::prune_failed(&name, &err);
                    }
                    if let Err(err) = deploy.put_function(project.as_ref(), &f).await {
                        return deploy_error_response(err);
                    }
                    #[cfg(feature = "handlers")]
                    if let Err(err) = crate::declared_triggers::register_missing(
                        handlers.inner.as_deref(),
                        &deploy,
                        project.as_ref(),
                        &name,
                        &declared,
                        &f.config,
                    )
                    .await
                    {
                        return crate::declared_triggers::reconcile_failed(&name, &err);
                    }
                    Json(f).into_response()
                }
                Err(msg) => (StatusCode::BAD_REQUEST, format!("{msg}\n")).into_response(),
            }
        }
        Ok(None) => (StatusCode::NOT_FOUND, format!("no function {name:?}\n")).into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// Re-run the deploy's `requires` admission on the version a rollback / alias is about to make
/// reachable. It was admitted when deployed — but possibly by a different host build (one with a
/// capability feature this one lacks), so pointing traffic back at it must be refused here, not
/// fail at its first use. `None` (proceed) for an unknown version: the operation itself reports it.
#[cfg(feature = "handlers")]
async fn refuse_version_requires(
    deploy: &DeployStore,
    f: &boatramp_core::function::Function,
    version: &str,
) -> Option<Response> {
    let hash = f
        .versions
        .iter()
        .find(|v| v.id == version)
        .map(|v| v.component.as_str())?;
    refuse_unmet_requires(deploy, &f.config.runtime, &f.name, hash).await
}

/// Body of `PUT /api/functions/:name/aliases/:label`.
#[derive(serde::Deserialize)]
pub(super) struct AliasBody {
    pub(super) version: String,
}

/// `PUT /api/functions/:name/aliases/:label` (FA-2) — point a label at a version.
pub(super) async fn alias_function(
    State(deploy): State<DeployStore>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Path((name, label)): Path<(String, String)>,
    Json(body): Json<AliasBody>,
) -> Response {
    match deploy.get_function(project.as_ref(), &name).await {
        Ok(Some(mut f)) => {
            #[cfg(feature = "handlers")]
            if let Some(refused) = refuse_version_requires(&deploy, &f, &body.version).await {
                return refused;
            }
            match f.set_alias(&label, &body.version) {
                Ok(()) => {
                    if let Err(err) = deploy.put_function(project.as_ref(), &f).await {
                        return deploy_error_response(err);
                    }
                    Json(f).into_response()
                }
                Err(msg) => (StatusCode::BAD_REQUEST, format!("{msg}\n")).into_response(),
            }
        }
        Ok(None) => (StatusCode::NOT_FOUND, format!("no function {name:?}\n")).into_response(),
        Err(err) => deploy_error_response(err),
    }
}

/// `DELETE /api/functions/:name` (FA-2) — remove a top-level function (idempotent).
/// Content-addressed component blobs are shared and left to `prune`.
pub(super) async fn remove_function(
    State(deploy): State<DeployStore>,
    Extension(project): axum::extract::Extension<ProjectContext>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Path(name): Path<String>,
) -> Response {
    // Unregister every trigger first, so a blob trigger's provisioned pipeline is retracted
    // rather than leaked by the subtree sweep below. Fail closed: if any cannot be unregistered,
    // the function is NOT removed (nothing orphaned) — retry the removal.
    #[cfg(feature = "handlers")]
    if let Err(err) =
        crate::declared_triggers::unregister_all(&handlers, &deploy, project.as_ref(), &name).await
    {
        tracing::warn!(function = %name, error = %err, "unregistering triggers before removal failed; not removing");
        return (
            StatusCode::BAD_GATEWAY,
            format!("function {name:?} not removed: {err}; retry\n"),
        )
            .into_response();
    }
    #[cfg(not(feature = "handlers"))]
    let _ = &handlers;
    match deploy.delete_function(project.as_ref(), &name).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => deploy_error_response(err),
    }
}

#[cfg(all(test, feature = "handlers"))]
mod tests {
    use super::*;
    use boatramp_core::function::{Function, FunctionConfig, Lifecycle, Owner};
    use boatramp_core::kv::MemoryKv;
    use std::sync::Arc;

    #[test]
    fn host_capability_features_registry_and_requires_filter() {
        let host = host_capability_features();
        // Base grantable capabilities (KNOWN_IMPORTS) + always-on surface features are advertised.
        assert!(host.contains(&"sql"), "base capability token present");
        assert!(
            host.contains(&"streaming"),
            "always-on surface feature present"
        );
        assert!(host.contains(&"orm-vector"));
        assert!(host.contains(&"orm-own-pref"));
        // The `count-distinct` aggregate variant is lowered unconditionally, so (like the two
        // ORM features above) its token is advertised whenever handlers are compiled. Its presence
        // is what makes a guest's `requires = ["count-distinct"]` admissible on a host that has the
        // variant and refused cleanly on one predating it (instead of a runtime enum misread).
        assert!(host.contains(&"count-distinct"));
        // The correlated roll-up is cargo-gated: advertised iff this build enabled it.
        assert_eq!(
            host.contains(&"orm-subquery"),
            cfg!(feature = "orm-subquery")
        );
        // The session capability is cargo-gated too: advertised iff this build enabled it.
        assert_eq!(host.contains(&"session"), cfg!(feature = "session"));
        // The read-only messaging-stats capability is advertised whenever handlers are compiled
        // (this test only runs under `handlers`), as an Experimental feature.
        assert!(host.contains(&"messaging-stats"));
        // The blob-list (prefix/paginated listing) capability is advertised whenever handlers are
        // compiled, so a guest's `requires = ["blob-list"]` is admitted on a v0.12.9+ host (and
        // refused on an older one, instead of failing to instantiate at runtime).
        assert!(host.contains(&"blob-list"));
        // The blob-upload (presigned-ingress) capability is cargo-gated: advertised iff this build
        // enabled it, so `boatramp capabilities` lists it and the `requires` ABI gate is meaningful.
        // (Its absence in the released image was a presigned-blob-upload gap — GATE.)
        assert_eq!(host.contains(&"blob-upload"), cfg!(feature = "blob-upload"));
        // The `dns-publish` (host-mediated zone-write, cap-req #24) capability is cargo-gated:
        // advertised iff this build enabled the `dns-publish` feature. A lean host that cannot serve it
        // must NOT advertise it, so a guest's `requires = ["dns-publish"]` fails loud on a pre-feature
        // host (and is admitted on a supporting one) instead of being falsely accepted then failing to
        // instantiate. Its ABSENCE from the advertisement (it was auto-mapped Stable+always off
        // KNOWN_IMPORTS before WS3b) was a fail-OPEN admission gap — GATE.
        assert_eq!(host.contains(&"dns-publish"), cfg!(feature = "dns-publish"));
        // The `egress-register` (host-mediated guest egress self-register, PLAN-egress-runtime-authz #12
        // Surface 2) capability is cargo-gated: advertised iff this build enabled the `egress-register`
        // feature. A lean host that cannot serve it must NOT advertise it, so a guest's
        // `requires = ["egress-register"]` (mailroom's fetch.wasm) fails loud on a pre-feature host and
        // is admitted on a supporting one — its absence would be a fail-OPEN admission gap (GATE).
        assert_eq!(
            host.contains(&"egress-register"),
            cfg!(feature = "egress-register")
        );
        // The `run` (durable run-streaming, PLAN-run-streaming P1) capability is cargo-gated:
        // advertised iff this build enabled the `run-streaming` feature. A lean host that cannot serve
        // it must NOT advertise it, so a guest's `requires = ["run"]` fails loud on a pre-feature host
        // and is admitted on a supporting one — its absence would be a fail-OPEN admission gap. This is
        // the SAME CI consistency gate that caught the v0.75 `egress-register` advertisement gap
        // (LOW-PIN-1).
        assert_eq!(host.contains(&"run"), cfg!(feature = "run-streaming"));
        // The gated `wasi:sockets` outbound-TCP capability (PLAN-handler-tcp-egress) is advertised
        // whenever handlers are compiled (the socket host is always linked), so a guest's
        // `requires = ["wasi:sockets"]` is admitted on a supporting host and refused cleanly on one
        // predating it. It is a KNOWN_IMPORT (declarable offline) but advertised Experimental, not
        // Stable — asserted below so a regression to Stable (or a dropped advertisement) is caught.
        assert!(host.contains(&"wasi:sockets"));
        // The detailed registry pairs each name with a lifecycle, and its names are exactly the
        // flat list (one source of truth — the flat list derives from the detailed one).
        let detailed = host_capability_features_detailed();
        let detailed_names: Vec<&str> = detailed.iter().map(|c| c.name).collect();
        assert_eq!(
            detailed_names, host,
            "detailed names match the flat registry"
        );
        let lifecycle = |name: &str| {
            detailed
                .iter()
                .find(|c| c.name == name)
                .map(|c| c.lifecycle)
        };
        assert_eq!(lifecycle("sql"), Some(super::Lifecycle::Stable));
        assert_eq!(lifecycle("sql-json"), Some(super::Lifecycle::Stable));
        // Graduated Experimental→Stable in v0.75.0 (the float-metric set + value round-trip settled).
        assert_eq!(lifecycle("orm-vector"), Some(super::Lifecycle::Stable));
        assert_eq!(
            lifecycle("orm-own-pref"),
            Some(super::Lifecycle::Experimental)
        );
        assert_eq!(
            lifecycle("count-distinct"),
            Some(super::Lifecycle::Experimental)
        );
        // `wasi:sockets` is advertised Experimental (NOT the blanket-Stable KNOWN_IMPORTS lifecycle).
        assert_eq!(
            lifecycle("wasi:sockets"),
            Some(super::Lifecycle::Experimental)
        );
        // `dns-publish` is a KNOWN_IMPORT but, when advertised (feature on), it is Experimental — NOT
        // the blanket-Stable auto-map lifecycle. Feature off ⇒ absent (`None`). So a regression that
        // re-admits it to the Stable auto-map (or drops the cargo gate) is caught here.
        assert_eq!(
            lifecycle("dns-publish"),
            cfg!(feature = "dns-publish").then_some(super::Lifecycle::Experimental)
        );
        // `egress-register` is a KNOWN_IMPORT but, when advertised (feature on), it is Experimental —
        // NOT the blanket-Stable auto-map lifecycle. Feature off ⇒ absent (`None`).
        assert_eq!(
            lifecycle("egress-register"),
            cfg!(feature = "egress-register").then_some(super::Lifecycle::Experimental)
        );
        // `run` is a KNOWN_IMPORT but, when advertised (feature on), it is Experimental — NOT the
        // blanket-Stable auto-map lifecycle (P2 adds the external front door + run-scoped token). Feature
        // off ⇒ absent (`None`). A regression that re-admits it to the Stable auto-map (or drops the
        // cargo gate) is caught here.
        assert_eq!(
            lifecycle("run"),
            cfg!(feature = "run-streaming").then_some(super::Lifecycle::Experimental)
        );
        // The admission filter keeps only requirements the host cannot satisfy.
        let unmet: Vec<&str> = ["sql", "streaming", "quantum-teleport", "warp-drive"]
            .into_iter()
            .filter(|r| !host.contains(r))
            .collect();
        assert_eq!(unmet, vec!["quantum-teleport", "warp-drive"]);
    }

    /// A blob store the subgraph-refresh guard never reaches (it returns before touching blobs).
    struct NullStorage;
    #[async_trait::async_trait]
    impl boatramp_core::Storage for NullStorage {
        async fn get(
            &self,
            _: &str,
        ) -> Result<boatramp_core::GetObject, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn get_range(
            &self,
            _: &str,
            _: u64,
            _: Option<u64>,
        ) -> Result<boatramp_core::GetObject, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn put(
            &self,
            _: &str,
            _: boatramp_core::ByteStream,
            _: boatramp_core::PutMeta,
        ) -> Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::unsupported("null"))
        }
        async fn head(
            &self,
            _: &str,
        ) -> Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn delete(&self, _: &str) -> Result<(), boatramp_core::StorageError> {
            Ok(())
        }
        async fn list(
            &self,
            _: &str,
        ) -> Result<Vec<boatramp_core::ObjectMeta>, boatramp_core::StorageError> {
            Ok(Vec::new())
        }
    }

    /// L1: explicit subgraph registration attaches the host's introspection marker only to a
    /// function that is a registered subgraph or whose ACTIVE component declares one — a plain
    /// function is introspected without it.
    #[tokio::test]
    async fn only_a_declared_or_registered_subgraph_gets_the_introspection_marker() {
        use futures::StreamExt as _;
        use sha2::Digest as _;
        let dir = std::env::temp_dir().join(format!(
            "br-subgraph-marker-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let deploy = DeployStore::new(
            Arc::new(boatramp_storage::FsStorage::new(&dir)),
            Arc::new(MemoryKv::new()),
        );
        let project = boatramp_core::project::ProjectRef::new("default");
        let put = |bytes: Vec<u8>| {
            let deploy = deploy.clone();
            async move {
                let hash = hex::encode(sha2::Sha256::digest(&bytes));
                let body =
                    futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
                deploy.put_blob(&hash, body).await.unwrap();
                hash
            }
        };
        let deploy_fn = |name: &'static str, component: String| {
            let deploy = deploy.clone();
            async move {
                let f = Function::new(
                    name,
                    Owner::Project("default".to_string()),
                    component,
                    FunctionConfig::default(),
                    Lifecycle::default(),
                    0,
                );
                deploy.put_function(project, &f).await.unwrap();
            }
        };
        let plain = put(module_with_manifest(br#"{"name":"plain"}"#)).await;
        let declared = put(module_with_manifest(br#"{"name":"acct","subgraph":true}"#)).await;
        deploy_fn("plain", plain).await;
        deploy_fn("accounts", declared).await;

        assert!(
            !subgraph_introspection_permitted(&deploy, project, "plain").await,
            "a non-subgraph function gets no marker"
        );
        assert!(
            !subgraph_introspection_permitted(&deploy, project, "ghost").await,
            "nor does an undeployed one"
        );
        assert!(
            subgraph_introspection_permitted(&deploy, project, "accounts").await,
            "a self-declared subgraph does"
        );
        // A registered subgraph does, whatever its component declares.
        crate::graphql_registry::put_subgraph_backend(
            deploy.kv().as_ref(),
            "default",
            "plain",
            &crate::graphql_registry::SubgraphBackendSpec::Function,
        )
        .await
        .unwrap();
        crate::graphql_registry::publish(
            deploy.kv().as_ref(),
            "default",
            "plain",
            "type Query { plain: String }",
        )
        .await
        .expect("publish the subgraph");
        assert!(
            crate::graphql_registry::is_registered_subgraph(
                deploy.kv().as_ref(),
                "default",
                "plain"
            )
            .await
        );
        assert!(
            subgraph_introspection_permitted(&deploy, project, "plain").await,
            "a registered subgraph does"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn a_function() -> Function {
        Function::new(
            "accounts",
            Owner::Project("default".to_string()),
            "component-hash",
            FunctionConfig::default(),
            Lifecycle::default(),
            0,
        )
    }

    /// The subgraph-refresh hook must never block or touch the registry for a function that is
    /// not a registered subgraph, on an explicit opt-out, or on a node with no wasm engine — so
    /// an ordinary function deploy (and the coordinated-migration escape hatch) is unaffected.
    #[tokio::test]
    async fn refresh_is_a_noop_unless_the_function_is_a_registered_subgraph() {
        let deploy = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let handlers = HandlerRuntime::disabled();
        let project = boatramp_core::project::ProjectRef::new("default");
        let f = a_function();

        // Not a registered subgraph → no-op; nothing is published.
        maybe_register_subgraph(
            &deploy,
            &handlers,
            project,
            "accounts",
            &f,
            "component-hash",
            None,
            false,
        )
        .await
        .expect("an unregistered function deploys freely");
        assert!(
            !crate::graphql_registry::is_registered_subgraph(
                deploy.kv().as_ref(),
                "default",
                "accounts"
            )
            .await
        );

        // Now registered: `?register_subgraph=false` opts out (the migration escape hatch).
        crate::graphql_registry::publish(
            deploy.kv().as_ref(),
            "default",
            "accounts",
            "type Query { x: Int }",
        )
        .await
        .unwrap();
        maybe_register_subgraph(
            &deploy,
            &handlers,
            project,
            "accounts",
            &f,
            "component-hash",
            Some(false),
            false,
        )
        .await
        .expect("opt-out never blocks");

        // Registered, no opt-out, but this node has no engine → Unavailable degrades to a skip
        // rather than blocking the deploy.
        maybe_register_subgraph(
            &deploy,
            &handlers,
            project,
            "accounts",
            &f,
            "component-hash",
            None,
            false,
        )
        .await
        .expect("a node with no engine skips the refresh, it does not block");
    }

    /// A minimal core wasm module carrying one `boatramp:function-manifest` custom section — the
    /// shape the guest's `#[link_section]` manifest takes (here at the top level; a real
    /// component nests it in an embedded core module, exercised end-to-end elsewhere).
    fn leb128(mut n: usize, out: &mut Vec<u8>) {
        loop {
            let mut byte = (n & 0x7f) as u8;
            n >>= 7;
            if n != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if n == 0 {
                break;
            }
        }
    }

    fn module_with_manifest(manifest: &[u8]) -> Vec<u8> {
        let name = b"boatramp:function-manifest";
        let mut payload = Vec::new();
        leb128(name.len(), &mut payload);
        payload.extend_from_slice(name);
        payload.extend_from_slice(manifest);
        let mut module = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]; // \0asm + version 1
        module.push(0x00); // custom section id
        leb128(payload.len(), &mut module);
        module.extend_from_slice(&payload);
        module
    }

    #[test]
    fn a_subgraph_marker_in_the_manifest_is_detected() {
        assert!(component_declares_subgraph(&module_with_manifest(
            br#"{"name":"schema","triggers":[{"on":"http","route":"POST /graphql"}],"authorize":"public","subgraph":true}"#
        )));
        // An ordinary managed handler manifest is not a subgraph.
        assert!(!component_declares_subgraph(&module_with_manifest(
            br#"{"name":"orders","authorize":"tenant"}"#
        )));
        // No manifest section at all → not a subgraph.
        assert!(!component_declares_subgraph(&[
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00
        ]));
        // Garbage bytes are handled gracefully (best-effort parse).
        assert!(!component_declares_subgraph(b"not a wasm module"));
    }

    // ---- boatramp-sdk ⇄ host contract (PLAN-first-party-ergonomic-sdk §3.4 / §3.5) -------------

    use boatramp_sdk::manifest::{self as sdk_manifest, ManifestLine, Trigger};

    /// `\0asm` + the core-module version, then the SDK-encoded section(s) appended verbatim.
    fn core_module_with(sections: &[Vec<u8>]) -> Vec<u8> {
        let mut m = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        for s in sections {
            m.extend_from_slice(s);
        }
        m
    }

    /// The SDK writes manifest lines; the host's three readers of `boatramp:function-manifest` read
    /// them back. Covers a multi-route component, a second (appended) section carrying only derived
    /// `requires` — how `function build` stamps a built component — and the union semantics.
    #[test]
    fn sdk_written_manifest_round_trips_through_the_host_readers() {
        let routes = sdk_manifest::custom_section(&[
            ManifestLine::new()
                .with_name("create_order")
                .with_trigger(Trigger::http("POST /orders"))
                .with_authorize("role(staff)"),
            ManifestLine::new()
                .with_name("watch")
                .with_trigger(Trigger::http("GET /orders/watch"))
                .with_streaming(true)
                .with_requires(["streaming"]),
            ManifestLine::new()
                .with_name("schema")
                .with_trigger(Trigger::http("POST /graphql"))
                .with_subgraph(true),
        ]);
        let stamped = sdk_manifest::custom_section(&[ManifestLine::requires([
            "orm-subquery",
            "tenancy-persona",
            "streaming",
        ])]);

        let module = core_module_with(&[routes.clone(), stamped.clone()]);
        assert_eq!(
            component_requires(&module),
            vec!["orm-subquery", "streaming", "tenancy-persona"],
            "requires is the deduped, sorted union of every line of every section"
        );
        assert!(component_declares_streaming_route(&module, "/orders/watch"));
        assert!(
            !component_declares_streaming_route(&module, "/orders"),
            "a non-streaming route stays non-streaming"
        );
        assert!(component_declares_subgraph(&module));

        // The same sections appended to a COMPONENT (layer 1) preamble: the stamping tool appends at
        // the component level, and the host scans component-level custom sections too.
        let mut component = vec![0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
        component.extend_from_slice(&stamped);
        assert_eq!(
            component_requires(&component),
            vec!["orm-subquery", "streaming", "tenancy-persona"]
        );

        // Without the routes section: no streaming route, no subgraph.
        let only_stamp = core_module_with(&[stamped]);
        assert!(!component_declares_streaming_route(
            &only_stamp,
            "/orders/watch"
        ));
        assert!(!component_declares_subgraph(&only_stamp));

        // And the payload the host reads parses back strictly into the SDK type.
        let lines =
            sdk_manifest::parse_lines(&sdk_manifest::payload(&[ManifestLine::requires(["run"])]))
                .unwrap();
        assert_eq!(lines, vec![ManifestLine::requires(["run"])]);
    }

    /// Whether the cargo feature that gates an SDK-derivable token is compiled into THIS host
    /// build — `None` for a token the handler engine always advertises.
    fn token_gate(token: &str) -> Option<bool> {
        match token {
            "session" => Some(cfg!(feature = "session")),
            "blob-upload" => Some(cfg!(feature = "blob-upload")),
            "orm-subquery" => Some(cfg!(feature = "orm-subquery")),
            "tcp-listener" | "tcp-connection-context" => Some(cfg!(feature = "tcp-listener")),
            "tcp-egress" | "dns-resolve" | "http-egress" => Some(cfg!(feature = "tcp-egress")),
            "dns-publish" => Some(cfg!(feature = "dns-publish")),
            "egress-register" => Some(cfg!(feature = "egress-register")),
            "run" => Some(cfg!(feature = "run-streaming")),
            _ => None,
        }
    }

    /// The SDK's `requires` derivation table names only tokens this host can advertise, and every
    /// non-base host feature is derivable by the SDK. A new host feature token without an SDK table
    /// row (or a renamed one) fails here, in the same change.
    #[test]
    fn sdk_requires_table_matches_host_features() {
        let host = host_capability_features();
        let sdk = boatramp_sdk::requires::tokens();
        for token in &sdk {
            match token_gate(token) {
                Some(true) | None => assert!(
                    host.contains(token),
                    "SDK token `{token}` is not advertised by this host build"
                ),
                Some(false) => assert!(
                    !host.contains(token),
                    "`{token}` is advertised although its gating cargo feature is off — \
                     update token_gate()"
                ),
            }
        }
        let base = boatramp_core::config::known_imports();
        for feature in &host {
            if base.contains(feature) && !sdk.contains(feature) {
                continue; // a base interface grant: enforced at link, not via `requires`
            }
            assert!(
                sdk.contains(feature),
                "host feature `{feature}` has no row in boatramp_sdk::requires::TABLE"
            );
        }
    }

    /// The streaming-lane pre-check reads the same manifest sections the `requires` admission
    /// does: a route is streaming only when its own line says so, matched on the path part.
    #[test]
    fn a_streaming_route_is_detected_per_route() {
        let module = module_with_manifest(
            b"{\"name\":\"create\",\"triggers\":[{\"on\":\"http\",\"route\":\"POST /orders\"}]}\n\
              {\"name\":\"watch\",\"triggers\":[{\"on\":\"http\",\"route\":\"GET /orders/watch\"}],\"streaming\":true,\"requires\":[\"streaming\"]}\n",
        );
        assert!(component_declares_streaming_route(&module, "/orders/watch"));
        assert!(
            !component_declares_streaming_route(&module, "/orders"),
            "a non-streaming route stays non-streaming"
        );
        assert_eq!(component_requires(&module), vec!["streaming"]);
        // No manifest at all: nothing is streaming.
        assert!(!component_declares_streaming_route(
            &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00],
            "/orders/watch"
        ));
    }
}
