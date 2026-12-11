//! Node-self-host **`listen.gateway` DIAL-PATH** boot self-validation (privsep Phase-5 —
//! `listen.gateway` self-host; OWNER DECISION D3 "control-plane routes only"). **TCB-CRITICAL — the
//! node-own gateway is the most-exposed public frontend, so it holds the LEAST authority and its dials
//! are hard-restricted to upstreams the CONTROL PLANE resolved.**
//!
//! The node-own reverse-proxy GATEWAY (the `listen.gateway` holder) is confined like every other
//! `listen.*` frontend: its derived seccomp/Landlock profile grants it `bind`/`listen`/`accept` (it
//! binds the gateway ingress) + an outbound `connect` (it dials upstreams), and NOTHING else — no
//! `kv-slate` / key / crown-jewel grant (see `sandbox::needs_inbound`/`needs_outbound` +
//! `backend_state_subdir`, which returns `None` for every listener). The OS profile grants a GENERIC
//! outbound `connect` on the node's own (shared) network; the **control-plane-routes-only** trust rule
//! is a CODE-level boundary layered on top of it — the gateway dials ONLY a target it (a) resolved from
//! the control-plane-published route set and (b) the EXISTING anti-SSRF/anti-rebind gate
//! ([`crate::proxy::resolve_target`] + [`crate::proxy::gateway_addr_allowed_for`]) then admitted. This
//! self-validation PROVES, at the node's self-host boot and UNDER the installed profile, that the dial
//! path has teeth in BOTH directions:
//!
//! - **(a) a dial to a control-plane-RESOLVED route is ALLOWED** — the gateway binds its listener
//!   (proving `bind`/`listen` under the sandbox), resolves a reserved probe path against a
//!   control-plane route set via [`boatramp_core::gateway::resolve_gateway`], runs the resolved
//!   upstream through the pinned anti-SSRF gate, and DIALS it (proving the outbound `connect` syscall
//!   survives the seccomp/Landlock profile — the load-bearing proof); and
//! - **(b) a dial to a NON-allowed / NON-resolved host is REFUSED** — an arbitrary path with NO
//!   published route resolves to NOTHING (control-plane-routes-only: the gateway has nothing to dial),
//!   and the pinned SSRF gate still refuses an attacker-supplied host (the cloud-metadata address in
//!   every tier; a private/loopback address under the project RAW tier, posture-independently).
//!
//! Fail-closed: any stand-up/validation error returns `Err` → the caller exits the `listen.gateway`
//! instance → the root's `FailNodeClosed` tears the node down LOUDLY at boot, rather than standing up a
//! public-facing gateway whose dial path (or its SSRF teeth) silently does not work under the sandbox.
//! Authenticated by construction (run at stand-up, never on a client's behalf): the route set is a
//! fixed, in-process RESERVED set pinned to a loopback probe target — never a client's config, never an
//! attacker-named host.
//!
//! **Scope of this cut (DSN-serve analog).** This stands up the gateway instance + self-validates its
//! dial TRUST boundary; the FULL served reverse-proxy of guest/node traffic THROUGH the confined
//! instance entangles the deferred authority-relay / end-principal work (the live route set arrives per
//! request from the control plane, re-validated at the destination), so it is the owner-gated follow-on
//! — exactly as the `backend.sql`/`backend.blob`/`backend.messaging` self-hosts proved DSN-serve and
//! deferred the served guest relay.
// TODO(authority-serve): extend the self-host gateway to the SERVED reverse-proxy of guest/node
// traffic through the confined `listen.gateway` instance — the live per-request control-plane route set
// (not this reserved probe set), the end-principal re-validation of the dialed route, and the upstream
// splice inward over the feature-link. Owner/Security-gated, not this dial-trust cut. The SSRF gate is
// NEVER weakened by that follow-on — it stays the single pinned `resolve_target`/`gateway_addr_allowed_for`.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use boatramp_core::gateway::{
    GatewayConfig, GatewayResolution, GatewayRoute, Upstream, resolve_gateway,
};
use boatramp_core::security::{SecurityPosture, SecurityProfile};
use boatramp_http::{
    Body as HttpBody, BodyError, Handler, Request as HttpRequest, Response as HttpResponse,
    response,
};
use futures::StreamExt as _;
use http_body_util::BodyStream;

use crate::proxy::{
    GatewayTargetPolicy, dispatch_gateway, gateway_addr_allowed_for, resolve_target,
};

/// The reserved control-plane probe UPSTREAM name. The leading `_` keeps it STRUCTURALLY disjoint from
/// any operator/project upstream name, so this boot probe can never collide with a real published route.
const PROBE_UPSTREAM_NAME: &str = "_privsep-selfhost-gateway-probe";

/// The reserved probe ROUTE path the control-plane route set publishes to the loopback probe upstream.
const PROBE_PATH: &str = "/_privsep/selfhost/gateway-probe";

/// A reserved path with NO published route — used to prove control-plane-routes-only: an unrouted
/// (arbitrary attacker-named) path resolves to NOTHING, so the node-own gateway has nothing to dial.
const UNROUTED_PATH: &str = "/_privsep/selfhost/gateway-unrouted";

/// The cloud-metadata service address — refused by the anti-SSRF gate in EVERY tier/posture (defense in
/// depth). Mirrors [`crate::proxy::CLOUD_METADATA_IPV4`]; re-stated here so the probe asserts the gate's
/// teeth against the exact address without widening that constant's visibility.
const CLOUD_METADATA: IpAddr = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));

/// Node-self-host **`listen.gateway` DIAL-PATH** boot self-validation — prove BOTH teeth of the
/// control-plane-routes-only trust boundary under the installed seccomp/Landlock profile. See the
/// module doc. Fail-closed: any error returns `Err` so the caller exits the instance → `FailNodeClosed`.
///
/// This is `async` (it binds a listener + dials over the network through the pinned
/// [`resolve_target`]); the privsep caller runs it on a dedicated thread under a throwaway
/// current-thread runtime bounded by a fail-loud join, exactly like the backend data-plane probes.
pub async fn validate_node_gateway_plane() -> Result<(), String> {
    // ---- STAND-UP: bind the reserved loopback probe listener UNDER the sandbox. --------------------
    // This exercises the `listen.gateway` instance's `bind`/`listen` grant (`sandbox::needs_inbound`)
    // the SAME way its real ingress bind does; a profile that killed `bind`/`listen` fails closed here.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|e| {
            format!(
                "binding the reserved loopback probe listener under the listen.gateway bind/listen \
                 grant: {e}"
            )
        })?;
    let upstream_addr = listener
        .local_addr()
        .map_err(|e| format!("reading the reserved probe listener's local address: {e}"))?;

    // ---- The reserved CONTROL-PLANE route set (what the control plane publishes). ------------------
    // ONE operator-tier upstream pointing at the loopback probe listener + ONE route to it. This stands
    // in for the route set the control plane resolves + publishes to the node-own gateway: the gateway
    // may dial ONLY an upstream that appears in THIS resolved set (there is no other dial path).
    let probe_target = format!("http://{}:{}/", Ipv4Addr::LOCALHOST, upstream_addr.port());
    let route_set = GatewayConfig {
        upstreams: std::iter::once((
            PROBE_UPSTREAM_NAME.to_string(),
            Upstream {
                target: probe_target,
                ..Default::default()
            },
        ))
        .collect(),
        routes: vec![GatewayRoute {
            matches: PROBE_PATH.to_string(),
            upstream: PROBE_UPSTREAM_NAME.to_string(),
        }],
        ..Default::default()
    };

    // The posture under which an OPERATOR/control-plane-declared upstream to a private/loopback address
    // is reachable — the node-own gateway's routes are operator/control-plane-declared, so the operator
    // posture is the authority (`GatewayTargetPolicy::Operator`). `SingleTenant` opts loopback in
    // (`allow_site_private_upstreams = true`); the reserved probe target IS loopback. The REFUSED-tooth
    // checks below are posture-INDEPENDENT (cloud-metadata is refused in every tier; the project RAW
    // tier never consults the posture), so they have teeth regardless of this choice.
    let posture = SecurityProfile::SingleTenant.preset();

    // ================================================================================================
    // TOOTH (a) — a dial to a CONTROL-PLANE-RESOLVED route is ALLOWED.
    // ================================================================================================
    // 1. Resolve the reserved probe path against the control-plane route set (operator/site tier). The
    //    gateway dials ONLY what this resolver returns from the published set.
    let matched = match resolve_gateway(None, Some(&route_set), PROBE_PATH, PROBE_PATH) {
        GatewayResolution::Matched(m) => m,
        GatewayResolution::NoMatch => {
            return Err(
                "the reserved probe route did NOT resolve against the control-plane route set \
                 (resolve_gateway returned NoMatch) — the gateway dial-trust self-validation cannot \
                 prove the ALLOWED-route tooth. Failing closed."
                    .to_string(),
            );
        }
        GatewayResolution::UnknownUpstream { name, .. } => {
            return Err(format!(
                "the reserved probe route resolved to an UNKNOWN upstream {name:?} — the route-set \
                 wiring is wrong. Failing closed."
            ));
        }
    };
    // 2. Run the resolved upstream target through the pinned anti-SSRF/anti-rebind gate — the EXACT
    //    `resolve_target` (parse + DNS-pin + `gateway_addr_allowed_for`) the serve path uses (single
    //    source of truth; NOT a reimplementation). Operator tier, because the route is operator /
    //    control-plane-declared.
    let resolved = resolve_target(
        &matched.upstream.target,
        GatewayTargetPolicy::Operator,
        &posture,
    )
    .await
    .map_err(|_| {
        "the control-plane-RESOLVED probe route was REFUSED by the pinned anti-SSRF gate \
                 (expected ALLOWED): the operator-declared loopback upstream did not pass \
                 resolve_target/gateway_addr_allowed_for. Failing closed."
            .to_string()
    })?;
    // 3. DIAL it — the outbound `connect` under the installed seccomp/Landlock profile (the
    //    load-bearing proof the gateway's dial path works under the sandbox). The kernel completes the
    //    handshake against the listener's backlog, so the connect succeeds without an explicit accept.
    let conn = tokio::net::TcpStream::connect(resolved.addr)
        .await
        .map_err(|e| {
            format!(
                "dialing the control-plane-resolved probe route {} under the listen.gateway \
                 outbound-connect grant: {e}. The most likely cause is a seccomp profile that killed \
                 `socket`/`connect` (see `sandbox::needs_outbound`, which must include \
                 `HostAuthority::ListenGateway`). Failing closed.",
                resolved.addr
            )
        })?;
    drop(conn);
    drop(listener);

    // ================================================================================================
    // TOOTH (b) — a dial to a NON-allowed / NON-resolved host is REFUSED (the trust rule has teeth).
    // ================================================================================================
    // (b1) CONTROL-PLANE-ROUTES-ONLY: an arbitrary path with NO published route resolves to NOTHING, so
    //      the node-own gateway has nothing to dial — it can reach ONLY the published route set, never
    //      an attacker-named host it was published no route for.
    match resolve_gateway(None, Some(&route_set), UNROUTED_PATH, UNROUTED_PATH) {
        GatewayResolution::NoMatch => {}
        GatewayResolution::UnknownUpstream { .. } => {
            // Also NOT dialable (the serve path returns 502 for a dangling route, never a dial), but a
            // published route set with no dangling route should not produce this — treat as a wiring
            // error so the probe stays honest.
            return Err(
                "an UNROUTED probe path resolved to UnknownUpstream against a route set with no \
                 dangling route — the gateway dial-trust self-validation's control-plane-routes-only \
                 tooth is mis-wired. Failing closed."
                    .to_string(),
            );
        }
        GatewayResolution::Matched(m) => {
            return Err(format!(
                "an UNROUTED probe path RESOLVED to upstream {:?} — control-plane-routes-only is \
                 BREACHED: the node-own gateway would dial a host it was published NO route for. \
                 Failing closed.",
                m.upstream_name
            ));
        }
    }
    // (b2) The pinned anti-SSRF gate still has TEETH on the dial itself — the SAME
    //      `gateway_addr_allowed_for` / `resolve_target` the serve path uses:
    //      - the cloud-metadata address is refused in EVERY tier/posture (defense in depth), so even an
    //        operator-declared route to it cannot be dialed; and
    //      - a project-tier RAW target to a private/loopback address is refused POSTURE-INDEPENDENTLY
    //        (`ProjectRaw` is public-only; it never consults the posture) — a route can never
    //        self-grant private reach.
    if gateway_addr_allowed_for(CLOUD_METADATA, GatewayTargetPolicy::Operator, &posture) {
        return Err(
            "the anti-SSRF gate ADMITTED the cloud-metadata address 169.254.169.254 under the \
             operator tier (expected REFUSED in every tier/posture) — the gateway dial SSRF teeth are \
             gone. Failing closed."
                .to_string(),
        );
    }
    if resolve_target(
        "http://169.254.169.254/",
        GatewayTargetPolicy::Operator,
        &posture,
    )
    .await
    .is_ok()
    {
        return Err(
            "the pinned resolve_target ADMITTED the cloud-metadata address (expected REFUSED) — the \
             anti-rebind resolution has no SSRF teeth. Failing closed."
                .to_string(),
        );
    }
    if gateway_addr_allowed_for(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        GatewayTargetPolicy::ProjectRaw,
        &posture,
    ) {
        return Err(
            "the anti-SSRF gate ADMITTED a private/loopback address under the project RAW tier \
             (expected REFUSED, posture-independent) — a project route could self-grant private \
             reach. Failing closed."
                .to_string(),
        );
    }

    Ok(())
}

/// The CONTROL-PLANE route a node-own gateway frontend resolves for ONE request (Phase-5
/// `listen.gateway` self-host serve; OWNER DECISION D3 "control-plane routes only"). The gateway
/// frontend holds NO route set of its own (the mediated-link invariant), so the `backend.kv` RESOLVER
/// — reached per request over the mediated resolve link — is the SOLE authority on which control-plane
/// (operator) upstream, if any, a `Host`+path names. A [`Refused`](Self::Refused) is the fail-closed
/// answer (no control-plane route, an unknown/compute-backed upstream, an unowned host, a store error).
pub enum GatewayRouteOutcome {
    /// The request resolved to a CONTROL-PLANE (operator) upstream: the owning `site` (for the
    /// proxy's per-upstream runtime-state key), the `upstream_name`, and the full [`Upstream`] (its
    /// `strip_prefix` / `host_header` / rewrites bind the FORWARDED request to the resolved route —
    /// MEDIUM #3b host-binding, applied by [`dispatch_gateway`]). The frontend NEVER chose this —
    /// control-plane-routes-only.
    Resolved {
        /// The owning site (control-plane host→owner resolution) — the proxy runtime-state key.
        site: String,
        /// The matched upstream's name.
        upstream_name: String,
        /// The matched upstream (boxed — it is the larger variant). Its `strip_prefix`/`host_header`
        /// bind the forwarded request to the route inside [`dispatch_gateway`].
        upstream: Box<Upstream>,
    },
    /// Fail-closed: no control-plane route for the request (the frontend returns a hard 502/503 — never
    /// an open proxy, never a stubbed 200).
    Refused {
        /// A non-secret reason (logged; never returned to the client).
        reason: String,
    },
}

/// Resolve a node-own gateway request's upstream, **PER REQUEST**, CONTROL-PLANE-ROUTES-ONLY. The
/// `listen.gateway` frontend holds no route set, so every request's route is resolved by the
/// `backend.kv` RESOLVER over the mediated resolve link (implemented in `boatramp::privsep` by the
/// relay client) — never in-process, never cached across requests. This trait is the seam the
/// boatramp crate wires its resolve-link relay into, so the gateway serve machinery lives here (with
/// [`dispatch_gateway`]) while the control-plane store stays in the kv-holder.
pub trait GatewayRouteResolver: Send + Sync {
    /// Resolve the `Host` + request `path` to a control-plane route (or a fail-closed refusal). Boxed
    /// future so the resolver is `dyn`-usable (the handler holds an `Arc<dyn GatewayRouteResolver>`).
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        path: &'a str,
    ) -> Pin<Box<dyn Future<Output = GatewayRouteOutcome> + Send + 'a>>;
}

/// The node-own gateway reverse-proxy **PER-REQUEST** serve handler (Phase-5 `listen.gateway`
/// self-host serve; OWNER DECISION D3 "control-plane routes only"). A [`boatramp_http::Handler`] the
/// `listen.gateway` frontend serves EACH accepted connection with through
/// [`boatramp_http::serve_connection`] — so keep-alive + pipelined requests are parsed + dispatched
/// ONE AT A TIME, and the route resolution + the anti-SSRF gate run **per request** (closing the
/// per-connection HIGH: a keep-alive request #2 to a different Host/path is re-resolved + re-gated,
/// never forwarded to request #1's upstream).
///
/// Per request it: (1) extracts the SINGLE `Host` (a request with >1 `Host` header is REFUSED 400 — a
/// request-smuggling vector, MEDIUM #3b) + the origin-form path; (2) stamps the node security posture
/// into the request extensions (so the proxy's address gate sees the operator posture, not the strict
/// default); (3) resolves the route CONTROL-PLANE-ROUTES-ONLY via the mediated resolve link
/// ([`GatewayRouteResolver`]); and (4) on a resolved route drives the monolith's per-request gateway
/// machinery [`dispatch_gateway`] — which runs the VERBATIM pinned anti-SSRF/anti-rebind gate
/// ([`resolve_target`] + [`gateway_addr_allowed_for`], never weakened), dials the upstream, and applies
/// the upstream's `strip_prefix` + `host_header` rewrite (binding the forwarded `Host`+path to the
/// resolved route — MEDIUM #3b). Fail-closed: a refused route → 503; a bad request → 400; the proxy's
/// own errors (SSRF-refused / unresolvable / unreachable) → its 403/502/503 — NEVER an open proxy, a
/// stubbed 200, or a raw byte-splice.
#[derive(Clone)]
pub struct NodeGatewayHandler {
    resolver: Arc<dyn GatewayRouteResolver>,
    /// The node security posture — the operator-tier address gate consults it (a loopback/private
    /// control-plane upstream is admitted only when the posture opts it in; metadata/rebind are refused
    /// regardless). Stamped into each request's extensions so [`dispatch_gateway`] reads it.
    posture: SecurityPosture,
    /// The accepted client's peer address — the `client_ip` the proxy feeds the per-upstream LB /
    /// access logs (per connection; the same for every request on it).
    peer: SocketAddr,
}

impl NodeGatewayHandler {
    /// Build the per-request handler for ONE accepted gateway connection.
    pub fn new(
        resolver: Arc<dyn GatewayRouteResolver>,
        posture: SecurityPosture,
        peer: SocketAddr,
    ) -> Self {
        Self {
            resolver,
            posture,
            peer,
        }
    }
}

/// Convert the proxy's `axum` response into the hand-rolled HTTP codec's response, streaming the body
/// (mirrors `RouterHandler`'s body bridge — no sendfile/static path for a proxy hop). Preserves a
/// known `Content-Length` so a proxied known-length download keeps progress/range.
fn into_codec_response(resp: axum::response::Response) -> HttpResponse {
    let (parts, body) = resp.into_parts();
    let content_length = parts
        .headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let chunks = BodyStream::new(body).filter_map(|frame| {
        std::future::ready(match frame {
            Ok(f) => f.into_data().ok().filter(|b| !b.is_empty()).map(Ok),
            Err(_) => Some(Err(BodyError)),
        })
    });
    match content_length {
        Some(len) => {
            axum::http::Response::from_parts(parts, HttpBody::try_stream_sized(len, chunks))
        }
        None => axum::http::Response::from_parts(parts, HttpBody::try_stream(chunks)),
    }
}

impl Handler for NodeGatewayHandler {
    async fn handle(&self, req: HttpRequest) -> HttpResponse {
        use axum::http::header;
        // (1) The request-smuggling guard (MEDIUM #3b): a request with MORE THAN ONE `Host` header is
        //     ambiguous (which host routes?) — refuse 400 rather than risk a split-routing desync. A
        //     missing Host is also refused (control-plane-routes-only needs a host to resolve).
        let mut hosts = req.headers().get_all(header::HOST).iter();
        let host = match (hosts.next(), hosts.next()) {
            (Some(h), None) => match h.to_str() {
                Ok(h) if !h.trim().is_empty() => h.trim().to_string(),
                _ => return response(400, b"bad gateway request: empty/invalid Host\n".to_vec()),
            },
            (Some(_), Some(_)) => {
                return response(
                    400,
                    b"bad gateway request: multiple Host headers\n".to_vec(),
                );
            }
            (None, _) => return response(400, b"bad gateway request: no Host\n".to_vec()),
        };
        // The origin-form request path (query stripped — the resolver matches the path, and it is the
        // SAME frame fed to `dispatch_gateway` as `request_path`, so route-match and forward agree).
        let path = req.uri().path().to_string();

        // (2) Bridge the streaming body into an axum body + stamp the node posture into the request
        //     extensions, so the proxy's address gate (`request_posture`) sees the OPERATOR posture
        //     rather than the strict multi-tenant default (which would refuse a loopback control-plane
        //     upstream). `client_ip` is passed to `dispatch_gateway` as a param (the peer's ip).
        let mut request = req.map(axum::body::Body::new);
        request.extensions_mut().insert(self.posture);

        // (3) Resolve the route PER REQUEST, control-plane-routes-only, over the mediated resolve link.
        match self.resolver.resolve(&host, &path).await {
            GatewayRouteOutcome::Resolved {
                site,
                upstream_name,
                upstream,
            } => {
                // (4) Drive the monolith's per-request gateway machinery: it runs the VERBATIM pinned
                //     anti-SSRF gate (`resolve_target` + `gateway_addr_allowed_for`), dials, and applies
                //     the upstream's strip_prefix + host_header rewrite (MEDIUM #3b). A non-compute
                //     operator upstream passes `None` compute pools. The OPERATOR tier binds it
                //     (control-plane/operator-declared route, D3).
                let resp = dispatch_gateway(
                    request,
                    &site,
                    None,
                    &upstream_name,
                    &upstream,
                    GatewayTargetPolicy::Operator,
                    &path,
                    self.peer.ip(),
                    None,
                    None,
                )
                .await;
                into_codec_response(resp)
            }
            GatewayRouteOutcome::Refused { reason } => {
                tracing::debug!(%host, path = %path, reason = %reason, "[privsep] gateway frontend: no control-plane route — 503 (control-plane-routes-only)");
                response(
                    503,
                    b"gateway: no control-plane route for this request\n".to_vec(),
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A pure (no fork/sandbox) unit check that the self-validation's BOTH teeth hold on any platform:
    // the ALLOWED-resolved-route dial succeeds (bind + resolve + SSRF-admit + connect over loopback)
    // and every REFUSED path returns `Err`. The LIVE proof UNDER the derived seccomp/Landlock profile
    // is `privsep_node_self_host_gateway_plane_serves_end_to_end` in `boatramp/tests/privsep_live.rs`
    // (Linux + `sandbox`, `#[ignore]`d). This guards the control-plane-routes-only + SSRF-teeth logic
    // against a regression on every `cargo test` run, independent of the live kernel.
    #[tokio::test]
    async fn gateway_dial_trust_self_validation_passes_on_loopback() {
        validate_node_gateway_plane()
            .await
            .expect("the gateway dial-trust self-validation must pass over loopback (both teeth)");
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A test [`GatewayRouteResolver`] standing in for the mediated resolve-link relay: `/app` resolves
    /// to the loopback upstream, `/meta` resolves to the cloud-metadata address (a control-plane-DECLARED
    /// route whose dial the pinned SSRF gate must still refuse), and every other path is Refused. It is
    /// consulted PER REQUEST (the handler calls it on each `handle`), which is the whole point of the fix.
    struct StubResolver {
        upstream_port: u16,
    }
    impl GatewayRouteResolver for StubResolver {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            path: &'a str,
        ) -> Pin<Box<dyn Future<Output = GatewayRouteOutcome> + Send + 'a>> {
            let port = self.upstream_port;
            let path = path.to_string();
            Box::pin(async move {
                match path.as_str() {
                    "/app" => GatewayRouteOutcome::Resolved {
                        site: "shop".to_string(),
                        upstream_name: "app".to_string(),
                        upstream: Box::new(Upstream {
                            target: format!("http://127.0.0.1:{port}/"),
                            ..Default::default()
                        }),
                    },
                    "/meta" => GatewayRouteOutcome::Resolved {
                        site: "shop".to_string(),
                        upstream_name: "meta".to_string(),
                        upstream: Box::new(Upstream {
                            target: "http://169.254.169.254/".to_string(),
                            ..Default::default()
                        }),
                    },
                    _ => GatewayRouteOutcome::Refused {
                        reason: "no control-plane route".to_string(),
                    },
                }
            })
        }
    }

    /// A loopback HTTP/1.1 upstream that answers EVERY connection with a fixed 200 (the node's own
    /// control-plane upstream). Detached — the test process exits at the end.
    async fn spawn_loopback_upstream() -> u16 {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the loopback upstream");
        let port = listener.local_addr().expect("upstream addr").port();
        tokio::spawn(async move {
            loop {
                let Ok((mut c, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = c.read(&mut buf).await; // read (ignore) the forwarded request
                    let _ = c
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nOK",
                        )
                        .await;
                    let _ = c.flush().await;
                });
            }
        });
        port
    }

    fn gw_req(path: &str, host: &str) -> HttpRequest {
        axum::http::Request::builder()
            .method("GET")
            .uri(path)
            .header("host", host)
            .body(boatramp_http::ReqBody::empty())
            .expect("build the gateway request")
    }

    /// The PER-REQUEST handler: an allowed control-plane route PROXIES (200 from the loopback upstream);
    /// a control-plane-DECLARED route to the cloud-metadata address is REFUSED at the dial by the
    /// VERBATIM pinned anti-SSRF gate inside `dispatch_gateway` (a 4xx/5xx, never 200 — no open proxy);
    /// an unrouted path is REFUSED 503. Each is a SEPARATE `handle` call ⇒ route + SSRF run per request
    /// (the per-connection HIGH is closed by construction — no per-connection cache).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gateway_handler_resolves_and_ssrf_gates_per_request() {
        let upstream_port = spawn_loopback_upstream().await;
        let handler = NodeGatewayHandler::new(
            Arc::new(StubResolver { upstream_port }),
            // SingleTenant opts loopback in so the loopback control-plane upstream passes the operator
            // tier; the metadata refusal is posture-INDEPENDENT regardless.
            SecurityProfile::SingleTenant.preset(),
            SocketAddr::from(([127, 0, 0, 1], 40000)),
        );

        // (1) ALLOWED control-plane route → proxied 200 from the loopback upstream.
        let allowed = handler.handle(gw_req("/app", "app.test")).await;
        assert_eq!(
            allowed.status().as_u16(),
            200,
            "an allowed control-plane route must proxy end-to-end (200 from the upstream)"
        );

        // (2) control-plane-DECLARED metadata route → REFUSED at the dial by the pinned SSRF gate.
        let ssrf = handler.handle(gw_req("/meta", "app.test")).await;
        assert_ne!(
            ssrf.status().as_u16(),
            200,
            "a control-plane route to 169.254.169.254 must be REFUSED by the anti-SSRF gate, never proxied"
        );
        assert!(
            ssrf.status().is_client_error() || ssrf.status().is_server_error(),
            "the metadata route must fail closed with a 4xx/5xx, got {}",
            ssrf.status()
        );

        // (3) an UNROUTED path → Refused 503 (control-plane-routes-only).
        let refused = handler.handle(gw_req("/nope", "app.test")).await;
        assert_eq!(
            refused.status().as_u16(),
            503,
            "an unrouted path must be REFUSED 503 (no control-plane route)"
        );
    }

    /// MEDIUM #3b: a request with MORE THAN ONE `Host` header is REFUSED 400 (request-smuggling guard),
    /// BEFORE any route resolution or dial.
    #[tokio::test]
    async fn gateway_handler_refuses_multiple_host_headers() {
        let handler = NodeGatewayHandler::new(
            Arc::new(StubResolver { upstream_port: 0 }),
            SecurityProfile::SingleTenant.preset(),
            SocketAddr::from(([127, 0, 0, 1], 40000)),
        );
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("/app")
            .header("host", "a.test")
            .header("host", "b.test")
            .body(boatramp_http::ReqBody::empty())
            .expect("build a 2-Host request");
        let resp = handler.handle(req).await;
        assert_eq!(
            resp.status().as_u16(),
            400,
            "a request with >1 Host header must be refused 400 (never routed)"
        );
    }
}
