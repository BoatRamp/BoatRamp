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

use std::net::{IpAddr, Ipv4Addr};

use boatramp_core::gateway::{
    GatewayConfig, GatewayResolution, GatewayRoute, Upstream, resolve_gateway,
};
use boatramp_core::security::SecurityProfile;

use crate::proxy::{GatewayTargetPolicy, gateway_addr_allowed_for, resolve_target};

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

/// **Node-own gateway reverse-proxy SERVE — the DIAL + splice half** (Phase-5 `listen.gateway`
/// self-host serve; OWNER DECISION D3 "control-plane routes only"). Serve ONE accepted client
/// connection as a reverse-proxy hop to the upstream `target` the `backend.kv` RESOLVER resolved
/// CONTROL-PLANE-ROUTES-ONLY from its held control plane and relayed back to the gateway frontend over
/// the dedicated gateway-route-resolve link. This half runs ON the `listen.gateway` FRONTEND — the
/// only instance that holds BOTH the client fd AND the restricted outbound-`connect` grant — and is
/// the live-serve counterpart of [`validate_node_gateway_plane`]'s boot dial-trust probe.
///
/// **The pinned anti-SSRF/anti-rebind gate is the VERBATIM `proxy` policy, NEVER weakened.** The dial
/// goes through the EXACT [`resolve_target`] (parse + DNS-pin + [`gateway_addr_allowed_for`] on EVERY
/// resolved address) that `validate_node_gateway_plane` validates — the single source of truth, not a
/// reimplementation. So a link-local / cloud-metadata (169.254.169.254, refused in EVERY tier), a
/// private/loopback-range target not opted in by the posture, or a DNS-rebind target is REFUSED. The
/// route is control-plane/operator-declared (D3), so the OPERATOR-tier policy
/// ([`GatewayTargetPolicy::Operator`]) binds it — the SAME tier `validate_node_gateway_plane` uses for
/// a control-plane-resolved route.
///
/// Fail-closed: a refused / unresolvable / unreachable upstream returns `Err` so the caller writes a
/// 502/503 to the client and closes — NEVER a silent open proxy, NEVER a stubbed 200. The client's
/// request bytes were MSG_PEEKed non-destructively by the frontend (to extract the `Host` + path it
/// relayed), so the full request is still queued on the client socket and is spliced through verbatim
/// (a transparent reverse-proxy hop; the HTTP-level strip-prefix / host-header rewrite the monolith
/// `dispatch_gateway` applies is the deferred richness, not this first serve).
pub async fn serve_gateway_upstream(
    target: &str,
    posture: &boatramp_core::security::SecurityPosture,
    client: &mut tokio::net::TcpStream,
) -> Result<(), String> {
    // The pinned anti-SSRF/anti-rebind gate — OPERATOR tier (control-plane-routes-only: the node-own
    // gateway dials ONLY the node's own control-plane upstreams). `resolve_target` parses the target,
    // resolves it, and runs `gateway_addr_allowed_for` on EVERY resolved address POST-resolution, so a
    // hostname cannot DNS-rebind to an internal target and the cloud-metadata address is refused in
    // every tier/posture. This is the SAME call (not a copy) the boot dial-trust self-validation runs.
    let resolved = resolve_target(target, GatewayTargetPolicy::Operator, posture)
        .await
        .map_err(|_| {
            "the control-plane-resolved upstream was REFUSED by the pinned anti-SSRF gate \
             (link-local/metadata/private-range/DNS-rebind) — refusing the reverse-proxy hop \
             fail-closed, never an open proxy"
                .to_string()
        })?;
    // Dial the pinned, SSRF-checked address (no TOCTOU — `resolve_target` pinned + checked it) under
    // the `listen.gateway` outbound-`connect` grant. A dial failure fails the hop closed.
    let mut upstream = tokio::net::TcpStream::connect(resolved.addr)
        .await
        .map_err(|e| {
            format!(
                "dialing the control-plane-resolved upstream {} under the listen.gateway \
                 outbound-connect grant: {e}",
                resolved.addr
            )
        })?;
    // Splice the client <-> upstream byte streams (the request head was only PEEKed, so it is still
    // queued on the client socket and forwarded here).
    tokio::io::copy_bidirectional(client, &mut upstream)
        .await
        .map(|_| ())
        .map_err(|e| format!("splicing the gateway client<->upstream reverse-proxy hop: {e}"))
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

    /// The node-own gateway reverse-proxy SERVE path ([`serve_gateway_upstream`]) splices an accepted
    /// client to a CONTROL-PLANE-RESOLVED loopback upstream end-to-end — the ALLOWED tooth of the serve
    /// path, with loopback opted in by the `SingleTenant` posture (the node's own control-plane
    /// upstreams are commonly loopback). Proves the real dial + bidirectional splice, not a stub.
    #[tokio::test]
    async fn gateway_serve_splices_an_allowed_loopback_upstream() {
        // An upstream echo server on loopback (the control-plane-resolved target).
        let upstream = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the upstream echo listener");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        tokio::spawn(async move {
            if let Ok((mut c, _)) = upstream.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = c.read(&mut buf).await
                    && n > 0
                {
                    let _ = c.write_all(&buf[..n]).await;
                    let _ = c.flush().await;
                }
            }
        });

        // A connected client pair: `driver` is the test's end; `client` is the accepted client fd the
        // gateway frontend would have spliced.
        let gate_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind the client-side listener");
        let gate_addr = gate_listener.local_addr().expect("client-side addr");
        let driver_fut = tokio::net::TcpStream::connect(gate_addr);
        let (driver, accepted) = tokio::join!(driver_fut, gate_listener.accept());
        let mut driver = driver.expect("driver connect");
        let (mut client, _) = accepted.expect("accept the client");

        let target = format!("http://{}:{}/", Ipv4Addr::LOCALHOST, upstream_addr.port());
        // SingleTenant opts loopback in (`allow_site_private_upstreams`), so the operator-declared
        // loopback upstream passes the pinned anti-SSRF gate — exactly as the boot self-validation.
        let posture = SecurityProfile::SingleTenant.preset();
        let serve =
            tokio::spawn(
                async move { serve_gateway_upstream(&target, &posture, &mut client).await },
            );

        driver
            .write_all(b"ping")
            .await
            .expect("write to the gateway");
        driver.flush().await.expect("flush");
        let mut echoed = [0u8; 4];
        driver
            .read_exact(&mut echoed)
            .await
            .expect("read the upstream echo back through the gateway splice");
        assert_eq!(
            &echoed, b"ping",
            "the gateway must splice client<->upstream verbatim"
        );
        drop(driver);
        let _ = serve.await;
    }

    /// The serve path REFUSES a cloud-metadata (169.254.169.254) upstream even under the operator tier
    /// + a loopback-permissive posture — the verbatim pinned anti-SSRF gate's defense-in-depth tooth on
    /// the SERVE path (no open proxy to the metadata endpoint). Fail-closed `Err` BEFORE any dial.
    #[tokio::test]
    async fn gateway_serve_refuses_the_cloud_metadata_target() {
        let (mut client, _keep) = connected_pair().await;
        let posture = SecurityProfile::SingleTenant.preset();
        let r = serve_gateway_upstream("http://169.254.169.254/", &posture, &mut client).await;
        assert!(
            r.is_err(),
            "the serve path must REFUSE the cloud-metadata address in every tier/posture"
        );
    }

    /// The serve path REFUSES a private/loopback upstream when the posture does NOT opt private
    /// upstreams in (the strict `MultiTenant` default) — the posture-gated operator-tier SSRF tooth on
    /// the serve path. Fail-closed `Err` BEFORE any splice.
    #[tokio::test]
    async fn gateway_serve_refuses_a_private_target_under_strict_posture() {
        let (mut client, _keep) = connected_pair().await;
        let posture = SecurityProfile::MultiTenant.preset();
        let r = serve_gateway_upstream("http://127.0.0.1:9/", &posture, &mut client).await;
        assert!(
            r.is_err(),
            "the serve path must REFUSE a private/loopback upstream under a strict (no \
             allow_site_private_upstreams) posture"
        );
    }

    /// A throwaway connected loopback TCP pair; returns the end to hand `serve_gateway_upstream` as the
    /// accepted client plus the other end (kept alive so the pair is not torn down early).
    async fn connected_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let l = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind pair listener");
        let addr = l.local_addr().expect("pair addr");
        let a_fut = tokio::net::TcpStream::connect(addr);
        let (a, b) = tokio::join!(a_fut, l.accept());
        (b.expect("accept pair").0, a.expect("connect pair"))
    }
}
