//! Sync-time validation of WebAssembly handler/consumer component blobs.
//! Behind the `handlers` feature.
//!
//! For each declared handler/consumer, the component is decoded with
//! `wit-component` and checked: it is a parseable component, it exports the
//! role's required interface (`wasi:http/incoming-handler` for handlers,
//! `boatramp:handlers/messaging-handler` for consumers), and every interface it
//! imports is either a foundational baseline, or a capability the deploy config
//! declared — anything else (e.g. `wasi:filesystem`) is rejected. This fails at
//! `sync`, not at first request.
//!
//! Without the `handlers` feature, [`validate_deploy`] is a no-op: components
//! upload as opaque blobs and are validated server-side when the engine lands.

use std::path::Path;

use boatramp_core::config::DeployConfig;

/// A failure validating handler/consumer component blobs at sync time. The
/// variants only exist with the `handlers` feature (the no-op build never fails).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Reading a declared component `.wasm` from disk failed.
    #[cfg(feature = "handlers")]
    #[error("reading component {path}: {source}")]
    ReadComponent {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// A component failed its import/export policy check.
    #[cfg(feature = "handlers")]
    #[error("{path}: {message}")]
    Validate { path: String, message: String },
}

/// `handler_validate` module result; `Err` is [`Error`].
type Result<T> = std::result::Result<T, Error>;

/// No-op validation when built without the `handlers` feature.
#[cfg(not(feature = "handlers"))]
pub fn validate_deploy(_dir: &Path, _config: &DeployConfig) -> Result<()> {
    Ok(())
}

#[cfg(feature = "handlers")]
pub use imp::{HostCapabilities, host_capabilities, import_token, validate_deploy};

/// The deploy `imports` token that grants the imported interface `iface` (`pkg:name/iface`,
/// unversioned): `Some(token)` for a grantable capability, `None` for a baseline interface (no
/// grant needed) or one no token grants. (Without the `handlers` feature nothing is known: `None`.)
#[cfg(not(feature = "handlers"))]
#[must_use]
pub fn import_token(_iface: &str) -> Option<&'static str> {
    None
}

/// The capability surface a host advertises (`boatramp capabilities` /
/// `/api/capabilities`): the `boatramp:handlers` package version it implements and
/// the import tokens a deploy may grant.
#[cfg(not(feature = "handlers"))]
#[derive(Debug, serde::Serialize)]
pub struct HostCapabilities {
    pub package: &'static str,
    pub version: String,
    pub declarable_imports: Vec<&'static str>,
    pub features: Vec<boatramp_server::CapabilityFeature>,
}

/// Without the `handlers` feature the host implements no handler capabilities.
#[cfg(not(feature = "handlers"))]
pub fn host_capabilities() -> HostCapabilities {
    HostCapabilities {
        package: "boatramp:handlers",
        version: "0.0.0".to_string(),
        declarable_imports: Vec::new(),
        features: Vec::new(),
    }
}

#[cfg(feature = "handlers")]
mod imp {
    use super::*;
    use wit_component::{DecodedWasm, decode};
    use wit_parser::{Resolve, WorldId, WorldItem};

    /// `(package "ns:name", interface name)` interface labels.
    type Labels = Vec<(String, String)>;

    /// The interface a component must export for its role.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Role {
        Handler,
        Consumer,
    }

    impl Role {
        fn required_export(self) -> (&'static str, &'static str) {
            match self {
                Self::Handler => ("wasi:http", "incoming-handler"),
                // Consumers export boatramp's message-delivery interface, which the
                // engine's dispatcher calls per delivery — see boatramp-handlers
                // `world consumer` (`boatramp:handlers/messaging-handler`).
                Self::Consumer => ("boatramp:handlers", "messaging-handler"),
            }
        }
    }

    /// Foundational interface packages a handler may import without declaring
    /// them (ABI/runtime essentials). `wasi:http` is here because every http
    /// handler imports its types; outbound-http egress is gated at runtime.
    const BASELINE_PKGS: &[&str] = &[
        "wasi:io",
        "wasi:clocks",
        "wasi:random",
        "wasi:cli",
        "wasi:logging",
        "wasi:http",
    ];

    /// The capability an imported `(package, interface)` belongs to, or `None`
    /// when the interface is not a grantable capability (and so is refused).
    ///
    /// This table is the contract, and it is deliberately keyed on the exact
    /// interfaces the handler engine adds to its linker (boatramp-handlers
    /// `build_linker`), so the sync validator and the runtime host cannot drift.
    /// The returned token is what a deploy lists in `imports` (docs
    /// `functions.md`). `wasi:keyvalue`/`wasi:blobstore` are the standard WASI
    /// interfaces; `sql` and messaging are boatramp's own `boatramp:handlers`
    /// interfaces (there is no ratified `wasi:sql`, and the messaging interface
    /// predates a stable `wasi:messaging`), matched by interface here — not by a
    /// package-name shape.
    fn capability_token(pkg: &str, iface: &str) -> Option<&'static str> {
        match (pkg, iface) {
            ("wasi:keyvalue", _) => Some("wasi:keyvalue"),
            ("wasi:blobstore", _) => Some("wasi:blobstore"),
            // Outbound-TCP `connect` capability (`PLAN-handler-tcp-egress`). The socket host is
            // always linked and deny-by-default; granting the token only lets a handler DECLARE the
            // import (accepted at deploy regardless of posture — there is NO deploy-time refusal in
            // this stage). Reaching anything additionally needs, at RUNTIME, the posture flag
            // `allow_guest_tcp_egress` (off ⇒ the engine never installs a permissive socket check, so
            // every connect fails closed) AND a non-empty per-handler `egress_allowlist`.
            // `connect`-only: `bind`/`listen` stay denied in the runtime gate.
            ("wasi:sockets", _) => Some("wasi:sockets"),
            // Host-owned inbound-TCP **listener** capability (`PLAN-handler-tcp-inbound`). A listener's
            // guest EXPORTS `tcp-connection-handler` (an export, so normally not on the import path) and
            // `use`s `tcp-connection-types`; both label as the `tcp-listener` token here so a component
            // referencing them is declaration-gated like any other capability rather than refused as a
            // "disallowed interface". The guest imports NO `wasi:sockets` (the host owns the socket and
            // hands it only `wasi:io` streams); reaching anything additionally needs, at RUNTIME, the
            // posture `allow_guest_tcp_listener` AND an operator-declared `[serve.listeners.<name>]`.
            ("boatramp:handlers", "tcp-connection-types" | "tcp-connection-handler") => {
                Some("tcp-listener")
            }
            // The host-owned-listener connection-context capability (mailroom cap-req #16): a listener
            // guest IMPORTS `tcp-connection-context` to read its connection's current wire security.
            // It rides the SAME `tcp-listener` grant (a listener already declares it) — no new grant
            // kind, exactly as `tcp-egress` reuses `wasi:sockets`. Availability (so a pre-#16 host
            // fails a dependent deploy loudly) is the SEPARATE `tcp-connection-context` feature a guest
            // names in `requires`, not this token.
            ("boatramp:handlers", "tcp-connection-context") => Some("tcp-listener"),
            // The host-side DNS resolver capability (mailroom cap-req #20, the resolver half of the
            // egress story): a guest imports `dns-resolve` to look up MX / addresses host-side. Its
            // OWN declarable grant token (distinct from the dial), posture-gated by
            // `allow_guest_tcp_egress` at runtime + SSRF-floored.
            ("boatramp:handlers", "dns-resolve") => Some("dns-resolve"),
            // The host-side DNS **publish** (write) capability (cap-req #24, the WRITE counterpart to
            // `dns-resolve`): a guest NAMES a zone/record and the host performs the mutation through a
            // host-held provider credential (the guest never holds a zone-write token). Its OWN
            // declarable grant token `dns-publish` (distinct from the read-half `dns-resolve`), matching
            // `KNOWN_IMPORTS` + the per-handler `dns_publish_zones` writable-zone allowlist. The typed
            // record model lives INSIDE the single `dns-publish` interface (no `-types` sibling), so this
            // one arm covers it. Before this arm the interface mapped to `None` → "disallowed interface",
            // so `capabilities --check`/`sync` refused any component using it even when granted — the
            // capability was unreachable end-to-end (WS3 wired the runtime host gate but missed this
            // deploy-admission seam). Posture-gated by `allow_guest_dns_publish` (off by default) at
            // runtime; the host advertises the feature only under the `dns-publish` cargo feature, so a
            // guest `requires = ["dns-publish"]` fails loud on a pre-feature host.
            ("boatramp:handlers", "dns-publish") => Some("dns-publish"),
            // The host-mediated egress SELF-REGISTER capability (PLAN-egress-runtime-authz #12,
            // Surface 2): a guest REPLACE-SETs the `host:port`s its OWN workload may dial, written to
            // the SAME `handlers.egress_allow` overlay the control-plane `HandlerPolicy·Write` PUT edits
            // (the guest never carries a control-plane token). Its OWN declarable grant token
            // `egress-register`, matching `KNOWN_IMPORTS`. The single interface carries the one
            // `set-egress` verb (no `-types` sibling), so this one arm covers it. Posture-gated by
            // `allow_guest_egress_register` (off by default) at runtime; the host advertises the feature
            // only under the `egress-register` cargo feature, so a guest `requires = ["egress-register"]`
            // fails loud on a pre-feature host.
            ("boatramp:handlers", "egress-register") => Some("egress-register"),
            // The durable RUN capability (PLAN-run-streaming P1): a granted guest creates / emits-to /
            // attaches-to / cancels a correlation-scoped durable run stream. Its OWN declarable grant
            // token `run`, matching `KNOWN_IMPORTS`. The guest `use`s `run-types` (the envelope + kind
            // records) and imports `run` (the `run-stream` resource + create/emit/attach/cancel/status),
            // so both label as this token. Without this arm the interface mapped to `None` → "disallowed
            // interface", so a run-importing guest was refused at deploy even on a run-streaming host that
            // ADVERTISES the capability (the advertisement in `function_api.rs` was wired, but this
            // deploy-admission seam was missed — the same WS3/egress-register shape). Posture-gated by
            // `allow_guest_run_streaming` (off by default) at runtime; advertised only under the
            // `run-streaming` cargo feature, so a `requires = ["run"]` deploy fails loud on a pre-feature host.
            ("boatramp:handlers", "run" | "run-types") => Some("run"),
            // `orm` is a **typed view of the same `sql` capability** — it runs on the
            // same per-invocation SQL session/backend and `use`s `sql-types`. So it
            // is the `sql` token: declaring `sql` grants orm (and inherits the
            // "requires a SQL backend" activation check). Before this it mapped to
            // None → "disallowed", so an orm-importing guest was rejected at deploy.
            ("boatramp:handlers", "sql-query" | "sql-types" | "orm") => Some("sql"),
            // `messaging-ephemeral` (fan-out only, 0.18.0) is its own interface on the SAME grant: a
            // component granted `wasi:messaging` may import it; nothing else may.
            (
                "boatramp:handlers",
                "messaging-producer" | "messaging-types" | "messaging-ephemeral",
            ) => Some("wasi:messaging"),
            ("boatramp:handlers", "invoke" | "invoke-types") => Some("invoke"),
            // GraphQL is a distinct capability (federated subgraph access over the
            // project's composed supergraph). Always linked, so it is gated only by
            // declaration (there is no server-level backend to reject against).
            ("boatramp:handlers", "graphql" | "graphql-types") => Some("graphql"),
            // The `email` capability — send via the host SMTP gateway (server gate:
            // `granted("email")`, in `KNOWN_IMPORTS`). A guest `use`s `email-types`
            // and imports `email-sender`; both label as this token.
            ("boatramp:handlers", "email-types" | "email-sender") => Some("email"),
            // The delegable `capability` capability — mint a fleet-signed target
            // capability (server gate: `granted("capability")`, in `KNOWN_IMPORTS`).
            // `use`s `capability-types`, imports `capability-minter`.
            ("boatramp:handlers", "capability-types" | "capability-minter") => Some("capability"),
            // The `tenancy` surface: `present-token` (async-lane tenant stamp) and the
            // `target-context` read-back a `@tenant(scope: target*)` resolver reads (server
            // gate: `granted("tenancy")` / the resolved target binding). Both label as the
            // `tenancy` token.
            ("boatramp:handlers", "tenancy" | "target-context") => Some("tenancy"),
            // The duplex/resumable `session` capability. `use`s `session-types`, imports
            // `session`. (`session-handler` is an EXPORT — the guest's frame handler — so it
            // is not seen on the import path.)
            ("boatramp:handlers", "session-types" | "session") => Some("session"),
            // The guest project self-config `admin` capability. Granted per-surface
            // (`admin:domains|email|site|secrets`), so it maps to the `admin` token here and
            // the declared per-surface grant satisfies it via the `token:`-prefix match above.
            ("boatramp:handlers", "admin-types" | "admin") => Some("admin"),
            // The per-tenant sealed-secret capability (task #493). A component imports the single
            // `tenant-secrets` interface and declares one or both INDEPENDENT rights
            // (`tenant-secrets:read` / `tenant-secrets:admin`); it maps to the `tenant-secrets`
            // token here, and either declared `tenant-secrets:<right>` satisfies the import via the
            // `token:`-prefix match above (else `boatramp sync` would refuse a component using it —
            // the v0.4.10 lesson). `tenant-secrets-types` (the `use`d record/variant) rides the same.
            ("boatramp:handlers", "tenant-secrets" | "tenant-secrets-types") => {
                Some("tenant-secrets")
            }
            // The S3-compatible external blob-upload capability (PLAN-blob-s3-ingress). A component
            // imports the single `blob-upload` interface (and `use`s `blob-upload-types`) and declares one
            // or both INDEPENDENT rights (`blob-upload:write` / `blob-upload:multipart`); it maps to the
            // `blob-upload` token here, and either declared `blob-upload:<right>` satisfies the import via
            // the `token:`-prefix match above (`"blob-upload:write".strip_prefix("blob-upload")` ⇒
            // `Some(":write")`, which `starts_with(':')`). Without this arm the interface mapped to `None`
            // → "disallowed interface", so `capabilities --check`/`sync` refused any component using it —
            // a presigned-ingress gap.
            ("boatramp:handlers", "blob-upload" | "blob-upload-types") => Some("blob-upload"),
            // The host-terminated outbound-TLS egress capability (`PLAN-handler-tcp-egress`,
            // mailroom cap-req #15): the host dials + terminates TLS on a guest-named `host:port`/`sni`
            // and hands back plaintext `wasi:io` streams — the guest NEVER imports `wasi:sockets`
            // itself for this surface. It REUSES the `wasi:sockets` token (not a new grant kind): a
            // deploy that already declares `wasi:sockets` (for the raw gated outbound-TCP capability)
            // ALSO authorizes a component using `tcp-egress`, and the runtime dial applies the IDENTICAL
            // posture + SSRF + per-handler `egress_allowlist` gate (`tcp_connect_decision`, shared with
            // the raw capability — one source of truth). Covers BOTH dial shapes in the interface —
            // Build A's implicit-TLS `connect-tls` and Build B's plaintext `connect-plaintext` +
            // `connection.start-tls` STARTTLS/relay upgrade — since the mapping is per-INTERFACE, not
            // per-function. A component `use`s `tcp-egress-types` and imports `tcp-egress`; both label
            // as this token.
            ("boatramp:handlers", "tcp-egress-types" | "tcp-egress") => Some("wasi:sockets"),
            // The host-mediated HTTP-request-to-a-runtime-host capability (BR-REQ-3): the ergonomic
            // sibling of `tcp-egress`'s `connect-tls` runtime-host path — the host owns the HTTP
            // framing and returns a buffered response. It REUSES the `wasi:sockets` token (not a new
            // grant kind), exactly as `tcp-egress` does: the SAME deploy declaration (`wasi:sockets`)
            // + the SAME per-component `dynamic_egress_hosts` allowlist + `allow_guest_dynamic_egress`
            // posture + SSRF floor gate (`resolve_and_gate_tcp_egress`, one source of truth) authorize
            // BOTH the raw `connect-tls` dial and this HTTP verb. A component `use`s `http-egress-types`
            // and imports `http-egress`; both label as this token.
            ("boatramp:handlers", "http-egress-types" | "http-egress") => Some("wasi:sockets"),
            _ => None,
        }
    }

    /// An **informational** capability-surface revision reported by `boatramp
    /// capabilities` / `GET /api/capabilities` — NOT a linkable WIT package version
    /// (the `boatramp:handlers` package is deliberately unversioned) and NOT
    /// enforced. Host↔guest capability *availability* is decided by the guest's
    /// function-manifest `requires`, checked at deploy — see
    /// `PLAN-capability-contract-versioning-v2`. Bump when the capability surface
    /// changes so operators can see it; it links nothing.
    ///
    /// `0.11.0` (mailroom cap-req #22): the `session` capability gained
    /// `promote-connection` (session→connection escalation — the persistent duplex
    /// splice). It rides the EXISTING `session` import/grant (no new grant kind), so a
    /// pre-#22 host that lacks the host-side splice simply rejects the unknown func at
    /// link — the loud-fail the surface bump makes visible.
    ///
    /// `0.12.0` (cap-req #24): a NEW `dns-publish` write capability — the host-mediated
    /// zone-write counterpart to `dns-resolve`. A granted guest NAMES a zone/record and the
    /// host performs the mutation through a host-held provider credential (the guest never
    /// holds a zone-write token). Its OWN declarable grant token (`dns-publish`), gated
    /// deny-by-default at every layer: the node posture `allow_guest_dns_publish` is OFF by
    /// default, and a per-handler `dns_publish_zones` allowlist constrains each record's OWN
    /// name (empty ⇒ deny-all). Unlike #22 this IS a new grant kind + interface, so the host
    /// advertises the feature only under the `dns-publish` cargo feature and a pre-#24 host
    /// refuses a `requires = ["dns-publish"]` deploy loudly (rather than failing to link).
    ///
    /// `0.13.0` (mailroom cap-req #30): the `dns-resolve` capability gained `resolve-txt`
    /// (`resolve-txt: func(name: string) -> result<list<string>, dns-error>`) alongside
    /// `resolve-mx` / `resolve-addr`. It rides the EXISTING `dns-resolve` import/grant (no new
    /// grant kind) and the same egress posture + budget gate, so a pre-#30 host that lacks the
    /// function simply rejects the unknown func at link — the loud-fail the surface bump makes
    /// visible. No SSRF floor (a TXT value is opaque text, not a dialable address).
    ///
    /// `0.14.0` ships TWO capability-surface additions in the v0.61.0 release (on top of the
    /// v0.60.0 0.13.0 `resolve-txt` surface):
    ///
    /// `0.14.0` (cap-req #31): the `dns-publish` interface gained two verbs —
    /// `register-zone-credential(zone-root, provider, credential: list<credential-field>)` /
    /// `unregister-zone-credential(zone-root)` — for the RUNTIME per-tenant zone-credential path (a
    /// tenant connects its OWN zone with its OWN sealed provider credential bundle, covering the full
    /// serve-static provider set). They ride the EXISTING `dns-publish` import/grant (no new grant kind),
    /// gated deny-by-default by a NEW node posture `allow_guest_dynamic_dns_publish` (OFF under
    /// multi-tenant) + a per-component `dynamic_dns_zones` allowlist (empty ⇒ deny-all) + the host-sealed
    /// per-tenant store. A pre-#31 host lacking the new verbs rejects a guest that imports them at link —
    /// the loud-fail this surface bump makes visible. The verb signatures carry the full
    /// `credential-field` provider map (10 serve-static providers incl. gcp/azure OAuth).
    ///
    /// `0.14.0` (BR-REQ-3): a NEW `http-egress` interface — the host-mediated
    /// HTTP-request-to-a-runtime-host verb (`emit-http-dynamic: func(host, port, request) ->
    /// result<response, http-error>`), the ergonomic sibling of `tcp-egress`'s `connect-tls`
    /// runtime-host path: the host owns the HTTP/1 framing + strict TLS and returns a buffered
    /// response. It RIDES the EXISTING `wasi:sockets` grant (no new grant kind) + the SAME
    /// `dynamic_egress_hosts` allowlist + `allow_guest_dynamic_egress` posture + SSRF floor +
    /// DNS-rebind choke as `connect-tls` (one gate, `resolve_and_gate_tcp_egress`). It is a NEW
    /// interface, so the host advertises the `http-egress` feature only under the `tcp-egress` cargo
    /// feature and a pre-BR-REQ-3 host rejects the unknown import at link (the loud-fail the surface
    /// bump makes visible). HTTPS-only; response-size- and time-bounded; redirects not followed.
    ///
    /// `0.15.0` (PLAN-egress-runtime-authz #12, Surface 2): a NEW `egress-register` interface — the
    /// host-mediated guest egress self-register verb (`set-egress: func(hosts) -> result<_,
    /// egress-register-error>`, replace-set). A guest REPLACE-SETs the `host:port`s its OWN workload
    /// may dial, written to the SAME `handlers.egress_allow` overlay the control-plane
    /// `HandlerPolicy·Write` PUT edits; the host bakes the invocation's OWN per-workload key (the guest
    /// supplies only the host set), validates grammar + the SSRF floor at register, gated by the node
    /// posture `allow_guest_egress_register` (OFF by default). A NEW interface (additive: a pinned
    /// older guest that does not import it is unaffected); advertised only under the `egress-register`
    /// cargo feature; a pre-#12 host rejects the unknown import at link (the loud-fail the bump makes
    /// visible). The guest-facing WIT is vendored into `boatramp-uchron-shim` the same cycle.
    ///
    /// `0.16.0` (PLAN-run-streaming P1): a NEW `boatramp:handlers/run` interface — the durable
    /// run-streaming capability (`create` / `emit(id, kind, payload)` / `attach(id, after-seq)` → a
    /// resumable `run-stream` resource / `cancel(id)` / `status(id)`): a guest opens a
    /// correlation-scoped, DURABLE, resumable event stream (built on the v0.74 consumer-delivery
    /// core), fenced to THIS invocation's resolved tenant + project (the guest names only the
    /// `run-id`). Its OWN grant (`requires = ["run"]`), gated deny-by-default by the node posture
    /// `allow_guest_run_streaming` (OFF in every built-in profile). A NEW interface (additive: a
    /// pinned older guest that does not import it is unaffected); advertised Experimental only under
    /// the `run-streaming` cargo feature; a pre-run-streaming host rejects the unknown import at link
    /// (the loud-fail the bump makes visible). The guest-facing WIT is vendored into
    /// `boatramp-uchron-shim` the same cycle.
    ///
    /// `0.17.0` (issuer-bound personas): a NEW `tenancy.current-principal-issuer()` function (+ the
    /// `issuer-trust` enum and `principal-issuer` record) — the verified issuer a sealed async-lane
    /// principal came from and whether its roles are unambiguous (`single`: single-issuer trust or
    /// the operator-bound `persona_issuer`; `multi`: several trusted issuers could mint the role). A
    /// NEW function, not a `sealed-principal` field, so an already-deployed `current-principal`
    /// guest keeps linking; advertised as the `tenancy-persona-issuer` feature (a guest importing it
    /// declares that `requires`, and a pre-0.17 host refuses the deploy).
    ///
    /// `0.18.0` (ephemeral publish): a NEW `messaging-ephemeral` interface carrying
    /// `publish-ephemeral(topic, data) -> result<u32, error>` — fan-out to the live subscribers
    /// attached right now, storing nothing; returns how many on THIS node it was handed to. Its OWN
    /// interface (not a `messaging-producer` function) so a guest needs a 0.18+ host only when it
    /// imports it — a producer rebuilt without calling it keeps the exact `messaging-producer`
    /// import it had, and an older host keeps running it. Under the same `wasi:messaging` grant;
    /// advertised as the `messaging-ephemeral` feature (a guest importing it declares that
    /// `requires`, and a pre-0.18 host refuses the deploy).
    const HOST_HANDLERS_VERSION: (u64, u64, u64) = (0, 18, 0);

    /// The capability surface a host advertises (see the crate-level re-export).
    #[derive(Debug, serde::Serialize)]
    pub struct HostCapabilities {
        pub package: &'static str,
        pub version: String,
        pub declarable_imports: Vec<&'static str>,
        /// The capability **features** this build implements, each with its lifecycle
        /// (stable/experimental) — the registry a guest's manifest `requires` is
        /// admission-checked against. This is the availability vocabulary (metadata, not
        /// the linkable WIT); a guest names what it needs here and the deploy fails loud on
        /// a host that lacks it (PLAN v2).
        pub features: Vec<boatramp_server::CapabilityFeature>,
    }

    /// What this host implements: the informational `boatramp:handlers` surface
    /// revision, the import tokens a deploy may grant, and the capability features a
    /// guest may `require` (with their stability).
    pub fn host_capabilities() -> HostCapabilities {
        let (m, n, p) = HOST_HANDLERS_VERSION;
        HostCapabilities {
            package: "boatramp:handlers",
            version: format!("{m}.{n}.{p}"),
            declarable_imports: boatramp_core::config::known_imports().to_vec(),
            features: boatramp_server::host_capability_features_detailed(),
        }
    }

    /// Apply the import/export policy to a component's interface labels. Pure —
    /// the security-relevant decision lives here and is exhaustively tested.
    fn check_interface_policy(
        imports: &[(String, String)],
        exports: &[(String, String)],
        declared: &[String],
        role: Role,
    ) -> std::result::Result<(), String> {
        let (req_pkg, req_iface) = role.required_export();
        if !exports.iter().any(|(p, i)| p == req_pkg && i == req_iface) {
            return Err(format!("component does not export {req_pkg}/{req_iface}"));
        }

        for (pkg, iface) in imports {
            // Foundational interfaces need no declaration.
            if BASELINE_PKGS.contains(&pkg.as_str()) {
                continue;
            }
            // A grantable capability is allowed only if the deploy declared its
            // token. Anything that maps to no capability (wasi:filesystem, an
            // unknown boatramp:handlers interface, ...) is refused even when it
            // appears in `imports`. (`wasi:sockets` DOES map to a capability now —
            // the gated outbound-TCP token — so it is declaration-gated like the rest,
            // not refused outright.)
            match capability_token(pkg, iface) {
                // The bare token (`sql`), or a **named** grant of the same capability
                // (`sql:product`, `sql:*`) — a component imports the single `sql` interface and
                // selects the database by name at runtime, so any `sql:*`/`sql:<name>` grant
                // satisfies its `sql` import.
                Some(token)
                    if declared.iter().any(|d| {
                        d == token || d.strip_prefix(token).is_some_and(|r| r.starts_with(':'))
                    }) =>
                {
                    continue;
                }
                Some(token) => {
                    return Err(format!(
                        "component imports {pkg}/{iface} (the `{token}` capability) but the \
                         deploy does not declare it. Imports are component-scoped: every route \
                         binding this component must grant `{token}`, even routes that don't use it"
                    ));
                }
                None => {
                    return Err(format!(
                        "component imports disallowed interface {pkg}/{iface}"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Decode a component's imported/exported interface labels as
    /// `(package "ns:name", interface name)` pairs.
    fn decode_interfaces(bytes: &[u8]) -> std::result::Result<(Labels, Labels), String> {
        let decoded = decode(bytes).map_err(|err| format!("not a valid component: {err}"))?;
        let (resolve, world) = match &decoded {
            DecodedWasm::Component(resolve, world) => (resolve, *world),
            DecodedWasm::WitPackage(..) => {
                return Err("file is a WIT package, not a component".to_string());
            }
        };
        Ok((
            interfaces(resolve, world, false),
            interfaces(resolve, world, true),
        ))
    }

    fn interfaces(resolve: &Resolve, world: WorldId, exports: bool) -> Labels {
        let world = &resolve.worlds[world];
        let items = if exports {
            &world.exports
        } else {
            &world.imports
        };
        items
            .iter()
            .filter_map(|(_, item)| match item {
                WorldItem::Interface { id, .. } => {
                    let iface = &resolve.interfaces[*id];
                    let pkg = &resolve.packages[iface.package?].name;
                    Some((
                        format!("{}:{}", pkg.namespace, pkg.name),
                        iface.name.clone()?,
                    ))
                }
                _ => None,
            })
            .collect()
    }

    /// Validate one component's bytes against its declared imports and role.
    pub fn validate_component(
        bytes: &[u8],
        declared: &[String],
        role: Role,
    ) -> std::result::Result<(), String> {
        let (imports, exports) = decode_interfaces(bytes)?;
        check_interface_policy(&imports, &exports, declared, role)
    }

    /// The deploy `imports` token that grants the imported interface `iface` (`pkg:name/iface`,
    /// unversioned); `None` for a baseline interface or one no token grants (the same table the
    /// sync validator enforces).
    #[must_use]
    pub fn import_token(iface: &str) -> Option<&'static str> {
        let (pkg, name) = iface.split_once('/')?;
        if BASELINE_PKGS.contains(&pkg) {
            return None;
        }
        capability_token(pkg, name)
    }

    /// Validate every declared handler/consumer component in `config`, reading
    /// each `.wasm` relative to the deploy `dir`.
    pub fn validate_deploy(dir: &Path, config: &DeployConfig) -> Result<()> {
        for handler in &config.handlers {
            // Name the offending handler (route + methods), not just the component
            // file: one component may bind several routes, and each declares its own
            // imports, so the error must point at *which* route is under-granted.
            let label = format!("route {:?} [{}]", handler.route, handler.methods.join(","));
            check(
                dir,
                &handler.component,
                &handler.imports,
                Role::Handler,
                &label,
            )?;
        }
        for consumer in &config.consumers {
            let label = format!("consumer ({})", consumer.component);
            check(
                dir,
                &consumer.component,
                &consumer.imports,
                Role::Consumer,
                &label,
            )?;
        }
        let total = config.handlers.len() + config.consumers.len();
        if total > 0 {
            println!("validated {total} handler component(s)");
        }
        Ok(())
    }

    fn check(
        dir: &Path,
        component: &str,
        imports: &[String],
        role: Role,
        label: &str,
    ) -> Result<()> {
        let path = dir.join(component);
        let bytes = std::fs::read(&path).map_err(|err| Error::ReadComponent {
            path: path.display().to_string(),
            source: err,
        })?;
        validate_component(&bytes, imports, role).map_err(|err| Error::Validate {
            path: path.display().to_string(),
            message: format!("{label}: {err}"),
        })?;
        Ok(())
    }

    /// Build a real component from inline WIT, for tests (no guest toolchain).
    #[cfg(test)]
    fn build_fixture(wit: &str, world: &str) -> Vec<u8> {
        let mut resolve = Resolve::new();
        let pkg = resolve.push_source("fixture.wit", wit).unwrap();
        let world = resolve.select_world(&[pkg], Some(world)).unwrap();
        let mut module =
            wit_component::dummy_module(&resolve, world, wit_parser::ManglingAndAbi::Standard32);
        wit_component::embed_component_metadata(
            &mut module,
            &resolve,
            world,
            wit_component::StringEncoding::UTF8,
        )
        .unwrap();
        wit_component::ComponentEncoder::default()
            .module(&module)
            .unwrap()
            .encode()
            .unwrap()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn lbl(pkg: &str, iface: &str) -> (String, String) {
            (pkg.to_string(), iface.to_string())
        }

        #[test]
        fn policy_requires_role_export() {
            let exports = [lbl("wasi:http", "incoming-handler")];
            assert!(check_interface_policy(&[], &exports, &[], Role::Handler).is_ok());
            assert!(check_interface_policy(&[], &exports, &[], Role::Consumer).is_err());
        }

        #[test]
        fn policy_gates_capability_imports() {
            let exports = [lbl("wasi:http", "incoming-handler")];
            let imports = [lbl("wasi:io", "streams"), lbl("wasi:keyvalue", "store")];
            assert!(
                check_interface_policy(
                    &imports,
                    &exports,
                    &["wasi:keyvalue".into()],
                    Role::Handler
                )
                .is_ok()
            );
            assert!(check_interface_policy(&imports, &exports, &[], Role::Handler).is_err());
        }

        #[test]
        fn policy_rejects_unknown_allows_baseline() {
            let exports = [lbl("wasi:http", "incoming-handler")];
            // An unknown interface is refused even when named in `imports`:
            // declaring does not whitelist arbitrary packages.
            let fs = [lbl("wasi:filesystem", "types")];
            assert!(
                check_interface_policy(&fs, &exports, &["wasi:filesystem".into()], Role::Handler)
                    .is_err()
            );
            // A foundational interface needs no declaration.
            let base = [lbl("wasi:clocks", "monotonic-clock")];
            assert!(check_interface_policy(&base, &exports, &[], Role::Handler).is_ok());
        }

        #[test]
        fn policy_gates_sql_by_the_real_interface() {
            // The host provides SQL as boatramp:handlers/{sql-query,sql-types}
            // (boatramp-handlers world.wit + build_linker), declared as `sql`.
            let exports = [lbl("wasi:http", "incoming-handler")];
            let sql = [
                lbl("boatramp:handlers", "sql-query"),
                lbl("boatramp:handlers", "sql-types"),
            ];
            assert!(check_interface_policy(&sql, &exports, &["sql".into()], Role::Handler).is_ok());
            // A **named** grant satisfies the single `sql` import too — a component imports one
            // `sql` interface and selects the database by name at runtime.
            assert!(
                check_interface_policy(&sql, &exports, &["sql:product".into()], Role::Handler)
                    .is_ok()
            );
            assert!(
                check_interface_policy(&sql, &exports, &["sql:*".into()], Role::Handler).is_ok()
            );
            // Undeclared → rejected, and the message names the capability token.
            let err = check_interface_policy(&sql, &exports, &[], Role::Handler).unwrap_err();
            assert!(err.contains("`sql`"), "{err}");
            // A package that merely *looks* like sql is not a capability — the old
            // `ends_with(":sql")` shortcut is gone.
            let fake = [lbl("acme:sql", "readwrite")];
            assert!(
                check_interface_policy(&fake, &exports, &["sql".into()], Role::Handler).is_err()
            );
        }

        #[test]
        fn policy_gates_invoke_by_the_real_interface() {
            // The host provides function-to-function invoke as
            // boatramp:handlers/{invoke,invoke-types}, declared as `invoke`.
            let exports = [lbl("wasi:http", "incoming-handler")];
            let invoke = [
                lbl("boatramp:handlers", "invoke"),
                lbl("boatramp:handlers", "invoke-types"),
            ];
            assert!(
                check_interface_policy(&invoke, &exports, &["invoke".into()], Role::Handler)
                    .is_ok()
            );
            let err = check_interface_policy(&invoke, &exports, &[], Role::Handler).unwrap_err();
            assert!(err.contains("`invoke`"), "{err}");
        }

        #[test]
        fn policy_gates_orm_as_the_sql_capability() {
            // orm imports boatramp:handlers/orm and (via `use`) sql-types; it is the
            // `sql` capability, so declaring `sql` satisfies it and nothing extra is
            // needed. Before, `orm` mapped to no token and was rejected as disallowed.
            let exports = [lbl("wasi:http", "incoming-handler")];
            let orm = [
                lbl("boatramp:handlers", "orm"),
                lbl("boatramp:handlers", "sql-types"),
            ];
            assert!(check_interface_policy(&orm, &exports, &["sql".into()], Role::Handler).is_ok());
            assert!(
                check_interface_policy(&orm, &exports, &["sql:*".into()], Role::Handler).is_ok()
            );
            let err = check_interface_policy(&orm, &exports, &[], Role::Handler).unwrap_err();
            assert!(err.contains("`sql`"), "{err}");
        }

        #[test]
        fn policy_gates_graphql_by_the_real_interface() {
            // GraphQL is its own capability (host: boatramp:handlers/{graphql,
            // graphql-types}), declared as `graphql`.
            let exports = [lbl("wasi:http", "incoming-handler")];
            let gql = [
                lbl("boatramp:handlers", "graphql"),
                lbl("boatramp:handlers", "graphql-types"),
            ];
            assert!(
                check_interface_policy(&gql, &exports, &["graphql".into()], Role::Handler).is_ok()
            );
            let err = check_interface_policy(&gql, &exports, &[], Role::Handler).unwrap_err();
            assert!(err.contains("`graphql`"), "{err}");
        }

        #[test]
        fn policy_gates_the_newer_handlers_interfaces_by_their_declarable_token() {
            // The v0.4.x `boatramp:handlers` surface a `sync` deploy can legitimately declare —
            // each interface maps to the SAME token the server gates it behind (`granted(...)` /
            // `KNOWN_IMPORTS`). Before this, these fell through to `None` → "disallowed interface",
            // so a component using target fields / capability minting / email / session / admin
            // could not deploy via `sync` even with the right token declared.
            let exports = [lbl("wasi:http", "incoming-handler")];
            // (imported interfaces, declarable token, a wrong token that must still be refused)
            let cases: &[(&[&str], &str, &str)] = &[
                (&["email-types", "email-sender"], "email", "sql"),
                (
                    &["capability-types", "capability-minter"],
                    "capability",
                    "email",
                ),
                // present-token (async-lane stamp) AND the target-context read-back.
                (&["tenancy", "target-context"], "tenancy", "capability"),
                (&["session-types", "session"], "session", "tenancy"),
            ];
            for (ifaces, token, wrong) in cases {
                let imports: Vec<_> = ifaces.iter().map(|i| lbl("boatramp:handlers", i)).collect();
                assert!(
                    check_interface_policy(&imports, &exports, &[(*token).into()], Role::Handler)
                        .is_ok(),
                    "{token}: declaring the token must satisfy {ifaces:?}"
                );
                // Undeclared → refused, and the message names the token.
                let err =
                    check_interface_policy(&imports, &exports, &[], Role::Handler).unwrap_err();
                assert!(err.contains(&format!("`{token}`")), "{token}: {err}");
                // A DIFFERENT capability's token does not satisfy it.
                assert!(
                    check_interface_policy(&imports, &exports, &[(*wrong).into()], Role::Handler)
                        .is_err(),
                    "{token}: the `{wrong}` token must NOT satisfy {ifaces:?}"
                );
            }
            // `admin` is granted PER-SURFACE; a declared `admin:<surface>` satisfies the `admin`
            // import via the `token:`-prefix match (a bare `admin` grants nothing server-side).
            let admin = [
                lbl("boatramp:handlers", "admin"),
                lbl("boatramp:handlers", "admin-types"),
            ];
            assert!(
                check_interface_policy(&admin, &exports, &["admin:domains".into()], Role::Handler)
                    .is_ok(),
                "a per-surface admin grant must satisfy the admin import"
            );
            let err = check_interface_policy(&admin, &exports, &[], Role::Handler).unwrap_err();
            assert!(err.contains("`admin`"), "{err}");
        }

        #[test]
        fn policy_gates_tenant_secrets_by_either_declared_right() {
            // Task #493 + the v0.4.10 lesson: a component importing the single `tenant-secrets`
            // interface must deploy via `sync` when it declares EITHER independent right
            // (`tenant-secrets:read` or `tenant-secrets:admin`) — both satisfy the `tenant-secrets`
            // token via the `token:`-prefix match. Undeclared ⇒ refused, naming the token; a
            // different capability's token does not satisfy it.
            let exports = [lbl("wasi:http", "incoming-handler")];
            let ts = [
                lbl("boatramp:handlers", "tenant-secrets"),
                lbl("boatramp:handlers", "tenant-secrets-types"),
            ];
            for right in ["tenant-secrets:read", "tenant-secrets:admin"] {
                assert!(
                    check_interface_policy(&ts, &exports, &[right.into()], Role::Handler).is_ok(),
                    "declaring `{right}` must satisfy the tenant-secrets import"
                );
            }
            // Undeclared → refused, message names the `tenant-secrets` token.
            let err = check_interface_policy(&ts, &exports, &[], Role::Handler).unwrap_err();
            assert!(err.contains("`tenant-secrets`"), "{err}");
            // A bare `tenant-secrets` grant is not a valid deploy import (deny-by-default), and a
            // different capability's token does not satisfy the import.
            assert!(
                check_interface_policy(&ts, &exports, &["email".into()], Role::Handler).is_err(),
                "the `email` token must NOT satisfy tenant-secrets"
            );
        }

        #[test]
        fn policy_gates_blob_upload_by_either_declared_right() {
            // PLAN-blob-s3-ingress + a presigned-ingress gap: a component importing the
            // single `blob-upload` interface (and `use`ing `blob-upload-types`) must deploy via `sync`
            // when it declares EITHER independent right (`blob-upload:write` or `blob-upload:multipart`)
            // — both satisfy the `blob-upload` token via the `token:`-prefix match. Before the
            // `capability_token` arm existed the interface mapped to `None` (disallowed), so `sync`/
            // `capabilities --check` refused any component using it (the observed 502-root gap).
            let exports = [lbl("wasi:http", "incoming-handler")];
            let bu = [
                lbl("boatramp:handlers", "blob-upload"),
                lbl("boatramp:handlers", "blob-upload-types"),
            ];
            for right in ["blob-upload:write", "blob-upload:multipart"] {
                assert!(
                    check_interface_policy(&bu, &exports, &[right.into()], Role::Handler).is_ok(),
                    "declaring `{right}` must satisfy the blob-upload import"
                );
            }
            // Undeclared → refused, message names the `blob-upload` token.
            let err = check_interface_policy(&bu, &exports, &[], Role::Handler).unwrap_err();
            assert!(err.contains("`blob-upload`"), "{err}");
            // A different capability's token does not satisfy the import.
            assert!(
                check_interface_policy(&bu, &exports, &["wasi:blobstore".into()], Role::Handler)
                    .is_err(),
                "the `wasi:blobstore` token must NOT satisfy blob-upload"
            );
        }

        #[test]
        fn policy_gates_dns_publish_by_its_declarable_token() {
            // cap-req #24 (WS3b): a guest importing the single `dns-publish` interface (the
            // host-mediated zone-WRITE capability) must deploy via `sync` when it declares the
            // `dns-publish` token. All the typed record model lives INSIDE that one interface (there is
            // no `-types` sibling), so the single arm covers it. Before the `capability_token` arm
            // existed the interface mapped to `None` → "disallowed interface", so `capabilities
            // --check`/`sync` refused ANY component using it even when granted — the capability was
            // unreachable end-to-end (WS3 wired only the runtime host gate, not this deploy seam).
            let exports = [lbl("wasi:http", "incoming-handler")];
            let dp = [lbl("boatramp:handlers", "dns-publish")];
            assert!(
                check_interface_policy(&dp, &exports, &["dns-publish".into()], Role::Handler)
                    .is_ok(),
                "declaring `dns-publish` must satisfy the dns-publish import"
            );
            // Undeclared → refused, message names the `dns-publish` token.
            let err = check_interface_policy(&dp, &exports, &[], Role::Handler).unwrap_err();
            assert!(err.contains("`dns-publish`"), "{err}");
            // The READ half (`dns-resolve`) is a DISTINCT grant — it must NOT satisfy the write import.
            assert!(
                check_interface_policy(&dp, &exports, &["dns-resolve".into()], Role::Handler)
                    .is_err(),
                "the `dns-resolve` token must NOT satisfy dns-publish"
            );
        }

        #[test]
        fn every_known_import_token_has_a_capability_token_arm() {
            // The defense that would have caught the WS3 gap: every grantable token in KNOWN_IMPORTS
            // must be REACHABLE — some imported interface must map to it via `capability_token`, or a
            // guest granted the token could never actually IMPORT the capability (and a guest importing
            // the obvious interface would be refused as a "disallowed interface", exactly as a
            // `dns-publish`-importing guest was before WS3b added the arm). `capability_token` is keyed
            // on the WIT `(pkg, iface)`, not the grant token, so for each non-baseline token we feed it
            // the representative interface a guest imports and assert it returns that token. A future
            // KNOWN_IMPORTS addition with no `capability_token` arm (and no baseline classification)
            // fails the exhaustiveness check below.
            //
            // `(grant token, pkg, representative imported iface)`.
            let reps: &[(&str, &str, &str)] = &[
                ("sql", "boatramp:handlers", "sql-query"),
                ("invoke", "boatramp:handlers", "invoke"),
                ("graphql", "boatramp:handlers", "graphql"),
                ("email", "boatramp:handlers", "email-sender"),
                ("capability", "boatramp:handlers", "capability-minter"),
                ("wasi:keyvalue", "wasi:keyvalue", "store"),
                ("wasi:blobstore", "wasi:blobstore", "blobstore"),
                ("wasi:messaging", "boatramp:handlers", "messaging-producer"),
                ("wasi:sockets", "wasi:sockets", "tcp"),
                // A listener guest's guest-visible IMPORT is `tcp-connection-context` (the types are
                // `use`d and the handler is EXPORTED); it maps to the same `tcp-listener` grant.
                (
                    "tcp-listener",
                    "boatramp:handlers",
                    "tcp-connection-context",
                ),
                ("dns-resolve", "boatramp:handlers", "dns-resolve"),
                ("dns-publish", "boatramp:handlers", "dns-publish"),
                ("egress-register", "boatramp:handlers", "egress-register"),
                ("run", "boatramp:handlers", "run"),
            ];
            // Each representative interface maps to exactly its grant token.
            for &(token, pkg, iface) in reps {
                assert_eq!(
                    capability_token(pkg, iface),
                    Some(token),
                    "{pkg}/{iface} must map to the `{token}` grant token"
                );
            }
            // Exhaustiveness: every KNOWN_IMPORTS entry is EITHER a foundational baseline package
            // (allowed without declaration — BASELINE_PKGS short-circuits before `capability_token` is
            // ever consulted, so these intentionally have no arm: `wasi:http`/`wasi:io`/`wasi:clocks`/
            // `wasi:random`/`wasi:logging`) OR covered by a `reps` entry. A new grantable token added to
            // KNOWN_IMPORTS without a `capability_token` arm trips this — add the arm + a `reps` entry
            // (or, for a foundational interface, add it to BASELINE_PKGS).
            for &imp in boatramp_core::config::known_imports() {
                let is_baseline = BASELINE_PKGS.contains(&imp);
                let is_mapped = reps.iter().any(|&(token, _, _)| token == imp);
                assert!(
                    is_baseline || is_mapped,
                    "KNOWN_IMPORTS entry `{imp}` has no `capability_token` arm and is not a baseline \
                     package — a guest granted it could never import the capability. Add a \
                     `capability_token` arm + a `reps` entry here (or add it to BASELINE_PKGS if it is \
                     a foundational interface)."
                );
            }
        }

        #[test]
        fn policy_gates_messaging_producer_and_consumer_export() {
            // A request handler may import the messaging producer under a
            // `wasi:messaging` grant (the host interface is boatramp:handlers/*).
            let http_export = [lbl("wasi:http", "incoming-handler")];
            let producer = [lbl("boatramp:handlers", "messaging-producer")];
            assert!(
                check_interface_policy(
                    &producer,
                    &http_export,
                    &["wasi:messaging".into()],
                    Role::Handler
                )
                .is_ok()
            );
            assert!(check_interface_policy(&producer, &http_export, &[], Role::Handler).is_err());
            // The ephemeral producer is its own interface on the SAME grant: allowed under
            // `wasi:messaging`, refused without it.
            let ephemeral = [lbl("boatramp:handlers", "messaging-ephemeral")];
            assert!(
                check_interface_policy(
                    &ephemeral,
                    &http_export,
                    &["wasi:messaging".into()],
                    Role::Handler
                )
                .is_ok()
            );
            assert!(check_interface_policy(&ephemeral, &http_export, &[], Role::Handler).is_err());

            // A consumer must export boatramp:handlers/messaging-handler; a plain
            // http export does not satisfy the consumer role.
            let handler_export = [lbl("boatramp:handlers", "messaging-handler")];
            assert!(check_interface_policy(&[], &handler_export, &[], Role::Consumer).is_ok());
            assert!(check_interface_policy(&[], &http_export, &[], Role::Consumer).is_err());
        }

        #[test]
        fn decodes_real_component_and_runs_export_check() {
            // A real, self-generated component exporting test:guest/incoming-handler.
            let wit = "package test:guest;\n\
                       interface incoming-handler { handle: func(); }\n\
                       world h { export incoming-handler; }";
            let bytes = build_fixture(wit, "h");
            // Decode + extraction succeed; the export check runs on real decoded
            // data — it exports test:guest, not wasi:http, so Handler is rejected.
            let err = validate_component(&bytes, &[], Role::Handler).unwrap_err();
            assert!(err.contains("wasi:http/incoming-handler"), "{err}");
            // Garbage bytes are rejected as an invalid component.
            assert!(validate_component(b"not a wasm component", &[], Role::Handler).is_err());
        }

        #[test]
        fn undeclared_capability_message_states_the_component_scoped_rule() {
            // The rejection must state the component-scoped rule inline, so a dev
            // isn't confused why a route that never uses the capability still needs
            // to grant it.
            let exports = [lbl("wasi:http", "incoming-handler")];
            let sql = [
                lbl("boatramp:handlers", "sql-query"),
                lbl("boatramp:handlers", "sql-types"),
            ];
            let err = check_interface_policy(&sql, &exports, &[], Role::Handler).unwrap_err();
            assert!(err.contains("component-scoped"), "{err}");
            assert!(err.contains("`sql`"), "{err}");
        }

        #[test]
        fn validate_deploy_names_the_offending_route_not_just_the_component() {
            use boatramp_core::config::{DeployConfig, HandlerConfig};
            use std::collections::BTreeMap;

            // A real component that fails validation (exports test:guest, not
            // wasi:http). The failure reason is immaterial here — what matters is
            // that the *route + methods* prefix the message (the §5 label), so with
            // one component on several routes the dev sees which one is at fault.
            let wit = "package test:guest;\n\
                       interface incoming-handler { handle: func(); }\n\
                       world h { export incoming-handler; }";
            let bytes = build_fixture(wit, "h");

            let dir = std::env::temp_dir().join(format!("br-validate-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("portal.wasm"), &bytes).unwrap();

            let config = DeployConfig {
                handlers: vec![HandlerConfig {
                    verify_caller: None,
                    tenancy: None,
                    token_claims: None,
                    no_secrets: false,
                    route: "/intake/status".into(),
                    methods: vec!["GET".into()],
                    component: "portal.wasm".into(),
                    imports: vec![],
                    streaming: false,
                    limits: None,
                    env: BTreeMap::new(),
                    secrets: Vec::new(),
                    invoke_targets: vec![],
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
            };

            let err = validate_deploy(&dir, &config).unwrap_err().to_string();
            let _ = std::fs::remove_dir_all(&dir);
            assert!(err.contains("/intake/status"), "{err}");
            assert!(err.contains("GET"), "{err}");
        }
    }
}
