//! Deploy-scoped configuration (the `routing` section of `project.cfg`).
//!
//! This is the **immutable, deploy-scoped** config tier: it is authored as the
//! `routing` section of `project.cfg`, parsed at `sync` time, and folded into
//! the deployment manifest (`boatramp_core::deploy::Manifest`).
//! Because it travels inside the manifest it is atomic with the content and
//! rolls back with it.
//!
//! (The mutable, site-scoped tier — domains, TLS, access control — is a separate
//! `SiteConfig` in the KV store, added alongside the virtualhost/auth work.)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::matcher::Pattern;

/// Deploy-scoped configuration — the `routing` section of `project.cfg`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DeployConfig {
    /// Schema version, pinned at [`crate::SCHEMA_VERSION`]. Optional in
    /// `project.cfg` routing (defaults to 1); always present once folded in.
    pub version: u32,
    /// Directory-index candidates, tried in order (default `["index.html"]`).
    pub index: Vec<String>,
    /// Map extensionless URLs to `.html` files (`/about` → `/about.html`).
    pub clean_urls: bool,
    /// Match the request path **case-insensitively** against redirects, rewrites,
    /// and static files (`/About.HTML` serves `/about.html`). Off by default
    /// (paths are case-sensitive); opt-in for case-folding origins.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub case_insensitive: bool,
    /// Trailing-slash policy.
    pub trailing_slash: TrailingSlash,
    /// Status code → error document (e.g. `404 → /404.html`).
    pub error_documents: BTreeMap<u16, String>,
    /// Redirect rules (first match wins).
    pub redirects: Vec<Redirect>,
    /// Rewrite rules (internal rewrite or proxy; first match wins).
    pub rewrites: Vec<Rewrite>,
    /// Response-header rules (all matching rules apply, in order).
    pub headers: Vec<HeaderRule>,
    /// Cache-Control defaults.
    pub cache: CacheConfig,
    /// Extension → MIME overrides (e.g. `.webmanifest`).
    pub mime_overrides: BTreeMap<String, String>,
    /// Allowed upstream hosts for proxy rewrites (exact host or `.suffix`
    /// match). When empty, proxying to any *public* host is allowed; private,
    /// loopback, link-local, and similar internal addresses are always blocked
    /// (SSRF guard), regardless of this list.
    pub proxy_allow: Vec<String>,
    /// WebAssembly request handlers (deploy-scoped).
    /// Matched before static lookup, after redirects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handlers: Vec<HandlerConfig>,
    /// Message-consumer components, invoked per message on a topic.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<ConsumerConfig>,
    /// **Webhook sinks** (PLAN-messaging-consumer-delivery, increment d): host-run pseudo-consumers
    /// that drain a project-bus topic and deliver each message as an outbound signed POST to a
    /// sealed, SSRF-confined destination. The config-declared half of a sink's two registration
    /// paths — activated on deploy, folded into the manifest (atomic with the content) — sharing the
    /// SAME [`WebhookSink`] record + [`WebhookSink::validate`] as the runtime
    /// `PUT /api/projects/{proj}/bus/sinks/{name}` surface.
    ///
    /// **SSRF floor at apply (N1).** The static [`WebhookSink::validate`] (name / topic / group /
    /// secret-ref / egress-glob syntax) runs at `validate`/`sync`. The *destination* SSRF floor
    /// (resolve the sealed URL → `is_global_ip` + the per-sink allowlist, the register-time floor the
    /// runtime `PUT` runs) needs the secret store, so it runs at **activation** when a node secret
    /// store is wired — a config sink pointed at an internal/metadata/loopback address is refused
    /// there, LOUDLY, not silently dead-lettered at delivery. On a node with NO secret store wired at
    /// the apply phase the sink keeps ONLY its delivery-time flooring (the POST still floors on every
    /// attempt), so the asymmetry is: a bad-destination config sink is caught at activation where the
    /// store exists, else at first delivery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webhook_sinks: Vec<WebhookSink>,
    /// Scheduled handler invocations (cron).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub crons: Vec<CronConfig>,
    /// Host-level SSE endpoints fanning out messaging topics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<StreamConfig>,
    /// Duplex/resumable session routes (`PLAN-session-primitive`): a guest `session-handler` the
    /// host re-enters per inbound frame, with host-owned ordering/resume/lifetime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<SessionConfig>,
    /// **Project-tier reverse proxy** (symmetric with the operator-tier `SiteConfig.gateway`). An
    /// upstream declared here may target ONLY the project's own compute workload (by name), a PUBLIC
    /// host, or a `shared` site upstream (by name) — a raw private/internal address is refused at the
    /// project tier (the project tier never authorizes new private reach; that is the operator's to
    /// grant). Rides the `project.cfg` routing bundle; validated by [`Self::compile_check`].
    #[serde(
        default,
        skip_serializing_if = "crate::gateway::GatewayConfig::is_empty"
    )]
    pub gateway: crate::gateway::GatewayConfig,
    /// **Opt-in sub-path mount.** When set (e.g. `"/myapp"`), the deploy is served
    /// under that base path instead of at the site root: an incoming request to
    /// `/myapp/foo` is routed to the app as `/foo` (the base is stripped before any
    /// redirect/rewrite/handler/static lookup sees it), and the base is re-added to
    /// the `Location` of every *server-generated* redirect so app-internal links
    /// resolve behind the mount. A request **not** under the base (`/other`, the
    /// prefix-only `/myappX`, or a `..`-traversal that climbs out) is **not served**
    /// — `404`, fail-closed. Default empty (served at root, unchanged).
    ///
    /// This is for a site **built with a matching** framework `base`/`basePath` (so
    /// its own asset/URL references already carry the prefix). It is **not** a rescue
    /// for hand-authored absolute URLs, `fetch('/…')`, or service-worker scope — the
    /// server cannot rewrite those. Mirrored on the Cloudflare edge path so the mount
    /// behaves identically on every topology. See the addressing explanation.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_path: String,
}

impl Default for DeployConfig {
    fn default() -> Self {
        Self {
            version: crate::SCHEMA_VERSION,
            index: vec!["index.html".to_string()],
            clean_urls: false,
            case_insensitive: false,
            trailing_slash: TrailingSlash::default(),
            error_documents: BTreeMap::new(),
            redirects: Vec::new(),
            rewrites: Vec::new(),
            headers: Vec::new(),
            cache: CacheConfig::default(),
            mime_overrides: BTreeMap::new(),
            proxy_allow: Vec::new(),
            handlers: Vec::new(),
            consumers: Vec::new(),
            webhook_sinks: Vec::new(),
            crons: Vec::new(),
            streams: Vec::new(),
            sessions: Vec::new(),
            gateway: crate::gateway::GatewayConfig::default(),
            base_path: String::new(),
        }
    }
}

impl DeployConfig {
    /// Parse a deploy-scoped `routing` document (RON). `implicit_some` is enabled
    /// so optional fields can be written as bare values (not `Some("...")`).
    pub fn from_ron(text: &str) -> Result<Self, ConfigError> {
        let options = ron::Options::default()
            .with_default_extension(ron::extensions::Extensions::IMPLICIT_SOME);
        let config: Self = crate::tenancy::ron_from_str(&options, text)
            .map_err(|err| ConfigError::parse(err.to_string()))?;
        config.compile_check()?;
        Ok(config)
    }

    /// Whether `host` is permitted as a proxy-rewrite upstream by the
    /// `proxy_allow` list. An empty list permits any host (the separate
    /// public-IP SSRF guard still applies); otherwise the host must equal an
    /// entry or be a subdomain of a `.`-prefixed suffix entry.
    pub fn proxy_host_allowed(&self, host: &str) -> bool {
        if self.proxy_allow.is_empty() {
            return true;
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.proxy_allow.iter().any(|entry| {
            let entry = entry.trim().to_ascii_lowercase();
            match entry.strip_prefix('.') {
                Some(suffix) => host_matches_suffix(&host, suffix),
                None => host == entry,
            }
        })
    }

    /// Verify every route/header pattern compiles. Used by `from_ron` and the
    /// `validate` subcommand so bad patterns fail fast at deploy time.
    pub fn compile_check(&self) -> Result<(), ConfigError> {
        validate_base_path(&self.base_path)?;
        for redirect in &self.redirects {
            Pattern::compile(&redirect.from)?;
            if let Some(when) = &redirect.when {
                crate::predicate::Predicate::compile(when)?;
            }
            if crate::predicate::Template::is_template(&redirect.to) {
                crate::predicate::Template::compile(&redirect.to)?;
            }
        }
        for rewrite in &self.rewrites {
            Pattern::compile(&rewrite.from)?;
            if let Some(when) = &rewrite.when {
                crate::predicate::Predicate::compile(when)?;
            }
            if crate::predicate::Template::is_template(&rewrite.to) {
                crate::predicate::Template::compile(&rewrite.to)?;
            }
        }
        for header in &self.headers {
            Pattern::compile(&header.matches)?;
        }
        self.check_handlers()?;
        // Project-tier gateway: patterns compile, target-space (no raw private), and route→upstream
        // resolution. `site = None` here — the deploy bundle is validated standalone at `sync`/
        // `validate`; a route referencing a `shared` site upstream is resolved against the live
        // SiteConfig at serve, and a project upstream's own-compute/public targets are the common
        // case this catches. (The serve-time address gate is the security authority.)
        crate::gateway::validate_project_gateway(&self.gateway, None, None)?;
        Ok(())
    }

    /// Offline validation of the handler/consumer/cron/stream config: route
    /// patterns compile, HTTP methods and requested imports are recognized,
    /// cron schedules parse, and every cron route is served by some declared
    /// handler. (Component *binary* validation happens at `sync`, where the
    /// `.wasm` bytes are available.)
    fn check_handlers(&self) -> Result<(), ConfigError> {
        let handler_patterns: Vec<Pattern> = self
            .handlers
            .iter()
            .map(|h| Pattern::compile(&h.route))
            .collect::<Result<_, _>>()?;

        for handler in &self.handlers {
            if handler.component.is_empty() {
                return Err(ConfigError::parse(format!(
                    "handler {} has an empty component path",
                    handler.route
                )));
            }
            for method in &handler.methods {
                check_http_method(method)?;
            }
            for import in &handler.imports {
                check_import(import)?;
            }
            // BR-REQ-2: lint each dynamic egress host entry's `host-glob:port` syntax so a typo fails
            // loud here (the handler lane HONORS the field), not as a silent never-match at runtime.
            validate_dynamic_egress_hosts(&handler.dynamic_egress_hosts)?;
            // `env` is for static, non-secret strings; a secret belongs in
            // `[handlers].secrets` as a *reference* to a host env var, so it
            // never lands in the (content-addressed, stored) manifest.
            // Best-effort heuristic — catches accidents.
            for (key, value) in &handler.env {
                if looks_like_secret(value) {
                    return Err(ConfigError::parse(format!(
                        "handler {} env var {key:?} looks like a secret; move it to \
                         [handlers].secrets as a reference to a host env var rather than \
                         inlining it in `env` (which is stored in the manifest)",
                        handler.route
                    )));
                }
            }
            // Opt-in host-verified caller: the verifier config must be well-formed AND carry a usable
            // JWKS source — without one, verification could never succeed and every request would 401
            // at runtime, so catch it here (a loud deploy error, not a silent per-request deny — the
            // scoped-stream `token_claims` LOW-3 precedent).
            if let Some(vc) = &handler.verify_caller {
                vc.validate()?;
                if !token_claims_has_jwks_source(vc) {
                    return Err(ConfigError::parse(format!(
                        "handler {} verify_caller has no JWKS source (set `jwks_env` or `jwks_url`, \
                         or the multi-issuer `issuer_trust` + `jwks`)",
                        handler.route
                    )));
                }
            }
        }
        for consumer in &self.consumers {
            if consumer.topic.is_empty() || consumer.component.is_empty() {
                return Err(ConfigError::parse(
                    "consumer needs a non-empty topic and component".to_string(),
                ));
            }
            for import in &consumer.imports {
                check_import(import)?;
            }
            // BR-REQ-2: lint the consumer lane's dynamic egress host syntax (the consumer lane HONORS
            // the field, same as a handler).
            validate_dynamic_egress_hosts(&consumer.dynamic_egress_hosts)?;
            // M-A (N6): a non-empty consumer group keys the per-topic group state
            // (`mqgstate/{topic}/{group}`), so refuse a `/`-bearing (or otherwise non-segment) group
            // LOUDLY at apply/validate — never as a silent cross-topic keyspace collision at claim.
            if !consumer.group.is_empty()
                && let Err(reason) = crate::project::validate_consumer_group(&consumer.group)
            {
                return Err(ConfigError::parse(format!(
                    "consumer group {:?} is invalid — {reason}",
                    consumer.group
                )));
            }
        }
        // Webhook sinks (PLAN-messaging-consumer-delivery, increment d): the config-declared half of a
        // sink's two registration paths runs the SAME `WebhookSink::validate` the runtime
        // `PUT .../bus/sinks/{name}` surface runs (one record, one validation) — fail LOUD at
        // apply/validate on a bad name/topic/secret-ref/egress-glob, never a silent dead sink. A
        // duplicate sink name is refused (the drainer would otherwise drain one of two colliding keys).
        let mut seen_sinks: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for sink in &self.webhook_sinks {
            sink.validate()?;
            if !seen_sinks.insert(sink.name.as_str()) {
                return Err(ConfigError::parse(format!(
                    "duplicate webhook sink name {:?} — each sink name must be unique",
                    sink.name
                )));
            }
        }
        for cron in &self.crons {
            check_cron_schedule(&cron.schedule)?;
            // A cron dispatches to a handler like a request does, so its route obeys the same
            // canonical-path rule the host enforces on every handler request.
            if !crate::route::handler_path_is_canonical(&cron.route) {
                return Err(ConfigError::parse(format!(
                    "cron route {:?} has a `.`/`..` segment (also `%2e`) or a backslash — use the \
                     canonical path",
                    cron.route
                )));
            }
            if !handler_patterns.iter().any(|p| p.is_match(&cron.route)) {
                return Err(ConfigError::parse(format!(
                    "cron route {} is not served by any declared handler",
                    cron.route
                )));
            }
        }
        for stream in &self.streams {
            let pattern = Pattern::compile(&stream.route)?;
            if stream.topics.is_empty() {
                return Err(ConfigError::parse(format!(
                    "stream {} subscribes to no topics",
                    stream.route
                )));
            }
            // `publish_ephemeral` changes how a WebSocket's client→server frames are published, so
            // it means nothing without that inbound direction — refuse it loud rather than accept a
            // setting that silently does nothing.
            if stream.publish_ephemeral && (!stream.websocket || stream.publish_topic.is_none()) {
                return Err(ConfigError::parse(format!(
                    "stream {} sets publish_ephemeral but has no inbound publish — it applies to a \
                     `websocket: true` stream's `publish_topic`; set both, or drop publish_ephemeral",
                    stream.route
                )));
            }
            if let Some(authz) = &stream.authz {
                let route_params: std::collections::BTreeSet<&str> =
                    pattern.param_names().iter().map(String::as_str).collect();
                match authz {
                    StreamAuthz::Scoped {
                        token_claims,
                        membership,
                    } => {
                        token_claims.validate()?;
                        // Sec LOW-3: a scoped stream must carry a usable JWKS source, else every
                        // connection fails bearer verification (401) at runtime — catch it at apply.
                        if !token_claims_has_jwks_source(token_claims) {
                            return Err(ConfigError::parse(format!(
                                "stream {} scoped authz: token_claims has no JWKS source (set \
                                 jwks_env / jwks_url, or issuer_trust + jwks) — every connection \
                                 would fail verification",
                                stream.route
                            )));
                        }
                        if membership.is_empty() {
                            return Err(ConfigError::parse(format!(
                                "stream {} authz is `scoped` but declares no membership check — \
                                 deny-by-default, so add at least one (claim or sql)",
                                stream.route
                            )));
                        }
                        // The route params each membership check GATES.
                        let mut gated: std::collections::BTreeSet<&str> =
                            std::collections::BTreeSet::new();
                        for m in membership {
                            match m {
                                StreamMembership::Claim { param, claim } => {
                                    if !route_params.contains(param.as_str()) {
                                        return Err(ConfigError::parse(format!(
                                            "stream {} claim-membership references route param \
                                             `:{param}` the route does not declare",
                                            stream.route
                                        )));
                                    }
                                    if claim.trim().is_empty() {
                                        return Err(ConfigError::parse(format!(
                                            "stream {} claim-membership has an empty claim name",
                                            stream.route
                                        )));
                                    }
                                    gated.insert(param.as_str());
                                }
                                StreamMembership::Sql { query, .. } => {
                                    if query.trim().is_empty() {
                                        return Err(ConfigError::parse(format!(
                                            "stream {} sql-membership has an empty query",
                                            stream.route
                                        )));
                                    }
                                    for name in sql_dollar_names(query) {
                                        if route_params.contains(name) {
                                            gated.insert(name);
                                        }
                                    }
                                }
                            }
                        }
                        // Sec MEDIUM-1 + MEDIUM-2: every route param substituted into a `topics` OR
                        // `publish_topic` template must be gated by a membership check — else an
                        // ungated, attacker-controlled route capture flows into the subscribed /
                        // published topic (a connection could bind a scope it was never authorized for).
                        for tmpl in stream.topics.iter().chain(stream.publish_topic.as_ref()) {
                            for name in template_names(tmpl) {
                                if route_params.contains(name) && !gated.contains(name) {
                                    return Err(ConfigError::parse(format!(
                                        "stream {} template references route param `{{{name}}}` that \
                                         no membership check gates — gate it with a claim or sql check \
                                         (an ungated scope would be subscribed/published unauthorized)",
                                        stream.route
                                    )));
                                }
                            }
                        }
                    }
                    StreamAuthz::GuestMediated {
                        token_claims,
                        handler,
                        max_topics_per_connection,
                    } => {
                        if let Some(tc) = token_claims {
                            tc.validate()?;
                        }
                        // A per-connection topic cap of 0 would refuse every connection — reject it
                        // at validate (clearer than a silent deny-all). `None` = unlimited.
                        if *max_topics_per_connection == Some(0) {
                            return Err(ConfigError::parse(format!(
                                "stream {} guest_mediated max_topics_per_connection is 0 — a 0 cap \
                                 refuses every connection; omit it for unlimited, or set a positive \
                                 cap",
                                stream.route
                            )));
                        }
                        if handler.trim().is_empty() {
                            return Err(ConfigError::parse(format!(
                                "stream {} authz is `guest_mediated` but the handler function name \
                                 is empty — set it to the BARE NAME of a deployed top-level function",
                                stream.route
                            )));
                        }
                        // The serve path resolves `handler` as an EXACT KV key
                        // (`get_function(project, handler)` — no trimming), so a leading/trailing-
                        // whitespace value would pass a trimmed check yet 503 at serve. Reject it
                        // here so offline validation, the activation resolve-gate, and serve all
                        // agree on the exact stored name (the alternative — normalize-at-store —
                        // doesn't fit: `compile_check` is read-only validation with no mutation seam
                        // in the config flow).
                        if handler != handler.trim() {
                            return Err(ConfigError::parse(format!(
                                "stream {} guest_mediated handler {handler:?} has leading or trailing \
                                 whitespace — `handler` is the EXACT bare name of a deployed \
                                 top-level function (resolved as an exact key at serve), so the \
                                 stored value must match the deployed name byte-for-byte; remove the \
                                 surrounding whitespace",
                                stream.route
                            )));
                        }
                        // Early, offline shape-check (stream-authz hardening): `handler` is the BARE
                        // NAME of a deployed top-level function — the per-subscribe invoke target —
                        // NOT a route path and NOT `<site>/<name>`. Catch the common confusion (a
                        // `/`-bearing route path like `/authz/stream`) here at `apply`/`validate`
                        // time with a speaking message, instead of letting it reach the activation
                        // resolve-gate (or, pre-hardening, a silent per-subscribe 503). A bare name
                        // that is not yet deployed is NOT an offline error — the authorizer may be
                        // pre-deployed; the server-side activation gate (which sees the deploy store)
                        // is the authority on existence. `handler` is already whitespace-trimmed here
                        // (rejected just above), so the slug check runs on the exact stored value.
                        if !crate::project::is_valid_resource_slug(handler) {
                            return Err(ConfigError::parse(format!(
                                "stream {} guest_mediated handler {handler:?} is not a valid function \
                                 name — `handler` is the BARE NAME of a deployed top-level function \
                                 (the per-subscribe invoke target), not a route path and not \
                                 `<site>/<name>`. {}",
                                stream.route,
                                crate::project::INVALID_NAME_REASON
                            )));
                        }
                        // Sec MEDIUM-2: the host can't gate a route-param scope for a guest-mediated
                        // stream's INBOUND write (the guest returns only the OUTBOUND topic set), so a
                        // templated `publish_topic` is refused — use a static publish_topic, or none.
                        if let Some(pt) = &stream.publish_topic {
                            for name in template_names(pt) {
                                if route_params.contains(name) {
                                    return Err(ConfigError::parse(format!(
                                        "stream {} guest_mediated publish_topic references route param \
                                         `{{{name}}}` — a guest-mediated stream can't host-gate an \
                                         inbound scope; use a static publish_topic",
                                        stream.route
                                    )));
                                }
                            }
                        }
                    }
                }
            }
        }
        for session in &self.sessions {
            Pattern::compile(&session.route)?;
            if session.component.is_empty() {
                return Err(ConfigError::parse(format!(
                    "session {} has an empty component path",
                    session.route
                )));
            }
            for import in &session.imports {
                check_import(import)?;
            }
            // BR-REQ-2: a session component HONORS `dynamic_egress_hosts` with full handler parity
            // (the session's synthesized `FunctionConfig` carries the field through the SAME gated
            // `build_function_bindings` → `TcpEgressHost` path), so lint its `host-glob:port` syntax
            // the same as a handler/consumer/function lane — a typo fails loud, not a silent never-match.
            validate_dynamic_egress_hosts(&session.dynamic_egress_hosts)?;
        }
        Ok(())
    }
}

/// The standard interface vocabulary a handler may request.
/// `sql` is the one generic non-`wasi:` interface.
const KNOWN_IMPORTS: &[&str] = &[
    "sql",
    "invoke",
    "graphql",
    "email",
    "capability",
    "wasi:http",
    "wasi:io",
    "wasi:keyvalue",
    "wasi:blobstore",
    "wasi:messaging",
    "wasi:clocks",
    "wasi:random",
    "wasi:logging",
    // Outbound-TCP `connect` capability (`PLAN-handler-tcp-egress`). The socket host is always
    // linked and deny-by-default (`SocketAddrCheck::default()` rejects every target); granting it
    // here only lets a handler DECLARE it. Reaching anything additionally needs the posture flag
    // `allow_guest_tcp_egress` (off under `multi-tenant`) AND a non-empty per-handler
    // `egress_allowlist` — deny-by-default at every layer.
    "wasi:sockets",
    // Host-owned inbound-TCP **listener** capability (`PLAN-handler-tcp-inbound`). A listener's guest
    // EXPORTS `tcp-connection-handler` (and `use`s `tcp-connection-types`); granting it here only lets
    // a component DECLARE it. The host owns the socket and hands the guest only `wasi:io` streams — the
    // guest NEVER imports `wasi:sockets`. Reaching anything additionally needs the posture flag
    // `allow_guest_tcp_listener` (off under `multi-tenant`) AND an operator-declared
    // `[serve.listeners.<name>]` — deny-by-default at every layer. Advertised Experimental (not the
    // blanket-Stable KNOWN_IMPORTS lifecycle).
    "tcp-listener",
    // Host-side DNS resolver capability (`PLAN-handler-tcp-egress` #20, the resolver half of the
    // egress story). A guest resolves MX / addresses via a host-held resolver (never `wasi:sockets`);
    // granting it here only lets a component DECLARE it. Reaching anything additionally needs the SAME
    // posture as a dial (`allow_guest_tcp_egress`); `resolve-addr` results are SSRF-floored.
    // Deny-by-default. Advertised Experimental.
    "dns-resolve",
    // Host-side DNS **publish** (write) capability (cap-req #24 WS3, the write counterpart to
    // `dns-resolve`). A guest NAMES a zone/record and the host performs the mutation through a
    // host-held provider credential (the guest never holds a zone-write token); granting it here only
    // lets a component DECLARE it. Reaching anything additionally needs the node posture
    // `allow_guest_dns_publish` (OFF by default) AND a non-empty per-handler `dns_publish_zones`
    // writable-zone allowlist — deny-by-default at every layer. Advertised Experimental.
    "dns-publish",
    // Host-mediated egress SELF-REGISTER capability (PLAN-egress-runtime-authz #12, Surface 2). A
    // granted guest REPLACE-SETs the `host:port`s its OWN workload may dial, written to the SAME
    // `handlers.egress_allow` overlay the control-plane `HandlerPolicy·Write` PUT edits; granting it
    // here only lets a component DECLARE it. Reaching anything additionally needs the node posture
    // `allow_guest_egress_register` (OFF by default); the host scopes every write to the guest's OWN
    // per-workload key (it supplies only the host set, never a key), validates grammar + the SSRF floor
    // at register, and the dial-time floor stays authoritative — deny-by-default at every layer.
    // Advertised Experimental.
    "egress-register",
    // The durable RUN capability (PLAN-run-streaming P1). A granted guest creates / emits-to /
    // attaches-to / cancels a correlation-scoped, DURABLE, resumable run event stream built on the
    // v0.74 consumer-delivery core; granting it here only lets a component DECLARE it. Reaching
    // anything additionally needs the node posture `allow_guest_run_streaming` (OFF by default); the
    // host fences every run to the guest's OWN resolved tenant + project (it supplies only a `run-id`,
    // never a tenant/project) — deny-by-default at every layer. Advertised Experimental, and ALSO
    // cargo-gated (advertised iff the `run-streaming` feature is on), so a lean host that cannot serve
    // it does not advertise it and a `requires = ["run"]` deploy fails loud. Filtered out of the Stable
    // base set below.
    "run",
];

/// The import names a deploy may declare in a handler's `imports` (baseline WASI
/// interfaces + boatramp capability tokens). `sql:<name>`/`sql:*` are additionally
/// accepted for named databases (see [`is_named_sql_import`]).
pub fn known_imports() -> &'static [&'static str] {
    KNOWN_IMPORTS
}

/// Best-effort heuristic: does `value` look like a credential that should be a
/// `secrets` reference rather than a static `env` string?
/// Catches the common accidents — it is a guard, not a guarantee.
fn looks_like_secret(value: &str) -> bool {
    let v = value.trim();
    // A PEM private-key block.
    if v.contains("-----BEGIN") && v.contains("PRIVATE KEY") {
        return true;
    }
    // Well-known credential prefixes (cloud keys, VCS/chat/LLM tokens, …).
    const PREFIXES: &[&str] = &[
        "AKIA",
        "ASIA",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "glpat-",
        "AIza",
        "AccountKey=",
    ];
    if PREFIXES.iter().any(|p| v.contains(p)) {
        return true;
    }
    let has_digit = v.bytes().any(|b| b.is_ascii_digit());
    // A long pure-hex blob (API key / hash-shaped secret).
    if v.len() >= 40 && has_digit && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    // A long, mixed-case, token-charset, high-entropy string (base64-ish key).
    let charset_ok = v
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'));
    let mixed_case =
        v.bytes().any(|b| b.is_ascii_uppercase()) && v.bytes().any(|b| b.is_ascii_lowercase());
    v.len() >= 32 && charset_ok && has_digit && mixed_case && shannon_entropy_bits(v) >= 3.5
}

/// Shannon entropy of `s` in bits per character (0 for empty).
fn shannon_entropy_bits(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in s.bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Whether `import` is a **named SQL binding** grant: `sql:<name>` (a specific database) or
/// `sql:*` (every named database the site exposes). The bare `sql` (in `KNOWN_IMPORTS`) remains
/// the default database. A name is a conservative identifier so it can't smuggle a path or
/// injection through `sql.open(name)`.
fn is_named_sql_import(import: &str) -> bool {
    let Some(name) = import.strip_prefix("sql:") else {
        return false;
    };
    name == "*"
        || (!name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
}

/// Whether `import` is a **guest project-admin surface** grant: `admin:<surface>` for one of
/// the config surfaces the `boatramp:handlers/admin` capability exposes. A bare `admin` is
/// deliberately NOT a grant — a guest must name the specific surface (deny-by-default,
/// least-privilege), and there is no `admin:*`. The surface set is closed; a new surface is an
/// explicit addition here + in the host.
pub fn is_named_admin_import(import: &str) -> bool {
    matches!(
        import,
        "admin:domains" | "admin:email" | "admin:site" | "admin:secrets"
    )
}

/// Whether `import` is a **per-tenant sealed-secret** grant (task #493): `tenant-secrets:read`
/// (grants the guest `get`/`list` on the `boatramp:handlers/tenant-secrets` capability) or
/// `tenant-secrets:admin` (grants `set`/`delete`). The two are INDEPENDENT rights, each separate
/// from the deploy/publisher right and from each other — a read-granted component cannot write. A
/// bare `tenant-secrets` is deliberately NOT a grant (a component must name the specific right,
/// deny-by-default / least-privilege), and there is no `tenant-secrets:*`. A typo (e.g.
/// `tenant-secrets:write`) is not recognized here and so fails at deploy.
pub fn is_named_tenant_secrets_import(import: &str) -> bool {
    matches!(import, "tenant-secrets:read" | "tenant-secrets:admin")
}

/// Whether `import` is a **blob-upload mint** grant (S3 external ingress): `blob-upload:write`
/// (grants a single-shot presigned `PutObject`) or `blob-upload:multipart` (grants the resumable
/// multipart quartet) on the `boatramp:handlers/blob-upload` capability. The two are INDEPENDENT
/// rights, each separate from the deploy/publisher right and from each other — a write-granted
/// component cannot mint a multipart credential. A bare `blob-upload` is deliberately NOT a grant (a
/// component must name the specific right, deny-by-default / least-privilege), and there is no
/// `blob-upload:*`. A typo (e.g. `blob-upload:read`) is not recognized here and so fails at deploy.
/// Parse-time recognition ONLY: the ABI/`requires` gate + the runtime allowlist still enforce host
/// support + the grant at activation.
pub fn is_named_blob_upload_import(import: &str) -> bool {
    matches!(import, "blob-upload:write" | "blob-upload:multipart")
}

/// Whether `import` is a **sealed-state mint** grant (PLAN-sealed-state-source): `sealed-state:mint`
/// grants the guest the `mint` op on the `boatramp:handlers/sealed-state` capability — minting an
/// AEAD-sealed state token bound to THIS invocation's host-resolved tenant+project+site (for a later
/// pre-auth SSO callback to resolve via the `sealed-state` tenancy source). A bare `sealed-state` is
/// deliberately NOT a grant (name the specific right, deny-by-default / least-privilege), and there
/// is no `sealed-state:*`. A typo (e.g. `sealed-state:seal`) is not recognized here and so fails at
/// deploy. Parse-time recognition ONLY: the ABI/`requires` gate + the runtime grant still enforce
/// host support + the grant at activation.
pub fn is_named_sealed_state_import(import: &str) -> bool {
    matches!(import, "sealed-state:mint")
}

fn check_import(import: &str) -> Result<(), ConfigError> {
    // `session` is accepted here (client-side cfg vocabulary) but is intentionally NOT in
    // `KNOWN_IMPORTS`: a session route grants the session binding intrinsically, and the host
    // advertises `session` as an Experimental capability only when the `session` feature is
    // compiled — so the ABI gate (a component's `requires = ["session"]` vs the host's advertised
    // set) enforces host support at activation, while this keeps `imports: ["session"]` from being
    // rejected offline regardless of which host build the deploy targets.
    // `tenancy` (Gap 3 `present-token`) is accepted here but, like `session`, intentionally NOT in
    // `KNOWN_IMPORTS`: the host advertises it as Experimental only when the `messaging` feature is
    // compiled, so the `requires` ABI gate enforces host support at activation while a deploy
    // targeting any host build still parses offline.
    // `messaging-stats` (read-only per-topic bus gauges) is accepted here but, like `session` and
    // `tenancy`, intentionally NOT in `KNOWN_IMPORTS`: the host advertises it as Experimental only
    // when the `messaging` feature is compiled, so the `requires` ABI gate enforces host support at
    // activation while a deploy targeting any host build still parses offline.
    // `tenant-secrets:{read,admin}` (per-tenant sealed-secret CRUD, task #493) are accepted here but,
    // like the above, intentionally NOT in `KNOWN_IMPORTS`: the host advertises the capability as
    // Experimental only when the `tenant-secrets` feature is compiled, so the `requires` ABI gate
    // enforces host support at activation while a deploy targeting any host build still parses offline.
    // `blob-upload:{write,multipart}` (S3-ingress upload-credential mint) are accepted here but, like
    // the above, intentionally NOT in `KNOWN_IMPORTS`: the host advertises the capability as
    // Experimental only when the `blob-upload` feature is compiled, so the `requires` ABI gate enforces
    // host support at activation while a deploy targeting any host build still parses offline.
    // `sealed-state:mint` (PLAN-sealed-state-source — mint an AEAD-sealed login-start state token) is
    // accepted here but, like the above, intentionally NOT in `KNOWN_IMPORTS`: the host advertises the
    // capability as Experimental only when the `sealed-state` feature is compiled, so the `requires`
    // ABI gate enforces host support at activation while a deploy targeting any host build still parses.
    if KNOWN_IMPORTS.contains(&import)
        || import == "session"
        || import == "tenancy"
        || import == "messaging-stats"
        || is_named_sql_import(import)
        || is_named_admin_import(import)
        || is_named_tenant_secrets_import(import)
        || is_named_blob_upload_import(import)
        || is_named_sealed_state_import(import)
    {
        Ok(())
    } else {
        Err(ConfigError::parse(format!(
            "unknown handler import {import:?}; allowed: {}, `session`, `tenancy`, `messaging-stats`, a named SQL binding `sql:<name>` / `sql:*`, an admin surface `admin:{{domains,email,site,secrets}}`, a tenant-secret right `tenant-secrets:{{read,admin}}`, a blob-upload right `blob-upload:{{write,multipart}}`, or a sealed-state right `sealed-state:mint`",
            KNOWN_IMPORTS.join(", ")
        )))
    }
}

/// Validate ONE `dynamic_egress_hosts` entry's `host-glob:port` syntax (BR-REQ-2) at deploy/apply, so
/// a typo fails LOUD at `apply`/`validate` instead of silently never-matching at runtime. This is the
/// deploy-time lint half of the runtime matcher in `boatramp-handlers`
/// (`engine::dynamic_egress_host_allowed` / `dynamic_egress_host_matches`): it reuses the SAME parse
/// shape — a REQUIRED trailing `:<port>` split on the LAST colon, a numeric port, a non-empty
/// host-glob, and a non-empty suffix after a `*.`/`**.` wildcard — and rejects EXACTLY the shapes that
/// matcher would never usefully match, so the lint and the matcher agree. (Re-stated here rather than
/// shared as one fn because `boatramp-handlers` does not depend on `boatramp-types`; a divergence would
/// show up as a lint that accepts an entry the matcher silently drops.) `**` (match-anything on a port)
/// is valid syntax (an operator footgun — see the operator docs — but not a typo, so not rejected).
pub fn validate_dynamic_egress_entry(entry: &str) -> Result<(), ConfigError> {
    let bad = |why: &str| {
        ConfigError::parse(format!(
            "dynamic_egress_hosts entry {entry:?} is malformed ({why}); each entry is \
             `<host-glob>:<port>`, e.g. `oauth2.googleapis.com:443`, `*.okta.com:443`, or \
             `**.entra.example:443`"
        ))
    };
    // Split the REQUIRED trailing `:<port>` on the LAST colon (same as the matcher, so an IPv6-ish
    // glob keeps its inner colons).
    let Some((glob, port_s)) = entry.rsplit_once(':') else {
        return Err(bad("missing the required `:<port>`"));
    };
    match port_s.trim().parse::<u16>() {
        Ok(p) if p != 0 => {}
        _ => return Err(bad("the port must be a number in 1..=65535")),
    }
    let glob = glob.trim();
    if glob.is_empty() {
        return Err(bad("the host-glob is empty"));
    }
    // A `*.`/`**.` wildcard must carry a non-empty suffix — `*.` / `**.` alone matches nothing.
    if let Some(suffix) = glob.strip_prefix("**.").or_else(|| glob.strip_prefix("*."))
        && suffix.is_empty()
    {
        return Err(bad("a `*.`/`**.` wildcard needs a non-empty suffix"));
    }
    Ok(())
}

/// Validate every entry of a component's `dynamic_egress_hosts` list (BR-REQ-2) — the deploy-time
/// syntax lint applied on the lanes that HONOR the field (handler / consumer / standalone function).
pub fn validate_dynamic_egress_hosts(entries: &[String]) -> Result<(), ConfigError> {
    for entry in entries {
        validate_dynamic_egress_entry(entry)?;
    }
    Ok(())
}

/// A conservative hostname lint for a STATIC egress target: non-empty, ≤253 bytes, a trailing FQDN
/// dot tolerated, each label 1..=63 bytes of `[A-Za-z0-9_-]` (underscore tolerated for internal
/// SRV-style hosts), no leading/trailing hyphen. It is the "not an IP and not a CIDR" branch of
/// [`validate_static_egress_entry`]; its purpose is to reject an obvious typo (whitespace, a stray
/// `/`, an empty label) that would silently never-match at dial — the dial-time gate's SSRF floor +
/// resolve-then-compare remain the security authority either way.
fn is_hostlike(target: &str) -> bool {
    let target = target.strip_suffix('.').unwrap_or(target); // tolerate a trailing FQDN dot
    if target.is_empty() || target.len() > 253 {
        return false;
    }
    target.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && label.as_bytes().first() != Some(&b'-')
            && label.as_bytes().last() != Some(&b'-')
    })
}

/// Validate ONE runtime egress-overlay (and static `egress_allowlist`-grammar) entry's
/// `host:port` / `ip:port` / `CIDR:port` syntax (PLAN-egress-runtime-authz #12), so a typo fails
/// LOUD at the control-plane PUT instead of silently never-matching at dial. The grammar is the SAME
/// one the static matcher `boatramp-handlers::engine::tcp_egress_allowed` consumes: split the
/// REQUIRED trailing `:<port>` on the LAST colon (so an IPv6 literal/CIDR keeps its inner colons),
/// require a numeric 1..=65535 port, and accept a target that is an IP literal, a CIDR, or a
/// syntactically plausible hostname. (Re-stated here rather than shared with the engine because
/// `boatramp-handlers` does not depend on `boatramp-types`; the two agree on the parse — a divergence
/// would show as a lint accepting an entry the matcher silently drops.) This is a SYNTAX lint only —
/// it never decides reachability: a globally-unroutable/internal target (`169.254.169.254:80`,
/// `10.0.0.0/8:5432`, `127.0.0.1:993`) is valid SYNTAX yet is still REFUSED at dial by the unchanged
/// `is_global_ip` SSRF floor (unless the separate node private-egress posture is on).
pub fn validate_static_egress_entry(entry: &str) -> Result<(), ConfigError> {
    let bad = |why: &str| {
        ConfigError::parse(format!(
            "egress entry {entry:?} is malformed ({why}); each entry is `<host|ip|cidr>:<port>`, \
             e.g. `imap.example.com:993`, `93.184.216.34:443`, or `10.0.0.0/8:5432`"
        ))
    };
    // Split the REQUIRED trailing `:<port>` on the LAST colon (same as the matcher).
    let Some((target, port_s)) = entry.rsplit_once(':') else {
        return Err(bad("missing the required `:<port>`"));
    };
    match port_s.trim().parse::<u16>() {
        Ok(p) if p != 0 => {}
        _ => return Err(bad("the port must be a number in 1..=65535")),
    }
    // Tolerate brackets on an IPv6 literal target (`[2001:db8::1]`), exactly as the matcher does.
    let target = target.trim().trim_start_matches('[').trim_end_matches(']');
    if target.is_empty() {
        return Err(bad("the host/ip/cidr target is empty"));
    }
    // An IP literal or a CIDR block is accepted verbatim (the matcher compares the resolved peer IP /
    // CIDR membership); otherwise it must be a plausible hostname (resolve-then-compare at dial).
    if target.parse::<std::net::IpAddr>().is_ok()
        || target.parse::<ipnet::IpNet>().is_ok()
        || is_hostlike(target)
    {
        return Ok(());
    }
    Err(bad("the target is not a valid IP, CIDR, or hostname"))
}

/// The canonical standard HTTP verbs. Each is also a valid RFC 7230 `token`; they are
/// named explicitly so routing can treat these (and only these) case-insensitively — a
/// wire `post` still answers a declared `POST` — while an extension verb is matched
/// exactly. See [`crate::route::method_matches`].
pub(crate) const STANDARD_METHODS: &[&str] =
    &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// The explicit per-route catch-all sentinel: a route whose `methods` contains `"*"`
/// answers EVERY method. `*` is itself a valid RFC 7230 `tchar`, but no real HTTP method
/// is named `*`, so treating a declared `*` as the wildcard is unambiguous — and it is
/// opt-in per route, never an implicit broadening of any other route's method set.
pub(crate) const METHOD_WILDCARD: &str = "*";

/// RFC 7230 `tchar`: the characters allowed in a `token` (hence in an HTTP method).
/// `tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" /
/// "`" / "|" / "~" / DIGIT / ALPHA`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Whether `method` is a valid RFC 7230 `method` = `token` = `1*tchar`. Rejects the empty
/// string and anything carrying a space, CTL, CR/LF, DEL or a separator — so a method
/// token can never carry whitespace or a second request line (no request-smuggling /
/// header-injection via the method string).
fn is_http_method_token(method: &str) -> bool {
    !method.is_empty() && method.bytes().all(is_tchar)
}

/// Validate a configured route method: any valid RFC 7230 `token`. This admits the
/// standard verbs, the explicit `*` catch-all (`*` is a `tchar`), and extension verbs —
/// PROPFIND, PROPPATCH, REPORT, MKCALENDAR, MKCOL, MOVE, COPY, … — so a WebDAV / CalDAV
/// (RFC 4791) / CardDAV (RFC 6352) handler can be routed. Anything that is not a `token`
/// (a space, CTL, CR/LF, or separator) is rejected, so the method string cannot be an
/// injection vector. The wildcard/extension-match SEMANTICS live in routing
/// ([`crate::route::method_matches`]); this is purely the parse-time token gate.
fn check_http_method(method: &str) -> Result<(), ConfigError> {
    // Anti-hollow gate hook: `admit_nontoken` drops the token guard so the CI gate can prove
    // the guard is load-bearing (RED when a garbage method is wrongly accepted). Dead `None` —
    // and so a dead branch — in a shipped build.
    if extmethod_gate_mutation().as_deref() == Some("admit_nontoken") {
        return Ok(());
    }
    if is_http_method_token(method) {
        Ok(())
    } else {
        Err(ConfigError::parse(format!(
            "invalid HTTP method {method:?}: expected a standard verb, the `*` catch-all, or a \
             valid RFC 7230 token (an extension verb such as PROPFIND)"
        )))
    }
}

/// Validate an opt-in `base_path` sub-path mount at `validate`/`sync`, so a
/// malformed mount fails loud at deploy time rather than silently never-matching
/// (or, worse, letting a prefix-confusion value through) at request time. An empty
/// value is the default (serve at root) and always valid.
///
/// A non-empty mount must be a clean, literal, absolute path: it starts with `/`,
/// is not the bare root `/`, has no empty (`//`) / `.` / `..` segments, and
/// carries no query (`?`), fragment (`#`), glob (`*`) — it is a *literal* prefix,
/// not a pattern — whitespace, control, or backslash characters. A single trailing
/// slash is tolerated (the serving path canonicalizes it away via
/// [`crate::route::normalize_base_path`]).
fn validate_base_path(base_path: &str) -> Result<(), ConfigError> {
    if base_path.is_empty() {
        return Ok(());
    }
    let bad = |why: &str| {
        Err(ConfigError::parse(format!(
            "invalid base_path {base_path:?}: {why} (expected a clean absolute sub-path like \
             \"/myapp\", or empty to serve at the site root)"
        )))
    };
    if !base_path.starts_with('/') {
        return bad("must start with '/'");
    }
    if base_path == "/" {
        return bad("the bare root \"/\" is the site root — omit base_path to serve at root");
    }
    if base_path
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '*' | '\\'))
    {
        return bad("must not contain whitespace, control, or any of `?` `#` `*` `\\` characters");
    }
    // Segment hygiene: no empty segment (`//` or a trailing `//`), no `.`/`..`
    // segment that could climb or alias the mount. A single trailing slash yields
    // one trailing empty segment, which is allowed.
    let core = base_path.strip_suffix('/').unwrap_or(base_path);
    for segment in core.trim_start_matches('/').split('/') {
        if segment.is_empty() {
            return bad("must not contain an empty path segment (`//`)");
        }
        if segment == "." || segment == ".." {
            return bad("must not contain a `.` or `..` path segment");
        }
    }
    Ok(())
}

// Defense-in-depth: the ext-method routing anti-hollow seam is for `cargo test` only. Fail the build
// loudly if the gate feature is ever enabled in a non-test RELEASE profile (scoped to THIS seam).
#[cfg(all(feature = "extmethod-gate-mutation", not(test), not(debug_assertions)))]
compile_error!(
    "extmethod-gate-mutation is a test-only anti-hollow seam and must never be compiled into a \
     release build — remove it from the feature set"
);

/// The active ext-method routing/validation gate mutation (anti-hollow CI gate), or `None`. Present
/// ONLY under `cfg(test)` or the `extmethod-gate-mutation` feature; a shipped build has neither, so
/// both [`check_http_method`]'s token guard and [`crate::route::method_matches`]'s wildcard/extension
/// arms are unconditional and this is a dead `None`. Each recognized value neuters ONE property so the
/// CI gate can prove it goes RED: `admit_nontoken` (validation accepts a non-token method),
/// `drop_wildcard` (the `*` catch-all stops matching), `drop_ext_match` (a declared extension verb
/// stops matching). NOT a backdoor — it only reads a test env var.
#[cfg(any(test, feature = "extmethod-gate-mutation"))]
pub(crate) fn extmethod_gate_mutation() -> Option<String> {
    std::env::var("BOATRAMP_EXTMETHOD_MUTATION").ok()
}
#[cfg(not(any(test, feature = "extmethod-gate-mutation")))]
#[inline]
pub(crate) fn extmethod_gate_mutation() -> Option<String> {
    None
}

/// Validate a standard 5-field cron schedule (`minute hour dom month dow`).
/// Each field is `*`, `*/step`, a number, an `a-b` range, an `a-b/step`, or a
/// comma list of those, within the field's numeric bounds.
fn check_cron_schedule(schedule: &str) -> Result<(), ConfigError> {
    // Validation = parsing the schedule (the same parser the scheduler uses to
    // evaluate it — one grammar, no drift).
    crate::cron::CronSchedule::parse(schedule)
        .map(|_| ())
        .map_err(|err| ConfigError::parse(format!("cron schedule {schedule:?}: {err}")))
}

/// Trailing-slash handling for request paths.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrailingSlash {
    /// Leave the path as-is.
    #[default]
    Preserve,
    /// Redirect to add a trailing slash.
    Always,
    /// Redirect to strip a trailing slash.
    Never,
}

/// A redirect rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    /// Source pattern (see [`crate::matcher`]).
    pub from: String,
    /// Destination, with `:name`/`:splat` substitution.
    pub to: String,
    /// HTTP status (default 308 — permanent, method-preserving).
    #[serde(default = "default_redirect_status")]
    pub status: u16,
    /// Optional server-side condition (a [`crate::predicate`] expression over the
    /// request — `Accept-Language`, cookies, headers, `file_exists(...)`, …). When
    /// set, the rule fires only if it evaluates true. Compiled + type-checked at
    /// `validate`/`sync`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
}

fn default_redirect_status() -> u16 {
    308
}

/// A rewrite rule: serve a different path (internal) or proxy (absolute URL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    /// Source pattern.
    pub from: String,
    /// Internal path or absolute proxy URL, with `:name`/`:splat` substitution.
    pub to: String,
    /// Status to serve for an internal rewrite (default 200).
    #[serde(default = "default_rewrite_status")]
    pub status: u16,
    /// Optional server-side condition — see [`Redirect::when`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
}

fn default_rewrite_status() -> u16 {
    200
}

/// A response-header rule applied to matching paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderRule {
    /// Path pattern to match (named `matches` because `for` is a Rust keyword).
    pub matches: String,
    /// Headers to set.
    #[serde(default)]
    pub set: BTreeMap<String, String>,
    /// Header names to remove.
    #[serde(default)]
    pub unset: Vec<String>,
}

/// Cache-Control defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    /// Default `Cache-Control` for responses not covered by a header rule.
    pub default: Option<String>,
}

/// A WebAssembly request handler bound to a route (deploy-scoped).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlerConfig {
    /// Route pattern (matcher syntax).
    pub route: String,
    /// HTTP methods this handler answers (empty = all).
    #[serde(default)]
    pub methods: Vec<String>,
    /// Path to the component `.wasm` within the deployment.
    pub component: String,
    /// Requested capabilities (interface names; see `KNOWN_IMPORTS`).
    #[serde(default)]
    pub imports: Vec<String>,
    /// A **streaming** handler: the guest writes its response body incrementally
    /// (SSE, chunked, agent token streaming) via a `#[handler(stream)]` body. The
    /// host serves it on the isolated **streaming lane** (its own concurrency
    /// budget + a much larger wall-clock) so a long-lived stream never holds a
    /// fast-request slot. Should match the guest's declared shape — the activation
    /// pre-check *warns* when a `#[handler(stream)]` guest is deployed without it
    /// (it would otherwise run on the sync lane and be cut at the sync timeout).
    /// Default `false` (a buffered handler).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub streaming: bool,
    /// Optional resource limits (capped by site config at activation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<HandlerLimits>,
    /// Static environment variables (never secrets).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Per-guest **secret allowlist** (task #492): the subset of the site
    /// `[handlers].secrets` pool KEYS (env-var names) this handler is granted at
    /// instantiation. Empty ⇒ inject the whole site pool (the default, non-breaking);
    /// non-empty ⇒ inject **only** these keys (least-privilege opt-in), so one site's
    /// handlers no longer all share the same secret env. Every entry must be a key of
    /// the site `[handlers].secrets` map (an unknown name is a hard activation error —
    /// typo/rot protection). Only the site pool is filtered; a handler's own static
    /// `env` is unaffected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    /// Resolve **NO** site secrets for this handler (least-privilege opt-out). The `secrets`
    /// allowlist above can scope DOWN to a subset, but an *empty* allowlist means "the whole site
    /// pool" (the non-breaking #492 default), so there was no way to say "none". A blob/image serve
    /// route on a secret-heavy site (e.g. a production `/img` on a site that declares ~18 IDP/OAuth
    /// secrets site-wide) reads none of them, yet paid to resolve + unseal all of them on every serve
    /// (image-serve-latency Ask B-3). Set `no_secrets: true` so `resolve_env` skips the site pool
    /// entirely for this handler — it then touches the secret store zero times per serve. The
    /// handler's own static `env` is unaffected. Default `false` (unchanged behavior). Mutually
    /// exclusive with a non-empty `secrets` allowlist (declaring both is an activation error).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_secrets: bool,
    /// Function-to-function invoke allowlist (FI): the target names this handler may
    /// call through the `invoke` capability (same contract as
    /// [`FunctionConfig::invoke_targets`](crate::function::FunctionConfig)). Each entry
    /// may use `*` wildcards (`*` = any function, `img-*` = a family, `resize` = one
    /// literal). Deny by default: empty ⇒ the handler cannot invoke anything, even if it
    /// imports `invoke`. Only consulted when `imports` contains `invoke` and the site's
    /// `allow_imports` permits it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invoke_targets: Vec<String>,
    /// Declared `bus:` stats-topic templates for the read-only `messaging-stats` capability. Each is
    /// a `bus:`-relative topic that may contain a literal `{tenant}` placeholder the HOST fills with
    /// this invocation's resolved tenant (e.g. `sync/{tenant}/import`). A guest's `messaging-stats`
    /// call for a `bus:` topic must name one of these verbatim; the host substitutes the tenant, so
    /// the guest can never read another tenant's bus stats. Deny by default: empty ⇒ no bus stats
    /// readable (a plain private-namespace topic never needs a template). Only consulted when
    /// `imports` contains `messaging-stats` and the site allows it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stats_topics: Vec<String>,
    /// Per-component name allowlist for the per-tenant sealed-secret capability
    /// (`boatramp:handlers/tenant-secrets`, task #493): the secret names this component may address
    /// for its resolved tenant. Least-privilege, mirroring [`stats_topics`](Self::stats_topics):
    /// **empty ⇒ deny-all** (a component that declares `tenant-secrets:{read,admin}` but names no
    /// secrets can reach nothing). A `get`/`set`/`delete` of a name NOT in this list returns
    /// `access-denied` (before any store access); a `list` returns only the allowlisted names. The
    /// resolved tenant is always host-supplied — this bounds only WHICH names, never WHICH tenant.
    /// Only consulted when `imports` contains a `tenant-secrets:*` right and the site allows it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tenant_secret_names: Vec<String>,
    /// Per-component container allowlist for the guest blob-upload mint capability
    /// (`boatramp:handlers/blob-upload`, S3 external ingress): the blob containers this component may
    /// mint an upload credential for. Least-privilege, mirroring
    /// [`tenant_secret_names`](Self::tenant_secret_names): **empty ⇒ deny-all** (a component that
    /// declares `blob-upload:{write,multipart}` but names no containers can mint nothing). A `mint`
    /// naming a container NOT in this list returns `access-denied` (before any signing). The project +
    /// site are always host-forced from the resolved invocation scope — this bounds only WHICH
    /// container, never WHICH project/site. Only consulted when `imports` contains a `blob-upload:*`
    /// right and the site allows it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upload_containers: Vec<String>,
    /// Per-component container allowlist for the **plain `wasi:blobstore`** capability
    /// (host-enforced tenant confinement). SEPARATE from [`upload_containers`](Self::upload_containers)
    /// (which gates the `blob-upload` MINT capability) — there is **no inheritance or fallback**
    /// between the two. Each entry is `{tenant}`-templated: an entry containing `{tenant}` is expanded
    /// with THIS invocation's host-resolved OWN tenant (never guest-supplied) before an exact match
    /// against the container the guest opens (`get-container`/`create-container`/…), so a
    /// `["assets-{tenant}"]` handler can only ever reach `assets-<own-tid>`. A plain entry (no
    /// `{tenant}`, e.g. `"shared"`) is a site-shared container the operator opts into.
    ///
    /// Behavior when **empty** depends on whether the site is multi-tenant (i.e. declares a tenancy,
    /// the same fact that scopes `sql`/`orm`): a **multi-tenant** site that grants `wasi:blobstore`
    /// but names no `blobstore_containers` **denies** every container op (fail-closed — add the
    /// one-line `blobstore_containers: ["assets-{tenant}"]`); a **single-tenant/dev** site with no
    /// tenancy stays permissive (today's behavior). Only consulted when `imports` contains
    /// `wasi:blobstore` and the site allows it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobstore_containers: Vec<String>,
    /// Per-handler **outbound-TCP allowlist** for the gated `wasi:sockets` capability
    /// (`PLAN-handler-tcp-egress`): the `host:port` / `ip:port` / `CIDR:port` targets this handler
    /// may `connect` to. Least-privilege, mirroring [`upload_containers`](Self::upload_containers):
    /// **empty ⇒ deny-all** (a handler that imports `wasi:sockets` but names no targets can reach
    /// nothing). A domain entry (`db.internal:5432`) is resolved host-side and matched against the
    /// resolved peer IP; an `ip:port` / `CIDR:port` entry (`10.0.0.5:5432`, `10.0.0.0/8:5432`) is
    /// matched structurally. The gate is `connect`-only (never `bind`/`listen`), and even an
    /// allowlisted target is still held to the `is_global_ip` SSRF floor unless the posture also
    /// allows private egress. Only consulted when `imports` contains `wasi:sockets` AND the node
    /// posture [`allow_guest_tcp_egress`](crate::security::SecurityPosture::allow_guest_tcp_egress)
    /// is on — with the posture off the RUNTIME denies all (the socket host's deny-all default
    /// stands; the engine never installs a permissive check). In this stage the capability is NOT
    /// refused at deploy: a deploy declaring `wasi:sockets` parses and activates regardless of
    /// posture, so the gate is purely runtime (fail-closed). Host config on the deploy record, never
    /// guest-supplied at runtime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allowlist: Vec<String>,
    /// Per-handler **dynamic egress host allowlist** for the host-mediated `tcp-egress` capability's
    /// runtime-resolved-host dial (BR-REQ-2, the dynamic-allowlisted-egress capability). Each entry is
    /// a `host-glob:port` target (`oauth2.googleapis.com:443`, `www.googleapis.com:443`,
    /// `login.microsoftonline.com:443`, `*.okta.com:443`, `**.okta.com:443`): the HOSTNAME the guest
    /// supplies at `connect-tls` time (resolved at RUNTIME from the guest's own per-tenant config, e.g.
    /// a per-tenant OIDC issuer) is matched against these globs, case-insensitively, trailing dot
    /// ignored (same globbing as [`crate::gateway::gateway_host_matches`]: exact, `*.suffix` one label,
    /// `**.suffix` any depth). This is the RUNTIME-host counterpart to the static deploy-time
    /// [`egress_allowlist`](Self::egress_allowlist) (which matches a resolved peer IP/CIDR/domain): it
    /// matches the guest-NAMED host instead, so a per-tenant host not known at deploy (an Okta org)
    /// can be reached without widening the IP list. **Host-authoritative** — the allowlist is this
    /// deploy record's config, NEVER guest-supplied at runtime; the guest only names the host to reach.
    /// **Empty ⇒ deny-all** (fail-closed). The dynamic dial keeps every egress guard: it is
    /// **HTTPS-only** (consulted ONLY on the implicit-TLS `connect-tls` dial — a `connect-plaintext`
    /// dial never uses it), SSRF-floored (every resolved address must be globally routable unless the
    /// posture allows private egress), and DNS-rebind-choked (resolve once, gate each pinned
    /// candidate, connect only to a pinned address). Only consulted when the component is granted the
    /// host-mediated `tcp-egress` capability (the `wasi:sockets` grant) AND the node posture
    /// [`allow_guest_dynamic_egress`](crate::security::SecurityPosture::allow_guest_dynamic_egress) is
    /// on — with the posture off the runtime denies all (fail-closed). Host config on the deploy
    /// record, never guest-supplied at runtime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_egress_hosts: Vec<String>,
    /// Per-handler **writable-zone allowlist** for the gated `dns-publish` capability (cap-req #24 WS3):
    /// the authorized zone suffixes (globs) this handler may WRITE DNS records under. The DNS analog of
    /// [`egress_allowlist`](Self::egress_allowlist) and least-privilege the same way: **empty ⇒
    /// deny-all** (a handler that imports `dns-publish` but names no zones can write nothing). The
    /// allowlist constrains a record's OWN name/owner ONLY — an rdata TARGET (a CNAME/MX/SRV/NS
    /// exchange/target) may legitimately point at another domain and is NEVER constrained. Matched
    /// case-insensitively (same globbing as [`crate::gateway::gateway_host_matches`]: exact, `*.suffix`
    /// one label, `**.suffix` any depth). Only consulted when `imports` contains `dns-publish` AND the
    /// node posture [`allow_guest_dns_publish`](crate::security::SecurityPosture::allow_guest_dns_publish)
    /// is on — with the posture off the runtime denies all (fail-closed). Host config on the deploy
    /// record, never guest-supplied at runtime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_publish_zones: Vec<String>,
    /// Per-handler **runtime-registerable zone-root allowlist** for the RUNTIME per-tenant
    /// `dns-publish` credential path (cap-req #31). Each entry is a zone-root glob (`acme.com`,
    /// `**.acme.com`): a guest may `register-zone-credential(zone-root)` ONLY if `zone-root` matches an
    /// entry (same globbing as [`dns_publish_zones`](Self::dns_publish_zones): exact, `*.suffix` one
    /// label, `**.suffix` any depth). DISTINCT from `dns_publish_zones`, which fences OPERATOR-credential
    /// writes by the record's OWN name; this fences which zones a TENANT may register its OWN sealed
    /// credential for (the registration then authorizes writes under that zone-root). **Empty ⇒
    /// deny-all** (fail-closed — a handler that names no zones can register nothing). Only consulted when
    /// `imports` contains `dns-publish` AND the node posture
    /// [`allow_guest_dynamic_dns_publish`](crate::security::SecurityPosture::allow_guest_dynamic_dns_publish)
    /// is on AND the host resolved a single tenant AND a `[secrets]` envelope is configured — otherwise
    /// the runtime path is fail-closed. Host config on the deploy record, never guest-supplied at
    /// runtime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_dns_zones: Vec<String>,
    /// Per-handler **approved NS-target allowlist** for the gated `dns-publish` capability (Security
    /// review MEDIUM-3, cap-req #24): the authorized nameserver targets (globs) a **sub-zone `NS`**
    /// record this handler writes may delegate to. This is the DNS analog of
    /// [`dns_publish_zones`](Self::dns_publish_zones) but for the NS record's rdata TARGET rather than
    /// its OWN name — the ONE place an rdata target is constrained. Consulted ONLY when the node
    /// posture [`guest_dns_publish_ns`](crate::security::SecurityPosture::guest_dns_publish_ns) is
    /// `allowlist` AND the record is a non-apex `NS`: the NS target must match an entry here, **empty
    /// ⇒ deny-all** (fail-closed). Irrelevant under `none` (all sub-zone NS refused) or `any` (all
    /// permitted). Does NOT affect any other record type — A/MX/CNAME/… stay gated solely by the
    /// own-name `dns_publish_zones`. Matched case-insensitively (same globbing as `dns_publish_zones`).
    /// Host config on the deploy record, never guest-supplied at runtime.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_publish_ns_targets: Vec<String>,
    /// Per-handler in-site tenancy decision (Dimension 0), overriding the site-level
    /// [`HandlersSiteConfig::tenancy`] for this route. Absent ⇒ inherit the site decision. When
    /// present it must **narrow within** the site ceiling ([`crate::tenancy::Tenancy::narrows_within`])
    /// — a widening is refused fail-closed at bind. Lets one site host handlers at different modes
    /// (e.g. an `own` page handler beside an `all` admin handler under a site ceiling of `all`).
    ///
    /// A route may deliberately EXCEED the site ceiling (task #470) via
    /// [`Tenancy::Scoped::exceed_site_ceiling`](crate::tenancy::Tenancy::Scoped) — but only when the
    /// site has also set [`HandlersSiteConfig::allow_ceiling_exceptions`], and only a scoped
    /// read/write widening on the same tenant column (an `all` grant still needs the operator posture
    /// at runtime). This is the authorized, greppable way to run an unscoped `all` route (e.g. an M2M
    /// `/token`) under an otherwise `own`-ceilinged site.
    #[serde(
        default,
        deserialize_with = "crate::tenancy::de_opt_tenancy",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenancy: Option<crate::tenancy::Tenancy>,
    /// Per-handler JWKS/issuer config verifying the app bearer for a
    /// [`crate::tenancy::TenantSource::Token`] tenant source, overriding the site's
    /// `[handlers.graphql.data].claims_from_token`. Absent ⇒ inherit the site's. Only consulted when
    /// this handler's `tenancy` (or the inherited site tenancy) names a `token` source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_claims: Option<HandlerGraphqlTokenClaims>,
    /// **Opt-in host-verified caller** (`PLAN-handler-verified-caller`): when set, the host verifies
    /// the inbound `Authorization` bearer against this JWKS/issuer config — the SAME app-bearer
    /// verifier the GraphQL data connector ([`HandlerGraphqlDataConfig::claims_from_token`]) and
    /// scoped streams use, JWKS-sourced, algorithm pinned to the key type (incl. OKP→EdDSA),
    /// `iss`/`exp`/`nbf`/`aud`-checked, fail-closed — BEFORE the guest runs, and forwards the
    /// VERIFIED claims (every claim from the verified token — `sub` and all the rest) to the guest as the host-set
    /// `x-boatramp-verified-claims` request header (compact JSON). This lets a plain routed
    /// `wasi:http` handler receive a trustworthy caller identity instead of hand-rolling JWT crypto.
    ///
    /// **Fail-closed**, matching the stream lane: a declared verifier with a MISSING / INVALID /
    /// EXPIRED / WRONG-ISSUER / FORGED bearer → `401` before the guest runs (the guest NEVER sees an
    /// unverified caller). The host is the **sole writer** of `x-boatramp-verified-claims`: any
    /// client-supplied value is stripped first (for every handler, opt-in or not), so a guest can
    /// never be handed a spoofed one. **Absent ⇒ UNCHANGED, fully non-breaking**: the guest receives
    /// the raw bearer untouched and verifies it itself (the app bearer stays opaque to boatramp).
    ///
    /// Distinct from [`token_claims`](Self::token_claims), which sources a `row_filter`/tenancy
    /// claim from the token; `verify_caller` forwards the whole verified identity to a plain handler.
    /// (Set it next to — or instead of — `token_claims`; they verify independently.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_caller: Option<HandlerGraphqlTokenClaims>,
}

/// Per-handler resource limits.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandlerLimits {
    /// Max linear memory, MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    /// Wall-clock timeout, milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u32>,
    /// CPU budget in wasmtime **fuel** units (instruction-count proxy); the
    /// guest traps when it runs out. A deterministic CPU bound on top of the
    /// wall-clock timeout. Omitted = unmetered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuel: Option<u64>,
}

/// Where a **new** consumer group starts consuming a topic (its initial cursor).
/// A group with no `group` name is the default work-queue and ignores this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartPosition {
    /// Only events published from the group's first subscription onward (the
    /// conventional default; prior history is not replayed).
    #[default]
    Latest,
    /// Every event still retained on the topic, oldest-first (replay the backlog).
    Earliest,
}

/// A message-consumer component, invoked per message on a topic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerConfig {
    /// Topic to subscribe to (namespaced like all topics).
    pub topic: String,
    /// Path to the component `.wasm` within the deployment.
    pub component: String,
    /// Requested capabilities.
    #[serde(default)]
    pub imports: Vec<String>,
    /// Consumer **group**: empty (default) = the competing-consumer work-queue
    /// (one of the site's consumers processes each message); a non-empty name = a
    /// durable fan-out subscriber that receives *every* message on the topic
    /// independently of other groups. Two consumers with different groups on one
    /// topic each get every message.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    /// Where a non-empty `group` starts on first subscription (`latest` |
    /// `earliest`). Ignored for the default work-queue.
    #[serde(default, skip_serializing_if = "crate::config::is_default_start")]
    pub start: StartPosition,
    /// In-site tenancy decision (Dimension 0) for this consumer's `sql`/`orm` when a drained
    /// message is processed. The async-lane analog of a function's tenancy: typically
    /// `Scoped { sources: [signed_context], .. }` so the consumer resolves the tenant the producer
    /// stamped on the message. Absent ⇒ *undeclared* (refused under `multi-tenant`, `Disabled`
    /// under single-tenant/dev).
    #[serde(
        default,
        deserialize_with = "crate::tenancy::de_opt_tenancy",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenancy: Option<crate::tenancy::Tenancy>,
    /// JWKS/issuer config verifying an app bearer for a [`crate::tenancy::TenantSource::Token`]
    /// tenant source (rare on the async lane, but supported for a consumer invoked with a
    /// forwarded bearer). Absent ⇒ the token source can't verify (fail-closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_claims: Option<HandlerGraphqlTokenClaims>,
    /// Per-guest **secret allowlist** (task #492), identical contract to
    /// [`HandlerConfig::secrets`]: the subset of the site `[handlers].secrets` pool KEYS
    /// this consumer is granted. Empty ⇒ inject the whole site pool (default,
    /// non-breaking); non-empty ⇒ inject **only** these keys (least-privilege opt-in).
    /// Every entry must be a key of the site pool (an unknown name is a hard activation
    /// error).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    /// Per-consumer redelivery **visibility timeout** in ms (≈ JetStream *AckWait*): how long a
    /// claimed-but-unacked message stays leased before redelivery. `None` ⇒ the server default
    /// (30 s). A short lease suits fast retry/DLQ; a long one suits big-blob work — one global
    /// constant can't serve both. (JetStream-per-consumer-config parity, P1.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_ms: Option<u64>,
    /// Per-consumer **max delivery attempts** before a message is dead-lettered (≈ JetStream
    /// *MaxDeliver*). `None` ⇒ the server default (5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u32>,
    /// Per-consumer **max messages claimed per tick** (the pull batch size). `None` ⇒ the server
    /// default (16). Bounds the consumer's in-flight window per dispatch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_batch: Option<usize>,
    /// Per-consumer **MaxAckPending** — the most leased-but-unacked messages this consumer may hold
    /// at once, ACROSS ticks (≈ JetStream *MaxAckPending*). Back-pressure for a slow consumer: the
    /// dispatcher claims only up to `max_ack_pending − current_in_flight` each tick, and nothing while
    /// already at the cap. `None` ⇒ unbounded (only `max_batch` per-tick bounds it). (P2 flow control.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ack_pending: Option<usize>,
    /// Per-consumer **max concurrency** — the most invocations of THIS consumer that may run at once
    /// across the node, independent of (and clamped by) the shared async-lane budget
    /// (`[handlers] async_max_concurrency`). `None` ⇒ the consumer shares the single lane budget with
    /// every other consumer, exactly as today (no regression). Set it to stop one consumer's burst
    /// (e.g. a 2000-image thumbnail backfill) from monopolizing the lane and starving latency-
    /// sensitive consumers (concept-gen, polish): the effective cap is
    /// `min(max_concurrency, async_max_concurrency)` — a value above the lane clamps down, a `0` is
    /// treated as unset. Purely an admission-control split: ordering, at-least-once, and retry
    /// semantics are unchanged. (P2 resource isolation.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<usize>,
    /// Per-consumer **redelivery backoff** in ms (≈ JetStream *BackOff*). On a failed delivery
    /// (an explicit nack before `max_attempts`), the message is held invisible for
    /// `backoff_ms × attempts` before it can be redelivered — a linear escalation that spaces out
    /// retries of a persistently-failing message instead of hot-looping it. `None`/`0` ⇒ immediate
    /// redelivery (the historical behavior). Bounded by `lease_ms`-style visibility; a crash without
    /// a nack still redelivers on lease expiry (backoff applies only to explicit nacks). (P1.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_ms: Option<u64>,
    /// Per-consumer **retention** in ms for a grouped topic's retained log/payload (≈ JetStream
    /// stream *MaxAge*) — how long a fan-out message is kept for slow/absent groups before the
    /// retention sweep reclaims it. `None` ⇒ the server default (24 h). Only meaningful for a
    /// grouped consumer (the work-queue deletes on ack); a shorter value caps storage for a
    /// high-volume bus, a longer one tolerates a slower group. (P1.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_ms: Option<u64>,
    /// Declared `bus:` stats-topic templates for the read-only `messaging-stats` capability (same
    /// contract as [`HandlerConfig::stats_topics`]): a `bus:`-relative topic with an optional literal
    /// `{tenant}` placeholder the host fills with the consumer's resolved tenant. A common shape for a
    /// consumer that also wants to observe its own bus DLQ depth. Deny by default: empty ⇒ no bus
    /// stats. Only consulted when `imports` contains `messaging-stats` and the site allows it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stats_topics: Vec<String>,
    /// Per-component tenant-secret name allowlist (same contract as
    /// [`HandlerConfig::tenant_secret_names`]): the secret names this consumer may address for its
    /// resolved tenant via `boatramp:handlers/tenant-secrets`. Empty ⇒ deny-all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tenant_secret_names: Vec<String>,
    /// Per-component container allowlist for the guest blob-upload mint capability (same contract as
    /// [`HandlerConfig::upload_containers`]): the blob containers this consumer may mint an upload
    /// credential for via `boatramp:handlers/blob-upload`. Empty ⇒ deny-all. Project + site are always
    /// host-forced from the resolved invocation scope.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upload_containers: Vec<String>,
    /// Per-component container allowlist for the **plain `wasi:blobstore`** capability (host-enforced
    /// tenant confinement; same contract as [`HandlerConfig::blobstore_containers`]): the blob
    /// containers this consumer may open, `{tenant}`-templated against its host-resolved OWN tenant.
    /// SEPARATE from [`upload_containers`](Self::upload_containers) — no inheritance/fallback. Empty
    /// on a multi-tenant consumer ⇒ deny-all (fail-closed); empty single-tenant ⇒ permissive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobstore_containers: Vec<String>,
    /// Per-component **outbound-TCP allowlist** for the gated `wasi:sockets` capability (same
    /// contract as [`HandlerConfig::egress_allowlist`]): the `host:port` / `ip:port` / `CIDR:port`
    /// targets this consumer may `connect` to. **Empty ⇒ deny-all.** `connect`-only, posture-gated
    /// (`allow_guest_tcp_egress`), SSRF-floored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allowlist: Vec<String>,
    /// Per-component **dynamic egress host allowlist** for this consumer's host-mediated `tcp-egress`
    /// runtime-resolved-host dial (same contract as [`HandlerConfig::dynamic_egress_hosts`]): the
    /// `host-glob:port` targets whose NAME the guest may dial via `connect-tls` at runtime,
    /// host-authoritative, **empty ⇒ deny-all**, HTTPS-only + SSRF-floored + DNS-rebind-choked,
    /// posture-gated by `allow_guest_dynamic_egress`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_egress_hosts: Vec<String>,
    /// Per-component **writable-zone allowlist** for the gated `dns-publish` capability (same contract
    /// as [`HandlerConfig::dns_publish_zones`]): the authorized zone-suffix globs this consumer may
    /// WRITE DNS records under (own name only, never the rdata target). **Empty ⇒ deny-all.**
    /// Posture-gated (`allow_guest_dns_publish`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_publish_zones: Vec<String>,
    /// Per-component **runtime-registerable zone-root allowlist** for the RUNTIME per-tenant
    /// `dns-publish` credential path (same contract as [`HandlerConfig::dynamic_dns_zones`], cap-req
    /// #31): the zone-root globs a guest may register its OWN sealed provider credential for. **Empty ⇒
    /// deny-all.** Posture-gated (`allow_guest_dynamic_dns_publish`); DISTINCT from `dns_publish_zones`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_dns_zones: Vec<String>,
    /// Per-consumer approved **NS-target allowlist** for a sub-zone `NS` delegation (same contract as
    /// [`HandlerConfig::dns_publish_ns_targets`]): the authorized nameserver targets a sub-zone NS may
    /// point to, consulted only under the `allowlist` NS posture. **Empty ⇒ deny-all.** Does not affect
    /// any non-NS record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_publish_ns_targets: Vec<String>,
}

/// serde `skip_serializing_if` helper: a `Latest` start is the default and elided.
pub fn is_default_start(s: &StartPosition) -> bool {
    *s == StartPosition::default()
}

/// The shared, host-internal per-consumer **subscription knobs** — the delivery-transport-agnostic
/// parameter set every non-wasm bus-consumer transport consumes (PLAN-messaging-consumer-delivery §2):
/// long-poll claim (a), durable stream (b), and webhook sink (d). Factored out of the per-consumer
/// fields [`ConsumerConfig`] already carries (`lease_ms` / `max_attempts` / `max_batch` /
/// `max_ack_pending` / `backoff_ms` / `group` / `start` / `retention_ms`) so every transport clamps
/// and defaults IDENTICALLY — that is what makes the external consumer surface consumer-type-agnostic.
/// Every field is request-/config-supplied and OPTIONAL; [`resolve`](Self::resolve) applies the
/// server caps + defaults (the SAME `MAX`/`DEFAULT_*` the messaging-shim's claim handler applies) to
/// produce a concrete [`ResolvedSubscription`]. The wasm PUSH consumer keeps its existing
/// `ConsumerConfig`-driven dispatch untouched; this type is additive.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionParams {
    /// Consumer **group**: empty = the competing-consumer work-queue; a non-empty name = a durable
    /// fan-out subscriber (own cursor / lease / DLQ). Same meaning as [`ConsumerConfig::group`].
    pub group: String,
    /// Where a non-empty `group` starts on first subscription. Ignored for the default work-queue.
    pub start: StartPosition,
    /// Visibility lease (ms) a claimed-but-unacked message stays invisible before redelivery.
    /// `None` ⇒ [`Self::DEFAULT_LEASE_MS`].
    pub lease_ms: Option<u64>,
    /// Max delivery attempts before a message is dead-lettered. `None` ⇒ [`Self::DEFAULT_MAX_ATTEMPTS`].
    pub max_attempts: Option<u32>,
    /// Max messages leased per claim (the pull batch). `None` ⇒ the transport's default, clamped to
    /// `[1, `[`Self::MAX_BATCH`]`]`.
    pub max_batch: Option<usize>,
    /// Most leased-but-unacked messages a connection may hold at once (back-pressure for a slow
    /// consumer — used by (b)/(d)). `None` ⇒ unbounded (only `max_batch` per claim bounds it).
    pub max_ack_pending: Option<usize>,
    /// Redelivery backoff (ms) held between explicit-nack retries (`backoff_ms × attempts`). `None`/`0`
    /// ⇒ immediate redelivery.
    pub backoff_ms: Option<u64>,
    /// Retention (ms) a grouped topic's fan-out log is kept for slow/absent groups. `None` ⇒
    /// [`Self::DEFAULT_RETENTION_MS`]. Only meaningful for a grouped consumer.
    pub retention_ms: Option<u64>,
}

impl SubscriptionParams {
    /// Default visibility lease (ms) — mirrors the messaging-shim's `DEFAULT_LEASE_MS`.
    pub const DEFAULT_LEASE_MS: u64 = 30_000;
    /// Default dead-letter threshold — mirrors the messaging-shim's `DEFAULT_MAX_ATTEMPTS`.
    pub const DEFAULT_MAX_ATTEMPTS: u32 = 5;
    /// Default per-claim batch for a STREAM/SINK (per-tick) transport — mirrors [`ConsumerConfig`]'s
    /// `max_batch` default.
    pub const DEFAULT_MAX_BATCH: usize = 16;
    /// Default per-claim batch for a PULL transport (long-poll claim / the shim's claim): lease ONE —
    /// mirrors the messaging-shim's `DEFAULT_CLAIM_MAX`.
    pub const DEFAULT_CLAIM_BATCH: usize = 1;
    /// Hard cap on a single claim's batch size — mirrors the messaging-shim's `MAX_CLAIM_MAX`, so a
    /// greedy/buggy consumer cannot pull an unbounded response body in one call.
    pub const MAX_BATCH: usize = 1024;
    /// Default fan-out retention (ms): 24 h — mirrors [`ConsumerConfig`]'s `retention_ms` default.
    pub const DEFAULT_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;
    /// L-4: hard cap on a request-/config-supplied **visibility lease** (1 h). A client-chosen lease
    /// holds a claimed message invisible until it expires, so an unbounded `lease_ms` would let a
    /// consumer (long-poll / stream / webhook) strand its own messages from redelivery for arbitrarily
    /// long. Clamped to `[1, MAX_LEASE_MS]` at the one shared [`resolve`](Self::resolve) site, so every
    /// transport inherits the bound.
    pub const MAX_LEASE_MS: u64 = 60 * 60 * 1000;
    /// L-4: hard cap on the request-/config-supplied **dead-letter threshold**. Bounds the redelivery
    /// amplification of one poison message — an unbounded `max_attempts` would effectively defeat the
    /// DLQ (a message redelivered billions of times before it is ever quarantined). Also the N2 clamp
    /// for a webhook sink (which resolves through this same site).
    pub const MAX_MAX_ATTEMPTS: u32 = 100;
    /// L-4: hard cap on a request-/config-supplied **`max_ack_pending`** (outstanding-unacked per
    /// connection). Bounds a slow consumer's leased-but-unacked set; `None` stays unbounded-by-this
    /// (the per-claim batch — itself clamped to [`MAX_BATCH`] — bounds a single claim regardless).
    pub const MAX_ACK_PENDING: usize = 100_000;

    /// Resolve with the STREAM/SINK batch default ([`Self::DEFAULT_MAX_BATCH`]).
    pub fn resolve(&self) -> ResolvedSubscription {
        self.resolve_with_default_batch(Self::DEFAULT_MAX_BATCH)
    }

    /// Resolve the raw, optional knobs into concrete values, applying the server caps + defaults.
    /// `default_batch` is the batch used when `max_batch` is absent (a PULL transport passes
    /// [`Self::DEFAULT_CLAIM_BATCH`]; a per-tick transport passes [`Self::DEFAULT_MAX_BATCH`]); the
    /// resolved batch is ALWAYS clamped to `[1, `[`Self::MAX_BATCH`]`]`, exactly as the shim clamps.
    pub fn resolve_with_default_batch(&self, default_batch: usize) -> ResolvedSubscription {
        ResolvedSubscription {
            group: self.group.clone(),
            start: self.start,
            // L-4: clamp the client-supplied lease to `[1, MAX_LEASE_MS]` (no 0-lease churn, no
            // arbitrarily-long self-stranding).
            lease_ms: self
                .lease_ms
                .unwrap_or(Self::DEFAULT_LEASE_MS)
                .clamp(1, Self::MAX_LEASE_MS),
            max_batch: self
                .max_batch
                .unwrap_or(default_batch)
                .clamp(1, Self::MAX_BATCH),
            // L-4 / N2: clamp the dead-letter threshold so one poison message can't be redelivered an
            // unbounded number of times before it quarantines.
            max_attempts: self
                .max_attempts
                .unwrap_or(Self::DEFAULT_MAX_ATTEMPTS)
                .min(Self::MAX_MAX_ATTEMPTS),
            // L-4: a request-set outstanding-unacked cap is clamped to a sane max; `None` stays
            // unbounded-by-this (the per-claim batch still bounds a single claim).
            max_ack_pending: self.max_ack_pending.map(|c| c.min(Self::MAX_ACK_PENDING)),
            backoff_ms: self.backoff_ms.unwrap_or(0),
            retention_ms: self.retention_ms.unwrap_or(Self::DEFAULT_RETENTION_MS),
        }
    }
}

/// The concrete, server-clamped subscription knobs [`SubscriptionParams::resolve`] produces — every
/// field is a definite value (no `Option`), ready to drive `Messaging::claim_grouped` / `ack` /
/// `nack_after`. `lease_ms` is milliseconds (the transport converts to a `Duration` at the call).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSubscription {
    /// The consumer group (`""` = the default work-queue).
    pub group: String,
    /// New-group start cursor.
    pub start: StartPosition,
    /// Visibility lease, milliseconds.
    pub lease_ms: u64,
    /// Messages leased per claim (clamped to `[1, MAX_BATCH]`).
    pub max_batch: usize,
    /// Dead-letter threshold.
    pub max_attempts: u32,
    /// Outstanding-unacked cap per connection (`None` = unbounded), for (b)/(d) back-pressure.
    pub max_ack_pending: Option<usize>,
    /// Explicit-nack redelivery backoff, milliseconds (`0` = immediate).
    pub backoff_ms: u64,
    /// Fan-out retention, milliseconds.
    pub retention_ms: u64,
}

/// A **webhook sink** (PLAN-messaging-consumer-delivery, increment d): a host-run pseudo-consumer
/// that drains a project-bus topic and delivers each message as an outbound **signed POST** to a
/// sealed, SSRF-confined destination. The POST IS the delivery — an HTTP `2xx` acks the message
/// (deleted for good), a non-`2xx` / timeout nacks it (held `backoff_ms × attempts` before
/// redelivery), and `max_attempts` dead-letters it: the SAME durable claim / lease / ack / nack / DLQ
/// core every consumer rides ([`crate::messaging`-less here, but the server's `Messaging` trait]),
/// with no new durability primitive.
///
/// **ONE record type, TWO registration paths** (owner decision): a runtime
/// `PUT`/`DELETE /api/projects/{proj}/bus/sinks/{name}` (`Messaging·Admin`-gated) persisted in the
/// control-plane KV, AND a config-declared [`DeployConfig::webhook_sinks`] block activated on deploy.
/// Both deserialize into THIS type and run the SAME [`Self::validate`] — the logic is never
/// duplicated.
///
/// **Secrets never inline.** `url_secret` / `sign_secret` are sealed `boatramp:<name>` references into
/// the sink's PROJECT secret store, resolved host-side at delivery time; the raw URL never rides a
/// request body and is never logged. There is deliberately **no `allow_private`** field — relaxing
/// the SSRF floor is an operator-only posture (as on the node-health webhook), never consumer-settable,
/// so a sink can NEVER be pointed at a private / loopback / cloud-metadata address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookSink {
    /// The sink name — a valid resource slug, unique within the project. Authoritative from the URL
    /// path on the runtime surface; the record key on the config surface.
    pub name: String,
    /// The project-bus topic to drain (`"<topic>"`, or a slashed `"orders/created"`). Namespaced to
    /// `{project}/bus/<topic>` host-side from the TRUSTED project, never a client-supplied project.
    pub topic: String,
    /// Durable fan-out lane (own cursor / lease / DLQ). Empty ⇒ the default competing-consumer
    /// work-queue.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    /// Sealed `boatramp:<name>` reference resolving to the destination URL in the project secret
    /// store. NEVER a plaintext URL (the raw URL never lands in config or a request body, and is
    /// never logged).
    pub url_secret: String,
    /// Per-sink egress allowlist: `host-glob:port` entries the RESOLVED destination MUST match
    /// (register-time AND delivery-time). Modeled on `ConsumerConfig.dynamic_egress_hosts` — HTTPS
    /// only, SSRF-floored, **empty ⇒ deny-all**. An IP-literal destination never matches (names only),
    /// so `169.254.169.254` / RFC1918 / loopback fail the allowlist AND the `is_global_ip` floor.
    pub egress_allow: Vec<String>,
    /// Sealed `boatramp:<name>` reference to the HMAC key the POST body is signed with (per-sink).
    pub sign_secret: String,
    /// Visibility lease (ms) per claimed message. `None` ⇒ the server default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_ms: Option<u64>,
    /// Dead-letter threshold. `None` ⇒ the server default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u32>,
    /// Linear redelivery backoff base (ms): a failed delivery is held `backoff_ms × attempts` before
    /// it is claimable again — the SAME backoff the wasm consumer uses. `None`/`0` ⇒ immediate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_ms: Option<u64>,
    /// Max leased-but-unacked messages outstanding at once (back-pressure, reusing the dispatcher's
    /// `in_flight_count` gate). `None` ⇒ bounded only by the per-claim batch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ack_pending: Option<usize>,
}

impl WebhookSink {
    /// The sealed-secret reference scheme a sink's `url_secret` / `sign_secret` must use (a project
    /// secret, sealed at rest — never a plaintext URL or a host-env ref).
    pub const SEALED_REF_PREFIX: &'static str = "boatramp:";

    /// Validate the record — the SINGLE validation both registration paths run (one record, one
    /// check). Fail-closed on a bad name / topic / secret ref / egress glob, so a misconfigured sink
    /// is a LOUD error at register / apply, never a silent dead or over-broad sink.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !crate::project::is_valid_resource_slug(&self.name) {
            return Err(ConfigError::parse(format!(
                "webhook sink name {:?} is invalid — {}",
                self.name,
                crate::project::INVALID_NAME_REASON
            )));
        }
        let topic = self.topic.trim();
        if topic.is_empty() {
            return Err(ConfigError::parse(format!(
                "webhook sink {:?} has an empty topic",
                self.name
            )));
        }
        // The bus key is `{project}/bus/<topic>`; a `..`-traversal or absolute topic must never escape
        // that prefix (the server re-screens with `validate_object_key`, but catch it loud at apply).
        if topic.starts_with('/') || topic.split('/').any(|seg| seg == ".." || seg == ".") {
            return Err(ConfigError::parse(format!(
                "webhook sink {:?} topic {topic:?} must be a relative bus topic (no leading '/', no \
                 '.'/'..' segments)",
                self.name
            )));
        }
        // N3 (belt-and-suspenders): the topic is echoed into the `X-Boatramp-Topic` delivery header. A
        // control character (e.g. `\n`) cannot currently be injected — the header is set from this
        // already-validated value — but reject it here for cleanliness so a malformed topic never
        // reaches the wire.
        if let Some(bad) = topic.chars().find(|c| c.is_control()) {
            return Err(ConfigError::parse(format!(
                "webhook sink {:?} topic {topic:?} must not contain control characters (found {bad:?})",
                self.name
            )));
        }
        // M-A (N6): the fan-out group (empty ⇒ the default work-queue) keys the per-topic group state,
        // so validate it as a single clean key segment here — refused LOUDLY at register/apply, never
        // a silent cross-topic keyspace collision at drain.
        if !self.group.is_empty()
            && let Err(reason) = crate::project::validate_consumer_group(&self.group)
        {
            return Err(ConfigError::parse(format!(
                "webhook sink {:?} group {:?} is invalid — {reason}",
                self.name, self.group
            )));
        }
        for (field, value) in [
            ("url_secret", &self.url_secret),
            ("sign_secret", &self.sign_secret),
        ] {
            let v = value.trim();
            if v.is_empty() {
                return Err(ConfigError::parse(format!(
                    "webhook sink {:?} needs a non-empty {field} (a sealed `{}<name>` project secret \
                     reference)",
                    self.name,
                    Self::SEALED_REF_PREFIX
                )));
            }
            match v.strip_prefix(Self::SEALED_REF_PREFIX) {
                Some(name) if !name.trim().is_empty() => {}
                _ => {
                    return Err(ConfigError::parse(format!(
                        "webhook sink {:?} {field} {v:?} must be a sealed `{}<name>` project-secret \
                         reference (never a plaintext URL/secret)",
                        self.name,
                        Self::SEALED_REF_PREFIX
                    )));
                }
            }
        }
        // Empty `egress_allow` ⇒ deny-all, which would make the sink deliver NOTHING — a silent dead
        // sink. Require at least one `host-glob:port` destination so the operator declares reach
        // explicitly, then lint each entry's syntax (the SAME lint the consumer `dynamic_egress_hosts`
        // lane runs, so a typo fails loud here, not as a silent never-match at delivery).
        if self.egress_allow.is_empty() {
            return Err(ConfigError::parse(format!(
                "webhook sink {:?} egress_allow is empty (deny-all) — declare at least one \
                 `host-glob:port` destination the sink may POST to",
                self.name
            )));
        }
        validate_dynamic_egress_hosts(&self.egress_allow)?;
        Ok(())
    }

    /// The shared, delivery-transport-agnostic subscription knobs this sink drains with — the SAME
    /// [`SubscriptionParams`] the wasm consumer, long-poll (a), and stream (b) consume, so the sink is
    /// consumer-type-agnostic over the one durable core.
    pub fn subscription(&self) -> SubscriptionParams {
        SubscriptionParams {
            group: self.group.clone(),
            start: StartPosition::default(),
            lease_ms: self.lease_ms,
            max_attempts: self.max_attempts,
            max_batch: None,
            max_ack_pending: self.max_ack_pending,
            backoff_ms: self.backoff_ms,
            retention_ms: None,
        }
    }
}

/// Whether a RESOLVED webhook destination `host:port` is permitted by a `host-glob:port` allowlist —
/// the register-time AND delivery-time allowlist leg of the webhook-sink SSRF confinement (increment
/// d). **Empty ⇒ deny-all** (fail-closed). An IP-literal host NEVER matches (names only — the list can
/// never widen reach to a raw IP; a raw internal IP is refused here AND by the `is_global_ip` floor).
///
/// Mirrors the runtime semantics of the consumer `dynamic_egress_hosts` matcher
/// (`boatramp_handlers::engine::dynamic_egress_host_allowed`) — the SAME `host-glob:port` parse the
/// co-located [`validate_dynamic_egress_entry`] lints — reusing [`crate::gateway::gateway_host_matches`]
/// for the glob (case-insensitive exact / `*.suffix` single-label / `**.suffix` or bare `**`
/// any-suffix). Re-stated at this layer (rather than shared as one fn with the handler engine) because
/// `boatramp-handlers` does not depend on `boatramp-types`.
pub fn egress_host_allowed(entries: &[String], host: &str, port: u16) -> bool {
    // An IP literal never name-matches (names only; brackets tolerated on an IPv6 literal).
    let host_raw = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host_raw.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let host_norm = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host_norm.is_empty() {
        return false;
    }
    for entry in entries {
        // Split the REQUIRED trailing `:<port>` on the LAST colon; a missing / non-numeric port is
        // malformed ⇒ never matches (and is rejected at deploy by `validate_dynamic_egress_entry`).
        let Some((glob, port_s)) = entry.rsplit_once(':') else {
            continue;
        };
        let Ok(entry_port) = port_s.trim().parse::<u16>() else {
            continue;
        };
        if entry_port != port {
            continue;
        }
        if crate::gateway::gateway_host_matches(glob, &host_norm) {
            return true;
        }
    }
    false
}

/// A scheduled invocation of a declared handler route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CronConfig {
    /// Standard 5-field cron schedule.
    pub schedule: String,
    /// Handler route to invoke (must be served by a declared handler).
    pub route: String,
    /// Overlap policy when a previous run is still in flight.
    #[serde(default)]
    pub overlap: Overlap,
    /// Which principal this cron fires as (PLAN-system-principal P2). Default
    /// [`CronRunAs::Unauthenticated`] — today's behavior, an anonymous trigger with no principal.
    /// [`CronRunAs::Deployer`] fires as the class captured from the VERIFIED ACTIVATOR at ACTIVATION
    /// time (stored server-side, per-(project, site), in the `current-principal/<site>` record bound to
    /// the activated deployment id — NOT the global content-addressed deploy metadata, and never
    /// client-supplied): an activator who held the node-global `System·Admin` right ⇒ the system
    /// principal (base-row writes + a system `signed_context` on `emit`), which is how a self-service
    /// cron producer stamps a resolvable context for its downstream consumer. A `deployer` cron whose
    /// site's current deployment was NOT activated by a System·Admin is **refused at fire time** (fail
    /// closed) — a deploy identity carries no in-site tenant, so there is no tenant for it to run as.
    #[serde(default, skip_serializing_if = "CronRunAs::is_default")]
    pub run_as: CronRunAs,
}

/// Cron overlap policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Overlap {
    /// Skip the tick if the previous invocation is still running (default).
    #[default]
    Skip,
    /// Allow concurrent invocations.
    Allow,
}

/// Which principal a [`CronConfig`] fires as (PLAN-system-principal P2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CronRunAs {
    /// Anonymous trigger, no principal (today's behavior; an `own`-scoped handler fails closed).
    #[default]
    Unauthenticated,
    /// Fire as the VERIFIED deployer's captured principal — honored only when that principal is the
    /// system class (a `System·Admin` deployer); refused at fire time otherwise.
    Deployer,
}

impl CronRunAs {
    /// Whether this is the default ([`Unauthenticated`](Self::Unauthenticated)) — for
    /// `skip_serializing_if`, so a pre-P2 config round-trips byte-identically.
    #[must_use]
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Unauthenticated)
    }
}

/// A host-level SSE (or WebSocket) endpoint fanning out messaging topics.
///
/// `#[non_exhaustive]`: construct via [`StreamConfig::builder`] + the builder's setters (or
/// `StreamConfig::default()` + field assignment) so a future field add stays non-breaking for
/// downstream crates (the sibling [`crate::compute::ComputeSpec`] follows the same contract).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct StreamConfig {
    /// Route the SSE (or WebSocket) endpoint is served at.
    pub route: String,
    /// Topics whose messages are broadcast to connected clients (server→client).
    pub topics: Vec<String>,
    /// Serve this route as a **WebSocket** instead of SSE:
    /// the same `topics` fan out server→client, and — bidirectionally — messages
    /// the client sends are published to [`publish_topic`](Self::publish_topic).
    /// Off by default (SSE).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub websocket: bool,
    /// For a `websocket` stream, the (scope-relative) topic that client→server
    /// messages are published to. `None` = the socket is receive-only (client
    /// sends are dropped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_topic: Option<String>,
    /// Publish the client→server frames of a `websocket` stream **ephemerally** to
    /// [`publish_topic`](Self::publish_topic): handed to the topic's live subscribers and never
    /// stored (no queue record, no consumer delivery) — for browser-sent presence and typing
    /// indicators. The same topic, scope, authorization, rate limit and frame-size limit as the
    /// durable inbound publish. Off by default (each frame is durably enqueued). Requires
    /// `websocket: true` and a `publish_topic` (refused at validate otherwise).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub publish_ephemeral: bool,
    /// **Per-connection authorization (#11).** Absent ⇒ the stream is an unauthenticated broadcast of
    /// its (static) `topics` to every connection — today's behavior, backward-compatible. Present ⇒
    /// every connection is authorized BEFORE it attaches, and it receives ONLY the topics it is
    /// authorized for (a non-member is refused `403`; a cross-scope event is never delivered). This is
    /// the streaming analog of the platform's per-request tenancy scoping + session authz.
    ///
    /// When authz is set, `route` captures a per-connection scope with the matcher's `:name` syntax
    /// (e.g. `route: "/events/shared/:mailbox"`), and `topics` reference it with the messaging
    /// `{name}` template syntax (e.g. `topics: ["shared/{mailbox}/events"]`): the captured segment is
    /// substituted into the subscribed topic(s) per connection, so each connection binds to its own
    /// scope. `topics` always bounds the surface — even a `guest_mediated` authz can only return
    /// topics that match a declared template (a compromised guest can't invent a new topic namespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authz: Option<StreamAuthz>,
    /// **Operator-declared CORS origin allowlist for this (host-served) stream.** A native stream has
    /// no guest to emit `Access-Control-*`, so a cross-origin browser `EventSource`/`fetch` to this
    /// route is blocked unless the operator lists the calling origins here. Each entry is an exact
    /// `scheme://host[:port]` origin; a single `"*"` entry permits any origin (still echoed back
    /// specifically, never literal `*`, and always `Vary: Origin` — so it stays cache-safe). Empty
    /// (the default) ⇒ **no CORS headers at all** (same-origin only), so an existing deploy is
    /// byte-for-byte unchanged. The host answers the preflight `OPTIONS` itself and echoes
    /// `Access-Control-Allow-Origin` for a matched origin ONLY — a non-allowlisted origin gets
    /// nothing. By default `Access-Control-Allow-Credentials` is never set (bearer-token auth, not
    /// cookies); see [`Self::cors_allow_credentials`] to opt in for a cookie-auth client. The
    /// allowlist is config, never request-derived.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cors_allowed_origins: Vec<String>,
    /// **Opt-in: also emit `Access-Control-Allow-Credentials: true`** alongside the echoed origin
    /// above, for a cookie-auth (`credentials: "include"`) browser client. A browser requires
    /// `Access-Control-Allow-Credentials: true` on BOTH the preflight and the actual response before
    /// it will let a credentialed cross-origin request through — without it, the browser blocks even
    /// the `OPTIONS` preflight. This is safe to set `true` precisely because `cors_allowed_origins`
    /// never echoes literal `*` alongside it: the matched-origin machinery always echoes the
    /// specific caller origin (even for a `"*"` allowlist entry), and `Access-Control-Allow-Credentials`
    /// is only ever emitted alongside that specific echoed origin — the one combination the Fetch spec
    /// permits for a credentialed request. **Default `false`** (today's behavior, byte-for-byte
    /// unchanged) — credentialed cross-origin is a materially bigger trust grant than a bearer-only
    /// allowlist (a matched origin's cookies ride along), so it is opt-in even when
    /// `cors_allowed_origins` is already set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cors_allow_credentials: bool,
}

impl StreamConfig {
    /// Start building a stream config from its required core — the route it is served at.
    /// Every other field defaults (no topics, SSE not WebSocket, no `publish_topic`, no
    /// `authz`, no CORS allowlist, no credentialed CORS) and is set with the returned
    /// [`StreamConfigBuilder`]'s methods. This is the supported construction path: `StreamConfig` is
    /// `#[non_exhaustive]`, so a downstream crate cannot (and need not) use a struct literal,
    /// and a field added in a later release stays a non-breaking change.
    ///
    /// ```
    /// use boatramp_types::config::StreamConfig;
    ///
    /// // A downstream crate builds a stream with NO struct literal (so a future field add is
    /// // non-breaking). Only the deviations from the defaults are set.
    /// let stream = StreamConfig::builder("/events/:room")
    ///     .topics(vec!["room/{room}/events".into()])
    ///     .build();
    /// assert_eq!(stream.route, "/events/:room");
    /// assert!(!stream.websocket);
    /// assert!(stream.authz.is_none());
    /// ```
    #[must_use]
    pub fn builder(route: impl Into<String>) -> StreamConfigBuilder {
        StreamConfigBuilder {
            inner: Self {
                route: route.into(),
                topics: Vec::new(),
                websocket: false,
                publish_topic: None,
                publish_ephemeral: false,
                authz: None,
                cors_allowed_origins: Vec::new(),
                cors_allow_credentials: false,
            },
        }
    }
}

/// Fluent builder for a [`StreamConfig`] (`StreamConfig::builder(route)`). The route is taken
/// at construction; every other field has a setter and otherwise keeps its documented default.
/// `build()` yields the config. The ergonomic construction path for downstream crates now that
/// [`StreamConfig`] is `#[non_exhaustive]`.
#[derive(Debug, Clone)]
pub struct StreamConfigBuilder {
    inner: StreamConfig,
}

impl StreamConfigBuilder {
    /// Set the topics broadcast to connected clients (server→client).
    #[must_use]
    pub fn topics(mut self, topics: Vec<String>) -> Self {
        self.inner.topics = topics;
        self
    }
    /// Serve this route as a WebSocket instead of SSE.
    #[must_use]
    pub fn websocket(mut self, websocket: bool) -> Self {
        self.inner.websocket = websocket;
        self
    }
    /// Set the client→server publish topic (WebSocket only). `None` ⇒ receive-only.
    #[must_use]
    pub fn publish_topic(mut self, publish_topic: Option<String>) -> Self {
        self.inner.publish_topic = publish_topic;
        self
    }
    /// Publish a `websocket` stream's client frames ephemerally (default `false`); see
    /// [`StreamConfig::publish_ephemeral`].
    #[must_use]
    pub fn publish_ephemeral(mut self, publish_ephemeral: bool) -> Self {
        self.inner.publish_ephemeral = publish_ephemeral;
        self
    }
    /// Set the per-connection authorization strategy. `None` ⇒ unauthenticated broadcast.
    #[must_use]
    pub fn authz(mut self, authz: Option<StreamAuthz>) -> Self {
        self.inner.authz = authz;
        self
    }
    /// Set the operator-declared CORS origin allowlist.
    #[must_use]
    pub fn cors_allowed_origins(mut self, cors_allowed_origins: Vec<String>) -> Self {
        self.inner.cors_allowed_origins = cors_allowed_origins;
        self
    }
    /// Opt in to `Access-Control-Allow-Credentials: true` for a cookie-auth cross-origin client.
    /// Default `false`; see [`StreamConfig::cors_allow_credentials`].
    #[must_use]
    pub fn cors_allow_credentials(mut self, cors_allow_credentials: bool) -> Self {
        self.inner.cors_allow_credentials = cors_allow_credentials;
        self
    }
    /// Finish building the [`StreamConfig`].
    #[must_use]
    pub fn build(self) -> StreamConfig {
        self.inner
    }
}

/// Per-connection authorization strategy for a host [`StreamConfig`] (#11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamAuthz {
    /// **(A) HOST-resolved scope + authorization.** The host verifies the connection's bearer via
    /// `token_claims` (the same primitive handlers / sessions / the data connector use), resolves the
    /// route's dynamic path param(s), and evaluates every [`membership`](Self::Scoped::membership)
    /// check against the verified principal + resolved param(s). The connection attaches only if ALL
    /// checks pass (fail-closed AND); otherwise `403`. The host then subscribes ONLY the resolved,
    /// authorized topic(s) — never the whole `topics` set unscoped.
    Scoped {
        /// Verify + bind the connection's principal (bearer token). Its claims are available to the
        /// membership checks (e.g. a `sub` bound into a SQL predicate).
        token_claims: HandlerGraphqlTokenClaims,
        /// The membership checks — **at least one** required (deny-by-default). Both methods may be
        /// combined, in which case every one must pass.
        membership: Vec<StreamMembership>,
    },
    /// **(B) GUEST-mediated.** The host verifies the principal (when `token_claims` is set), then
    /// invokes the guest `handler` with the principal + the requested path; the guest returns the
    /// per-subscriber topic set (or refuses → `403`). The host confines each returned topic to this
    /// site's scope AND to a declared `topics` template (the ceiling) before subscribing — so the
    /// guest decides *which* authorized scopes, never a new namespace. Use this when membership can't
    /// reduce to a claim or a SQL predicate (arbitrary app logic).
    GuestMediated {
        /// Optional principal binding passed to the guest authorizer. `None` ⇒ the guest authorizes
        /// from the raw request alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token_claims: Option<HandlerGraphqlTokenClaims>,
        /// The **bare name of a deployed TOP-LEVEL function** — the invoke target the host calls once
        /// per subscribe to authorize the connection and return its topic set. This is NOT a route
        /// path and NOT `<site>/<name>`: it is resolved through the invoke runtime (the same name
        /// space `boatramp function deploy <name> <component.wasm>` and a top-level `functions:` block
        /// write), never a site `routing.handlers` route (a routed handler has no invocable function
        /// record). Deploy the authorizer function BEFORE activating the stream — activation refuses a
        /// stream whose `handler` names no resolvable function (else every subscribe would 503).
        handler: String,
        /// **Opt-in per-connection cap** on how many distinct topics the guest authorizer may grant
        /// one connection, enforced AFTER the returned set is confined to the declared `topics`
        /// templates. `None` ⇒ **unlimited** (the default — existing deploys are unchanged). `Some(n)`
        /// refuses the connection (fail-closed, before any subscribe) if the confined set exceeds `n`
        /// — a defense-in-depth resource guard within the trusted-guest model, so a bug/compromise in
        /// the authorizer can't fan one connection out to an unbounded number of hub subscriptions.
        /// The host never silently truncates — an over-returning authorizer is loud. `Some(0)` is
        /// nonsensical (it would refuse every connection) and is rejected at validate. Only meaningful
        /// here: a `Scoped` stream's topic set is already host-bounded by its membership checks.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_topics_per_connection: Option<u32>,
    },
}

/// One membership check for a [`StreamAuthz::Scoped`] stream (#11). Both methods ship; a stream may
/// use either or both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StreamMembership {
    /// **(A-i) Claim-based.** A verified-token claim enumerates the scope values the principal may
    /// join; the resolved route param `param` must appear in claim `claim` (a string array, or a
    /// single / comma-separated string). No database round-trip.
    Claim {
        /// The route path param whose resolved value must be authorized (e.g. `mailbox`).
        param: String,
        /// The verified-token claim holding the allowed values for that param.
        claim: String,
    },
    /// **(A-ii) SQL-predicate.** Membership holds iff a parameterized query against the site's managed
    /// database returns at least one row. `$name` placeholders bind the verified claim `name` OR the
    /// resolved route param `name` as query PARAMETERS — never string-interpolated (no injection).
    /// Example: `SELECT 1 FROM mailbox_members WHERE mailbox = $mailbox AND subject = $sub`.
    Sql {
        /// The managed database to query (the site's default database if empty).
        #[serde(default, skip_serializing_if = "String::is_empty")]
        source: String,
        /// The membership predicate (returns ≥1 row ⇒ member).
        query: String,
    },
}

/// The `{name}` placeholders a topic/publish template references — matches the serve-side
/// `substitute_template` ( `{` to the next `}` ). Borrowed from `s`.
fn template_names(s: &str) -> impl Iterator<Item = &str> {
    let mut rest = s;
    std::iter::from_fn(move || {
        let open = rest.find('{')?;
        let after = &rest[open + 1..];
        let close = after.find('}')?;
        let name = &after[..close];
        rest = &after[close + 1..];
        Some(name)
    })
}

/// The `$name` placeholders a membership SQL predicate references — matches the serve-side
/// `bind_named_params` (`$` + an alpha/`_` start, then alphanumerics/`_`). Borrowed from `query`.
fn sql_dollar_names(query: &str) -> impl Iterator<Item = &str> {
    let bytes = query.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < bytes.len() {
            if bytes[i] == b'$'
                && query[i + 1..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                let name = &query[start..j];
                i = j;
                return Some(name);
            }
            i += 1;
        }
        None
    })
}

/// Whether a scoped stream's `token_claims` carries a usable JWKS source (single-issuer `jwks_env` /
/// `jwks_url`, or the multi-issuer `issuer_trust` + `jwks`) — without one, bearer verification can
/// never succeed and every connection 401s at runtime.
fn token_claims_has_jwks_source(tc: &HandlerGraphqlTokenClaims) -> bool {
    tc.jwks_env.is_some()
        || tc.jwks_url.is_some()
        || (tc.issuer_trust.is_some() && tc.jwks.is_some())
}

/// A **duplex, resumable session** route (`PLAN-session-primitive`): a long-lived,
/// client-addressable, bidirectional channel served by a guest component's `session-handler`
/// export, which the host re-enters per inbound frame (mechanism B). The host opens the session on
/// `route` (SSE-out + POST-in), binds the verified principal, buffers/orders outbound frames with
/// resume-from-cursor, and persists a resumable checkpoint. Frames are opaque bytes. Unlike a
/// [`StreamConfig`] (host-only pub/sub fan-out), a session runs guest code and carries a backchannel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SessionConfig {
    /// Route the session is opened at (the client `GET`s it for the SSE stream and `POST`s inbound
    /// frames to it). Matcher syntax, like a handler route.
    pub route: String,
    /// Path to the session component `.wasm` within the deployment (exports `session-handler`).
    pub component: String,
    /// Requested capabilities (interface names; see `KNOWN_IMPORTS`). A session handler declares
    /// `session` plus whatever `sql`/`orm`/`invoke`/… it uses per frame.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<String>,
    /// Optional resource limits (capped by site config at activation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<HandlerLimits>,
    /// Static environment variables (never secrets).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Function-to-function invoke allowlist (same contract as a handler's `invoke_targets`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invoke_targets: Vec<String>,
    /// Declared `bus:` stats-topic templates for the read-only `messaging-stats` capability (same
    /// contract as [`HandlerConfig::stats_topics`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stats_topics: Vec<String>,
    /// Per-component **outbound-TCP allowlist** for the gated `wasi:sockets` capability (same
    /// contract as [`HandlerConfig::egress_allowlist`]): the `host:port` / `ip:port` / `CIDR:port`
    /// targets this session's component may `connect` to. **Empty ⇒ deny-all.** `connect`-only,
    /// posture-gated (`allow_guest_tcp_egress`), SSRF-floored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub egress_allowlist: Vec<String>,
    /// Per-component **dynamic egress host allowlist** for this session component's host-mediated
    /// `tcp-egress` runtime-resolved-host dial (same contract as
    /// [`HandlerConfig::dynamic_egress_hosts`]): the `host-glob:port` targets whose NAME the guest may
    /// dial via `connect-tls` at runtime, host-authoritative, **empty ⇒ deny-all**, HTTPS-only +
    /// SSRF-floored + DNS-rebind-choked, posture-gated by `allow_guest_dynamic_egress`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_egress_hosts: Vec<String>,
    /// Per-component **writable-zone allowlist** for the gated `dns-publish` capability (same contract
    /// as [`HandlerConfig::dns_publish_zones`]): the authorized zone-suffix globs this session's
    /// component may WRITE DNS records under (own name only). **Empty ⇒ deny-all.** Posture-gated
    /// (`allow_guest_dns_publish`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_publish_zones: Vec<String>,
    /// Per-component **runtime-registerable zone-root allowlist** for the RUNTIME per-tenant
    /// `dns-publish` credential path (same contract as [`HandlerConfig::dynamic_dns_zones`], cap-req
    /// #31). **Empty ⇒ deny-all.** Posture-gated (`allow_guest_dynamic_dns_publish`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_dns_zones: Vec<String>,
    /// Per-session approved **NS-target allowlist** for a sub-zone `NS` delegation (same contract as
    /// [`HandlerConfig::dns_publish_ns_targets`]): the authorized nameserver targets a sub-zone NS this
    /// session writes may point to, consulted only under the `allowlist` NS posture. **Empty ⇒
    /// deny-all.** Does not affect any non-NS record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_publish_ns_targets: Vec<String>,
    /// In-site tenancy decision for this session's `sql`/`orm` (Dimension 0). Resolved once at
    /// **open** from the verified source and carried across every re-entry, so a frame-triggered
    /// query is host-scoped identically to a normal handler. Absent ⇒ plain (project = database).
    #[serde(
        default,
        deserialize_with = "crate::tenancy::de_opt_tenancy",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenancy: Option<crate::tenancy::Tenancy>,
    /// JWKS/issuer verifying the app bearer for a `token`-sourced tenant (same as a function's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_claims: Option<HandlerGraphqlTokenClaims>,
}

/// Site-scoped, mutable configuration stored in the KV (not in the manifest).
///
/// Carries domains (virtualhost routing) and visitor access control; TLS,
/// previews, and retention land with their respective workstreams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SiteConfig {
    /// Schema version, pinned at [`crate::SCHEMA_VERSION`].
    pub version: u32,
    /// Hostnames this site answers to.
    pub domains: DomainConfig,
    /// Transport security: HTTPS redirect + HSTS (site tier).
    #[serde(default)]
    pub security: SecurityConfig,
    /// Visitor access control (basic auth, IP rules, rate limiting).
    #[serde(default)]
    pub access: crate::access::AccessConfig,
    /// WebAssembly handler caps + import allowlist (site-scoped).
    /// `None` = handlers disabled for the site.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handlers: Option<HandlersSiteConfig>,
    /// On-the-fly response compression. Off by default;
    /// complements the precompressed-variant path for dynamic/unvaried responses.
    #[serde(default, skip_serializing_if = "CompressionConfig::is_default")]
    pub compression: CompressionConfig,
    /// Reverse-proxy gateway for publishing private services.
    /// `None` = no gateway routes. Declaring an upstream here is what authorizes
    /// reaching a private address (the SSRF guard stays public-only otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<crate::gateway::GatewayConfig>,
    /// The site operator's ceilings on what the PROJECT gateway tier (`project.cfg`) may declare under
    /// this site (two-tier gateway, cap-req 0.37.0): max project upstreams, max per-upstream backend
    /// fan-out, and a project raw-target egress-host allowlist. Default (all unset) ⇒ no site ceiling
    /// (the public-only IP bright line + the node-absolute posture allowlist still apply).
    #[serde(
        default,
        skip_serializing_if = "crate::gateway::GatewaySiteCaps::is_empty"
    )]
    pub gateway_caps: crate::gateway::GatewaySiteCaps,
}

impl Default for SiteConfig {
    fn default() -> Self {
        Self {
            version: crate::SCHEMA_VERSION,
            domains: DomainConfig::default(),
            security: SecurityConfig::default(),
            access: crate::access::AccessConfig::default(),
            handlers: None,
            compression: CompressionConfig::default(),
            gateway: None,
            gateway_caps: crate::gateway::GatewaySiteCaps::default(),
        }
    }
}

/// On-the-fly compression policy. Opt-in: compresses a
/// response *only* when it has no precompressed variant / existing
/// `Content-Encoding`, its type is compressible, and (when known) its length is
/// at least `min_size`. Credentialed responses are skipped (BREACH safety).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompressionConfig {
    /// Master toggle (default off).
    pub enabled: bool,
    /// Don't compress a response whose `Content-Length` is below this (bytes).
    /// Streaming responses with no declared length are always eligible.
    pub min_size: u64,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_size: 1024,
        }
    }
}

impl CompressionConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Site-scoped handler policy: the capability allowlist and resource caps that
/// a deployment's requested handler config is intersected against at
/// activation (deny by default).
///
/// `#[non_exhaustive]`: construct via [`HandlersSiteConfig::builder`] + the builder's setters (or,
/// in-crate, `HandlersSiteConfig::default()` + field assignment) so a future field add stays
/// non-breaking for downstream crates (the sibling [`StreamConfig`] / [`crate::compute::ComputeSpec`]
/// follow the same contract). v0.75.0 added the runtime egress overlay (`egress_allow`); sealing this
/// long-published struct is itself breaking (forbids cross-crate struct literals even with
/// `..Default`), landed with the builder + the construction-site migration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct HandlersSiteConfig {
    /// Whether handlers run for this site at all.
    pub enabled: bool,
    /// Interfaces handlers on this site may import (subset of `KNOWN_IMPORTS`).
    pub allow_imports: Vec<String>,
    /// Cap on per-handler memory (MiB).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_memory_mb: Option<u32>,
    /// Cap on per-handler timeout (ms).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_timeout_ms: Option<u32>,
    /// Cap on concurrent invocations for the site.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<u32>,
    /// Cap on per-handler CPU **fuel** (instruction-count proxy). A per-handler
    /// `fuel` may only lower this, never raise it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_fuel: Option<u64>,
    /// Env-var name → secret reference, injected at instantiation (the value is
    /// a backend reference, resolved server-side — never a literal secret here).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub secrets: BTreeMap<String, String>,
    /// Named aliases (besides the live/current deployment) whose deployments
    /// also run **background work** — consumers and crons. The
    /// current deployment always runs background work; previews never do. Empty
    /// by default, so only the current deployment is background-active. Each
    /// listed alias gets its own topic namespace (`{site}/{alias}/…`), isolated
    /// from the live one (e.g. opt `staging` in).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub background_aliases: Vec<String>,
    /// Cap on concurrent SSE stream connections for the site.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_stream_connections: Option<u32>,
    /// Cap on captured guest log lines per second for the site, so a noisy guest
    /// can't flood the log sink. Lines over the cap are
    /// dropped (counted). `None` = the server default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_log_rate: Option<u32>,
    /// Opt **out** of capturing the site's guest `stdout`/`stderr` + `wasi:logging`. Capture is
    /// **on by default** (served via the logs endpoint + SSE tail, mirrored to `serve.log`); set
    /// this `true` to disable it — e.g. when a guest's output may carry secrets/PII. When
    /// disabled, the guest's stdio is discarded and never reaches the store, the logs API, or
    /// `serve.log`. (Inverted so the default — capture on — matches `Default`.)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_log_capture: bool,
    /// Edge response cache. Off unless present + `enabled`. When on, a
    /// cacheable `GET`/`HEAD` response the handler opts in via
    /// `Cache-Control: max-age=…` is stored and served for later identical
    /// requests **without re-instantiating the handler**. Never caches a private
    /// response (`no-store`/`private`, `Set-Cookie`, `Vary: *`, or an
    /// `Authorization` request without `public`/`s-maxage`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<HandlerCacheConfig>,
    /// GraphQL edge query-guard. Off unless present + `enabled`. When on, an
    /// incoming GraphQL operation is parsed at the edge and rejected **before the
    /// handler runs** if it exceeds the depth or complexity limit, or (unless
    /// allowed) is a schema-introspection query. Defense-in-depth over the fuel cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql: Option<HandlerGraphqlConfig>,
    /// Browser cookie session auth. Off unless present. When set, a request with the named
    /// cookie but **no** `Authorization` header is authenticated from the cookie value: it
    /// becomes the app bearer token everywhere the header bearer already flows (managed
    /// handlers, the GraphQL edge, the data connector, invoked functions, `graphql::run`). The
    /// `Authorization` header always wins, so API clients are unaffected. boatramp **only reads**
    /// the cookie — the app's auth handler issues + refreshes it. Set it `HttpOnly; Secure;
    /// SameSite=Lax` (Lax is a CSRF requirement — the browser half of the defense) with a
    /// `__Host-` name prefix; and keep cookie-auth `GET`/`HEAD` handlers side-effect-free (a
    /// same-origin top-level navigation passes the CSRF gate). A cookie-authenticated request is
    /// CSRF-checked: same-origin always passes, and `allowed_origins` adds any cross-origins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_auth: Option<CookieAuthConfig>,
    /// Site-level in-site tenancy decision (Dimension 0) — the **ceiling** for this site's
    /// handlers' `sql`/`orm` access. A per-function [`crate::function::FunctionConfig::tenancy`]
    /// may narrow within it but not widen it (e.g. a site pinned to `read: own` can't be raised
    /// to `all` by a function). Absent ⇒ *undeclared* (refused under `multi-tenant`, treated as
    /// `Disabled` under single-tenant/dev).
    #[serde(
        default,
        deserialize_with = "crate::tenancy::de_opt_tenancy",
        skip_serializing_if = "Option::is_none"
    )]
    pub tenancy: Option<crate::tenancy::Tenancy>,
    /// **Site-level enablement of per-route ceiling exceptions** (task #470, key 1 of the three-key
    /// model). Default `false`. Set NEXT TO the site [`tenancy`](Self::tenancy) ceiling, this is the
    /// baseline-definer affirmatively permitting routes to exceed its own baseline. While `false`,
    /// EVERY route's [`Tenancy::Scoped::exceed_site_ceiling`](crate::tenancy::Tenancy::Scoped) token
    /// is inert — a widening still fails closed. Turning it on unlocks nothing by itself (a route
    /// must ALSO carry the token, and `all` still needs the operator posture). Keeping it default
    /// `false` gives an honest one-line audit: a site with `allow_ceiling_exceptions = false` is
    /// provably exception-free without scanning every route, and exceptions require a conscious
    /// site-level decision rather than route-by-route sprinkling.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_ceiling_exceptions: bool,
    /// **Runtime-editable, operator-managed per-workload egress overlay** (PLAN-egress-runtime-authz,
    /// roadmap #12). The `handlers.secrets` analog for outbound TCP: a per-workload set of ADDITIONAL
    /// static `host:port` / `ip:port` / `CIDR:port` targets — the SAME grammar as
    /// [`HandlerConfig::egress_allowlist`] — that are **unioned** onto that workload's deploy-time
    /// `egress_allowlist` at dispatch, so a per-customer host known only at RUNTIME
    /// (`imap.gstruct.com:993`) can be reached without a redeploy. The map key is the workload's
    /// dispatch identity: a handler's (or cron-routed handler's) `route`, or a consumer's `topic`;
    /// only the named workload gets the extra hosts (least-privilege parity with the per-handler
    /// deploy field). Set via the authenticated control-plane `PUT /api/sites/{site}/config` — the
    /// SAME path that edits `secrets` — so it is **host-authoritative, NEVER guest-supplied at dial**.
    ///
    /// **Additive-only / reach-not-authority.** The overlay only widens WHICH global `host:port`s an
    /// already-granted, posture-ON workload may reach. It does NOT grant `wasi:sockets`, does NOT flip
    /// the node posture, and does NOT relax the dial-time gate: every entry still passes the UNCHANGED
    /// [`crate::access::is_global_ip`] SSRF floor + the resolve-then-compare-peer static matcher +
    /// the DNS-rebind pin at dial, so an internal/metadata/RFC1918/loopback entry is still refused.
    /// **Empty ⇒ no overlay** (byte-identical to the deploy allowlists alone; deny-all if those are
    /// also empty — the union of two empty allowlists is empty). The matched entries feed only the
    /// STATIC matcher, consulted on BOTH `connect-tls` AND `connect-plaintext` (so plaintext POP3 and
    /// IMAPS are both covered); the dynamic/glob runtime-host path is unchanged (TLS-only, deploy-set).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub egress_allow: BTreeMap<String, Vec<String>>,
}

impl HandlersSiteConfig {
    /// Start building a site handler policy. Every field defaults (handlers off, no caps, empty
    /// allowlists/overlays) and is set with the returned [`HandlersSiteConfigBuilder`]'s methods.
    /// This is the supported construction path now that `HandlersSiteConfig` is `#[non_exhaustive]`:
    /// a downstream crate cannot use a struct literal (so a later field add stays non-breaking), and
    /// in-crate code may still use `Default::default()` + field assignment.
    ///
    /// ```
    /// use boatramp_types::config::HandlersSiteConfig;
    ///
    /// let cfg = HandlersSiteConfig::builder()
    ///     .enabled(true)
    ///     .allow_imports(vec!["wasi:keyvalue".into()])
    ///     .build();
    /// assert!(cfg.enabled);
    /// assert!(cfg.egress_allow.is_empty());
    /// ```
    #[must_use]
    pub fn builder() -> HandlersSiteConfigBuilder {
        HandlersSiteConfigBuilder {
            inner: Self::default(),
        }
    }

    /// The EFFECTIVE static outbound-TCP allowlist for one workload: the deploy-time slice
    /// (`deploy`) unioned with the runtime-editable overlay registered for `workload`
    /// ([`Self::egress_allow`], PLAN-egress-runtime-authz #12). The union is the ONLY sound merge of
    /// two allowlists — it preserves `empty ⇒ deny-all` (the union of two empties is empty) and is
    /// strictly additive: it widens WHICH `host:port`s are reachable, never relaxes the dial-time gate
    /// or the SSRF floor (the caller feeds the result to the UNCHANGED `resolve_and_gate_tcp_egress`).
    ///
    /// Host-authoritative: both inputs are control-plane config (the deploy manifest and the
    /// authenticated site-config PUT) — never guest-supplied. **Absent or empty overlay ⇒ the deploy
    /// slice verbatim** (byte-identical to pre-overlay behavior; the dispatch attach guard
    /// `!allowlist.is_empty()` is unchanged). Deploy entries are preserved in order; overlay entries
    /// not already present are appended (a duplicate is a harmless no-op the matcher dedups anyway).
    #[must_use]
    pub fn effective_egress_allowlist(&self, workload: &str, deploy: &[String]) -> Vec<String> {
        let Some(extra) = self.egress_allow.get(workload).filter(|e| !e.is_empty()) else {
            // No overlay for this workload ⇒ no change (byte-identical to the deploy slice).
            return deploy.to_vec();
        };
        let mut effective = deploy.to_vec();
        for host in extra {
            if !effective.iter().any(|e| e == host) {
                effective.push(host.clone());
            }
        }
        effective
    }

    /// Validate every entry of the runtime egress overlay ([`Self::egress_allow`]) at the PUT
    /// chokepoint, fail-closed-loud (PLAN-egress-runtime-authz #12, the `WebhookSink::validate`
    /// discipline): a malformed `host:port` is a loud rejection, never a silently-stored
    /// never-match. Each entry uses the SAME `host|ip|cidr:port` grammar the static matcher
    /// (`boatramp-handlers::engine::tcp_egress_allowed`) consumes.
    pub fn validate_egress_overlay(&self) -> Result<(), ConfigError> {
        for (workload, hosts) in &self.egress_allow {
            for entry in hosts {
                if let Err(e) = validate_static_egress_entry(entry) {
                    return Err(ConfigError::parse(format!(
                        "handlers.egress_allow[{workload:?}]: {e}"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Fluent builder for a [`HandlersSiteConfig`] (`HandlersSiteConfig::builder()`). Every field has a
/// setter and otherwise keeps its documented default; `build()` yields the config. The ergonomic
/// construction path for downstream crates now that [`HandlersSiteConfig`] is `#[non_exhaustive]`.
#[derive(Debug, Clone)]
pub struct HandlersSiteConfigBuilder {
    inner: HandlersSiteConfig,
}

impl HandlersSiteConfigBuilder {
    /// Whether handlers run for this site at all.
    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.inner.enabled = enabled;
        self
    }
    /// Interfaces handlers on this site may import (subset of `KNOWN_IMPORTS`).
    #[must_use]
    pub fn allow_imports(mut self, allow_imports: Vec<String>) -> Self {
        self.inner.allow_imports = allow_imports;
        self
    }
    /// Cap on per-handler memory (MiB).
    #[must_use]
    pub fn max_memory_mb(mut self, max_memory_mb: Option<u32>) -> Self {
        self.inner.max_memory_mb = max_memory_mb;
        self
    }
    /// Cap on per-handler timeout (ms).
    #[must_use]
    pub fn max_timeout_ms(mut self, max_timeout_ms: Option<u32>) -> Self {
        self.inner.max_timeout_ms = max_timeout_ms;
        self
    }
    /// Cap on concurrent invocations for the site.
    #[must_use]
    pub fn max_concurrency(mut self, max_concurrency: Option<u32>) -> Self {
        self.inner.max_concurrency = max_concurrency;
        self
    }
    /// Cap on per-handler CPU fuel.
    #[must_use]
    pub fn max_fuel(mut self, max_fuel: Option<u64>) -> Self {
        self.inner.max_fuel = max_fuel;
        self
    }
    /// Env-var name → secret reference, injected at instantiation.
    #[must_use]
    pub fn secrets(mut self, secrets: BTreeMap<String, String>) -> Self {
        self.inner.secrets = secrets;
        self
    }
    /// Named aliases (besides the live deployment) that also run background work.
    #[must_use]
    pub fn background_aliases(mut self, background_aliases: Vec<String>) -> Self {
        self.inner.background_aliases = background_aliases;
        self
    }
    /// Cap on concurrent SSE stream connections for the site.
    #[must_use]
    pub fn max_stream_connections(mut self, max_stream_connections: Option<u32>) -> Self {
        self.inner.max_stream_connections = max_stream_connections;
        self
    }
    /// Cap on captured guest log lines per second for the site.
    #[must_use]
    pub fn max_log_rate(mut self, max_log_rate: Option<u32>) -> Self {
        self.inner.max_log_rate = max_log_rate;
        self
    }
    /// Opt OUT of capturing the site's guest `stdout`/`stderr` + `wasi:logging`.
    #[must_use]
    pub fn disable_log_capture(mut self, disable_log_capture: bool) -> Self {
        self.inner.disable_log_capture = disable_log_capture;
        self
    }
    /// Edge response cache config.
    #[must_use]
    pub fn cache(mut self, cache: Option<HandlerCacheConfig>) -> Self {
        self.inner.cache = cache;
        self
    }
    /// GraphQL edge query-guard config.
    #[must_use]
    pub fn graphql(mut self, graphql: Option<HandlerGraphqlConfig>) -> Self {
        self.inner.graphql = graphql;
        self
    }
    /// Browser cookie session auth config.
    #[must_use]
    pub fn cookie_auth(mut self, cookie_auth: Option<CookieAuthConfig>) -> Self {
        self.inner.cookie_auth = cookie_auth;
        self
    }
    /// Site-level in-site tenancy ceiling (Dimension 0).
    #[must_use]
    pub fn tenancy(mut self, tenancy: Option<crate::tenancy::Tenancy>) -> Self {
        self.inner.tenancy = tenancy;
        self
    }
    /// Site-level enablement of per-route ceiling exceptions (task #470).
    #[must_use]
    pub fn allow_ceiling_exceptions(mut self, allow_ceiling_exceptions: bool) -> Self {
        self.inner.allow_ceiling_exceptions = allow_ceiling_exceptions;
        self
    }
    /// Runtime-editable per-workload egress overlay (PLAN-egress-runtime-authz #12).
    #[must_use]
    pub fn egress_allow(mut self, egress_allow: BTreeMap<String, Vec<String>>) -> Self {
        self.inner.egress_allow = egress_allow;
        self
    }
    /// Finish building the [`HandlersSiteConfig`].
    #[must_use]
    pub fn build(self) -> HandlersSiteConfig {
        self.inner
    }
}

/// Browser cookie session auth for a site (see [`HandlersSiteConfig::cookie_auth`]). boatramp
/// only **reads** the cookie; the app sets it. The cookie value is the app bearer token, opaque
/// to boatramp (the app's own `Authorizer` / OIDC config verifies it, exactly as for a header
/// bearer).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CookieAuthConfig {
    /// The cookie whose value is used as the bearer when no `Authorization` header is present.
    pub cookie_name: String,
    /// The **additional cross-origin** CSRF allowlist. A **same-origin** request (its `Origin`
    /// authority equals the request's own `Host`) is always allowed — a page calling its own
    /// origin, the normal SPA case, is definitionally CSRF-safe. This list adds the *other*
    /// origins a browser app served from a **different** origin than this API may come from; each
    /// entry is a scheme+host[+port] origin, e.g. `https://app.example.com`. A cross-origin
    /// request whose `Origin` (or, absent that, `Referer`) is not same-origin and **not** listed
    /// is rejected. **Empty ⇒ same-origin only** — the common case needs no configuration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_origins: Vec<String>,
}

/// Per-site GraphQL edge query-guard tuning (see [`HandlersSiteConfig::graphql`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HandlerGraphqlConfig {
    /// Master switch. `false` (the default) ⇒ the guard is inert even if present.
    pub enabled: bool,
    /// Deepest allowed selection-set nesting (fragments expanded). `None` ⇒ the
    /// server default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    /// Largest allowed total field count (a schema-free complexity proxy). `None` ⇒
    /// the server default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_complexity: Option<u32>,
    /// Whether a schema-introspection query is allowed. `None` ⇒ the posture default
    /// (**off** under the multi-tenant posture, on for single-tenant).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub introspection: Option<bool>,
    /// Automatic Persisted Queries: clients may send a query hash
    /// (`extensions.persistedQuery.sha256Hash`) instead of the full query; the edge
    /// resolves + caches `hash → query` (saving bandwidth + parse cost).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub persisted_queries: bool,
    /// Safelist-enforcement mode: only pre-registered query hashes run (a query
    /// allowlist); the edge never registers a new query. Implies (and is stronger
    /// than) `persisted_queries`. Renamed from `safelist` in v0.6.0 (breaking) to make
    /// the *enforcement* switch distinct from the declarative `safelisted_ops` /
    /// `safelisted_ops_path` source of operations.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enforce_safelist: bool,
    /// Declarative source of persisted (safelisted) operations, **inline**: the exact
    /// operation texts to register in the project's GraphQL safelist at `apply` time.
    /// Registered **register-only (union)** through the existing control-plane
    /// `POST .../graphql/safelist` endpoint (server-side `guard_query` validation), so
    /// applying **never prunes** — removal stays an explicit `graphql safelist rm`.
    /// Mutually exclusive with [`Self::safelisted_ops_path`]. Authoring-only: skipped
    /// when the site config is serialized to the server (the ops live in the safelist
    /// store, not the site config).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub safelisted_ops: Vec<String>,
    /// Declarative source of persisted (safelisted) operations, **from a file**: a path
    /// (resolved client-side, relative to the manifest dir) to a file whose operations
    /// are registered at `apply` time, exactly like [`Self::safelisted_ops`]. Read
    /// **client-side only** — only the operation *text* crosses the wire, never the
    /// path. Mutually exclusive with `safelisted_ops`. Authoring-only: skipped when the
    /// site config is serialized to the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safelisted_ops_path: Option<std::path::PathBuf>,
    /// Federation gateway: this site is a supergraph gateway. A GraphQL query is planned
    /// against the project's registered subgraphs and executed by dispatching fetches to
    /// the subgraph functions (a subgraph's name is its function name), stitching the
    /// results — instead of running a single handler component.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub federated: bool,
    /// Serve the GraphiQL in-browser explorer: a browser `GET` (an `Accept: text/html`
    /// request) to the endpoint gets the IDE, which posts queries back to the same URL.
    /// A developer convenience — off by default; pair with `introspection` for schema docs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub graphiql: bool,
    /// The route pattern of the GraphQL endpoint on this site (a
    /// [`HandlerConfig::route`] value, e.g. `/graphql`). The GraphQL edge — the query
    /// guard (depth / complexity / introspection), the federation / data-connector planner,
    /// **and the GraphiQL explorer** — applies **only** to a request whose **path matches
    /// this pattern**, so every other declared guest route on the same site (an OAuth
    /// `/authorize`, `/jwks`, a social-login / SAML redirect start) is served by its own
    /// handler **regardless of `Accept`** — a browser always sends `Accept: text/html`,
    /// which previously got the GraphiQL IDE instead of the guest handler. Matched against
    /// the request **path** (not the *matched handler's* route string), so a broader handler
    /// declared before the graphql route cannot disable the edge/guard on the endpoint.
    /// `None` ⇒ `/graphql` (the convention). **If the graphql endpoint lives at a non-default
    /// path you MUST set this** — otherwise the edge (GraphiQL, APQ, and the query guard) will
    /// not engage at that path. Should be a single literal endpoint path, not a wildcard (a
    /// wildcard would re-widen the edge across sibling guest routes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    /// Declarative data connector: serve the GraphQL API by generating it from a managed
    /// database (queries compiled to SQL) instead of running a wasm handler. Absent unless
    /// configured; exposure is deny-by-default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<HandlerGraphqlDataConfig>,
    /// **Edge-visibility per-operation excludes** (#495) for a `federated` gateway: root operations
    /// to make **unreachable from the external `/graphql` edge** while internal paths (guest
    /// `graphql::run`, `emit::invoke`) still reach them. Each entry is a **qualified**
    /// `"<subgraph>.<rootField>"` (e.g. `"identity.socialLogin"`); the field must exist as a root
    /// `Query`/`Mutation` field owned by that subgraph. A **bare** unqualified entry is rejected
    /// (ignored + logged) — a field name alone is ambiguous across subgraphs. An entry naming a
    /// non-existent / wrong-owner root is ignored + logged (never widens: this list can only ADD to
    /// the hidden set). An external operation naming a hidden root fails to plan **exactly like a
    /// genuinely-unknown field** (no oracle). This is the immediate, redeploy-free operator override
    /// (it applies fresh per request, with no recomposition lag); the code-local equivalent is the
    /// `@edgeHidden` SDL field directive. Default empty ⇒ nothing hidden (non-breaking, opt-out only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_hidden_operations: Vec<String>,
    /// **Edge-visibility per-subgraph excludes** (#495) for a `federated` gateway: every ROOT
    /// `Query`/`Mutation` field OWNED by a listed subgraph is made unreachable from the external
    /// `/graphql` edge (internal paths still reach them). Lets an operator split edge-facing reads
    /// into one subgraph and keep trust-boundary mutations in an invoke-only subgraph with a single
    /// flag. **ROOT-ONLY:** this hides a subgraph's root fields; it does NOT hide that subgraph's
    /// entity fields reached via a shared-type `_entities` jump from another root — a cross-type
    /// entity jump is the resolver's own authz responsibility (whole-subgraph entity hiding is a
    /// documented follow-up). A subgraph owning no root field is ignored + logged. Default empty ⇒
    /// nothing hidden (non-breaking, opt-out only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_hidden_subgraphs: Vec<String>,
    /// **Per-site subgraph composition** for a `federated` gateway: an explicit **include list** of
    /// registered subgraph names this site composes its `/graphql` supergraph from. The result is a
    /// genuinely distinct composed supergraph per site — planning, execution, and introspection all
    /// reflect only these subgraphs; an excluded subgraph is **absent from this site's schema**
    /// (invisible to introspection, unplannable, uncallable), not merely unreachable.
    ///
    /// This is the **schema-level** boundary, distinct from `edge_hidden_*` (which hides the
    /// *reachability* of roots that the site still composes). Composition selection decides *which
    /// subgraphs exist on the site*; `edge_hidden_*` decides *which present roots are reachable*. Both
    /// remain valid and compose (an `edge_hidden_*` entry naming a subgraph this site doesn't compose
    /// is a harmless logged no-op).
    ///
    /// **Include** (not exclude) is the canonical form because the use case is a security boundary and
    /// include is fail-safe: a newly-registered subgraph does NOT auto-appear on a locked-down site.
    ///
    /// **Absent ⇒ all registered subgraphs** (today's behavior — fully backward-compatible, the one
    /// per-project supergraph, byte-identical). Set but naming an unregistered subgraph, or naming a
    /// set that is not a valid Federation subset (an included subgraph references an entity owned by an
    /// excluded one), is a **fail-closed apply-time error** — never silently ignored or auto-widened.
    /// Internal paths (`graphql::run`, `emit::invoke`) compose the FULL project supergraph, independent
    /// of this selection — this partitions only a site's external edge. Applies to `federated: true`
    /// gateways; not to `data:` connector sites.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subgraphs: Option<Vec<String>>,
    /// **Run-attach subscriptions** (PLAN-run-streaming P3): the subscription ROOT FIELD NAMES on this
    /// site that ATTACH to a durable RUN by id instead of fanning out a messaging topic.
    /// When a GraphQL subscription's single root field is one of these AND carries a run-id argument
    /// (named `id` or `runId` — a string literal or a `$variable`), the host attaches to that run via
    /// the P1 run engine (fenced to the SUBSCRIBER's resolved tenant scope — a subscription can never
    /// attach a run outside its own tenant) and frames each run envelope as a graphql-sse `next` event,
    /// resumable by `Last-Event-ID` (the `seq`), ending with a graphql-sse `complete` on the run's
    /// terminal event. boatramp stays **GraphQL-AWARE, not an engine**: the guest's own `async-graphql`
    /// resolver is the AUTHORITY for which client gets which run (its START mutation mints + hands out
    /// the unguessable run id via the `run` capability); the subscription merely presents that id, and
    /// the host attaches — it never executes the resolver. Requires the OFF-by-default node posture
    /// `allow_guest_run_streaming` (a subscription on a listed field is REFUSED when it is off) + the
    /// `run-streaming` build feature. **Default empty ⇒ no run-attach fields** (every subscription takes
    /// the ordinary topic-fan-out path, byte-identical — opt-in only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub run_subscriptions: Vec<String>,
    /// **Operator-declared CORS origin allowlist for the host-served GraphQL subscription
    /// stream** (`run_subscriptions` and the topic-fan-out graphql-sse path both go through the
    /// host, not the guest — see [`StreamConfig::cors_allowed_origins`], whose semantics this
    /// mirrors). A host-served subscription has no guest in the loop to emit
    /// `Access-Control-*`, so a cross-origin browser `EventSource`/`fetch` to `/graphql` is
    /// blocked unless the operator lists the calling origins here. Each entry is an exact
    /// `scheme://host[:port]` origin; a single `"*"` entry permits any origin (still echoed
    /// back specifically, never literal `*`, and always `Vary: Origin` — so it stays
    /// cache-safe). Empty (the default) ⇒ **no CORS headers at all** (same-origin only), so an
    /// existing deploy is byte-for-byte unchanged. The host answers the preflight `OPTIONS`
    /// itself and echoes `Access-Control-Allow-Origin` for a matched origin ONLY — a
    /// non-allowlisted origin gets nothing. By default `Access-Control-Allow-Credentials` is
    /// never set (bearer-token auth, not cookies); see [`Self::cors_allow_credentials`] to opt in
    /// for a cookie-auth client. The allowlist is config, never request-derived. Does not affect
    /// ordinary (non-subscription) GraphQL query/mutation requests.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cors_allowed_origins: Vec<String>,
    /// **Opt-in: also emit `Access-Control-Allow-Credentials: true`** alongside the echoed origin
    /// above, for a cookie-auth (`credentials: "include"`) browser client subscribing to the
    /// host-served GraphQL stream. A browser requires `Access-Control-Allow-Credentials: true` on
    /// BOTH the preflight and the actual (graphql-sse) response before it will let a credentialed
    /// cross-origin subscription through — without it, the browser blocks even the `OPTIONS`
    /// preflight, and setting `cors_allowed_origins` alone on a cookie-auth SPA breaks its
    /// credentialed queries once the host preflight takes over `/graphql`. This is safe to set
    /// `true` precisely because `cors_allowed_origins` never echoes literal `*` alongside it: the
    /// matched-origin machinery always echoes the specific caller origin (even for a `"*"`
    /// allowlist entry), and `Access-Control-Allow-Credentials` is only ever emitted alongside
    /// that specific echoed origin — the one combination the Fetch spec permits for a
    /// credentialed request. **Default `false`** (today's behavior, byte-for-byte unchanged) —
    /// credentialed cross-origin is a materially bigger trust grant than a bearer-only allowlist
    /// (a matched origin's cookies ride along), so it is opt-in even when `cors_allowed_origins`
    /// is already set. Mirrors [`StreamConfig::cors_allow_credentials`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cors_allow_credentials: bool,
}

/// The declarative GraphQL data connector's configuration (see
/// [`HandlerGraphqlConfig::data`]). A database-derived API is **deny-by-default**: only the
/// tables (and their columns) named here are exposed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HandlerGraphqlDataConfig {
    /// Master switch. `false` (the default) ⇒ the connector is inert even if present.
    pub enabled: bool,
    /// The managed SQL database name to expose (the site's default database if unset).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// The exposed tables, keyed by table name. Deny-by-default: a table absent here is
    /// neither in the generated schema nor queryable.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tables: std::collections::BTreeMap<String, HandlerGraphqlTableConfig>,
    /// Allow mutations (insert/update/delete). Off by default — the connector is read-only
    /// unless a site opts in.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mutations: bool,
    /// Bind `row_filter` claims from a **verified application bearer token** (the app's own
    /// IdP), not only the host-asserted `project`. This unlocks multi-tenant-within-one-project
    /// isolation: the app's tokens carry a tenant claim (e.g. `tid`) a `row_filter` scopes rows
    /// by. A claim value is used **only** from a fully verified token; a missing/invalid token
    /// leaves the claim absent, so a filter referencing it denies (never widens). Absent ⇒ only
    /// the host `project` claim is available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claims_from_token: Option<HandlerGraphqlTokenClaims>,
}

/// How to verify an application bearer token whose claims a `row_filter` may bind (see
/// [`HandlerGraphqlDataConfig::claims_from_token`]). The token is verified against `issuer` +
/// the JWKS (signature, `iss`, `exp`/`nbf`, `kid`); on success its scalar claims are merged in
/// beside the host-asserted `project` (which a token can never override).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HandlerGraphqlTokenClaims {
    /// The expected token issuer (`iss`).
    pub issuer: String,
    /// A **host environment variable** holding the app IdP's JWKS JSON — the operator maps
    /// the app's public JWKS in, exactly like a handler secret. Re-read per request, so a
    /// rotated JWKS takes effect without a restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_env: Option<String>,
    /// Or a **URL** to fetch the JWKS from (cached per `kid`, refreshed on an unknown `kid` for
    /// IdP key rollover). Operator-configured, so not a request-controlled fetch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    /// An optional expected audience (`aud`); unset skips audience validation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Which verified-JWT claim carries the caller's role/persona, sealed onto the async lane so a
    /// `signed_context` consumer's `graphql::run` sub-fetch can authorize a `role(…)`-gated field as
    /// the presenting caller (PLAN-async-persona). A single scalar (or a one-element array) is sealed
    /// into the durable `signed_context` envelope's `br_persona` claim; absent ⇒ no persona sealed
    /// (unchanged for every existing producer). Host-verified from the presented bearer — never
    /// guest-named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_persona_claim: Option<String>,
    /// The EXACT issuer whose tokens may seal a persona ([`token_persona_claim`](Self::token_persona_claim))
    /// when this verifier trusts several issuers. Under multi-issuer [`issuer_trust`](Self::issuer_trust)
    /// (an allow-list of more than one issuer, or a `suffix` family) every trusted issuer can mint
    /// `"role": "admin"`, so a persona is only meaningful from the one issuer the app takes roles from:
    /// a `token_persona_claim` there is an apply error unless this names a member of
    /// [`IssuerTrust::allow`] (never a suffix-matched or discovered issuer), and at seal time the persona
    /// is sealed only when the token's verified `iss` equals it (a token from any other trusted issuer
    /// still seals its tenant, with no persona). Optional under single-issuer trust, where it must equal
    /// that issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona_issuer: Option<String>,
    /// **Multi-issuer trust** (the trust-axis dual of the claim transform): instead of the single
    /// `issuer`, verify the token's `iss` against this policy — an explicit allow-list and/or an
    /// anchored host-suffix — then discover the JWKS per verified `iss` (see [`jwks`](Self::jwks)).
    /// Deny-by-default, host-evaluated, operator-authored (the guest never names an issuer). Set
    /// together with `jwks`; **mutually exclusive** with the single-issuer `issuer` +
    /// `jwks_url`/`jwks_env` form (mixing the two is a `boatramp apply` error). Absent ⇒ the
    /// single-issuer path, byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_trust: Option<IssuerTrust>,
    /// Where to discover the JWKS per verified `iss` when using [`issuer_trust`](Self::issuer_trust).
    /// The URL is derived from the *verified* `iss` by the operator-chosen rule, never from a token
    /// field or any request input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<JwksDiscovery>,
    /// **Operator opt-in: a verified first-party token maps to the SYSTEM principal** (no tenant),
    /// not a tenant (PLAN-system-principal P1). Deny-by-default — set this ONLY to let a named,
    /// first-party admin IdP mint the node-wide system principal (base-row `IS NULL` writes +
    /// `app.principal_kind='system'`), retiring the `tid="platform"` sentinel. When a token verifies
    /// AND its `iss` is EXACTLY [`SystemWhen::issuer`] AND its [`SystemWhen::claim`] equals
    /// [`SystemWhen::equals`], the resolved principal is **System** (a typed class — never a tenant
    /// value). Every *other* token on the same source still resolves a tenant exactly as before; an
    /// absent/invalid/wrong-issuer/wrong-claim token confers **no** system (it is denied, or resolves
    /// a tenant, unchanged). Mere absence of a tenant NEVER confers system.
    ///
    /// **S0 (load-bearing):** [`SystemWhen::issuer`] must be an EXACT, operator-named issuer — the
    /// single [`issuer`](Self::issuer), or a member of [`IssuerTrust::allow`]. It can NEVER be
    /// satisfied by [`IssuerTrust::suffix`] (a *family* of orgs) or by discovery: a suffix-trusted or
    /// discovered issuer may confer a tenant, never the node-wide system class. Enforced at apply
    /// ([`validate`](Self::validate)) and re-checked by a runtime backstop before system is conferred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_when: Option<SystemWhen>,
}

fn default_role_claim() -> String {
    "role".to_string()
}

/// Operator policy mapping a verified first-party token to the **SYSTEM principal**
/// ([`HandlerGraphqlTokenClaims::system_when`]). Deny-by-default and provenance-bound: it fires only
/// for a token that fully verifies against an EXACT, operator-named issuer and carries the named
/// claim value. It confers a typed class, never a tenant key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SystemWhen {
    /// The EXACT issuer (`iss`, full `https://…`) permitted to mint the system principal. Apply-time
    /// it MUST equal the single [`issuer`](HandlerGraphqlTokenClaims::issuer) or be one of
    /// [`IssuerTrust::allow`]; it may NEVER be a value matched only by [`IssuerTrust::suffix`] or
    /// reached by discovery (S0). Compared by exact equality to the *verified* `iss` at resolution.
    pub issuer: String,
    /// The verified claim whose value gates system (default `role`). Read only from the fully
    /// verified token.
    #[serde(default = "default_role_claim")]
    pub claim: String,
    /// The exact string value [`claim`](Self::claim) must equal to confer system. A non-string or
    /// unequal claim confers no system (the token then resolves a tenant, or is denied, unchanged).
    pub equals: String,
}

/// A **trusted-issuer policy** for [`HandlerGraphqlTokenClaims::issuer_trust`]: an explicit
/// allow-list ∪ an anchored host-suffix. A token's `iss` (an `https://` URL) is trusted iff it is
/// an exact string in `allow`, OR its parsed host falls under `suffix` at a label boundary. At least
/// one of `allow`/`suffix` must be set (apply-time checked).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IssuerTrust {
    /// Exact issuer strings (full `https://…`), e.g. `["https://acme.my.salesforce.com"]`. Matched
    /// by exact equality against the token's `iss` (and re-pinned into the signature check), so a
    /// userinfo/path trick in the token can never equal a listed entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// An **anchored** host-suffix (leading dot), e.g. `.my.salesforce.com`, trusting a family of
    /// orgs without enumerating them. Matched at a label boundary over the *parsed* `https://` host
    /// (never a raw-string suffix): `.x.com` matches `a.x.com` / `a.b.x.com`, never `evilx.com`,
    /// `https://a.x.com@evil.com`, or a non-`https` scheme.
    ///
    /// **Operator warning:** scope the suffix to a registrar-controlled vendor domain you trust
    /// (e.g. `.my.salesforce.com`), NOT a *public suffix* where anyone can register a sub-label
    /// (`.co.uk`, `.github.io`, `.herokuapp.com`, …). The ≥2-label apply check rejects a bare TLD but
    /// cannot know the public-suffix list — a too-broad suffix would trust any tenant's self-hosted
    /// IdP under it. Prefer the explicit `allow` list when in doubt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
}

/// How the JWKS is discovered per verified `iss` ([`HandlerGraphqlTokenClaims::jwks`]). Exactly one
/// of `discover`/`template` is set (apply-time checked). The resolved URL's host is always pinned to
/// the verified `iss` host before any fetch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JwksDiscovery {
    /// `"oidc"` → OIDC discovery: fetch `<iss>/.well-known/openid-configuration` and use its
    /// `jwks_uri` (whose host MUST match the `iss` host — a trusted-but-malicious org controls its
    /// own discovery doc). The general case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discover: Option<String>,
    /// A `{iss}`-templated JWKS URL, e.g. `"{iss}/id/keys"` (Salesforce). Host-pinned by
    /// construction (no discovery doc) — the preferred form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
}

/// Anchored host-suffix match at a **label boundary**: `host` equals `bare_suffix` (the apex) or is
/// a sub-label of it. `bare_suffix` has NO leading dot; both args must already be parsed hosts,
/// lowercased and trailing-dot-stripped. Shared by `proxy_allow` and the issuer-trust suffix policy
/// so the one boundary rule lives in one audited place — never a raw `ends_with` on an unparsed
/// string (which `evilx.com` would satisfy for `x.com`).
#[must_use]
pub fn host_matches_suffix(host: &str, bare_suffix: &str) -> bool {
    host == bare_suffix || host.ends_with(&format!(".{bare_suffix}"))
}

impl HandlerGraphqlTokenClaims {
    /// Whether this verifier trusts exactly ONE issuer: the single-issuer form (`issuer`), or an
    /// [`issuer_trust`](Self::issuer_trust) allow-list of at most one entry with no `suffix` family.
    /// Under single-issuer trust every verified token was minted by THE app IdP, so its role claims
    /// are unambiguous; otherwise several issuers could have minted the same role.
    #[must_use]
    pub fn trusts_single_issuer(&self) -> bool {
        match self.issuer_trust.as_ref() {
            None => true,
            Some(t) => t.suffix.is_none() && t.allow.len() <= 1,
        }
    }

    /// The ONE issuer this verifier trusts, when it trusts exactly one: the single-issuer form's
    /// `issuer`, or the sole `issuer_trust.allow` entry. `None` under multi-issuer trust.
    #[must_use]
    pub fn single_issuer(&self) -> Option<&str> {
        if !self.trusts_single_issuer() {
            return None;
        }
        if !self.issuer.is_empty() {
            return Some(&self.issuer);
        }
        self.issuer_trust
            .as_ref()
            .and_then(|t| t.allow.first())
            .map(String::as_str)
    }

    /// Whether a token whose verified issuer is `iss` may seal a persona: always under single-issuer
    /// trust (or when [`persona_issuer`](Self::persona_issuer), if set, equals `iss`); under
    /// multi-issuer trust only when `persona_issuer` is set AND equals `iss` exactly. The runtime
    /// backstop of the apply-time rule in [`validate`](Self::validate), so a config that bypassed
    /// apply still never seals a persona from an ambiguous issuer.
    #[must_use]
    pub fn persona_issuer_permits(&self, iss: Option<&str>) -> bool {
        match self.persona_issuer.as_deref() {
            Some(bound) => iss == Some(bound),
            None => self.trusts_single_issuer(),
        }
    }

    /// Apply-time validation (a `boatramp apply` error on failure). The single-issuer form
    /// (`issuer`/`jwks_url`/`jwks_env`) and the multi-issuer form (`issuer_trust`/`jwks`) are
    /// mutually exclusive; the multi-issuer form needs a non-empty policy, well-formed `allow`
    /// entries and `suffix`, and exactly one well-formed `jwks` rule. These are STRING-level sanity
    /// checks — the authoritative, URL-parsed host extraction + label-boundary match happens at
    /// verify time in the server (which has a real URL parser); this just fails obvious misconfig
    /// fast.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let multi = self.issuer_trust.is_some() || self.jwks.is_some();
        let single = !self.issuer.is_empty() || self.jwks_url.is_some() || self.jwks_env.is_some();
        if multi && single {
            return Err(ConfigError::parse(
                "token_claims: the single-issuer form (issuer/jwks_url/jwks_env) and the \
                 multi-issuer form (issuer_trust/jwks) are mutually exclusive — set one",
            ));
        }
        // S0 (PLAN-system-principal): `system_when` may confer the node-wide system class ONLY for an
        // EXACT, operator-named issuer — the single `issuer`, or a member of `issuer_trust.allow`.
        // NEVER one matched only by `issuer_trust.suffix` (a *family* of orgs) or reached by discovery.
        // Validated for BOTH forms here, ahead of either early return; a runtime backstop re-checks the
        // exact match before conferring system, so a control-plane deploy that bypassed apply is covered.
        if let Some(sw) = &self.system_when {
            if sw.issuer.is_empty() {
                return Err(ConfigError::parse(
                    "token_claims.system_when.issuer: set the EXACT first-party issuer permitted to \
                     mint the system principal",
                ));
            }
            if sw.claim.is_empty() {
                return Err(ConfigError::parse(
                    "token_claims.system_when.claim: must be a non-empty claim name",
                ));
            }
            if sw.equals.is_empty() {
                return Err(ConfigError::parse(
                    "token_claims.system_when.equals: set the exact claim value that confers system",
                ));
            }
            let exact_ok = if multi {
                self.issuer_trust
                    .as_ref()
                    .is_some_and(|t| t.allow.iter().any(|a| a == &sw.issuer))
            } else {
                !self.issuer.is_empty() && self.issuer == sw.issuer
            };
            if !exact_ok {
                return Err(ConfigError::parse(format!(
                    "token_claims.system_when.issuer {:?} must be an EXACT trusted issuer — the \
                     single `issuer`, or a member of `issuer_trust.allow`. A `suffix`-matched or \
                     discovered issuer may NEVER mint the node-wide system principal (S0)",
                    sw.issuer
                )));
            }
        }
        // Issuer-bound personas: under multi-issuer trust any trusted issuer can mint the persona
        // claim (`"role": "admin"`), so a `token_persona_claim` needs `persona_issuer` naming the ONE
        // exact issuer personas come from (an `allow` member — never a suffix-matched or discovered
        // issuer, exactly like `system_when.issuer`). Under single-issuer trust it is optional and must
        // equal that issuer.
        if let Some(pi) = &self.persona_issuer {
            if self.token_persona_claim.is_none() {
                return Err(ConfigError::parse(
                    "token_claims.persona_issuer is set but token_persona_claim is not — it only \
                     bounds which issuer may seal a persona",
                ));
            }
            let exact_ok = if multi {
                self.issuer_trust
                    .as_ref()
                    .is_some_and(|t| t.allow.iter().any(|a| a == pi))
            } else {
                !self.issuer.is_empty() && &self.issuer == pi
            };
            if !exact_ok {
                return Err(ConfigError::parse(format!(
                    "token_claims.persona_issuer {pi:?} must be an EXACT trusted issuer — the single \
                     `issuer`, or a member of `issuer_trust.allow` (never a `suffix`-matched or \
                     discovered issuer)"
                )));
            }
        } else if self.token_persona_claim.is_some() && !self.trusts_single_issuer() {
            return Err(ConfigError::parse(
                "token_claims.token_persona_claim under multi-issuer trust (issuer_trust with several \
                 `allow` entries or a `suffix`) needs `persona_issuer`: every trusted issuer can mint \
                 the persona claim, so name the one exact `issuer_trust.allow` issuer personas come \
                 from",
            ));
        }
        // A single-issuer form that names a JWKS source MUST also set a non-empty `issuer`. Without
        // it the verifier pins `set_issuer(&[""])` and EVERY token fails the `iss` check at runtime —
        // a config that deploys clean then silently 401s ALL traffic (the loud-deploy-vs-silent-deny
        // anti-pattern). Scoped to the single-issuer form (the multi-issuer form legitimately leaves
        // `issuer` empty and pins per-verified-`iss`); also hardens the pre-existing `token_claims`.
        if !multi && (self.jwks_env.is_some() || self.jwks_url.is_some()) && self.issuer.is_empty()
        {
            return Err(ConfigError::parse(
                "token_claims: a single-issuer JWKS source (jwks_env/jwks_url) is set but `issuer` \
                 is empty — set a non-empty `issuer` (the expected token `iss`), else every token \
                 is rejected at runtime",
            ));
        }
        if !multi {
            return Ok(());
        }
        let trust = self.issuer_trust.as_ref().ok_or_else(|| {
            ConfigError::parse("token_claims: `jwks` (multi-issuer) requires `issuer_trust`")
        })?;
        let jwks = self
            .jwks
            .as_ref()
            .ok_or_else(|| ConfigError::parse("token_claims: `issuer_trust` requires `jwks`"))?;
        if trust.allow.is_empty() && trust.suffix.is_none() {
            return Err(ConfigError::parse(
                "token_claims.issuer_trust: set `allow` and/or `suffix` (deny-by-default)",
            ));
        }
        for a in &trust.allow {
            validate_issuer_entry(a)?;
        }
        if let Some(sfx) = &trust.suffix {
            validate_issuer_suffix(sfx)?;
        }
        match (jwks.discover.as_deref(), jwks.template.as_deref()) {
            (Some("oidc"), None) => {}
            (Some(other), None) => {
                return Err(ConfigError::parse(format!(
                    "token_claims.jwks.discover must be \"oidc\" (got {other:?})"
                )));
            }
            // Require `{iss}` at the AUTHORITY position (the template must START with it), so the
            // resolved URL's host is always the verified `iss` host — rejects e.g.
            // `https://evil/?iss={iss}`, where `{iss}` sits in a query and the host is attacker-chosen.
            (None, Some(t)) if t.starts_with("{iss}") => {}
            (None, Some(t)) => {
                return Err(ConfigError::parse(format!(
                    "token_claims.jwks.template must START with the `{{iss}}` placeholder (so the \
                     JWKS host is the issuer host), e.g. \"{{iss}}/id/keys\" (got {t:?})"
                )));
            }
            (None, None) => {
                return Err(ConfigError::parse(
                    "token_claims.jwks: set exactly one of `discover: \"oidc\"` or `template`",
                ));
            }
            (Some(_), Some(_)) => {
                return Err(ConfigError::parse(
                    "token_claims.jwks: set exactly one of `discover` or `template`, not both",
                ));
            }
        }
        Ok(())
    }
}

/// String-level check that an `allow` / issuer entry is a plausible `https://` issuer with no
/// embedded userinfo (the authoritative parse is server-side).
fn validate_issuer_entry(entry: &str) -> Result<(), ConfigError> {
    let rest = entry.strip_prefix("https://").ok_or_else(|| {
        ConfigError::parse(format!(
            "token_claims.issuer_trust.allow: {entry:?} must be an https:// issuer"
        ))
    })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.is_empty() {
        return Err(ConfigError::parse(format!(
            "token_claims.issuer_trust.allow: {entry:?} has no host"
        )));
    }
    if authority.contains('@') {
        return Err(ConfigError::parse(format!(
            "token_claims.issuer_trust.allow: {entry:?} must not contain userinfo (`@`)"
        )));
    }
    Ok(())
}

/// String-level check that a `suffix` is an anchored, multi-label host suffix (`.my.salesforce.com`):
/// a leading dot, no scheme/path/userinfo/port, and at least two labels (never a bare TLD `.com`).
fn validate_issuer_suffix(suffix: &str) -> Result<(), ConfigError> {
    let bare = suffix.strip_prefix('.').ok_or_else(|| {
        ConfigError::parse(format!(
            "token_claims.issuer_trust.suffix: {suffix:?} must start with a dot (anchored, e.g. \
             \".my.salesforce.com\")"
        ))
    })?;
    if bare.contains("://") || bare.contains(['/', '@', ':', '?', '#']) || bare.ends_with('.') {
        return Err(ConfigError::parse(format!(
            "token_claims.issuer_trust.suffix: {suffix:?} must be a bare host suffix (no scheme, \
             path, userinfo, or port)"
        )));
    }
    if bare.split('.').filter(|l| !l.is_empty()).count() < 2 {
        return Err(ConfigError::parse(format!(
            "token_claims.issuer_trust.suffix: {suffix:?} is too broad — need at least two labels \
             (never a bare TLD)"
        )));
    }
    Ok(())
}

/// One exposed table's policy (see [`HandlerGraphqlDataConfig::tables`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HandlerGraphqlTableConfig {
    /// The readable columns (an allow-list). Deny-by-default: a column absent here is
    /// invisible.
    pub columns: Vec<String>,
    /// Row-level filter terms, all applied to every access — the tenant-isolation seam.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub row_filter: Vec<HandlerGraphqlRowTerm>,
    /// Fields on this type resolved by a **wasm function** instead of a column: `field →
    /// function name`. The connector resolves the row's columns from SQL, then batches one
    /// invoke to the function (a local `_entities` fetch) to fill the field. This map is also
    /// the allowlist — only these fields delegate, only to these functions.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub resolvers: std::collections::BTreeMap<String, String>,
}

/// One row-filter term: the `column` must equal the value of the request's `claim` (see
/// [`HandlerGraphqlTableConfig::row_filter`]). Claims are host-asserted (e.g. `project`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HandlerGraphqlRowTerm {
    /// The constrained column.
    pub column: String,
    /// The request claim whose value the column must equal.
    pub claim: String,
}

/// Per-site edge response-cache tuning (see [`HandlersSiteConfig::cache`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HandlerCacheConfig {
    /// Master switch. `false` (the default) ⇒ the cache is inert even if present.
    pub enabled: bool,
    /// Largest cacheable entry (encoded status+headers+body), in bytes; a bigger
    /// response streams through uncached. `None` ⇒ the server default (256 KiB).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_entry_bytes: Option<u64>,
    /// Upper bound (seconds) on a stored entry's TTL, clamping an over-long
    /// `max-age`. `None` ⇒ the server default (3600s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ttl_secs: Option<u64>,
}

impl SiteConfig {
    /// Parse from JSON (the KV storage / API format).
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        serde_json::from_slice(bytes).map_err(|err| ConfigError::parse(err.to_string()))
    }

    /// Serialize to JSON for KV storage.
    pub fn to_json(&self) -> Result<Vec<u8>, ConfigError> {
        serde_json::to_vec(self).map_err(|err| ConfigError::parse(err.to_string()))
    }

    /// Validate the site-level handler import allowlist: every entry in
    /// [`HandlersSiteConfig::allow_imports`] must be a recognized import name (a
    /// `KNOWN_IMPORTS` interface, a named SQL binding `sql:<name>`/`sql:*`, or an admin
    /// surface `admin:<surface>`). Called on the guest `admin:site` config-write path so a
    /// self-configuring guest can't stash an unknown/typo'd capability name in the allowlist.
    /// Defense-in-depth: the effective runtime grant is still the deploy-pinned manifest
    /// `imports` ∩ this list ∩ posture, so a bogus entry can't escalate — this rejects it early.
    pub fn validate_allow_imports(&self) -> Result<(), ConfigError> {
        if let Some(handlers) = &self.handlers {
            for import in &handlers.allow_imports {
                check_import(import)?;
            }
        }
        Ok(())
    }
}

/// The hostnames a site answers to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomainConfig {
    /// Primary/canonical hostname (e.g. `example.com`).
    pub primary: Option<String>,
    /// Additional exact hostnames (e.g. `www.example.com`).
    pub aliases: Vec<String>,
    /// Wildcard patterns (`*.example.com`), matched by suffix at any depth.
    pub wildcards: Vec<String>,
    /// Redirect exact-alias hosts to [`primary`](Self::primary) with a 301
    /// (apex↔www canonicalization). Only exact aliases redirect — wildcard hosts
    /// serve as-is. Off by default.
    pub canonical_redirect: bool,
    /// Per-host **tenant context tag** (Stage 0 in-site tenancy): host-or-wildcard-pattern → an
    /// opaque tag the host binds as the in-site tenant when a function/site resolves "own" via
    /// [`crate::tenancy::TenantSource::Domain`]. This is what lets ONE deployment serve many
    /// customer storefronts, each on its own domain = its own tenant. An exact host with no own
    /// entry inherits [`primary`](Self::primary)'s tag (apex↔www share a tenant); a subdomain
    /// inherits its matching wildcard's tag. A host with no resolvable tag makes the domain source
    /// fail closed (no cross-tenant read). The tag is bound as a parameter, never formatted into
    /// SQL.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub contexts: BTreeMap<String, String>,
}

impl DomainConfig {
    /// All exact hostnames (primary first, then aliases).
    pub fn exact_hosts(&self) -> impl Iterator<Item = &str> {
        self.primary
            .as_deref()
            .into_iter()
            .chain(self.aliases.iter().map(String::as_str))
    }
}

/// Site-scoped **transport security** (the site config tier owns transport
/// concerns). Off by default; the operator opts in once TLS is in
/// front (directly or via a terminating proxy).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// 301 plain-HTTP requests to HTTPS. Proxy-aware: the effective scheme is
    /// read from `X-Forwarded-Proto` behind a TLS-terminating proxy.
    pub https_redirect: bool,
    /// Send `Strict-Transport-Security` on HTTPS responses, when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hsts: Option<Hsts>,
    /// `Content-Security-Policy` header value, when set (opt-in: a default CSP
    /// would break the inline scripts/styles common in static sites, so the
    /// operator supplies the policy). Applied on host-routed responses.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csp: Option<String>,
    /// `X-Frame-Options` header value (e.g. `DENY`, `SAMEORIGIN`), when set.
    /// Opt-in: it can break legitimate embedding, so it isn't a default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_options: Option<String>,
}

/// HTTP Strict-Transport-Security policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Hsts {
    /// `max-age` in seconds.
    pub max_age: u64,
    /// Apply to subdomains too.
    pub include_subdomains: bool,
    /// Request inclusion in browser preload lists.
    pub preload: bool,
}

impl Default for Hsts {
    fn default() -> Self {
        // One year + includeSubDomains: the common safe baseline (preload is an
        // explicit opt-in since it's hard to undo).
        Self {
            max_age: 31_536_000,
            include_subdomains: true,
            preload: false,
        }
    }
}

impl Hsts {
    /// The `Strict-Transport-Security` header value.
    pub fn header_value(&self) -> String {
        let mut v = format!("max-age={}", self.max_age);
        if self.include_subdomains {
            v.push_str("; includeSubDomains");
        }
        if self.preload {
            v.push_str("; preload");
        }
        v
    }
}

/// Compute the canonicalization/HTTPS **redirect target** for a request, or
/// `None` if it's already canonical. `scheme` is the
/// effective scheme (`http`/`https`, proxy-aware), `host` the request host
/// (no port), `path_and_query` the rest of the URL. A single 301 collapses both
/// an HTTPS upgrade and an apex↔www redirect.
pub fn transport_redirect(
    security: &SecurityConfig,
    domains: &DomainConfig,
    scheme: &str,
    host: &str,
    path_and_query: &str,
) -> Option<String> {
    let target_scheme = if security.https_redirect && scheme == "http" {
        "https"
    } else {
        scheme
    };
    // Only exact aliases canonicalize to the primary; wildcard hosts serve as-is.
    let target_host = match &domains.primary {
        Some(primary)
            if domains.canonical_redirect
                && primary != host
                && domains.aliases.iter().any(|a| a == host) =>
        {
            primary.as_str()
        }
        _ => host,
    };
    if target_scheme == scheme && target_host == host {
        return None;
    }
    Some(format!("{target_scheme}://{target_host}{path_and_query}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_uses_defaults() {
        let config = DeployConfig::from_ron("()").unwrap();
        assert_eq!(config.index, vec!["index.html".to_string()]);
        assert_eq!(config.trailing_slash, TrailingSlash::Preserve);
        assert!(config.redirects.is_empty());
    }

    #[test]
    fn consumer_per_consumer_tuning_is_optional_and_round_trips() {
        // Back-compat: a consumer with no tuning fields leaves them `None` (server defaults apply).
        let bare: ConsumerConfig =
            serde_json::from_str(r#"{"topic":"orders","component":"c.wasm"}"#).unwrap();
        assert_eq!(bare.lease_ms, None);
        assert_eq!(bare.max_attempts, None);
        assert_eq!(bare.max_batch, None);
        // Explicit per-consumer overrides (≈ JetStream AckWait/MaxDeliver/batch) round-trip.
        let tuned: ConsumerConfig = serde_json::from_str(
            r#"{"topic":"orders","component":"c.wasm","lease_ms":5000,"max_attempts":10,"max_batch":64}"#,
        )
        .unwrap();
        assert_eq!(tuned.lease_ms, Some(5000));
        assert_eq!(tuned.max_attempts, Some(10));
        assert_eq!(tuned.max_batch, Some(64));
        let reparsed: ConsumerConfig =
            serde_json::from_str(&serde_json::to_string(&tuned).unwrap()).unwrap();
        assert_eq!(reparsed.lease_ms, Some(5000));
        assert_eq!(reparsed.max_attempts, Some(10));
        assert_eq!(reparsed.max_batch, Some(64));
    }

    #[test]
    fn secret_allowlist_field_defaults_empty_and_round_trips() {
        // Task #492: the per-guest `secrets` allowlist is an optional opt-in. Absent ⇒ empty ⇒
        // "inject the whole site pool" (non-breaking), so a pre-#492 handler config still parses.
        let bare: HandlerConfig =
            serde_json::from_str(r#"{"route":"/*","component":"h.wasm"}"#).unwrap();
        assert!(
            bare.secrets.is_empty(),
            "absent ⇒ empty (inject-all default)"
        );

        // A non-empty allowlist deserializes and round-trips verbatim.
        let scoped: HandlerConfig = serde_json::from_str(
            r#"{"route":"/*","component":"h.wasm","secrets":["SECRET_A","SECRET_B"]}"#,
        )
        .unwrap();
        assert_eq!(
            scoped.secrets,
            vec!["SECRET_A".to_string(), "SECRET_B".to_string()]
        );
        let reparsed: HandlerConfig =
            serde_json::from_str(&serde_json::to_string(&scoped).unwrap()).unwrap();
        assert_eq!(reparsed.secrets, scoped.secrets);

        // And an empty allowlist is elided on serialize (skip_serializing_if), so a config that
        // never used the feature serializes byte-identically to before.
        let json = serde_json::to_string(&bare).unwrap();
        assert!(
            !json.contains("secrets"),
            "empty allowlist is not serialized: {json}"
        );

        // Same contract on a consumer.
        let consumer: ConsumerConfig = serde_json::from_str(
            r#"{"topic":"orders","component":"c.wasm","secrets":["SECRET_A"]}"#,
        )
        .unwrap();
        assert_eq!(consumer.secrets, vec!["SECRET_A".to_string()]);
        let bare_consumer: ConsumerConfig =
            serde_json::from_str(r#"{"topic":"orders","component":"c.wasm"}"#).unwrap();
        assert!(bare_consumer.secrets.is_empty());
    }

    #[test]
    fn edge_hidden_fields_default_empty_and_round_trip() {
        // #495: the edge-visibility manifest fields are opt-out (default empty ⇒ nothing hidden ⇒
        // non-breaking). A pre-#495 graphql config still parses (they're absent).
        let bare: HandlerGraphqlConfig =
            serde_json::from_str(r#"{"enabled":true,"federated":true}"#).unwrap();
        assert!(bare.edge_hidden_operations.is_empty());
        assert!(bare.edge_hidden_subgraphs.is_empty());
        // An empty manifest is elided on serialize (skip_serializing_if), so a config that never
        // used the feature serializes byte-identically to before.
        let json = serde_json::to_string(&bare).unwrap();
        assert!(
            !json.contains("edge_hidden"),
            "empty edge-hidden manifest is not serialized: {json}"
        );

        // Non-empty manifests deserialize and round-trip verbatim.
        let scoped: HandlerGraphqlConfig = serde_json::from_str(
            r#"{"enabled":true,"federated":true,"edge_hidden_operations":["identity.socialLogin","identity.exchange"],"edge_hidden_subgraphs":["identity"]}"#,
        )
        .unwrap();
        assert_eq!(
            scoped.edge_hidden_operations,
            vec![
                "identity.socialLogin".to_string(),
                "identity.exchange".to_string()
            ]
        );
        assert_eq!(scoped.edge_hidden_subgraphs, vec!["identity".to_string()]);
        let reparsed: HandlerGraphqlConfig =
            serde_json::from_str(&serde_json::to_string(&scoped).unwrap()).unwrap();
        assert_eq!(
            reparsed.edge_hidden_operations,
            scoped.edge_hidden_operations
        );
        assert_eq!(reparsed.edge_hidden_subgraphs, scoped.edge_hidden_subgraphs);
    }

    #[test]
    fn transport_redirect_https_canonical_and_noop() {
        let mut domains = DomainConfig {
            primary: Some("example.com".into()),
            aliases: vec!["www.example.com".into()],
            ..Default::default()
        };
        let mut sec = SecurityConfig::default();

        // Defaults: nothing configured → no redirect.
        assert_eq!(
            transport_redirect(&sec, &domains, "http", "example.com", "/a?b=1"),
            None
        );

        // HTTPS redirect only.
        sec.https_redirect = true;
        assert_eq!(
            transport_redirect(&sec, &domains, "http", "example.com", "/a?b=1").as_deref(),
            Some("https://example.com/a?b=1")
        );
        // Already https → no-op.
        assert_eq!(
            transport_redirect(&sec, &domains, "https", "example.com", "/a"),
            None
        );

        // Canonical: an exact alias → primary (and HTTPS in one hop).
        domains.canonical_redirect = true;
        assert_eq!(
            transport_redirect(&sec, &domains, "http", "www.example.com", "/p").as_deref(),
            Some("https://example.com/p")
        );
        // The primary itself is canonical → only the scheme may change.
        assert_eq!(
            transport_redirect(&sec, &domains, "https", "example.com", "/p"),
            None
        );
        // A wildcard/non-alias host is NOT canonicalized (only the scheme).
        assert_eq!(
            transport_redirect(&sec, &domains, "https", "blog.example.com", "/p"),
            None
        );
        sec.https_redirect = false;
        assert_eq!(
            transport_redirect(&sec, &domains, "https", "www.example.com", "/p").as_deref(),
            Some("https://example.com/p"),
            "canonical redirect applies even without https_redirect"
        );
    }

    #[test]
    fn hsts_header_value() {
        assert_eq!(
            Hsts::default().header_value(),
            "max-age=31536000; includeSubDomains"
        );
        assert_eq!(
            Hsts {
                max_age: 60,
                include_subdomains: false,
                preload: true
            }
            .header_value(),
            "max-age=60; preload"
        );
    }

    #[test]
    fn secret_heuristic_flags_credentials_not_plain_config() {
        // Plain, legitimate `env` values are NOT flagged.
        for ok in [
            "info",
            "production",
            "https://api.example.com/v1",
            "3000",
            "en-US,en;q=0.9",
            "a-normal-kebab-case-flag",
        ] {
            assert!(!looks_like_secret(ok), "false positive on {ok:?}");
        }
        // Credential-shaped values ARE flagged.
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----";
        for bad in [
            pem,
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_16C7e42F292c6912E7710c838347Ae178B4a", // GitHub PAT shape
            "AIzaSyA-1234567890abcdefghijklmnopqrstuv", // Google API key shape
            "wJalrXUtnFEMI1bK7MDENGbPxRfiCYEXAMPLEKEY12", // mixed-case high-entropy
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef0123", // long hex
        ] {
            assert!(looks_like_secret(bad), "missed secret {bad:?}");
        }
    }

    #[test]
    fn check_handlers_rejects_secret_in_env() {
        use std::collections::BTreeMap;
        let config = DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                tenancy: None,
                token_claims: None,
                no_secrets: false,
                route: "/h".into(),
                methods: Vec::new(),
                component: "h.wasm".into(),
                imports: Vec::new(),
                streaming: false,
                limits: None,
                env: BTreeMap::from([("AWS_KEY".to_string(), "AKIAIOSFODNN7EXAMPLE".to_string())]),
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
            ..Default::default()
        };
        let err = config.compile_check().unwrap_err().to_string();
        assert!(err.contains("looks like a secret"), "got: {err}");
    }

    #[test]
    fn check_handlers_validates_sessions() {
        // A well-formed session (compiling route, non-empty component, recognized imports incl.
        // the intrinsic `session` token) passes.
        let ok = DeployConfig {
            sessions: vec![SessionConfig {
                route: "/agent".into(),
                component: "agent.wasm".into(),
                imports: vec!["session".into(), "sql".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        ok.compile_check().expect("valid session config");

        // An empty component path is rejected.
        let no_component = DeployConfig {
            sessions: vec![SessionConfig {
                route: "/agent".into(),
                component: String::new(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(
            no_component
                .compile_check()
                .unwrap_err()
                .to_string()
                .contains("empty component")
        );

        // An unknown import is rejected.
        let bad_import = DeployConfig {
            sessions: vec![SessionConfig {
                route: "/agent".into(),
                component: "agent.wasm".into(),
                imports: vec!["not-a-capability".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(
            bad_import
                .compile_check()
                .unwrap_err()
                .to_string()
                .contains("unknown handler import")
        );
    }

    #[test]
    fn parses_a_full_document() {
        let text = r#"(
            clean_urls: true,
            trailing_slash: Never,
            error_documents: { 404: "/404.html" },
            redirects: [ (from: "/old/:slug", to: "/new/:slug", status: 301) ],
            rewrites: [ (from: "/app/**", to: "/index.html") ],
            headers: [ (matches: "**.js", set: { "Cache-Control": "public, max-age=31536000, immutable" }) ],
            cache: ( default: "public, max-age=0, must-revalidate" ),
            mime_overrides: { ".webmanifest": "application/manifest+json" },
        )"#;
        let config = DeployConfig::from_ron(text).unwrap();
        assert!(config.clean_urls);
        assert_eq!(config.trailing_slash, TrailingSlash::Never);
        assert_eq!(config.redirects[0].status, 301);
        assert_eq!(config.rewrites[0].status, 200); // defaulted
        assert_eq!(
            config.error_documents.get(&404).map(String::as_str),
            Some("/404.html")
        );
    }

    #[test]
    fn rejects_bad_pattern_at_parse() {
        let text = r#"( redirects: [ (from: "/a/**/b/**", to: "/x") ] )"#;
        assert!(DeployConfig::from_ron(text).is_err());
    }

    #[test]
    fn rejects_unknown_field() {
        assert!(DeployConfig::from_ron("( nope: true )").is_err());
    }

    /// Strict config accepts a WebSocket stream's `publish_ephemeral` (in `streams`, next to
    /// `publish_topic`), defaults it off, round-trips it, and refuses it — loudly — where it would do
    /// nothing (an SSE stream, or a WebSocket with no `publish_topic`). A misspelling stays refused.
    #[test]
    fn stream_publish_ephemeral_parses_and_needs_a_websocket_publish_topic() {
        let ok = DeployConfig::from_ron(
            r#"( streams: [ ( route: "/live/doc/:doc", topics: ["bus:presence"],
                 websocket: true, publish_topic: "bus:presence", publish_ephemeral: true ) ] )"#,
        )
        .expect("publish_ephemeral on a websocket stream with a publish_topic parses");
        assert!(ok.streams[0].publish_ephemeral);
        let back = ron::to_string(&ok).unwrap();
        assert!(back.contains("publish_ephemeral:true"), "{back}");

        let default = DeployConfig::from_ron(
            r#"( streams: [ ( route: "/chat", topics: ["out"], websocket: true, publish_topic: "in" ) ] )"#,
        )
        .unwrap();
        assert!(!default.streams[0].publish_ephemeral, "off by default");
        assert!(
            !ron::to_string(&default)
                .unwrap()
                .contains("publish_ephemeral"),
            "an unset flag is not serialized (old configs round-trip unchanged)"
        );

        for (text, why) in [
            (
                r#"( streams: [ ( route: "/sse", topics: ["t"], publish_ephemeral: true ) ] )"#,
                "an SSE stream has no inbound publish",
            ),
            (
                r#"( streams: [ ( route: "/ws", topics: ["t"], websocket: true, publish_ephemeral: true ) ] )"#,
                "a receive-only WebSocket has no inbound publish",
            ),
        ] {
            let err = DeployConfig::from_ron(text).expect_err(why).to_string();
            assert!(err.contains("publish_ephemeral"), "{why}: {err}");
        }
        assert!(
            DeployConfig::from_ron(
                r#"( streams: [ ( route: "/ws", topics: ["t"], websocket: true, publish_topic: "in", publish_ephemerall: true ) ] )"#,
            )
            .is_err(),
            "an unknown stream key is still refused"
        );
    }

    #[test]
    fn accepts_named_sql_imports_and_rejects_malformed_ones() {
        use super::check_import;
        // The bare capability + named-database grants are accepted.
        assert!(check_import("sql").is_ok());
        assert!(check_import("sql:product").is_ok());
        assert!(check_import("sql:privileged_2-a").is_ok());
        assert!(check_import("sql:*").is_ok());
        // Malformed named grants are rejected: empty name, or a name that could smuggle a path /
        // injection through `sql.open(name)`.
        assert!(check_import("sql:").is_err());
        assert!(check_import("sql:a/b").is_err());
        assert!(check_import("sql:a b").is_err());
        // The experimental capability tokens accepted offline (like `session`/`tenancy`) but
        // advertised only when the host build compiled them.
        assert!(check_import("session").is_ok());
        assert!(check_import("tenancy").is_ok());
        assert!(check_import("messaging-stats").is_ok());
        // The two INDEPENDENT per-tenant sealed-secret rights (task #493) are accepted; a bare
        // `tenant-secrets`, a wildcard, or a typo'd right is rejected (deny-by-default,
        // least-privilege — a component names the specific right).
        assert!(check_import("tenant-secrets:read").is_ok());
        assert!(check_import("tenant-secrets:admin").is_ok());
        assert!(super::is_named_tenant_secrets_import("tenant-secrets:read"));
        assert!(super::is_named_tenant_secrets_import(
            "tenant-secrets:admin"
        ));
        assert!(check_import("tenant-secrets").is_err());
        assert!(check_import("tenant-secrets:*").is_err());
        assert!(check_import("tenant-secrets:write").is_err());
        // The gated outbound-TCP capability is accepted offline (it is in `KNOWN_IMPORTS`); the
        // posture flag + per-handler `egress_allowlist` gate reach at activation/runtime, not here.
        assert!(check_import("wasi:sockets").is_ok());
        // A wholly-unknown import is still rejected.
        assert!(check_import("wasi:filesystem").is_err());
    }

    #[test]
    fn handler_config_with_a_sockets_import_and_egress_allowlist_round_trips() {
        // `PLAN-handler-tcp-egress` TE-1: the offline validator accepts a manifest declaring the
        // gated `wasi:sockets` import, and the per-handler `egress_allowlist` round-trips. (Deny-by-
        // default still holds: the capability does nothing until the node posture allows it AND the
        // allowlist is non-empty — enforced at activation/runtime, not at parse.)
        let text = r#"(
            handlers: [
                ( route: "/imap", methods: ["POST"],
                  component: "handlers/imap.wasm",
                  imports: ["wasi:sockets"],
                  egress_allowlist: ["imap.example.com:993", "10.0.0.0/8:5432"] ),
            ],
            consumers: [
                ( topic: "mail/fetch", component: "handlers/fetch.wasm",
                  imports: ["wasi:sockets"],
                  egress_allowlist: ["pop.example.com:995"] ),
            ],
        )"#;
        let config = DeployConfig::from_ron(text).expect("a wasi:sockets manifest parses");
        assert_eq!(config.handlers[0].imports, vec!["wasi:sockets".to_string()]);
        assert_eq!(
            config.handlers[0].egress_allowlist,
            vec![
                "imap.example.com:993".to_string(),
                "10.0.0.0/8:5432".to_string()
            ]
        );
        assert_eq!(
            config.consumers[0].egress_allowlist,
            vec!["pop.example.com:995".to_string()]
        );
        // An empty / absent allowlist is the deny-all default (serde default, skip-if-empty).
        let empty = DeployConfig::from_ron(
            r#"( handlers: [ ( route: "/x", component: "x.wasm", imports: ["wasi:sockets"] ) ] )"#,
        )
        .expect("parses without an allowlist");
        assert!(empty.handlers[0].egress_allowlist.is_empty());
    }

    #[test]
    fn dynamic_egress_hosts_syntax_lint_and_session_parity() {
        // BR-REQ-2 INFO-2 — the deploy-time `host-glob:port` syntax lint, both the standalone
        // predicate and via `compile_check` on the honoring lanes.
        // Well-formed shapes (exact / `*.` / `**.` / `**`) accept.
        for ok in [
            "oauth2.googleapis.com:443",
            "*.okta.com:443",
            "**.entra.example:443",
            "**:443",
            "login.microsoftonline.com:8443",
        ] {
            validate_dynamic_egress_entry(ok).unwrap_or_else(|e| panic!("{ok:?} must accept: {e}"));
        }
        // Malformed shapes reject (missing/non-numeric/zero port, empty glob, empty wildcard suffix).
        for bad in [
            "oauth2.googleapis.com",   // no :port
            "oauth2.googleapis.com:0", // port 0
            "oauth2.googleapis.com:https",
            "oauth2.googleapis.com:99999", // > u16
            ":443",                        // empty host-glob
            "*.:443",                      // empty suffix
            "**.:443",                     // empty suffix
        ] {
            assert!(
                validate_dynamic_egress_entry(bad).is_err(),
                "{bad:?} must be rejected by the lint"
            );
        }

        // A HANDLER carrying a well-formed entry validates (from_ron runs compile_check); a malformed
        // one fails loudly at load.
        let good = DeployConfig::from_ron(
            r#"( handlers: [ ( route: "/sso", methods: ["POST"], component: "sso.wasm",
                 imports: ["wasi:sockets"], dynamic_egress_hosts: ["*.okta.com:443"] ) ] )"#,
        )
        .expect("a well-formed dynamic_egress_hosts handler validates");
        good.compile_check().expect("idempotent re-validate");
        assert_eq!(
            good.handlers[0].dynamic_egress_hosts,
            vec!["*.okta.com:443".to_string()]
        );
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/sso", methods: ["POST"], component: "sso.wasm",
                     imports: ["wasi:sockets"], dynamic_egress_hosts: ["*.okta.com"] ) ] )"#,
            )
            .is_err(),
            "a malformed dynamic_egress_hosts entry must fail loudly at load (compile_check)"
        );

        // BR-REQ-2 session egress PARITY — a SESSION component HONORS `dynamic_egress_hosts` (same as
        // a handler), so a well-formed value validates and round-trips…
        let sess = DeployConfig::from_ron(
            r#"( sessions: [ ( route: "/ws", component: "ws.wasm", imports: ["wasi:sockets"],
                 egress_allowlist: ["db.internal:5432"], dynamic_egress_hosts: ["*.okta.com:443"] ) ] )"#,
        )
        .expect("a session with well-formed egress allowlists validates (handler parity)");
        assert_eq!(
            sess.sessions[0].egress_allowlist,
            vec!["db.internal:5432".to_string()]
        );
        assert_eq!(
            sess.sessions[0].dynamic_egress_hosts,
            vec!["*.okta.com:443".to_string()]
        );
        // …and a MALFORMED session entry fails the SAME syntax lint (not a silent never-match).
        assert!(
            DeployConfig::from_ron(
                r#"( sessions: [ ( route: "/ws", component: "ws.wasm", imports: ["wasi:sockets"],
                     dynamic_egress_hosts: ["*.okta.com"] ) ] )"#,
            )
            .is_err(),
            "a malformed session dynamic_egress_hosts entry must fail the lint"
        );
    }

    #[test]
    fn runtime_egress_overlay_union_validation_and_lifecycle() {
        // PLAN-egress-runtime-authz (#12): the runtime-editable per-workload egress overlay on
        // `HandlersSiteConfig` — union semantics, grammar validation, per-workload + cross-site
        // isolation, and the mailroom replace-set register/de-register lifecycle.
        use std::collections::BTreeMap;
        let deploy = vec!["db.internal:5432".to_string()];

        // (d) EMPTY overlay ⇒ byte-identical to the deploy slice (no change — invariant d).
        let bare = HandlersSiteConfig::default();
        assert_eq!(
            bare.effective_egress_allowlist("fetch", &deploy),
            deploy,
            "an absent overlay must leave the deploy allowlist byte-identical"
        );
        assert!(
            bare.effective_egress_allowlist("fetch", &[]).is_empty(),
            "empty deploy + empty overlay ⇒ empty (deny-all preserved)"
        );

        // (1) REGISTER: add a runtime host:port for the `fetch` workload ⇒ unioned onto the deploy
        // slice; a DIFFERENT workload on the SAME site is unaffected (per-workload isolation, inv e).
        let mut site_a = HandlersSiteConfig::default();
        site_a.egress_allow.insert(
            "fetch".to_string(),
            vec!["imap.gstruct.com:993".to_string()],
        );
        let eff = site_a.effective_egress_allowlist("fetch", &deploy);
        assert!(
            eff.contains(&"db.internal:5432".to_string()),
            "deploy entry preserved"
        );
        assert!(
            eff.contains(&"imap.gstruct.com:993".to_string()),
            "overlay host unioned in"
        );
        assert_eq!(
            site_a.effective_egress_allowlist("other", &deploy),
            deploy,
            "a workload with no overlay key is unaffected (per-workload least-privilege)"
        );

        // Idempotent register: re-registering a host already present ⇒ no duplicate (dedup).
        let eff2 =
            site_a.effective_egress_allowlist("fetch", &["imap.gstruct.com:993".to_string()]);
        assert_eq!(
            eff2.iter().filter(|e| *e == "imap.gstruct.com:993").count(),
            1,
            "a host present in BOTH deploy and overlay appears once (dedup, idempotent)"
        );

        // (e) CROSS-SITE isolation: a SEPARATE site's config holds no overlay for `fetch`, so site
        // A's overlay never leaks into site B's effective egress.
        let site_b = HandlersSiteConfig::default();
        assert!(
            !site_b
                .effective_egress_allowlist("fetch", &deploy)
                .contains(&"imap.gstruct.com:993".to_string()),
            "one site's overlay must not leak into another site's egress"
        );

        // (7) DE-REGISTER via REPLACE-SET: a PUT that omits the host (the overlay IS the registered
        // set) ⇒ it is gone from the effective list; a PUT removing the whole key likewise.
        let mut narrowed = site_a.clone();
        narrowed
            .egress_allow
            .insert("fetch".to_string(), Vec::new());
        assert!(
            !narrowed
                .effective_egress_allowlist("fetch", &deploy)
                .contains(&"imap.gstruct.com:993".to_string()),
            "a replace-set to the empty set de-registers the host"
        );
        narrowed.egress_allow.remove("fetch");
        assert_eq!(
            narrowed.effective_egress_allowlist("fetch", &deploy),
            deploy,
            "removing the whole key self-heals to the deploy slice"
        );

        // VALIDATION: valid host/ip/cidr entries accepted; an internal/metadata entry is valid
        // SYNTAX (the SSRF floor refuses it at dial, not here); malformed shapes are a LOUD error.
        for good in [
            "imap.gstruct.com:993",
            "93.184.216.34:443",
            "10.0.0.0/8:5432",
            "[2001:db8::1]:993",
            "169.254.169.254:80", // valid syntax; refused at dial by the SSRF floor
            "pop.example.com.:110",
        ] {
            validate_static_egress_entry(good)
                .unwrap_or_else(|e| panic!("{good:?} must be valid syntax: {e}"));
        }
        for bad in [
            "no-port-here",
            "host:0",
            "host:70000",
            ":443",
            "has space:443",
            "/8:5432",
        ] {
            assert!(
                validate_static_egress_entry(bad).is_err(),
                "{bad:?} must be rejected as malformed"
            );
        }
        // The whole-overlay validator surfaces the offending workload + reason, fail-closed.
        let mut malformed = HandlersSiteConfig::default();
        malformed
            .egress_allow
            .insert("fetch".to_string(), vec!["no-port".to_string()]);
        assert!(
            malformed.validate_egress_overlay().is_err(),
            "a malformed overlay entry must fail validation (not silently stored)"
        );
        let mut clean = HandlersSiteConfig::default();
        clean.egress_allow.insert(
            "fetch".to_string(),
            vec!["imap.gstruct.com:993".to_string()],
        );
        clean
            .validate_egress_overlay()
            .expect("a well-formed overlay validates");

        // SERDE: the overlay round-trips; an empty overlay is omitted (non-breaking default).
        let json = serde_json::to_string(&clean).unwrap();
        assert!(
            json.contains("egress_allow"),
            "non-empty overlay serializes"
        );
        let back: HandlersSiteConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.egress_allow, clean.egress_allow);
        let empty_json = serde_json::to_string(&HandlersSiteConfig::default()).unwrap();
        assert!(
            !empty_json.contains("egress_allow"),
            "an empty overlay is skipped (byte-identical to pre-overlay configs)"
        );
        let _ = BTreeMap::<String, Vec<String>>::new();
    }

    #[test]
    fn webhook_sink_validate_and_both_registration_paths_share_one_record() {
        // PLAN-messaging-consumer-delivery (d): the ONE record + ONE validation both the runtime
        // `PUT .../bus/sinks/{name}` surface and the config-declared `routing.webhook_sinks` block run.
        let ok = WebhookSink {
            name: "orders-fulfillment".into(),
            topic: "orders/created".into(),
            group: "fulfillment".into(),
            url_secret: "boatramp:webhook/fulfillment-url".into(),
            egress_allow: vec!["*.fulfillment.example.com:443".into()],
            sign_secret: "boatramp:webhook/fulfillment-hmac".into(),
            lease_ms: Some(30000),
            max_attempts: Some(5),
            backoff_ms: Some(2000),
            max_ack_pending: Some(64),
        };
        ok.validate().expect("a well-formed sink validates");

        // Each fail-closed check fires.
        let bad = |mutate: &dyn Fn(&mut WebhookSink)| {
            let mut s = ok.clone();
            mutate(&mut s);
            s.validate()
        };
        assert!(
            bad(&|s| s.name = "bad name!".into()).is_err(),
            "invalid name"
        );
        assert!(bad(&|s| s.topic = "/abs".into()).is_err(), "absolute topic");
        assert!(
            bad(&|s| s.topic = "a/../b".into()).is_err(),
            "traversal topic"
        );
        assert!(bad(&|s| s.topic = String::new()).is_err(), "empty topic");
        assert!(
            bad(&|s| s.topic = "orders\ncreated".into()).is_err(),
            "N3: a control character (e.g. a newline bound for the X-Boatramp-Topic header) is refused"
        );
        assert!(
            bad(&|s| s.url_secret = "https://evil.example/x".into()).is_err(),
            "a plaintext URL (non-sealed ref) is refused — secrets must be sealed"
        );
        assert!(
            bad(&|s| s.sign_secret = String::new()).is_err(),
            "empty sign secret"
        );
        assert!(
            bad(&|s| s.egress_allow = vec![]).is_err(),
            "empty egress_allow (deny-all) is a loud error, not a silent dead sink"
        );
        assert!(
            bad(&|s| s.egress_allow = vec!["no-port-here".into()]).is_err(),
            "a malformed host-glob:port entry fails the shared lint"
        );

        // Both registration paths converge: the config block runs the SAME validate via compile_check,
        // and a duplicate name is refused.
        let cfg = DeployConfig::from_ron(
            r#"( webhook_sinks: [ ( name: "s1", topic: "orders/created",
                 url_secret: "boatramp:u", egress_allow: ["*.example.com:443"], sign_secret: "boatramp:k" ) ] )"#,
        )
        .expect("a well-formed config-declared webhook sink validates");
        assert_eq!(cfg.webhook_sinks.len(), 1);
        cfg.compile_check().expect("idempotent re-validate");
        assert!(
            DeployConfig::from_ron(
                r#"( webhook_sinks: [ ( name: "dup", topic: "t", url_secret: "boatramp:u",
                     egress_allow: ["*.example.com:443"], sign_secret: "boatramp:k" ),
                   ( name: "dup", topic: "t2", url_secret: "boatramp:u",
                     egress_allow: ["*.example.com:443"], sign_secret: "boatramp:k" ) ] )"#,
            )
            .is_err(),
            "a duplicate webhook sink name must fail compile_check"
        );
        assert!(
            DeployConfig::from_ron(
                r#"( webhook_sinks: [ ( name: "bad", topic: "t", url_secret: "plain-not-sealed",
                     egress_allow: ["*.example.com:443"], sign_secret: "boatramp:k" ) ] )"#,
            )
            .is_err(),
            "a non-sealed url_secret must fail compile_check (secrets must be sealed)"
        );
    }

    // M-A (N6): a `/`-bearing (or otherwise non-segment) consumer/sink group is refused loudly at the
    // config surface — never a silent cross-topic keyspace collision at claim.
    #[test]
    fn config_surfaces_reject_a_slash_bearing_group() {
        // A webhook sink with a bad group fails validate (and so compile_check).
        let mut sink = WebhookSink {
            name: "s".into(),
            topic: "orders/created".into(),
            group: "created/evil".into(),
            url_secret: "boatramp:u".into(),
            egress_allow: vec!["*.example.com:443".into()],
            sign_secret: "boatramp:k".into(),
            lease_ms: None,
            max_attempts: None,
            backoff_ms: None,
            max_ack_pending: None,
        };
        assert!(sink.validate().is_err(), "a '/'-group sink is refused");
        sink.group = "fulfillment".into();
        assert!(sink.validate().is_ok(), "a clean group sink validates");
        sink.group = String::new();
        assert!(
            sink.validate().is_ok(),
            "the default work-queue (empty group) is fine"
        );

        // A consumer with a bad group fails compile_check.
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/x", component: "h.wasm" ) ],
                     consumers: [ ( topic: "orders", component: "c.wasm", group: "created/evil" ) ] )"#,
            )
            .is_err(),
            "a '/'-group consumer must fail compile_check"
        );
        DeployConfig::from_ron(
            r#"( handlers: [ ( route: "/x", component: "h.wasm" ) ],
                 consumers: [ ( topic: "orders", component: "c.wasm", group: "created" ) ] )"#,
        )
        .expect("a clean consumer group validates");
    }

    // L-4: `SubscriptionParams::resolve` clamps a request-/config-supplied lease / max_attempts /
    // max_ack_pending to the server caps (the one shared clamp site every transport inherits). Also the
    // N2 `max_attempts` clamp for a webhook sink (it resolves through here).
    #[test]
    fn subscription_params_resolve_clamps_the_knobs() {
        let p = SubscriptionParams {
            group: String::new(),
            start: StartPosition::default(),
            lease_ms: Some(u64::MAX),
            max_attempts: Some(u32::MAX),
            max_batch: Some(usize::MAX),
            max_ack_pending: Some(usize::MAX),
            backoff_ms: None,
            retention_ms: None,
        };
        let r = p.resolve();
        assert_eq!(
            r.lease_ms,
            SubscriptionParams::MAX_LEASE_MS,
            "lease clamped"
        );
        assert_eq!(
            r.max_attempts,
            SubscriptionParams::MAX_MAX_ATTEMPTS,
            "max_attempts clamped"
        );
        assert_eq!(r.max_batch, SubscriptionParams::MAX_BATCH, "batch clamped");
        assert_eq!(
            r.max_ack_pending,
            Some(SubscriptionParams::MAX_ACK_PENDING),
            "max_ack_pending clamped"
        );
        // A 0-lease is floored to ≥ 1 (no 0-lease churn); `None` max_ack_pending stays unbounded.
        let p0 = SubscriptionParams {
            lease_ms: Some(0),
            max_ack_pending: None,
            ..Default::default()
        };
        let r0 = p0.resolve();
        assert!(r0.lease_ms >= 1, "a 0 lease is floored to at least 1ms");
        assert_eq!(
            r0.max_ack_pending, None,
            "None max_ack_pending stays unbounded"
        );
        // A webhook sink's resolved max_attempts is clamped too (N2 via the shared site).
        let sink = WebhookSink {
            name: "s".into(),
            topic: "t".into(),
            group: String::new(),
            url_secret: "boatramp:u".into(),
            egress_allow: vec!["*.example.com:443".into()],
            sign_secret: "boatramp:k".into(),
            lease_ms: None,
            max_attempts: Some(u32::MAX),
            backoff_ms: None,
            max_ack_pending: None,
        };
        assert_eq!(
            sink.subscription().resolve().max_attempts,
            SubscriptionParams::MAX_MAX_ATTEMPTS,
            "a sink's max_attempts is clamped (N2)"
        );
    }

    #[test]
    fn egress_host_allowed_matches_names_floors_ip_literals_and_denies_empty() {
        // Names match the glob at the declared port; a different port/host does not.
        let allow = vec![
            "*.fulfillment.example.com:443".to_string(),
            "hooks.acme.test:8443".to_string(),
        ];
        assert!(egress_host_allowed(
            &allow,
            "api.fulfillment.example.com",
            443
        ));
        assert!(egress_host_allowed(&allow, "hooks.acme.test", 8443));
        assert!(
            !egress_host_allowed(&allow, "api.fulfillment.example.com", 8443),
            "wrong port"
        );
        assert!(
            !egress_host_allowed(&allow, "evil.example.com", 443),
            "off-list host"
        );
        assert!(
            !egress_host_allowed(&allow, "a.b.fulfillment.example.com", 443),
            "*. is single-label"
        );
        // An IP literal NEVER matches (names only — can't widen reach to a raw IP), even if listed.
        assert!(!egress_host_allowed(
            &["169.254.169.254:443".to_string()],
            "169.254.169.254",
            443
        ));
        assert!(
            !egress_host_allowed(&["**:443".to_string()], "10.0.0.1", 443),
            "** never matches an IP"
        );
        // Empty ⇒ deny-all (fail-closed).
        assert!(!egress_host_allowed(&[], "anything.example.com", 443));
    }

    #[test]
    fn accepts_named_blob_upload_imports_and_rejects_malformed_ones() {
        use super::{check_import, is_named_blob_upload_import};
        // The two INDEPENDENT blob-upload mint rights are accepted offline (mirrors the
        // `tenant-secrets:{read,admin}` shape); a bare `blob-upload`, a wildcard, or a typo'd right
        // is rejected (deny-by-default, least-privilege — a component names the specific right).
        assert!(is_named_blob_upload_import("blob-upload:write"));
        assert!(is_named_blob_upload_import("blob-upload:multipart"));
        assert!(check_import("blob-upload:write").is_ok());
        assert!(check_import("blob-upload:multipart").is_ok());
        // Not a grant: bare capability, wildcard, a read right (there is no read on this surface),
        // and any typo.
        assert!(!is_named_blob_upload_import("blob-upload"));
        assert!(!is_named_blob_upload_import("blob-upload:read"));
        assert!(!is_named_blob_upload_import("blob-upload:*"));
        assert!(check_import("blob-upload").is_err());
        assert!(check_import("blob-upload:read").is_err());
        assert!(check_import("blob-upload:*").is_err());
    }

    #[test]
    fn handler_config_with_a_blob_upload_import_passes_check_import() {
        // Part 5b: the offline validator must accept a manifest declaring the blob-upload grant — the
        // gap that blocked a guest's manifest before the runtime (which honors the grant) is even
        // reached. `DeployConfig::from_ron` runs `check_import` for every handler import, so a config
        // carrying `imports: ["blob-upload:write"]` now parses.
        let text = r#"(
            handlers: [
                ( route: "/api/upload", methods: ["POST"],
                  component: "handlers/upload.wasm",
                  imports: ["blob-upload:write", "blob-upload:multipart"],
                  upload_containers: ["assets-{tenant}"] ),
            ],
        )"#;
        let config = DeployConfig::from_ron(text).expect("a blob-upload manifest now parses");
        assert_eq!(
            config.handlers[0].imports,
            vec![
                "blob-upload:write".to_string(),
                "blob-upload:multipart".to_string()
            ]
        );
        assert_eq!(
            config.handlers[0].upload_containers,
            vec!["assets-{tenant}".to_string()]
        );
    }

    #[test]
    fn proxy_allow_list_matching() {
        // Empty list permits any host (the IP guard still applies separately).
        assert!(DeployConfig::default().proxy_host_allowed("anything.example"));

        let cfg = DeployConfig {
            proxy_allow: vec!["api.example.com".into(), ".internal.test".into()],
            ..DeployConfig::default()
        };
        assert!(cfg.proxy_host_allowed("api.example.com")); // exact
        assert!(cfg.proxy_host_allowed("API.EXAMPLE.COM")); // case-insensitive
        assert!(cfg.proxy_host_allowed("a.internal.test")); // suffix
        assert!(cfg.proxy_host_allowed("internal.test")); // suffix apex
        assert!(!cfg.proxy_host_allowed("evil.com"));
        assert!(!cfg.proxy_host_allowed("notapi.example.com"));
    }

    #[test]
    fn parses_handler_config() {
        let text = r#"(
            handlers: [
                ( route: "/api/orders/*", methods: ["GET", "POST"],
                  component: "handlers/orders.wasm",
                  imports: ["sql", "wasi:keyvalue", "wasi:messaging", "messaging-stats"],
                  stats_topics: ["bus:sync/{tenant}/import"],
                  limits: ( memory_mb: 64, timeout_ms: 10000 ),
                  env: { "LOG_LEVEL": "info" } ),
            ],
            consumers: [
                ( topic: "orders/created", component: "handlers/agg.wasm",
                  imports: ["sql", "messaging-stats"],
                  stats_topics: ["bus:sync/{tenant}/import"] ),
            ],
            crons: [ ( schedule: "0 */6 * * *", route: "/api/orders/reindex", overlap: Skip ) ],
            streams: [ ( route: "/events/orders", topics: ["orders/created"] ) ],
        )"#;
        let config = DeployConfig::from_ron(text).unwrap();
        assert_eq!(config.handlers.len(), 1);
        assert_eq!(config.handlers[0].imports.len(), 4);
        assert_eq!(
            config.handlers[0].limits.as_ref().unwrap().memory_mb,
            Some(64)
        );
        // The new `messaging-stats` bus-topic template parses (and the `messaging-stats` import is
        // accepted by `check_import`, which `DeployConfig::from_ron` runs).
        assert_eq!(
            config.handlers[0].stats_topics,
            vec!["bus:sync/{tenant}/import".to_string()]
        );
        assert_eq!(config.consumers.len(), 1);
        assert_eq!(
            config.consumers[0].stats_topics,
            vec!["bus:sync/{tenant}/import".to_string()]
        );
        assert_eq!(config.crons[0].overlap, Overlap::Skip);
        assert_eq!(config.streams[0].topics, vec!["orders/created".to_string()]);
    }

    #[test]
    fn site_config_round_trips_through_json_and_ron() {
        // A fully-populated SiteConfig, exercising the newer handler sub-configs (cache,
        // graphql, cookie_auth) that the API stores and returns. `SiteConfig` has
        // `deny_unknown_fields`, so any serde drift — a field that serializes under one name
        // but deserializes under another, or one that silently drops — makes the round-trip
        // fail to parse or fail equality. This is the guard for the "config field doesn't
        // round-trip" class (write a config, can't read it back).
        let cfg = representative_site_config();

        // JSON is the API wire format (PUT/GET /api/sites/:site/config); `from_json` is the
        // parser the server uses, so this exercises the exact path.
        let json = serde_json::to_vec(&cfg).unwrap();
        let from_json = SiteConfig::from_json(&json)
            .unwrap_or_else(|e| panic!("SiteConfig JSON round-trip failed to parse: {e}"));
        assert_eq!(
            from_json, cfg,
            "SiteConfig did not survive a JSON round-trip"
        );

        // And RON (via the derived Deserialize), the on-disk config format.
        let ron = ron::ser::to_string(&cfg).unwrap();
        let from_ron: SiteConfig = ron::from_str(&ron)
            .unwrap_or_else(|e| panic!("SiteConfig RON round-trip failed to parse: {e}\n{ron}"));
        assert_eq!(from_ron, cfg, "SiteConfig did not survive a RON round-trip");
    }

    /// A representative `SiteConfig` covering the handler/cache/graphql/cookie_auth sub-configs —
    /// the fixture both the round-trip and the exact-shape snapshot drive.
    fn representative_site_config() -> SiteConfig {
        SiteConfig {
            handlers: Some(HandlersSiteConfig {
                enabled: true,
                allow_imports: vec!["sql".into(), "graphql".into()],
                cache: Some(HandlerCacheConfig {
                    enabled: true,
                    max_entry_bytes: Some(262_144),
                    max_ttl_secs: Some(600),
                }),
                graphql: Some(HandlerGraphqlConfig {
                    enabled: true,
                    federated: true,
                    max_depth: Some(12),
                    enforce_safelist: true,
                    ..Default::default()
                }),
                cookie_auth: Some(CookieAuthConfig {
                    cookie_name: "__Host-session".into(),
                    allowed_origins: vec!["https://app.example.com".into()],
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Exact-snapshot drift guard (B10) for the serialized `SiteConfig` **wire shape**. The
    /// round-trip test above proves the config survives serialize→deserialize (symmetry); it does
    /// NOT pin the *exact* bytes, so a field rename, a reordered struct field, a flipped default, or
    /// a `skip_serializing_if` change passes it silently as long as it stays symmetric. This pins
    /// the JSON (the `/api/sites/:site/config` wire format) AND the RON (the on-disk config file
    /// format) so any such change diffs loudly. On an intended change, review with
    /// `cargo insta review` (or `INSTA_UPDATE=always`) and commit the updated `.snap`.
    #[test]
    fn site_config_serialized_shape_snapshot() {
        let cfg = representative_site_config();
        // Serialize into locals first so the snapshot's recorded `expression` metadata is the
        // variable name, not the serializer call (whose `ron::ser` path otherwise trips the typos
        // gate on the `ser` token inside the generated `.snap`).
        let json = serde_json::to_string_pretty(&cfg).expect("SiteConfig serializes to JSON");
        insta::assert_snapshot!("site_config_json", json);
        let ron_pretty = ron::ser::to_string_pretty(&cfg, ron::ser::PrettyConfig::default())
            .expect("SiteConfig serializes to RON");
        insta::assert_snapshot!("site_config_ron", ron_pretty);
    }

    #[test]
    fn handler_validation_rejects_bad_config() {
        // Unknown import.
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/a", component: "a.wasm", imports: ["wasi:gpu"] ) ] )"#
            )
            .is_err()
        );
        // Bad HTTP method: not an RFC 7230 token (embedded space). `FETCH` is now accepted
        // as an extension verb — only a NON-token method is rejected (see
        // `http_methods_accept_tokens_reject_non_tokens`).
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/a", component: "a.wasm", methods: ["GET THING"] ) ] )"#
            )
            .is_err()
        );
        // Cron route not served by any handler.
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/a", component: "a.wasm" ) ],
                 crons: [ ( schedule: "* * * * *", route: "/nope" ) ] )"#
            )
            .is_err()
        );
        // A non-canonical cron route is refused even when a handler pattern matches it.
        for bad in ["/tasks/../x", "/tasks/%2e%2e/x", "/tasks/./x", "/tasks\\x"] {
            let ron = format!(
                r#"( handlers: [ ( route: "/**", component: "a.wasm" ) ],
                 crons: [ ( schedule: "0 0 * * *", route: {bad:?} ) ] )"#
            );
            assert!(DeployConfig::from_ron(&ron).is_err(), "{bad}");
        }
        // A cron whose route IS served validates.
        assert!(
            DeployConfig::from_ron(
                r#"( handlers: [ ( route: "/tasks/*", component: "a.wasm" ) ],
                 crons: [ ( schedule: "0 0 * * *", route: "/tasks/x" ) ] )"#
            )
            .is_ok()
        );
    }

    #[test]
    fn http_methods_accept_tokens_reject_non_tokens() {
        // Standard verbs.
        for m in STANDARD_METHODS {
            assert!(
                check_http_method(m).is_ok(),
                "standard verb {m} must validate"
            );
        }
        // Extension (WebDAV / CalDAV / CardDAV) verbs — all valid RFC 7230 tokens.
        for m in [
            "PROPFIND",
            "PROPPATCH",
            "REPORT",
            "MKCALENDAR",
            "MKCOL",
            "MOVE",
            "COPY",
            "ACL", // a token with only ALPHA
        ] {
            assert!(
                check_http_method(m).is_ok(),
                "extension verb {m} must validate"
            );
        }
        // The explicit `*` catch-all validates.
        assert!(check_http_method(METHOD_WILDCARD).is_ok());
        // Non-token methods are rejected (no injection via the method string).
        for bad in [
            "",            // empty
            "GET THING",   // space
            "GE/T",        // separator `/`
            "GET\r\nHost", // CR/LF (request smuggling)
            "GET\tX",      // TAB
            "G(ET)",       // separators `(` `)`
            "GET;X",       // separator `;`
            "GET@X",       // separator `@`
        ] {
            assert!(
                check_http_method(bad).is_err(),
                "non-token method {bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn cron_schedule_validation() {
        for ok in [
            "* * * * *",
            "0 */6 * * *",
            "30 2 1 1 0",
            "0,15,30,45 9-17 * * 1-5",
        ] {
            assert!(check_cron_schedule(ok).is_ok(), "{ok} should be valid");
        }
        for bad in [
            "* * * *",     // 4 fields
            "60 * * * *",  // minute out of range
            "* 24 * * *",  // hour out of range
            "* * 0 * *",   // dom < 1
            "* * * 13 *",  // month > 12
            "*/0 * * * *", // zero step
            "5-1 * * * *", // descending range
        ] {
            assert!(check_cron_schedule(bad).is_err(), "{bad} should be invalid");
        }
    }

    #[test]
    fn handler_free_config_omits_handler_fields() {
        // A static-only deploy serializes without any handler keys (so existing
        // manifest ids are unchanged).
        let json = serde_json::to_string(&DeployConfig::default()).unwrap();
        assert!(!json.contains("handlers"));
        assert!(!json.contains("crons"));
    }

    #[test]
    fn schema_version_defaults_to_one() {
        // Optional in RON; defaults to 1.
        assert_eq!(DeployConfig::from_ron("()").unwrap().version, 1);
        assert_eq!(DeployConfig::from_ron("(version: 1)").unwrap().version, 1);
        assert_eq!(SiteConfig::default().version, 1);
        // A version-less stored SiteConfig still reads as v1.
        assert_eq!(SiteConfig::from_json(b"{}").unwrap().version, 1);
    }

    #[test]
    fn base_path_defaults_empty_and_is_omitted_when_empty() {
        // Default is "no mount" (serve at root), and an empty base_path is not
        // serialized (so existing manifests are byte-for-byte unchanged).
        let cfg = DeployConfig::from_ron("()").unwrap();
        assert_eq!(cfg.base_path, "");
        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("base_path"));
        // A configured mount round-trips.
        let cfg = DeployConfig::from_ron(r#"(base_path: "/myapp")"#).unwrap();
        assert_eq!(cfg.base_path, "/myapp");
        assert!(serde_json::to_string(&cfg).unwrap().contains("base_path"));
    }

    #[test]
    fn base_path_validation_accepts_clean_mounts_and_rejects_malformed() {
        // Clean absolute sub-paths validate (a single trailing slash is tolerated).
        for ok in ["/myapp", "/myapp/", "/a/b", "/team-1/app"] {
            assert!(
                DeployConfig::from_ron(&format!("(base_path: {ok:?})")).is_ok(),
                "base_path {ok:?} should validate"
            );
        }
        // Malformed mounts fail loud at validate/sync — a prefix-confusion or
        // traversal-shaped value must never reach request time.
        for bad in [
            "myapp",     // no leading slash
            "/",         // bare root — omit base_path instead
            "/a//b",     // empty segment
            "/a/../b",   // dot-segment
            "/a/./b",    // dot-segment
            "/app*",     // glob — base_path is a literal prefix, not a pattern
            "/app?x=1",  // query
            "/app#frag", // fragment
            "/ap p",     // whitespace
            "/app\\x",   // backslash
        ] {
            assert!(
                DeployConfig::from_ron(&format!("(base_path: {bad:?})")).is_err(),
                "base_path {bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn system_when_requires_an_exact_trusted_issuer_s0() {
        // PLAN-system-principal S0: `system_when` may confer the node-wide system class ONLY for an
        // EXACT, operator-named issuer. Prove every acceptance/refusal fork of the apply-time guard.
        let sw = |iss: &str| SystemWhen {
            issuer: iss.into(),
            claim: "role".into(),
            equals: "super_admin".into(),
        };

        // Single-issuer form: system_when.issuer must equal the single `issuer` exactly.
        let mut single = HandlerGraphqlTokenClaims {
            issuer: "https://admin.acme.example".into(),
            jwks_env: Some("ADMIN_JWKS".into()),
            system_when: Some(sw("https://admin.acme.example")),
            ..Default::default()
        };
        single
            .validate()
            .expect("exact single issuer confers system");
        // A different issuer than the single one is refused.
        single.system_when = Some(sw("https://other.example"));
        assert!(
            single.validate().is_err(),
            "non-matching single issuer must be refused"
        );

        // Multi-issuer form: only a member of `issuer_trust.allow` — NEVER a `suffix`-matched issuer.
        let multi = |iss: &str| HandlerGraphqlTokenClaims {
            issuer_trust: Some(IssuerTrust {
                allow: vec!["https://admin.acme.example".into()],
                suffix: Some(".my.salesforce.com".into()),
            }),
            jwks: Some(JwksDiscovery {
                template: Some("{iss}/id/keys".into()),
                ..Default::default()
            }),
            system_when: Some(sw(iss)),
            ..Default::default()
        };
        multi("https://admin.acme.example")
            .validate()
            .expect("an issuer in `allow` confers system");
        // S0 the load-bearing refusal: a suffix-covered issuer is trusted for a TENANT but can never
        // mint system, even though it would pass the suffix policy at verify time.
        assert!(
            multi("https://evilorg.my.salesforce.com")
                .validate()
                .is_err(),
            "a suffix-matched issuer must NEVER be allowed to mint the system principal (S0)"
        );
        // Empty issuer / empty equals are refused.
        let mut bad = multi("https://admin.acme.example");
        bad.system_when = Some(SystemWhen {
            issuer: String::new(),
            claim: "role".into(),
            equals: "x".into(),
        });
        assert!(bad.validate().is_err(), "empty system_when.issuer refused");
        bad.system_when = Some(SystemWhen {
            issuer: "https://admin.acme.example".into(),
            claim: "role".into(),
            equals: String::new(),
        });
        assert!(bad.validate().is_err(), "empty system_when.equals refused");
    }

    #[test]
    fn a_persona_under_multi_issuer_trust_needs_an_exact_persona_issuer() {
        // Under multi-issuer trust every trusted issuer can mint `"role": "admin"`; a persona claim
        // there is refused at apply unless `persona_issuer` names one exact `allow` member.
        let two = |persona_issuer: Option<&str>, suffix: Option<&str>| HandlerGraphqlTokenClaims {
            issuer_trust: Some(IssuerTrust {
                allow: vec!["https://a.example".into(), "https://b.example".into()],
                suffix: suffix.map(Into::into),
            }),
            jwks: Some(JwksDiscovery {
                template: Some("{iss}/keys".into()),
                ..Default::default()
            }),
            token_persona_claim: Some("role".into()),
            persona_issuer: persona_issuer.map(Into::into),
            ..Default::default()
        };
        assert!(
            two(None, None).validate().is_err(),
            "two issuers, no persona_issuer"
        );
        two(Some("https://a.example"), None)
            .validate()
            .expect("an exact allow member binds the persona");
        assert!(
            two(Some("https://evil.vendor.example"), Some(".vendor.example"))
                .validate()
                .is_err(),
            "a suffix-matched issuer may never be the persona issuer"
        );
        assert!(two(None, Some(".vendor.example")).validate().is_err());
        // A one-entry allow-list with no suffix is single-issuer trust: no persona_issuer needed.
        let mut one = two(None, None);
        one.issuer_trust.as_mut().unwrap().allow.truncate(1);
        one.validate()
            .expect("single-issuer allow-list needs no persona_issuer");
        // Single-issuer form: optional, and when set it must equal the issuer.
        let single = |pi: Option<&str>| HandlerGraphqlTokenClaims {
            issuer: "https://a.example".into(),
            jwks_env: Some("JWKS".into()),
            token_persona_claim: Some("role".into()),
            persona_issuer: pi.map(Into::into),
            ..Default::default()
        };
        single(None).validate().expect("single issuer");
        single(Some("https://a.example")).validate().expect("equal");
        assert!(single(Some("https://b.example")).validate().is_err());
        // persona_issuer without a persona claim is a misconfiguration.
        let mut orphan = single(Some("https://a.example"));
        orphan.token_persona_claim = None;
        assert!(orphan.validate().is_err());
        // The runtime backstop agrees with the apply rule.
        let bound = two(Some("https://a.example"), None);
        assert!(bound.persona_issuer_permits(Some("https://a.example")));
        assert!(!bound.persona_issuer_permits(Some("https://b.example")));
        assert!(!bound.persona_issuer_permits(None));
        assert!(!two(None, None).persona_issuer_permits(Some("https://a.example")));
        assert!(single(None).persona_issuer_permits(Some("https://a.example")));
    }

    #[test]
    fn single_issuer_jwks_source_requires_a_non_empty_issuer_f3() {
        // verify_caller Security review F3: a single-issuer JWKS source (jwks_env/jwks_url) with an
        // EMPTY `issuer` pins `set_issuer(&[""])`, so EVERY token fails the `iss` check at runtime —
        // a config that deploys clean then silently 401s all traffic. `validate()` must reject it at
        // apply, and accept the same source once `issuer` is set.
        let empty_issuer = HandlerGraphqlTokenClaims {
            issuer: String::new(),
            jwks_env: Some("APP_JWKS".into()),
            ..Default::default()
        };
        assert!(
            empty_issuer.validate().is_err(),
            "a single-issuer JWKS source with an empty `issuer` must be rejected at validate (F3)"
        );
        let with_issuer = HandlerGraphqlTokenClaims {
            issuer: "https://app.acme.example".into(),
            jwks_env: Some("APP_JWKS".into()),
            ..Default::default()
        };
        with_issuer
            .validate()
            .expect("the same JWKS source is accepted once `issuer` is set");
    }

    #[test]
    fn system_when_round_trips_and_defaults_the_claim_to_role() {
        // The `claim` defaults to `role`; absent system_when round-trips to None (byte-identical).
        let bare: HandlerGraphqlTokenClaims =
            serde_json::from_str(r#"{"issuer":"https://a.example"}"#).unwrap();
        assert!(bare.system_when.is_none());
        let with: HandlerGraphqlTokenClaims = serde_json::from_str(
            r#"{"issuer":"https://a.example","system_when":{"issuer":"https://a.example","equals":"super_admin"}}"#,
        )
        .unwrap();
        let sw = with.system_when.as_ref().unwrap();
        assert_eq!(sw.claim, "role", "claim defaults to `role`");
        assert_eq!(sw.equals, "super_admin");
        let reparsed: HandlerGraphqlTokenClaims =
            serde_json::from_str(&serde_json::to_string(&with).unwrap()).unwrap();
        assert_eq!(reparsed.system_when, with.system_when);
    }

    // #11 — per-connection stream authz config surface.
    #[test]
    fn stream_authz_round_trips_scoped_and_guest_mediated() {
        let scoped: StreamConfig = serde_json::from_str(
            r#"{"route":"/events/shared/:mailbox","topics":["shared/{mailbox}/events"],
                "authz":{"scoped":{
                    "token_claims":{"issuer":"https://idp.example","jwks_env":"IDP_JWKS"},
                    "membership":[
                        {"claim":{"param":"mailbox","claim":"mailboxes"}},
                        {"sql":{"query":"SELECT 1 FROM mailbox_members WHERE mailbox=$mailbox AND subject=$sub"}}
                    ]}}}"#,
        )
        .unwrap();
        assert!(matches!(scoped.authz, Some(StreamAuthz::Scoped { .. })));
        let reparsed: StreamConfig =
            serde_json::from_str(&serde_json::to_string(&scoped).unwrap()).unwrap();
        assert_eq!(reparsed, scoped, "scoped authz round-trips");

        // `handler` is the BARE NAME of a deployed top-level function (the invoke target), never a
        // route path — see `StreamAuthz::GuestMediated::handler`.
        let guest: StreamConfig = serde_json::from_str(
            r#"{"route":"/events/shared/:mailbox","topics":["shared/{mailbox}/events"],
                "authz":{"guest_mediated":{"handler":"stream-authz"}}}"#,
        )
        .unwrap();
        // An omitted `max_topics_per_connection` ⇒ None (unlimited — back-compat for existing
        // deploys, which carry no such field).
        assert!(matches!(
            &guest.authz,
            Some(StreamAuthz::GuestMediated {
                handler,
                max_topics_per_connection: None,
                ..
            }) if handler == "stream-authz"
        ));
        let reparsed: StreamConfig =
            serde_json::from_str(&serde_json::to_string(&guest).unwrap()).unwrap();
        assert_eq!(reparsed, guest, "guest-mediated authz round-trips");

        // A present `max_topics_per_connection` round-trips (and `None` serializes away, so a capped
        // config does not spuriously differ from an uncapped one).
        let capped: StreamConfig = serde_json::from_str(
            r#"{"route":"/events/shared/:mailbox","topics":["shared/{mailbox}/events"],
                "authz":{"guest_mediated":{"handler":"stream-authz","max_topics_per_connection":4}}}"#,
        )
        .unwrap();
        assert!(matches!(
            &capped.authz,
            Some(StreamAuthz::GuestMediated {
                max_topics_per_connection: Some(4),
                ..
            })
        ));
        let reparsed_cap: StreamConfig =
            serde_json::from_str(&serde_json::to_string(&capped).unwrap()).unwrap();
        assert_eq!(
            reparsed_cap, capped,
            "a capped guest-mediated authz round-trips"
        );
        assert_ne!(
            capped, guest,
            "a capped config differs from the uncapped one"
        );

        // Absent authz ⇒ None (backward-compatible broadcast).
        let plain: StreamConfig =
            serde_json::from_str(r#"{"route":"/events","topics":["orders/created"]}"#).unwrap();
        assert!(plain.authz.is_none());
    }

    #[test]
    fn stream_authz_validation_is_fail_closed() {
        let mk = |s: StreamConfig| {
            DeployConfig {
                streams: vec![s],
                ..Default::default()
            }
            .compile_check()
        };
        let claims = || {
            serde_json::from_str::<HandlerGraphqlTokenClaims>(
                r#"{"issuer":"https://idp.example","jwks_env":"IDP_JWKS"}"#,
            )
            .unwrap()
        };
        let stream = |authz| StreamConfig {
            route: "/events/shared/:mailbox".into(),
            topics: vec!["shared/{mailbox}/events".into()],
            websocket: false,
            publish_topic: None,
            authz: Some(authz),
            ..Default::default()
        };

        // Valid: scoped with claim + sql membership, param declared in the route.
        mk(stream(StreamAuthz::Scoped {
            token_claims: claims(),
            membership: vec![
                StreamMembership::Claim {
                    param: "mailbox".into(),
                    claim: "mailboxes".into(),
                },
                StreamMembership::Sql {
                    source: String::new(),
                    query: "SELECT 1".into(),
                },
            ],
        }))
        .expect("valid scoped authz");

        // Scoped with NO membership ⇒ deny-by-default refusal.
        assert!(
            mk(stream(StreamAuthz::Scoped {
                token_claims: claims(),
                membership: vec![],
            }))
            .is_err(),
            "empty membership rejected"
        );

        // Claim references a param the route does not declare.
        assert!(
            mk(stream(StreamAuthz::Scoped {
                token_claims: claims(),
                membership: vec![StreamMembership::Claim {
                    param: "room".into(),
                    claim: "rooms".into(),
                }],
            }))
            .is_err(),
            "claim param not in route rejected"
        );

        // GuestMediated with an empty handler.
        assert!(
            mk(stream(StreamAuthz::GuestMediated {
                token_claims: None,
                handler: String::new(),
                max_topics_per_connection: None,
            }))
            .is_err(),
            "empty guest handler rejected"
        );

        // stream-authz hardening: `handler` is the BARE NAME of a top-level function, not a route
        // path — a `/`-bearing value (the tokenfield "treated it as a route" mistake) is rejected
        // offline at apply/validate time, before it reaches the activation resolve-gate.
        assert!(
            mk(stream(StreamAuthz::GuestMediated {
                token_claims: None,
                handler: "/authz/stream".into(),
                max_topics_per_connection: None,
            }))
            .is_err(),
            "a route-path guest handler is rejected (must be a bare function name)"
        );
        assert!(
            mk(stream(StreamAuthz::GuestMediated {
                token_claims: None,
                handler: "console/stream-authz".into(),
                max_topics_per_connection: None,
            }))
            .is_err(),
            "a `<site>/<name>` guest handler is rejected (must be a bare function name)"
        );
        // A leading/trailing-whitespace handler is rejected at validate — serve resolves the EXACT
        // key, so a trimmed-passes-but-serve-503 value must never store.
        assert!(
            mk(stream(StreamAuthz::GuestMediated {
                token_claims: None,
                handler: " stream-authz ".into(),
                max_topics_per_connection: None,
            }))
            .is_err(),
            "a whitespace-padded guest handler is rejected (serve uses the exact stored key)"
        );
        // A valid bare function name passes the offline shape-check (existence is the activation
        // gate's job — the authorizer may be pre-deployed).
        mk(stream(StreamAuthz::GuestMediated {
            token_claims: None,
            handler: "stream-authz".into(),
            max_topics_per_connection: None,
        }))
        .expect("a bare function-name guest handler passes the offline shape-check");
        // A `Some(0)` cap is nonsensical (refuses every connection) and is rejected at validate; a
        // positive cap passes.
        assert!(
            mk(stream(StreamAuthz::GuestMediated {
                token_claims: None,
                handler: "stream-authz".into(),
                max_topics_per_connection: Some(0),
            }))
            .is_err(),
            "max_topics_per_connection: Some(0) is rejected (would refuse every connection)"
        );
        mk(stream(StreamAuthz::GuestMediated {
            token_claims: None,
            handler: "stream-authz".into(),
            max_topics_per_connection: Some(4),
        }))
        .expect("a positive per-connection topic cap is accepted");
    }

    // Security-review MEDIUM-1 / MEDIUM-2 / LOW-3 — the apply-time coverage + JWKS-source gates.
    #[test]
    fn stream_authz_rejects_ungated_template_params_and_missing_jwks() {
        let mk = |s: StreamConfig| {
            DeployConfig {
                streams: vec![s],
                ..Default::default()
            }
            .compile_check()
        };
        let claims = || {
            serde_json::from_str::<HandlerGraphqlTokenClaims>(
                r#"{"issuer":"https://idp.example","jwks_env":"IDP_JWKS"}"#,
            )
            .unwrap()
        };

        // MEDIUM-1: `org` is substituted into the topic but gated by NO membership check ⇒ rejected.
        assert!(
            mk(StreamConfig {
                route: "/events/:org/:mailbox".into(),
                topics: vec!["shared/{org}/{mailbox}/events".into()],
                websocket: false,
                publish_topic: None,
                authz: Some(StreamAuthz::Scoped {
                    token_claims: claims(),
                    membership: vec![StreamMembership::Claim {
                        param: "mailbox".into(),
                        claim: "mailboxes".into(),
                    }],
                }),
                ..Default::default()
            })
            .is_err(),
            "an ungated topic-template route param is rejected"
        );

        // Gating `org` too (an `$org` in the SQL predicate) makes the same config valid.
        mk(StreamConfig {
            route: "/events/:org/:mailbox".into(),
            topics: vec!["shared/{org}/{mailbox}/events".into()],
            websocket: false,
            publish_topic: None,
            authz: Some(StreamAuthz::Scoped {
                token_claims: claims(),
                membership: vec![
                    StreamMembership::Claim {
                        param: "mailbox".into(),
                        claim: "mailboxes".into(),
                    },
                    StreamMembership::Sql {
                        source: String::new(),
                        query: "SELECT 1 FROM m WHERE org = $org".into(),
                    },
                ],
            }),
            ..Default::default()
        })
        .expect("gating every topic param passes");

        // MEDIUM-2: an ungated `publish_topic` route param is rejected.
        assert!(
            mk(StreamConfig {
                route: "/events/:org/:mailbox".into(),
                topics: vec!["shared/{mailbox}/out".into()],
                websocket: true,
                publish_topic: Some("shared/{org}/in".into()),
                authz: Some(StreamAuthz::Scoped {
                    token_claims: claims(),
                    membership: vec![StreamMembership::Claim {
                        param: "mailbox".into(),
                        claim: "mailboxes".into(),
                    }],
                }),
                ..Default::default()
            })
            .is_err(),
            "an ungated publish_topic route param is rejected"
        );

        // MEDIUM-2 (guest): a guest-mediated stream can't host-gate an inbound scope ⇒ a templated
        // publish_topic is rejected.
        assert!(
            mk(StreamConfig {
                route: "/events/:mailbox".into(),
                topics: vec!["shared/{mailbox}/out".into()],
                websocket: true,
                publish_topic: Some("shared/{mailbox}/in".into()),
                authz: Some(StreamAuthz::GuestMediated {
                    token_claims: None,
                    handler: "authz".into(),
                    max_topics_per_connection: None,
                }),
                ..Default::default()
            })
            .is_err(),
            "a guest-mediated templated publish_topic is rejected"
        );

        // LOW-3: scoped token_claims with no JWKS source is rejected at apply (not a runtime 401).
        assert!(
            mk(StreamConfig {
                route: "/events/:mailbox".into(),
                topics: vec!["shared/{mailbox}/out".into()],
                websocket: false,
                publish_topic: None,
                authz: Some(StreamAuthz::Scoped {
                    token_claims: serde_json::from_str(r#"{"issuer":"https://idp.example"}"#)
                        .unwrap(),
                    membership: vec![StreamMembership::Claim {
                        param: "mailbox".into(),
                        claim: "mailboxes".into(),
                    }],
                }),
                ..Default::default()
            })
            .is_err(),
            "scoped token_claims with no JWKS source is rejected"
        );
    }
}
