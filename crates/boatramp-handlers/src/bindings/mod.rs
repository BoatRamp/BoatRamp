//! Host-side implementations of the standard WASI capability interfaces a
//! handler may import: `wasi:keyvalue`, `wasi:blobstore`,
//! and the boatramp `sql` interface. Each is generated from vendored WIT
//! (`wit/`) via `bindgen!` and backed by boatramp's own traits — `KvStore`,
//! `Storage` — with **per-site** namespacing so no handler can address another
//! site's data (tenant isolation).
//!
//! Capabilities are granted per invocation through [`Bindings`]: a field left
//! `None` is a capability the handler was not granted, and the corresponding
//! host calls fail with `access-denied` — deny by default.

#[cfg(feature = "sql")]
use std::collections::HashMap;
use std::sync::Arc;

use boatramp_core::Storage;
use boatramp_core::kv::KvStore;
#[cfg(feature = "messaging")]
use boatramp_core::messaging::Messaging;
#[cfg(feature = "sql")]
use boatramp_core::sql::SqlBackend;

#[cfg(feature = "admin")]
pub mod admin;
/// The guest blob-upload mint binding (`boatramp:handlers/blob-upload`, S3 external ingress): a guest
/// mints a short-lived, scoped S3 upload credential for one of its OWN project+site's blob containers.
/// Its own off-by-default `blob-upload` feature (the S3-ingress security core lives in boatramp-server,
/// so the control-plane path compiles without it).
#[cfg(feature = "blob-upload")]
pub mod blob_upload;
pub mod blobstore;
#[cfg(feature = "capability")]
pub mod capability;
/// The host-side DNS **publish** (write) binding (`boatramp:handlers/dns-publish`, cap-req #24 WS3):
/// the WRITE counterpart to `dns-resolve`. A granted guest names a zone/record and the host performs
/// the mutation through a host-held `boatramp_acme::dns::DnsProvider` (the guest holds no zone-write
/// token). Three-layer gate (posture + per-grant writable-zone allowlist + rate budget/audit), with
/// the central `validate_writable` guardrail — its own off-by-default `dns-publish` feature.
#[cfg(feature = "dns-publish")]
pub mod dns_publish;
/// The host-side DNS resolver binding (`boatramp:handlers/dns-resolve`, mailroom cap-req #20): a
/// guest resolves a domain's MX records / a host's addresses via a host-held resolver (never holding
/// `wasi:sockets`), gated by the egress posture + SSRF-floored. The resolver half of the egress
/// story — rides the `tcp-egress` feature.
#[cfg(feature = "tcp-egress")]
pub mod dns_resolve;
/// The host-side egress SELF-REGISTER binding (`boatramp:handlers/egress-register`,
/// PLAN-egress-runtime-authz #12, Surface 2): a granted, posture-ON guest REPLACE-SETs the `host:port`s
/// its OWN workload may dial, written to the SAME `handlers.egress_allow` overlay the control-plane
/// `HandlerPolicy·Write` PUT edits, host-scoped to the invocation's own per-workload key. Its own
/// off-by-default `egress-register` feature.
#[cfg(feature = "egress-register")]
pub mod egress_register;
#[cfg(feature = "email")]
pub mod email;
#[cfg(feature = "graphql")]
pub mod graphql;
/// The host-mediated HTTP-request-to-a-runtime-host binding (`boatramp:handlers/http-egress`,
/// BR-REQ-3): the host frames + sends ONE HTTPS request to a `dynamic_egress_hosts`-allowlisted
/// runtime host and returns a buffered response — the ergonomic sibling of `tcp-egress`'s
/// `connect-tls` runtime-host path. Rides the SAME `tcp-egress` feature + `wasi:sockets` grant + the
/// SAME dynamic-egress gate (no new grant kind, no new posture, no new allowlist).
#[cfg(feature = "tcp-egress")]
pub mod http_egress;
#[cfg(feature = "invoke")]
pub mod invoke;
pub mod keyvalue;
#[cfg(feature = "messaging")]
pub mod messaging;
/// The read-only `messaging-stats` binding: surface the ALREADY-computed per-topic bus gauges
/// (dead-letter count / backlog / in-flight / per-group depth) to a granted guest, tenant-scoped by a
/// host-filled `{tenant}` template. A messaging-substrate concern, so gated with `messaging`.
#[cfg(feature = "messaging")]
pub mod messaging_stats;
#[cfg(feature = "migrate")]
pub mod migrate;
#[cfg(feature = "sql")]
pub mod orm;
/// The host-side **run** binding (`boatramp:handlers/run`, PLAN-run-streaming P1): a granted,
/// posture-ON guest creates / emits-to / attaches-to / cancels a durable, correlation-scoped RUN
/// event stream. The durable engine lives a layer up (boatramp-server) behind the `RunStore` seam;
/// this gates only the WIT world + the `RunHost` binding + linker. Its own off-by-default
/// `run-streaming` feature.
#[cfg(feature = "run-streaming")]
pub mod run;
/// The guest sealed-state mint binding (`boatramp:handlers/sealed-state`, PLAN-sealed-state-source): a
/// granted guest mints an AEAD-sealed state token bound to THIS invocation's host-resolved
/// tenant+project+site, for a later pre-auth SSO callback to resolve via the `sealed-state` tenancy
/// source. Its own off-by-default `sealed-state` feature (the crypto + the source live in
/// boatramp-core / boatramp-server, so the lean paths compile without it).
#[cfg(feature = "sealed-state")]
pub mod sealed_state;
#[cfg(feature = "session")]
pub mod session;
#[cfg(feature = "sql")]
pub mod sql;
#[cfg(feature = "sql")]
pub mod target_context;
/// The host-owned-listener connection-context binding (`boatramp:handlers/tcp-connection-context`,
/// mailroom cap-req #16): a listener guest reads the CURRENT wire security of its connection (so it
/// can refuse AUTH over plaintext / advertise STARTTLS only pre-upgrade). Pure sync read of a
/// per-connection flag, fail-closed to plaintext; gated with the host-owned listener surface itself.
#[cfg(feature = "tcp-listener")]
pub mod tcp_connection_context;
/// The host-terminated outbound-TLS egress binding (`boatramp:handlers/tcp-egress`,
/// `PLAN-handler-tcp-egress` Build A, mailroom cap-req #15): the host dials + terminates TLS on a
/// guest-named `host:port`/`sni` and hands back plaintext `wasi:io` streams — the guest never holds
/// `wasi:sockets`. Its own off-by-default `tcp-egress` feature; reuses the gated `wasi:sockets`
/// grant + `egress_allowlist` (no new grant kind).
#[cfg(feature = "tcp-egress")]
pub mod tcp_egress;
/// Gap 3: `present-token` host-seals an in-guest-verified tenant onto the producer-context cell the
/// `messaging` binding stamps — a messaging-lane concern, so gated with `messaging`.
#[cfg(feature = "messaging")]
pub mod tenancy;
/// The per-tenant sealed-secret binding (`boatramp:handlers/tenant-secrets`, task #493): a granted
/// guest reads/writes secrets sealed to THIS invocation's host-resolved tenant. Its own off-by-
/// default `tenant-secrets` feature (the store lives in boatramp-core, so the control-plane path
/// compiles without it).
#[cfg(feature = "tenant-secrets")]
pub mod tenant_secrets;
pub mod wasi_logging;

/// The per-site capability handles for one handler invocation.
///
/// Built once per site (cheaply cloned per request — every field is an `Arc` or
/// a small string). A `None` capability is one the handler is not granted.
#[derive(Clone, Default)]
pub struct Bindings {
    keyvalue: Option<keyvalue::KvBinding>,
    blobstore: Option<blobstore::BlobBinding>,
    /// The site's named SQL databases (`name -> backend`); the guest selects one
    /// via `sql.open(name)`. Empty = SQL not granted.
    #[cfg(feature = "sql")]
    sql: HashMap<String, Arc<dyn SqlBackend>>,
    /// The host-resolved in-site tenancy for this invocation, applied to **both** the `sql` and
    /// `orm` bindings (Stage 0). `None` ⇒ plain queries (no row scoping).
    #[cfg(feature = "sql")]
    tenancy: Option<crate::tenant::HostTenancy>,
    /// The `wasi:messaging` producer grant (backend + topic-namespace prefix).
    /// `None` = messaging not granted.
    #[cfg(feature = "messaging")]
    messaging: Option<messaging::MessagingBinding>,
    /// The `invoke` grant (function-to-function calls): the resolver, the target
    /// allowlist, and this invocation's call depth. `None` = invoke not granted.
    #[cfg(feature = "invoke")]
    invoke: Option<invoke::InvokeBinding>,
    /// The `graphql` grant (run an op against the project supergraph): the server's
    /// runner + this invocation's call depth. `None` = graphql not granted.
    #[cfg(feature = "graphql")]
    graphql: Option<graphql::GraphqlBinding>,
    /// The `email` grant (submit a message to the per-project SMTP gateway): the
    /// project, its host-held SMTP profiles, and the shared node spool. `None` =
    /// email not granted.
    #[cfg(feature = "email")]
    email: Option<email::EmailBinding>,
    /// The `admin` grant (reconfigure the guest's own project): a project-scoped controller +
    /// the granted config surfaces. `None` = admin not granted.
    #[cfg(feature = "admin")]
    admin: Option<admin::AdminBinding>,
    /// The `migrate-ddl` grant (a migration function step runs owner-role DDL): the project+db-scoped
    /// owner-DDL seam. `None` = not a migration step (`migrate::*` ⇒ `not-a-migration`).
    #[cfg(feature = "migrate")]
    migrate: Option<migrate::MigrateBinding>,
    /// The `capability` grant (mint a fleet-signed target capability): the project-scoped minter +
    /// the operator TTL ceiling. `None` = capability minting not granted.
    #[cfg(feature = "capability")]
    capability: Option<capability::CapabilityBinding>,
    /// The `blob-upload` grant (mint a scoped S3 upload credential): the project+site-forced minter +
    /// the operator TTL/max-bytes ceilings + the per-component container allowlist + the two
    /// independent rights (write/multipart). `None` = blob-upload minting not granted (`mint` ⇒
    /// `access-denied`).
    #[cfg(feature = "blob-upload")]
    blob_upload: Option<blob_upload::BlobUploadBinding>,
    /// The `session` grant (duplex/resumable session): the controller bound to the current
    /// session. `None` = session not granted.
    #[cfg(feature = "session")]
    session: Option<session::SessionBinding>,
    /// The `tenancy` grant (Gap 3): host-verify a guest-presented tenant credential + seal it onto
    /// the producer-context cell. `None` = not granted (`present-token` ⇒ `access-denied`).
    #[cfg(feature = "messaging")]
    tenancy_present: Option<tenancy::TenancyBinding>,
    /// The host-verified **sealed principal** for THIS invocation (PLAN-async-persona): the
    /// `{tenant, persona}` the host verified from the durable `signed_context` envelope, exposed to
    /// the guest via the read-only `sealed-principal()` import. Set ONLY on the consumer / durable
    /// async lane (where a verified seal exists) and propagated onto a `graphql::run` sub-fetch
    /// alongside the caller tenant. `None` = the sync/HTTP lane or a seal-less/invalid message ⇒
    /// `sealed-principal()` returns `none`. NEVER guest-supplied. Independent of the `present-token`
    /// grant above (this is a pure read of the host-verified seal).
    #[cfg(feature = "messaging")]
    sealed_principal: Option<tenancy::SealedPrincipal>,
    /// The read-only `messaging-stats` grant: read per-topic bus gauges (dead-letter, backlog,
    /// in-flight, per-group depth). Bus topics are addressed through a host-filled `{tenant}` template,
    /// so the guest never names a tenant. `None` = not granted (every stats call ⇒ `access-denied`).
    #[cfg(feature = "messaging")]
    messaging_stats: Option<messaging_stats::StatsBinding>,
    /// The `tenant-secrets` grant (task #493): read/write secrets sealed to THIS invocation's
    /// host-resolved tenant. `None` = not granted (every call ⇒ `access-denied`). The binding
    /// carries the two independent rights + the per-component name allowlist; the guest never names
    /// a tenant (the host injects the resolved one).
    #[cfg(feature = "tenant-secrets")]
    tenant_secrets: Option<tenant_secrets::TenantSecretsBinding>,
    /// The `sealed-state:mint` grant (PLAN-sealed-state-source): mint an AEAD-sealed state token
    /// bound to THIS invocation's host-resolved tenant+project+site. `None` = not granted (every call
    /// ⇒ `access-denied`). The guest never names a tenant — the host injects the resolved one.
    #[cfg(feature = "sealed-state")]
    sealed_state_mint: Option<sealed_state::SealedStateMintBinding>,
    /// Where this invocation's captured stdout/stderr is sent.
    /// `None` = the guest's stdio is left inherited (host stdio).
    logging: Option<crate::logging::LoggingBinding>,
    /// Environment variables exposed to the guest: the
    /// deploy's static `env` plus the site's resolved `secrets`. The guest sees
    /// *only* these — the host's own environment is never inherited.
    env: Vec<(String, String)>,
    /// Per-handler **outbound-TCP allowlist** for the gated `wasi:sockets` capability
    /// (`PLAN-handler-tcp-egress`): the `host:port` / `ip:port` / `CIDR:port` targets this
    /// invocation may `connect` to. Empty ⇒ deny-all (the engine installs no permissive
    /// `socket_addr_check`, so every connect is refused). Consulted by the engine's `new_store`
    /// only when the node posture `allow_guest_tcp_egress` is on; even then the gate is
    /// connect-only and SSRF-floored. Never guest-supplied — host config on the deploy record.
    egress_allowlist: Arc<[String]>,
    /// This invocation's per-component **dynamic egress host allowlist** for the host-mediated
    /// `tcp-egress` runtime-resolved-host dial (BR-REQ-2): `host-glob:port` entries whose NAME a
    /// guest-supplied `connect-tls` host is matched against. Empty ⇒ deny-all (the runtime-host path
    /// is simply unavailable; the static `egress_allowlist` is unaffected). Consulted by the
    /// `tcp-egress` binding ONLY on the implicit-TLS dial (HTTPS-only) and ONLY when the node posture
    /// `allow_guest_dynamic_egress` is on; even then the gate keeps the SSRF floor + the one-shot
    /// DNS-rebind choke. Never guest-supplied — host config on the deploy record.
    dynamic_egress_hosts: Arc<[String]>,
    /// The `dns-resolve` grant (mailroom cap-req #20): the server-provided host-side DNS resolver
    /// (MX + addr, with its own cache). `None` ⇒ not granted (every resolve ⇒ `access-denied`). The
    /// egress POSTURE (`allow_guest_tcp_egress`) + the SSRF floor are applied by the binding from the
    /// invocation's `HostState`, not carried here.
    #[cfg(feature = "tcp-egress")]
    dns_resolve: Option<dns_resolve::DnsResolveBinding>,
    /// The `dns-publish` grant (cap-req #24 WS3): the host-held DNS writer + its authoritative zone
    /// root + the per-grant writable-zone allowlist + the redacted audit sink. `None` ⇒ not granted
    /// (every publish ⇒ `access-denied`). The node posture (`allow_guest_dns_publish`) and the
    /// store-resident publish budget are applied by the binding from the invocation's `HostState`, not
    /// carried here. The guest never sees the provider credential.
    #[cfg(feature = "dns-publish")]
    dns_publish: Option<dns_publish::DnsPublishBinding>,
    /// The `egress-register` grant (PLAN-egress-runtime-authz #12, Surface 2): the host-held writer
    /// (baked to THIS invocation's per-workload key) + the node posture, store-resident so the per-call
    /// `EgressRegisterHost` view borrows it. `None` ⇒ not granted (every `set-egress` ⇒ `access-denied`).
    #[cfg(feature = "egress-register")]
    egress_register: Option<egress_register::EgressRegisterBinding>,
    /// The `run` grant (PLAN-run-streaming P1): the host-held [`RunStore`](run::RunStore), baked to
    /// THIS invocation's resolved `(project, tenant)` by the server's `build_bindings`, so the guest
    /// names only a `run-id`. `None` ⇒ not granted (every run op ⇒ `access-denied`). The node posture
    /// (`allow_guest_run_streaming`) is applied by the engine from `HostState` at link, like
    /// `egress-register`.
    #[cfg(feature = "run-streaming")]
    run: Option<run::RunBinding>,
    /// HOST-MEDIATED egress only (mailroom cap-req #19): when set, a non-empty `egress_allowlist`
    /// feeds ONLY the host-mediated `tcp-egress` binding (the host dials + terminates TLS), and
    /// `new_store` does NOT install the permissive GUEST `socket_addr_check` — so the guest's own
    /// `wasi:sockets` stays deny-all. Set for host-owned listener invocations (a `tcp-connection-host`
    /// / session-socket guest may reach out through `tcp-egress` but NEVER holds a raw socket). Left
    /// `false` on the request / HTTP-session / consumer lanes, where a non-empty allowlist DOES install
    /// the gated guest socket check as before.
    host_mediated_egress_only: bool,
}

impl Bindings {
    /// Bindings for `site` with nothing granted yet.
    pub fn new(_site: impl AsRef<str>) -> Self {
        Self::default()
    }

    /// Grant the `wasi:keyvalue` capability, backed by `store`, with every key
    /// namespaced under `hkv/{site}/` (per-site isolation).
    pub fn with_keyvalue(mut self, site: &str, store: Arc<dyn KvStore>) -> Self {
        self.keyvalue = Some(keyvalue::KvBinding {
            store,
            prefix: format!("hkv/{site}/"),
        });
        self
    }

    /// Grant the `wasi:blobstore` capability, backed by `storage`, with every
    /// container namespaced under `hblob/{site}/` (per-site isolation).
    /// `max_bytes` caps a single host-side read/range/copy (`0` = unlimited),
    /// bounding host memory a handler can allocate via the binding.
    ///
    /// Tenant confinement (host-side): `tenant` is THIS invocation's host-resolved OWN tenant (never
    /// guest-supplied; `None` for an `all`/anon/target/unscoped invocation), `containers` is the
    /// component's `blobstore_containers` allowlist (`{tenant}`-templated; non-empty ⇒ ALWAYS
    /// enforced), and `multi_tenant` says whether the site is multi-tenant (derived from the same
    /// tenancy fact that scopes `sql`/`orm`). An empty allowlist denies every container op on a
    /// multi-tenant site (fail-closed) and stays permissive on a single-tenant/dev site. Mirrors the
    /// `blob-upload` mint path's `resolve_container`.
    /// `pass_unresolved` is set from the resolved [`HostTenancy::pass_unresolved`]
    /// (`crate::tenant::HostTenancy::pass_unresolved`): a null-principal `on_unresolved: "pass"` bind.
    /// When set with no resolved `tenant`, a `{tenant}` container resolves to an EMPTY own-space
    /// (reads empty, writes refuse) instead of a hard refusal — the blob analog of a scoped read's
    /// `1 = 0`. It never widens access (another tenant's container stays unreachable).
    #[allow(clippy::too_many_arguments)]
    pub fn with_blobstore(
        mut self,
        site: &str,
        storage: Arc<dyn Storage>,
        max_bytes: u64,
        tenant: Option<String>,
        containers: Vec<String>,
        multi_tenant: bool,
        pass_unresolved: bool,
    ) -> Self {
        self.blobstore = Some(blobstore::BlobBinding {
            storage,
            prefix: format!("hblob/{site}/"),
            max_bytes,
            tenant,
            containers,
            multi_tenant,
            pass_unresolved,
        });
        self
    }

    /// The granted key/value binding, if any.
    pub(crate) fn keyvalue(&self) -> Option<&keyvalue::KvBinding> {
        self.keyvalue.as_ref()
    }

    /// Grant a named SQL database, served by `backend` (libsql — a file or sqld
    /// namespace). Call once per database the site is granted; the empty name is
    /// the guest's default database.
    #[cfg(feature = "sql")]
    pub fn with_sql(mut self, name: impl Into<String>, backend: Arc<dyn SqlBackend>) -> Self {
        self.sql.insert(name.into(), backend);
        self
    }

    /// Set the host-resolved in-site tenancy applied to this invocation's `sql` + `orm` bindings.
    /// The server builds it from the function/site tenancy decision + the verified tenant source;
    /// the guest can neither see nor override it. `None` ⇒ plain queries.
    #[cfg(feature = "sql")]
    pub fn with_tenancy(mut self, tenancy: Option<crate::tenant::HostTenancy>) -> Self {
        self.tenancy = tenancy;
        self
    }

    /// The host-resolved tenancy for this invocation (consumed by the engine when building the
    /// shared SQL session).
    #[cfg(feature = "sql")]
    pub(crate) fn tenancy(&self) -> Option<crate::tenant::HostTenancy> {
        self.tenancy.clone()
    }

    /// A read-only view of the host-resolved tenancy (the same value the engine applies to the
    /// `sql`/`orm` session AND that propagates onto an `invoke`/`graphql::run` caller principal).
    /// Guest-blind and host-owned; exposed so a host-side test can assert what a per-message
    /// rebuild resolved (e.g. the async-lane `signed_context` consumer dispatch). `None` ⇒ this
    /// invocation carries no tenant fact, so a scoped op fails closed.
    #[cfg(feature = "sql")]
    pub fn resolved_tenancy(&self) -> Option<crate::tenant::HostTenancy> {
        self.tenancy.clone()
    }

    /// The resolved TARGET capability's opaque app-context for this invocation as `(key, value)`
    /// pairs (empty when there is no capability target) — the data the `target-context` binding hands
    /// back to a resolver (Stage D). Only the app-authored context; never the host-forced tenant `B`.
    #[cfg(feature = "sql")]
    pub(crate) fn tenancy_target_context(&self) -> Vec<(String, String)> {
        self.tenancy
            .as_ref()
            .map(|t| {
                t.target_context()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The granted blob binding, if any. Public (mirroring [`blob_upload`](Self::blob_upload)) so a
    /// host-side test can assert whether the plain `wasi:blobstore` binding was attached for a given
    /// tenancy/import shape — the `BlobBinding` fields themselves stay crate-private.
    pub fn blobstore(&self) -> Option<&blobstore::BlobBinding> {
        self.blobstore.as_ref()
    }

    /// Capture this invocation's stdout/stderr (and `wasi:logging`) into `sink`, tagged with
    /// `scope` and correlated with `request_id` (the request that produced the output, when the
    /// dispatch layer assigned one). Without this the guest's stdio is discarded.
    pub fn with_logging(
        mut self,
        scope: impl Into<String>,
        request_id: Option<String>,
        sink: Arc<dyn crate::logging::LogSink>,
    ) -> Self {
        self.logging = Some(crate::logging::LoggingBinding {
            sink,
            scope: scope.into(),
            request_id,
        });
        self
    }

    /// The granted logging capture binding, if any.
    pub(crate) fn logging(&self) -> Option<&crate::logging::LoggingBinding> {
        self.logging.as_ref()
    }

    /// Set the guest's environment variables (deploy `env` + resolved secrets).
    /// These are the *only* env vars the guest sees; the host's are never
    /// inherited.
    pub fn with_env(mut self, env: Vec<(String, String)>) -> Self {
        self.env = env;
        self
    }

    /// The guest's environment variables.
    pub(crate) fn env(&self) -> &[(String, String)] {
        &self.env
    }

    /// Set this invocation's per-handler outbound-TCP `egress_allowlist` for the gated
    /// `wasi:sockets` capability (`PLAN-handler-tcp-egress`). Entries are `host:port` / `ip:port` /
    /// `CIDR:port`. Attach ONLY when the component is granted `wasi:sockets` (declared import + site
    /// allow-list); an ungranted or empty allowlist leaves the engine's deny-all socket default in
    /// place. Host config on the deploy record — never guest-supplied.
    #[must_use]
    pub fn with_egress_allowlist(mut self, allowlist: Vec<String>) -> Self {
        self.egress_allowlist = Arc::from(allowlist);
        self
    }

    /// This invocation's outbound-TCP allowlist (empty ⇒ deny-all). Read by the engine's `new_store`
    /// when the node posture permits TCP egress; the `Arc` clone is cheap (per-request hot path).
    /// Public (mirroring [`blobstore`](Self::blobstore)) so a host-side test can assert whether the
    /// gated `wasi:sockets` allowlist was attached for a given import/grant shape.
    pub fn egress_allowlist(&self) -> Arc<[String]> {
        self.egress_allowlist.clone()
    }

    /// Set this invocation's per-component **dynamic egress host allowlist** (BR-REQ-2) for the
    /// host-mediated `tcp-egress` runtime-resolved-host dial. Entries are `host-glob:port`. Attach
    /// ONLY when the component is granted the host-mediated `tcp-egress` capability (the `wasi:sockets`
    /// grant); an ungranted or empty allowlist leaves the runtime-host path deny-all (the static
    /// `egress_allowlist` is independent). Host config on the deploy record — never guest-supplied.
    #[must_use]
    pub fn with_dynamic_egress_hosts(mut self, hosts: Vec<String>) -> Self {
        self.dynamic_egress_hosts = Arc::from(hosts);
        self
    }

    /// This invocation's dynamic egress host allowlist (empty ⇒ the runtime-host path is deny-all).
    /// Read by the engine's `build_linker` closure to build the per-invocation `TcpEgressHost`.
    pub fn dynamic_egress_hosts(&self) -> Arc<[String]> {
        self.dynamic_egress_hosts.clone()
    }

    /// Whether this invocation is HOST-MEDIATED-egress-only (mailroom cap-req #19): a non-empty
    /// `egress_allowlist` feeds ONLY the host-mediated `tcp-egress` binding and `new_store` installs
    /// NO permissive guest `socket_addr_check`, so the guest's own `wasi:sockets` stays deny-all. Set
    /// for host-owned listener invocations. Read by the engine's `new_store` + the conn-lane guards.
    pub fn host_mediated_egress_only(&self) -> bool {
        self.host_mediated_egress_only
    }

    /// Mark this invocation HOST-MEDIATED-egress-only (mailroom cap-req #19) — see
    /// [`host_mediated_egress_only`](Self::host_mediated_egress_only). The host-owned listener
    /// dispatch chains this so a listener guest may reach out through `tcp-egress` while its raw
    /// `wasi:sockets` stays denied.
    pub fn with_host_mediated_egress(mut self) -> Self {
        self.host_mediated_egress_only = true;
        self
    }

    /// This invocation's `dns-resolve` grant (`None` ⇒ not granted). Read by the engine's
    /// `build_linker` closure to build the per-invocation `DnsResolveHost`.
    #[cfg(feature = "tcp-egress")]
    pub fn dns_resolve(&self) -> Option<&dns_resolve::DnsResolveBinding> {
        self.dns_resolve.as_ref()
    }

    /// Grant the `dns-resolve` capability (mailroom cap-req #20), backed by the server-provided
    /// `resolver`. The egress posture + SSRF floor are enforced by the binding at use.
    #[cfg(feature = "tcp-egress")]
    pub fn with_dns_resolve(
        mut self,
        resolver: std::sync::Arc<dyn dns_resolve::DnsResolver>,
    ) -> Self {
        self.dns_resolve = Some(dns_resolve::DnsResolveBinding::new(resolver));
        self
    }

    /// This invocation's `dns-publish` grant (`None` ⇒ not granted). Read by the engine's
    /// `build_linker` closure to build the per-invocation `DnsPublishHost`.
    #[cfg(feature = "dns-publish")]
    pub fn dns_publish(&self) -> Option<&dns_publish::DnsPublishBinding> {
        self.dns_publish.as_ref()
    }

    /// This invocation's `egress-register` grant (`None` ⇒ not granted). Read by the engine's
    /// `build_linker` closure to build the per-invocation `EgressRegisterHost` (PLAN-egress-runtime-authz
    /// #12, Surface 2).
    #[cfg(feature = "egress-register")]
    pub fn egress_register(&self) -> Option<&egress_register::EgressRegisterBinding> {
        self.egress_register.as_ref()
    }

    /// Grant the `egress-register` capability (PLAN-egress-runtime-authz #12, Surface 2), backed by the
    /// host-held `writer` (baked to THIS invocation's per-workload key by the server's `build_bindings`).
    /// The guest supplies ONLY the host set — never a key — so it can set ONLY its own workload's
    /// `egress_allow` overlay. The node posture (`allow_guest_egress_register`) is applied by the engine
    /// from `HostState` at link, like `dns-publish`.
    #[cfg(feature = "egress-register")]
    pub fn with_egress_register(
        mut self,
        writer: std::sync::Arc<dyn egress_register::EgressRegisterWriter>,
    ) -> Self {
        self.egress_register = Some(egress_register::EgressRegisterBinding::new(writer));
        self
    }

    /// This invocation's `run` grant (`None` ⇒ not granted). Read by the engine's `build_linker`
    /// closure to build the per-invocation `RunHost` (PLAN-run-streaming P1).
    #[cfg(feature = "run-streaming")]
    pub fn run(&self) -> Option<&run::RunBinding> {
        self.run.as_ref()
    }

    /// Grant the `run` capability (PLAN-run-streaming P1), backed by the host-held `store` the server
    /// bakes to THIS invocation's resolved `(project, tenant)`. The guest supplies ONLY a `run-id`, so
    /// it can only ever reach its own tenant's runs. The node posture (`allow_guest_run_streaming`) is
    /// applied by the engine from `HostState` at link, like `egress-register`.
    #[cfg(feature = "run-streaming")]
    pub fn with_run(mut self, store: std::sync::Arc<dyn run::RunStore>) -> Self {
        self.run = Some(run::RunBinding::new(store));
        self
    }

    /// Set the `run` binding outright — granted with its call context, or refused with the reason
    /// a guest `run.*` call then logs (see [`run::RunBinding::refused`]).
    #[cfg(feature = "run-streaming")]
    pub fn with_run_binding(mut self, binding: run::RunBinding) -> Self {
        self.run = Some(binding);
        self
    }

    /// Grant the `dns-publish` capability (cap-req #24 WS3), backed by the host-held `provider` writer
    /// authoritative over `zone_root`. `writable_zones` is the per-grant allowlist constraining the
    /// record's OWN name (empty ⇒ deny-all); `ns_targets` is the per-grant NS-target allowlist for a
    /// sub-zone `NS` delegation (Security review MEDIUM-3), consulted only under the `allowlist` NS
    /// posture (empty ⇒ deny-all there); `audit` is the redacted mutation sink. The posture gates (the
    /// whole-capability `allow_guest_dns_publish` + the NS-delegation `guest_dns_publish_ns`) and the
    /// store-resident publish budget are enforced by the binding at use. The guest never sees the
    /// provider credential.
    #[cfg(feature = "dns-publish")]
    pub fn with_dns_publish(
        mut self,
        provider: std::sync::Arc<dyn boatramp_acme::dns::DnsProvider>,
        zone_root: impl Into<String>,
        writable_zones: Vec<String>,
        ns_targets: Vec<String>,
        audit: std::sync::Arc<dyn dns_publish::DnsPublishAuditSink>,
    ) -> Self {
        self.dns_publish = Some(dns_publish::DnsPublishBinding::new(
            provider,
            zone_root,
            writable_zones,
            ns_targets,
            audit,
        ));
        self
    }

    /// Attach (or augment) the RUNTIME per-tenant DNS-credential registry (cap-req #31): the host-sealed
    /// store, the provider factory, and THIS invocation's host-resolved `(project, tenant)` + the
    /// per-component `dynamic_dns_zones` allowlist. If an operator [`with_dns_publish`](Self::with_dns_publish)
    /// binding is already present on this `Bindings`, the runtime registry is ADDED to it (both paths
    /// coexist and route per-zone); otherwise a runtime-only binding is created. The posture gate
    /// (`allow_guest_dynamic_dns_publish`) + the budget are enforced by the host binding; the guest
    /// never sees a stored token.
    #[cfg(feature = "dns-publish")]
    pub fn with_dns_publish_runtime(
        mut self,
        runtime: dns_publish::RuntimeDnsRegistry,
        audit: std::sync::Arc<dyn dns_publish::DnsPublishAuditSink>,
    ) -> Self {
        self.dns_publish = Some(match self.dns_publish.take() {
            Some(binding) => binding.with_runtime(runtime),
            None => dns_publish::DnsPublishBinding::runtime_only(runtime, audit),
        });
        self
    }

    /// The granted SQL databases (`name -> backend`).
    #[cfg(feature = "sql")]
    pub(crate) fn sql(&self) -> HashMap<String, Arc<dyn SqlBackend>> {
        self.sql.clone()
    }

    /// The names of the granted SQL databases (sorted). Lets a caller assert *which* databases a
    /// guest can open — the observable result of the named-binding dispatch + authz.
    #[cfg(feature = "sql")]
    pub fn sql_database_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.sql.keys().cloned().collect();
        names.sort();
        names
    }

    /// Grant the `wasi:messaging` producer capability, backed by `messaging`. A
    /// plain topic is namespaced under `prefix` (per-site/alias isolation — the
    /// guest can't publish outside its own namespace); a `bus:<topic>` is
    /// namespaced under `bus_prefix` (the shared `{project}/bus/` space, so a
    /// producer and a consumer in different components can meet on one topic).
    ///
    /// `signed_context` is the host-minted durable signed-context envelope (R1) stamped onto every
    /// message this producer publishes — the producer's own-tenant, sealed for the async lane so a
    /// declaring consumer resolves it. `None` ⇒ an unscoped producer (messages carry no context).
    #[cfg(feature = "messaging")]
    pub fn with_messaging(
        mut self,
        prefix: impl Into<String>,
        bus_prefix: impl Into<String>,
        messaging: Arc<dyn Messaging>,
        signed_context: Option<String>,
    ) -> Self {
        self.messaging = Some(messaging::MessagingBinding {
            messaging,
            prefix: prefix.into(),
            bus_prefix: bus_prefix.into(),
            // Wrap the bind-time value in a shared cell so a `tenancy::present-token` (Gap 3) can
            // host-seal + update it mid-invocation before the guest publishes.
            signed_context: Arc::new(std::sync::Mutex::new(signed_context)),
        });
        self
    }

    /// The granted messaging binding, if any.
    #[cfg(feature = "messaging")]
    pub(crate) fn messaging(&self) -> Option<&messaging::MessagingBinding> {
        self.messaging.as_ref()
    }

    /// The messaging binding's shared **producer-context cell** (Gap 3), if messaging is granted —
    /// so the caller can hand the SAME cell to [`with_tenancy`](Self::with_tenancy) and let a
    /// `present-token` host-seal a tenant onto the messages this invocation publishes. `None` ⇒ no
    /// messaging binding (a `present-token` then seals into its own cell, a no-op for publishing).
    #[cfg(feature = "messaging")]
    pub fn producer_context_cell(&self) -> Option<messaging::ProducerContext> {
        self.messaging.as_ref().map(|m| m.signed_context.clone())
    }

    /// Grant the `invoke` capability: `invoker` resolves + runs a target,
    /// `targets` is the allowlist of callable names (`*`-wildcards allowed), and
    /// `depth` is this invocation's position in the call chain (the host caps the
    /// next hop at [`invoke::MAX_INVOKE_DEPTH`](invoke::MAX_INVOKE_DEPTH)).
    #[cfg(feature = "invoke")]
    pub fn with_invoke(
        mut self,
        invoker: Arc<dyn invoke::Invoker>,
        targets: Vec<String>,
        depth: u32,
    ) -> Self {
        self.invoke = Some(invoke::InvokeBinding {
            invoker,
            targets,
            depth,
        });
        self
    }

    /// The granted invoke binding, if any.
    #[cfg(feature = "invoke")]
    pub(crate) fn invoke(&self) -> Option<&invoke::InvokeBinding> {
        self.invoke.as_ref()
    }

    /// Grant the `graphql` capability: `runner` plans + executes an op against the
    /// project's composed supergraph, and `depth` is this invocation's position in the
    /// call chain (the host caps the next hop at
    /// [`invoke::MAX_INVOKE_DEPTH`](invoke::MAX_INVOKE_DEPTH), shared with `invoke`).
    #[cfg(feature = "graphql")]
    pub fn with_graphql(mut self, runner: Arc<dyn graphql::SupergraphRunner>, depth: u32) -> Self {
        self.graphql = Some(graphql::GraphqlBinding { runner, depth });
        self
    }

    /// The granted graphql binding, if any.
    #[cfg(feature = "graphql")]
    pub(crate) fn graphql(&self) -> Option<&graphql::GraphqlBinding> {
        self.graphql.as_ref()
    }

    /// Grant the `email` capability: `project` owns the profiles, `profiles` are the
    /// host-resolved SMTP profiles (credentials held host-side, never exposed to the
    /// guest), and `spool` is the shared node delivery spool. The guest picks a
    /// profile by name and calls `send`; it can neither read nor reconfigure a
    /// profile (that is the control-plane's job).
    #[cfg(feature = "email")]
    pub fn with_email(
        mut self,
        project: impl Into<String>,
        profiles: std::sync::Arc<
            std::collections::BTreeMap<String, boatramp_core::email_config::EmailProfile>,
        >,
        spool: Arc<dyn email::EmailSpool>,
    ) -> Self {
        self.email = Some(email::EmailBinding {
            project: project.into(),
            profiles,
            spool,
        });
        self
    }

    /// The granted email binding, if any.
    #[cfg(feature = "email")]
    pub(crate) fn email(&self) -> Option<&email::EmailBinding> {
        self.email.as_ref()
    }

    /// Grant the `admin` capability: a project-scoped [`AdminController`](admin::AdminController)
    /// and the set of config [`Surface`](admin::Surface)s the guest may touch (granted imports
    /// ∩ the site allowlist ∩ the operator posture). The guest reconfigures only its own
    /// project; each verb is gated on its surface, and reads are redacted.
    #[cfg(feature = "admin")]
    pub fn with_admin(
        mut self,
        controller: Arc<dyn admin::AdminController>,
        surfaces: std::collections::BTreeSet<admin::Surface>,
    ) -> Self {
        self.admin = Some(admin::AdminBinding {
            controller,
            surfaces,
        });
        self
    }

    /// The granted admin binding, if any.
    #[cfg(feature = "admin")]
    pub(crate) fn admin(&self) -> Option<&admin::AdminBinding> {
        self.admin.as_ref()
    }

    /// Grant the `migrate-ddl` capability for a migration function step: `ddl` is the server-side
    /// owner-role seam for this project+db. SECURITY: the server attaches this ONLY inside a
    /// `Project·Admin` migration run (context-gated); a normal invocation leaves it `None`, so every
    /// `migrate::*` verb returns `not-a-migration`.
    #[cfg(feature = "migrate")]
    pub fn with_migrate(mut self, ddl: Arc<dyn boatramp_core::sql::MigrateDdl>) -> Self {
        self.migrate = Some(migrate::MigrateBinding { ddl });
        self
    }

    /// The granted migrate-ddl binding, if any.
    #[cfg(feature = "migrate")]
    pub(crate) fn migrate(&self) -> Option<&migrate::MigrateBinding> {
        self.migrate.as_ref()
    }

    /// Grant the `capability` capability: `minter` signs a target capability (reaching the fleet
    /// key host-side), `project` is host-stamped as the token's forced audience, and `max_ttl_secs`
    /// is the operator ceiling the mint clamps to. The guest mints a bounded, own-project-only token.
    #[cfg(feature = "capability")]
    pub fn with_capability(
        mut self,
        project: impl Into<String>,
        minter: Arc<dyn capability::CapabilityMinter>,
        max_ttl_secs: u64,
    ) -> Self {
        self.capability = Some(capability::CapabilityBinding {
            project: project.into(),
            minter,
            max_ttl_secs,
        });
        self
    }

    /// The granted capability binding, if any.
    #[cfg(feature = "capability")]
    pub(crate) fn capability(&self) -> Option<&capability::CapabilityBinding> {
        self.capability.as_ref()
    }

    /// Grant the `blob-upload` capability (S3 external ingress): `minter` signs + assembles a scoped S3
    /// upload credential (reaching the fleet signer + the ingress secret host-side); `project` +
    /// `site` are host-stamped as the credential's FORCED scope (the guest never names them — a `None`
    /// site ⇒ every `mint` is `no-resolved-site`); `resolved_tenant` is THIS invocation's host-resolved
    /// OWN tenant (never guest-supplied, `None` for an `all`/anon/target/unscoped invocation), used ONLY
    /// to expand a `{tenant}` token in an `allow_containers` entry (a container matching only a
    /// `{tenant}` entry with no resolved tenant fails closed with `no-resolved-tenant`); `max_ttl_secs` /
    /// `max_bytes_ceiling` are the operator ceilings the mint clamps to; `allow_containers` is the
    /// component's `upload_containers` allowlist (empty ⇒ deny-all; a `{tenant}`-templated entry
    /// host-expands to the resolved own tenant); `can_write`/`can_multipart` are the two INDEPENDENT
    /// rights (`blob-upload:write` / `blob-upload:multipart`). Deny-by-default: without this grant
    /// `mint` is `access-denied`.
    #[cfg(feature = "blob-upload")]
    #[allow(clippy::too_many_arguments)]
    pub fn with_blob_upload(
        mut self,
        project: impl Into<String>,
        site: Option<String>,
        resolved_tenant: Option<String>,
        minter: Arc<dyn blob_upload::BlobUploadMinter>,
        max_ttl_secs: u64,
        max_bytes_ceiling: Option<u64>,
        allow_containers: Vec<String>,
        can_write: bool,
        can_multipart: bool,
    ) -> Self {
        self.blob_upload = Some(blob_upload::BlobUploadBinding {
            project: project.into(),
            site,
            resolved_tenant,
            minter,
            max_ttl_secs,
            max_bytes_ceiling,
            allow_containers,
            can_write,
            can_multipart,
        });
        self
    }

    /// The granted `blob-upload` binding, if any. Public so a host-side caller (a live-gate test) can
    /// drive the real minter without a wasm guest, mirroring [`capability`](Self::capability) /
    /// [`tenant_secrets`](Self::tenant_secrets).
    #[cfg(feature = "blob-upload")]
    pub fn blob_upload(&self) -> Option<&blob_upload::BlobUploadBinding> {
        self.blob_upload.as_ref()
    }

    /// Bind the `session` grant: the controller for the current session (host-bound, so the guest
    /// addresses no id). The re-entry driver sets this per invocation.
    #[cfg(feature = "session")]
    pub fn with_session(mut self, controller: Arc<dyn session::SessionController>) -> Self {
        self.session = Some(session::SessionBinding { controller });
        self
    }

    /// The granted session binding, if any.
    #[cfg(feature = "session")]
    pub(crate) fn session(&self) -> Option<&session::SessionBinding> {
        self.session.as_ref()
    }

    /// Grant the `tenancy` capability (Gap 3): `source` host-verifies a guest-presented tenant
    /// credential (against the component's declared `token_claims` + `token` source) and seals it,
    /// and `context` is the SHARED producer-context cell it updates — pass
    /// [`producer_context_cell`](Self::producer_context_cell) so a successful `present-token` stamps
    /// the messages this invocation publishes. Deny-by-default: ungranted ⇒ `present-token` is
    /// `access-denied`.
    #[cfg(feature = "messaging")]
    pub fn with_present_token(
        mut self,
        source: Arc<dyn tenancy::ProducerContextSource>,
        context: messaging::ProducerContext,
    ) -> Self {
        self.tenancy_present = Some(tenancy::TenancyBinding { source, context });
        self
    }

    /// The granted `tenancy` (`present-token`) binding, if any.
    #[cfg(feature = "messaging")]
    pub(crate) fn tenancy_present(&self) -> Option<&tenancy::TenancyBinding> {
        self.tenancy_present.as_ref()
    }

    /// Set the host-verified sealed principal for this invocation (PLAN-async-persona) — the
    /// `{tenant, persona}` the host verified from a durable `signed_context` envelope. Called ONLY on
    /// the consumer / durable async lane (and carried onto a `graphql::run` sub-fetch); the guest
    /// `sealed-principal()` import returns it verbatim. Never set from guest input.
    #[cfg(feature = "messaging")]
    pub fn with_sealed_principal(mut self, principal: tenancy::SealedPrincipal) -> Self {
        self.sealed_principal = Some(principal);
        self
    }

    /// The host-verified sealed principal for this invocation, if any (the read backing the
    /// `sealed-principal()` import). `None` on the sync/HTTP lane or a seal-less message.
    #[cfg(feature = "messaging")]
    pub(crate) fn sealed_principal(&self) -> Option<&tenancy::SealedPrincipal> {
        self.sealed_principal.as_ref()
    }

    /// Grant the read-only `messaging-stats` capability: read per-topic bus gauges from `messaging`.
    /// A plain topic resolves under `prefix` (the component-private namespace, identical to
    /// [`with_messaging`](Self::with_messaging)); a `bus:<name>` topic must match one of `bus_templates`
    /// (the component's declared stats-topic templates) and the host substitutes `resolved_tenant` for
    /// each template's `{tenant}` placeholder — so the guest can only ever read stats for its own
    /// namespace or, on the bus, exactly its own resolved tenant's topic. `resolved_tenant` is the
    /// host-resolved tenant value (never guest input); `None` ⇒ a `{tenant}` template is refused.
    #[cfg(feature = "messaging")]
    pub fn with_messaging_stats(
        mut self,
        prefix: impl Into<String>,
        bus_prefix: impl Into<String>,
        messaging: Arc<dyn Messaging>,
        bus_templates: Vec<String>,
        resolved_tenant: Option<String>,
    ) -> Self {
        self.messaging_stats = Some(messaging_stats::StatsBinding {
            messaging,
            prefix: prefix.into(),
            bus_prefix: bus_prefix.into(),
            bus_templates,
            resolved_tenant,
        });
        self
    }

    /// The granted `messaging-stats` binding, if any. Public so a host-side caller (e.g. a live-gate
    /// test) can drive the read-only stats reads against the real substrate without a wasm guest.
    #[cfg(feature = "messaging")]
    pub fn messaging_stats(&self) -> Option<&messaging_stats::StatsBinding> {
        self.messaging_stats.as_ref()
    }

    /// Grant the `tenant-secrets` capability (task #493): `store` is the sealed per-tenant store,
    /// `project` is host-stamped (the guest never names it), `resolved_tenant` is THIS invocation's
    /// host-resolved own-tenant (`None` ⇒ every call is `no-resolved-tenant`), `allow_names` is the
    /// component's `tenant_secret_names` allowlist (empty ⇒ deny-all), and `can_read`/`can_write`
    /// are the two INDEPENDENT rights (`tenant-secrets:read` / `tenant-secrets:admin`). Deny-by-
    /// default: without this grant every call returns `access-denied`. The guest supplies only the
    /// secret name; the host keys `(project, resolved_tenant, name)`.
    #[cfg(feature = "tenant-secrets")]
    #[allow(clippy::too_many_arguments)]
    pub fn with_tenant_secrets(
        mut self,
        store: Arc<boatramp_core::secret_store::TenantSecretStore>,
        project: impl Into<String>,
        resolved_tenant: Option<String>,
        allow_names: Vec<String>,
        can_read: bool,
        can_write: bool,
    ) -> Self {
        self.tenant_secrets = Some(tenant_secrets::TenantSecretsBinding {
            store,
            project: project.into(),
            resolved_tenant,
            allow_names,
            can_read,
            can_write,
        });
        self
    }

    /// The granted `tenant-secrets` binding, if any. Public so a host-side caller (a live-gate test)
    /// can drive the sealed CRUD against the real store + envelope without instantiating a wasm
    /// guest — the same pattern as [`messaging_stats`](Self::messaging_stats).
    #[cfg(feature = "tenant-secrets")]
    pub fn tenant_secrets(&self) -> Option<&tenant_secrets::TenantSecretsBinding> {
        self.tenant_secrets.as_ref()
    }

    /// Grant the `sealed-state:mint` capability (PLAN-sealed-state-source): `env` is the node
    /// `[secrets]` key envelope (the SAME AEAD the per-tenant secret store seals with), `project` is
    /// host-stamped, `site` is THIS invocation's host-resolved site (`None` ⇒ every call is
    /// `no-resolved-site`), `resolved_tenant` is THIS invocation's host-resolved own-tenant (`None` ⇒
    /// `no-resolved-tenant`), and `can_mint` is the `sealed-state:mint` right. Deny-by-default:
    /// without this grant every call returns `access-denied`. The guest supplies only the opaque
    /// pkce/nonce + a requested TTL; the host forces project/site/tenant and clamps the TTL, so a
    /// guest can never seal a different tenant.
    #[cfg(feature = "sealed-state")]
    pub fn with_sealed_state_mint(
        mut self,
        env: Arc<dyn boatramp_core::envelope::KeyEnvelope>,
        project: impl Into<String>,
        site: Option<String>,
        resolved_tenant: Option<String>,
        can_mint: bool,
    ) -> Self {
        self.sealed_state_mint = Some(sealed_state::SealedStateMintBinding {
            env,
            project: project.into(),
            site,
            resolved_tenant,
            can_mint,
        });
        self
    }

    /// The granted `sealed-state` mint binding, if any. Public so a host-side caller (a live-gate
    /// test) can drive the real AEAD seal without instantiating a wasm guest — the same pattern as
    /// [`tenant_secrets`](Self::tenant_secrets).
    #[cfg(feature = "sealed-state")]
    pub fn sealed_state_mint(&self) -> Option<&sealed_state::SealedStateMintBinding> {
        self.sealed_state_mint.as_ref()
    }
}
