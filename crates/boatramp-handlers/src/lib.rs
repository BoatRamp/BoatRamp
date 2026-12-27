//! WebAssembly handler engine for boatramp.
//!
//! Runs deployment-shipped WebAssembly **components** that handle requests
//! server-side, on a [wasmtime](https://wasmtime.dev) component runtime. The
//! engine is heavy, so it lives behind the `engine` cargo feature; the server
//! pulls it in via its own `handlers` feature. A build without `engine` carries
//! zero wasm dependencies.

// The test-only async runtime (a dev-dependency): every test that uses it is behind `engine`, so
// mark it used for a featureless test build (cargo's `unused_dependencies`).
#[cfg(all(test, not(feature = "engine")))]
use tokio as _;

#[cfg(feature = "engine")]
mod bindings;
#[cfg(feature = "engine")]
pub mod concurrency;
#[cfg(feature = "engine")]
mod engine;
/// Host-authority `x-boatramp-*` request headers: the reserved set, the typed host-assertion side
/// channel, and the guest-boundary [`seal`](host_headers::seal) every guest-bound request passes.
#[cfg(feature = "engine")]
pub mod host_headers;
/// Host-side observability for the wasm component instance lifecycle (warm/cold/evict + durations).
#[cfg(feature = "engine")]
pub mod instance_stats;
#[cfg(feature = "engine")]
pub mod logging;
/// Host-resolved in-site tenancy applied to the `sql` + `orm` bindings (Stage 0).
#[cfg(feature = "sql")]
pub mod tenant;

/// The active `on_unresolved: "pass"` anti-hollow mutation (reads `BOATRAMP_PASS_MUTATION`), or
/// `None`. `deny_pass` reverts the null-principal pass handling on EVERY surface — the always-compiled
/// `wasi:blobstore` `{tenant}` binding AND the `sql`-gated `tenant::HostTenancy::sql_marker` — back to
/// the old hard refusal, so the pass gate goes RED (the handling is load-bearing, not hollow). Lives
/// at the crate root (NOT the `sql`-gated `tenant` module) so the always-compiled blob surface can
/// consult it. Present ONLY under `cfg(test)` or the `pass-gate-mutation` feature; a shipped build has
/// neither, so it is a dead `None` and the pass handling is unconditional. Mirrors the `blob-list` seam.
/// Its callers (the blob binding and `tenant`) are compiled only with `engine` (`sql` implies it).
#[cfg(all(feature = "engine", any(test, feature = "pass-gate-mutation")))]
pub(crate) fn pass_mutation() -> Option<String> {
    std::env::var("BOATRAMP_PASS_MUTATION").ok()
}
#[cfg(all(feature = "engine", not(any(test, feature = "pass-gate-mutation"))))]
#[inline]
pub(crate) fn pass_mutation() -> Option<String> {
    None
}

#[cfg(feature = "engine")]
pub use bindings::Bindings;
#[cfg(feature = "admin")]
pub use bindings::admin::{AdminController, AdminError, DomainChallenge, Surface as AdminSurface};
#[cfg(feature = "engine")]
pub use concurrency::{KeyedPermit, KeyedSemaphores, ReapingKeyedSemaphores};
// M5 gate helper: read a blob back through the REAL guest `wasi:blobstore` read-path (proves S3-ingress
// guest read-through). `#[doc(hidden)]` — for the live gate + integration tests only.
#[cfg(feature = "blob-upload")]
pub use bindings::blob_upload::{
    BlobUploadBinding, BlobUploadMinter, MintRefused, MintScope, MintedCredentials, PresignedPut,
    TempCredentials, UploadConstraints, UploadPerm, UploadTarget, screen_upload_target,
};
#[cfg(feature = "engine")]
#[doc(hidden)]
pub use bindings::blobstore::read_object_through_guest_binding;
// Compute blob-shim gate helpers: the FULL guest `wasi:blobstore` container handoff
// (`get-container` → `has-object` → `get-data`, which PROBES the container MARKER), and the
// authoritative MARKER string itself so the shim's duplicated copy can be cross-checked. `MARKER`
// is re-exported (rather than imported into the shim) because `boatramp-handlers` is an OPTIONAL
// dependency of the shim's crate, while the shim's PUT marker-ensure compiles unconditionally.
#[cfg(feature = "engine")]
#[doc(hidden)]
pub use bindings::blobstore::{MARKER as CONTAINER_MARKER, read_object_through_guest_container};
// PLAN-compute-bindings kv-shim gate helper: read a value back through the REAL guest
// `wasi:keyvalue` read-path (proves the compute kv-shim's writes are guest-readable at the SAME
// key). The keyvalue analogue of `read_object_through_guest_binding`. `#[doc(hidden)]` — for the
// live gate + integration tests only.
/// The confined blob capability + its zero-copy blob-ref resolver (cold-start cap-req 10):
/// the serve layer uses `BlobBinding::resolve_blob_ref` to turn a handler-supplied
/// `(container, key)` into a backend + the confined `hblob/{site}/…` key, reusing the exact
/// `wasi:blobstore` confinement.
#[cfg(feature = "engine")]
pub use bindings::blobstore::{BlobBinding, BlobRefDenied};
#[cfg(feature = "capability")]
pub use bindings::capability::{CapabilityBinding, CapabilityMinter};
/// The host-side DNS **publish** (write) capability (cap-req #24 WS3): the binding + the redacted audit
/// sink seam. The `DnsProvider` writer model is re-exported from `boatramp-acme` so a host (boatramp-
/// server) can name the injected provider type without depending on `boatramp-acme` directly.
#[cfg(feature = "dns-publish")]
pub use bindings::dns_publish::{
    DnsPublishAuditEntry, DnsPublishAuditSink, DnsPublishBinding, DnsPublishOp, DnsPublishOutcome,
    RuntimeDnsProviderFactory, RuntimeDnsProviderKind, RuntimeDnsRegistry, TracingDnsPublishSink,
};
/// The host-side DNS resolver capability (mailroom cap-req #20): the injected [`DnsResolver`] backend
/// (implemented in boatramp-server with hickory) + its host-facing value types.
#[cfg(feature = "tcp-egress")]
pub use bindings::dns_resolve::{DnsResolveBinding, DnsResolveError, DnsResolver, MxRecord};
/// The host-side egress SELF-REGISTER capability (PLAN-egress-runtime-authz #12, Surface 2): the
/// injected [`EgressRegisterWriter`] backend (implemented in boatramp-server over the deploy store) +
/// its host-facing binding/error types.
#[cfg(feature = "egress-register")]
pub use bindings::egress_register::{
    EgressRegisterBinding, EgressRegisterHost, EgressRegisterWriteError, EgressRegisterWriter,
};
#[cfg(feature = "email")]
pub use bindings::email::{EmailSpool, LettreBackend, OutboundEmail, SmtpBackend};
#[cfg(feature = "graphql")]
pub use bindings::graphql::{GraphqlRequest, SupergraphRunError, SupergraphRunner};
#[cfg(feature = "invoke")]
pub use bindings::invoke::{
    InvokeError, InvokeRequest, InvokeResponse, InvokeStreamResponse, Invoker, MAX_INVOKE_DEPTH,
};
#[cfg(feature = "engine")]
#[doc(hidden)]
pub use bindings::keyvalue::read_value_through_guest_binding;
#[cfg(feature = "messaging")]
pub use bindings::messaging::{BUS_TOPIC_SELECTOR, ProducerContext};
#[cfg(feature = "messaging")]
pub use bindings::messaging_stats::{
    GroupStats as StatsGroupStats, StatsBinding, StatsRefused,
    TENANT_PLACEHOLDER as STATS_TENANT_PLACEHOLDER, TopicStats as StatsTopicStats,
};
#[cfg(feature = "migrate")]
pub use bindings::migrate::MigrateBinding;
/// The durable RUN capability seam (PLAN-run-streaming P1): the `RunStore` the server implements over
/// the v0.74 consumer-delivery core, its error, and the live attach-stream handle the binding drives.
#[cfg(feature = "run-streaming")]
pub use bindings::run::{
    RunAttachStream, RunBinding, RunCallContext, RunDenyReason, RunStore, RunStoreError,
};
#[cfg(feature = "session")]
pub use bindings::session::{
    PromoteError, PromoteRequest, PromoteTls, SessionBinding, SessionController, SessionError,
};
/// The live per-connection wire-security handle for a host-owned listener connection (mailroom
/// cap-req #16) — the serve layer constructs one per connection and threads it into the engine
/// dispatch + (for STARTTLS) the pump.
#[cfg(feature = "tcp-listener")]
pub use bindings::tcp_connection_context::ConnectionSecurity;
/// A reusable host-mediated outbound dialer (mailroom cap-req #22) reusing the EXACT `tcp-egress`
/// egress/connect gate — used by a session guest's `promote-connection` to dial the splice upstream.
#[cfg(all(feature = "tcp-egress", feature = "engine"))]
pub use bindings::tcp_egress::{DialTls, EgressDialer, EgressError};
#[cfg(feature = "messaging")]
pub use bindings::tenancy::{
    PrincipalIssuer, PrincipalIssuerTrust, ProducerContextSource, SealedPrincipal,
};
#[cfg(feature = "tenant-secrets")]
pub use bindings::tenant_secrets::{TenantSecretRefused, TenantSecretsBinding};
#[cfg(feature = "dns-publish")]
pub use boatramp_acme::dns::{
    DnsProvider, DnsRecord as DnsPublishRecord, RecordKind as DnsPublishRecordKind,
};
#[cfg(feature = "session")]
pub use engine::SessionBatch;
#[cfg(feature = "engine")]
pub use engine::{
    COMPILE_FAILURE_TTL, DEFAULT_DNS_RESOLVE_BUDGET, DEFAULT_PROMOTED_SPLICE_CAP,
    GuestDnsPublishNs, HandlerEngine, HandlerError, HostInterfaces, HostState, Lane, Limits,
    MAX_CONSUMER_ERROR_LEN, ServeTiming, build_engine, build_engine_pooling,
    default_serve_compile_concurrency, empty_body,
};
#[cfg(feature = "engine")]
pub use instance_stats::{
    ComponentStat, InstanceStats, InstanceStatsSnapshot, LaneStats, ProcessMemory, StatLane,
};
#[cfg(feature = "engine")]
pub use logging::{LogSink, LogStream};
#[cfg(feature = "sql")]
pub use tenant::{Axis as TenantAxis, HostTenancy, ScopeFact, TenantDenied};
/// Re-exported for the host-world lane (U7): `call_export` takes and returns `wasmtime`'s component
/// [`Val`], so an embedder can name it as `boatramp_handlers::Val` without an explicit `wasmtime` dep
/// line of its own.
#[cfg(feature = "engine")]
pub use wasmtime::component::Val;

/// Contract-evolution invariants checked against the host WIT text itself, so a
/// mistake in `wit/world.wit` fails a fast unit test rather than a deployed guest.
/// Ungated on purpose — these guard rules that hold in *every* build.
#[cfg(test)]
mod wit_invariants {
    /// The host `boatramp:handlers` WIT source.
    const WORLD_WIT: &str = include_str!("../wit/world.wit");

    /// The `boatramp:handlers` package MUST stay unversioned.
    ///
    /// This is the load-bearing rule behind the 0.3.0 capability-versioning design
    /// (PLAN v2). The host consumes one guest-provided export — `messaging-handler`,
    /// via `world consumer { export messaging-handler; }` — and wasmtime's export
    /// lookup (`ConsumerPre::new`) is **version-strict**. Put a `@x.y.z` on the
    /// package and that export becomes `messaging-handler@x.y.z`, so every
    /// already-deployed consumer built against the unversioned export fails
    /// activation with a misleading "component is not a wasi:messaging consumer" —
    /// exactly the v0.2.18 regression. Un-versioning defused that; this test keeps
    /// it disarmed.
    ///
    /// There is no version-window resolver yet (deliberately deferred to the first
    /// real interface break — see PLAN v2 steps 2/5). So versioning this package is
    /// only safe once that resolver exists: if you are here because you want to
    /// version an interface, build the resolver in the same change, then update this
    /// test. Note this asserts only the `boatramp:handlers` package line — the
    /// `wasi:*@0.2.0-draft` includes are upstream-standard versions and are fine.
    #[test]
    fn boatramp_handlers_package_is_unversioned() {
        let decl = WORLD_WIT
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("package boatramp:handlers"))
            .expect("world.wit must declare `package boatramp:handlers`");
        assert_eq!(
            decl, "package boatramp:handlers;",
            "the boatramp:handlers package must stay UNVERSIONED — a version tag re-arms the \
             v0.2.18 consumer-export break (strict ConsumerPre::new lookup) for every deployed \
             consumer. Version an interface only once the version-window resolver exists \
             (PLAN v2 steps 2/5); then update this guard."
        );
    }
}
