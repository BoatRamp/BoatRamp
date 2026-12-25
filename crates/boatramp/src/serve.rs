//! The `serve` subcommand: select backends and run the server.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use boatramp_core::cache_coherence::Changelog;
use boatramp_core::deploy::DeployStore;
use boatramp_core::kv::{CachedKv, KvStore};
use boatramp_core::migrate;
use boatramp_node::backends::{BlobBackend, KvBackend};
use clap::ValueEnum;

use crate::config::ServerConfig;

/// The control-plane KV builder, reused by the standalone `boatramp migrate` command.
pub(crate) use boatramp_node::backends::build_kv as build_control_plane_kv;
use boatramp_node::blobs::{BlobArgs, build_blobs};

/// A failure running `boatramp serve`: selecting/initialising a backend, wiring
/// auth / OIDC / TLS, or the HTTP server itself exiting with an error. Most of
/// `serve` is behind a build feature (`tls` / `acme-dns` / `s3` / `slatedb` /
/// `cluster` / `handlers` / `http3` / `oidc` / `cloudflare-kv`), so each variant
/// is gated to match the `?` site / `bail!` it replaced — a variant is present
/// only when the code that produces it is compiled.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    // ---- "rebuild with --features X" guards (the selected backend/mode is
    // not compiled into this binary) ----------------------------------------
    /// `[cluster]` config present but the binary lacks cluster support.
    #[cfg(not(feature = "cluster"))]
    #[error(
        "[cluster] config is present but this build has no cluster support; \
         rebuild with `--features cluster`"
    )]
    NoClusterSupport,
    /// A `--tls custom`/`acme` mode selected but the binary lacks TLS support.
    #[cfg(not(feature = "tls"))]
    #[error("this build has no TLS support; rebuild with `--features tls`")]
    NoTlsSupport,
    /// `--tls acme-dns` selected but the binary lacks ACME DNS-01 support.
    #[cfg(not(feature = "acme-dns"))]
    #[error("this build has no ACME DNS-01 support; rebuild with `--features acme-dns`")]
    NoAcmeDnsSupport,

    // ---- configuration / argument validation -------------------------------
    // The cluster write-capability key error (`AuthPrivKey`) and the peer-mesh
    // non-loopback-empty-trust refusal (`MeshUnconfigured`) were lifted with the cluster
    // run-entry into [`boatramp_node::Error`] (PLAN-node-library N4-B). After that lift the ONLY
    // binary producer of `ClusterStartup` is the `[overlay]` setup path, so its `cfg` now tracks
    // `overlay` (not `cluster`) — the variant is present exactly where a producer is.
    /// A raw-public-key TLS error — building the `--tls rpk` bootstrap identity/config (`tls`).
    /// (The peer-mesh identity/config now lives behind `boatramp_node::cluster`; both paths use
    /// the same RPK stack, `boatramp_rpktls`, so this still carries the one `From`.)
    #[cfg(any(feature = "cluster", feature = "tls"))]
    #[error(transparent)]
    RpkTls(#[from] boatramp_rpktls::RpkError),
    /// An `[overlay]` forward-flow setup error (identity / trust-root / listener / route config).
    /// The `run_cluster` substrate producers of this variant moved to
    /// [`boatramp_node::Error::ClusterStartup`] (identical Display `"cluster startup: {0}"`,
    /// surfaced here transparently via [`Error::Assembly`]); the `[overlay]` path is the sole
    /// remaining in-binary producer, hence the `overlay` gate.
    #[cfg(feature = "overlay")]
    #[error("cluster startup: {0}")]
    ClusterStartup(String),
    /// Configuring the secrets-at-rest envelope failed. Ungated: the #505 node-level sealed S3
    /// credential resolver builds the `[secrets]` envelope on the ordinary `serve` path (not just the
    /// cluster+acme-dns cert path), so this variant must exist in every build.
    #[error("secrets envelope: {0}")]
    Envelope(String),
    /// Enabling the local S3-ingress face failed closed — e.g. a multi-node deployment with no
    /// explicitly configured, cluster-uniform `s3_ingress_secret_file`, or a wrong-length secret
    /// file. Refuse to serve rather than expose an un-verifiable-across-nodes face.
    #[error("local S3-ingress face refused to enable: {0}")]
    S3Ingress(String),
    /// Fetching the OIDC issuer's discovery document / JWKS failed.
    #[cfg(feature = "oidc")]
    #[error("OIDC setup failed: {0}")]
    OidcSetup(String),
    /// OIDC is enabled but no `--oidc-audience` is set, and the security posture
    /// requires one. Set an audience, or relax
    /// `oidc_require_audience` in `[security]` (e.g. the `dev` profile).
    #[cfg(feature = "oidc")]
    #[error(
        "OIDC is enabled without an audience, but the security posture requires one \
         (set --oidc-audience, or relax `oidc_require_audience`)"
    )]
    OidcAudienceRequired,
    /// `--tls custom` without `--tls-cert`.
    #[cfg(feature = "tls")]
    #[error("--tls-cert is required for --tls custom")]
    TlsCertRequired,
    /// `--tls custom` without `--tls-key`.
    #[cfg(feature = "tls")]
    #[error("--tls-key is required for --tls custom")]
    TlsKeyRequired,
    /// The listener static cert PEM held no certificates (`use_node_cert` fail-closed +
    /// the no-static-cert-configured guard in the inbound-TLS `spawn_listeners` path — the only
    /// remaining producer in the binary, hence the `tcp-listener` co-gate). The custom-cert /
    /// HTTP/3 / listener PEM-loading variant now lives in [`boatramp_node::Error::NoCert`] (lifted
    /// with `boatramp_node::tls::load_cert_chain_and_key`), surfaced here transparently through
    /// [`Error::Assembly`] (byte-identical Display).
    #[cfg(all(feature = "tls", feature = "tcp-listener"))]
    #[error("no certificates in {0}")]
    NoCert(String),
    /// `--tls acme` with no `--acme-domain`.
    #[cfg(feature = "tls")]
    #[error("at least one --acme-domain is required for --tls acme")]
    NoAcmeDomain,
    /// `--tls acme-dns` with nothing to serve: no `--acme-domain`, no enabled
    /// `[serve.on_demand_tls]`, and no `[serve.cert_sources]`.
    #[cfg(feature = "acme-dns")]
    #[error(
        "--tls acme-dns has nothing to serve: give at least one --acme-domain, enable \
         [serve.on_demand_tls] (a pure on-demand node needs no static name), or configure \
         [serve.cert_sources]"
    )]
    NoAcmeDomainDns,
    /// An unrecognised `--acme-dns-provider` value.
    #[cfg(feature = "acme-dns")]
    #[error("unknown --acme-dns-provider {0:?} (expected manual | cloudflare | route53 | oci)")]
    UnknownDnsProvider(String),
    /// `--dns-publish-provider` set without the required `--dns-publish-zone-root` (cap-req #25).
    #[cfg(all(feature = "dns-publish", feature = "acme-dns"))]
    #[error(
        "--dns-publish-zone-root (BOATRAMP_DNS_PUBLISH_ZONE_ROOT / [serve.dns_publish].zone_root) is \
         required when --dns-publish-provider is set — it is the authoritative zone apex the guest \
         dns-publish credential writes (passed to the apex-NS guardrail)"
    )]
    DnsPublishNoZoneRoot,
    /// No certificate is available yet — the cluster leader hasn't issued one (and no on-demand
    /// engine is serving, which would front SNI issuance without a static set). Reachable from the
    /// unified AcmeDns serve arm on single-node + cluster alike.
    #[cfg(feature = "acme-dns")]
    #[error("no certificates available yet — awaiting the cluster leader to issue (retry shortly)")]
    NoCertsYet,
    /// A `[serve.dns_providers]` entry could not be resolved/built (cap-req #27): a missing required
    /// field, a refused plaintext secret, a `boatramp:` ref with no `[secrets]` envelope, a duplicate
    /// `zone_root`, an unreadable OCI key file, etc. Fail-closed at startup.
    #[cfg(feature = "acme-dns")]
    #[error("[serve.dns_providers]: {0}")]
    DnsProvidersConfig(String),
    /// `--dns-publish-provider list` requested the `[serve.dns_providers]` registry for guest writes,
    /// but no providers are configured (cap-req #27).
    #[cfg(all(feature = "dns-publish", feature = "acme-dns"))]
    #[error(
        "--dns-publish-provider list (or [serve.dns_publish].provider = \"list\") selects the \
         [serve.dns_providers] registry for guest DNS writes, but [serve.dns_providers] is empty"
    )]
    DnsPublishNoProviders,

    // ---- propagated library errors (`#[from]`) ------------------------------
    /// Node-library assembly (handler runtime / SQL binding) failed.
    #[error(transparent)]
    Assembly(#[from] boatramp_node::Error),
    /// Resolving the `[security]` posture (e.g. an unknown profile name) failed.
    #[error(transparent)]
    Security(#[from] boatramp_core::security::SecurityError),
    /// The HTTP server exited with an error.
    #[error(transparent)]
    Serve(#[from] boatramp_server::ServeError),
    /// A listener-bind / filesystem / TLS-accept I/O error on the serve path.
    #[cfg(any(feature = "tls", feature = "cluster"))]
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// An ACME DNS-01 issuance / cert-serving-config error.
    #[cfg(feature = "acme-dns")]
    #[error(transparent)]
    AcmeDns(#[from] crate::acme_dns::Error),
    /// An HTTP/3 (QUIC) endpoint / TLS-config error.
    #[cfg(feature = "http3")]
    #[error(transparent)]
    Http3(#[from] boatramp_server::Http3Error),
    /// A rustls error building the ACME client config (extra CA trust).
    #[cfg(feature = "tls")]
    #[error(transparent)]
    Rustls(#[from] rustls::Error),
    /// A cluster-managed-cert refresh error (replicated cert store).
    #[cfg(all(feature = "cluster", feature = "acme-dns"))]
    #[error(transparent)]
    ClusterTls(#[from] crate::cluster_tls::Error),
    // The embedded-Raft node build/bootstrap error (`Bootstrap`) moved with the cluster run-entry
    // into [`boatramp_node::Error::Bootstrap`] (PLAN-node-library N4-B, still boxed there); it
    // surfaces here transparently through [`Error::Assembly`].
    /// Opening the control-plane KV metadata store failed. Unconditional: the
    /// serve/assemble path `?`-converts a `KvError` regardless of which KV backend
    /// feature is compiled in, and `KvError` is always available in core — gating this
    /// variant on `slatedb`/`cloudflare-kv` broke the minimal `--features fs` build
    /// (`From<KvError> for Error` vanished while the `?` sites remained).
    #[error(transparent)]
    Kv(#[from] boatramp_core::kv::KvError),
    /// Building the WebAssembly handler engine failed.
    #[cfg(feature = "handlers")]
    #[error(transparent)]
    Handler(#[from] boatramp_handlers::HandlerError),
    /// Running the store migration failed.
    #[error("store migration failed: {0}")]
    Migrate(String),
    /// A self-contradictory coordination configuration, refused BEFORE anything started (kv-sql WS4,
    /// UX-C4): a multi-writer SQL control-plane KV backend configured alongside a Raft cluster.
    #[error("{0}")]
    ContradictoryCoordination(String),
    /// `--tls acme` (TLS-ALPN-01) selected in a clustered / Anycast posture, refused at startup
    /// (PLAN-anycast AC-2): the challenge connection can land on any node, but only the
    /// order-initiating node holds the challenge cert, so validation fails. Steer to DNS-01 or the
    /// cluster-managed cert store.
    #[cfg(feature = "cluster")]
    #[error(
        "`--tls acme` (TLS-ALPN-01) cannot work behind an Anycast VIP / cluster: the ACME \
         validation connection may reach a different node than the one holding the challenge cert. \
         Use `--tls acme-dns` (DNS-01) or the cluster-managed cert store instead."
    )]
    AcmeTlsAlpnUnderCluster,
    /// A TLS-ALPN-01 ACME entry point OTHER than `--tls acme` is enabled in a clustered / Anycast
    /// posture (security-review F1 extending AC-2): `[serve.on_demand_tls]` with a TLS-ALPN-01
    /// challenge (INCLUDING the silent default) and/or a `[serve.control_plane_tls]` override with
    /// `challenge = "tls-alpn-01"`. The ephemeral `acme-tls/1` challenge cert is node-local (the
    /// in-memory `CertCache.challenge` slot — never replicated), so a validation the VIP lands on
    /// another node finds no cert and fails. `{0}` names the offending config key(s).
    #[cfg(feature = "cluster")]
    #[error(
        "{0} use(s) the ACME TLS-ALPN-01 challenge, which cannot work behind an Anycast VIP / \
         cluster: the `acme-tls/1` validation connection may reach a different node than the one \
         holding the ephemeral challenge cert (it is node-local, never replicated). Use the DNS-01 \
         challenge instead — set `challenge = \"dns-01\"` and configure an ACME DNS provider \
         (`[serve.dns_providers]`), or disable the feature."
    )]
    TlsAlpn01EntrypointUnderCluster(String),
}

impl From<boatramp_core::migrate::MigrateError> for Error {
    fn from(e: boatramp_core::migrate::MigrateError) -> Self {
        Self::Migrate(e.to_string())
    }
}

/// Default-scope serve notice (Finding-8 migration-safety rewrite): when the default project's LOCAL
/// libsql data is still at the bare pre-`default/` on-disk layout, LOG it — the open-path resolver
/// ([`LibsqlSqlBackends::resolve_local_path`](boatramp_storage)) now serves the bare file IN PLACE
/// (reads + writes), so rolling the binary is a no-op and the old empty-DB-auto-create hazard
/// (v0.31.0 HIGH-1) is closed. This is NO LONGER a refusal: a below-version node stays up. The
/// operator re-homes deliberately with `boatramp sql rehome-default` + `boatramp migrate --finalize`.
/// A remote sqld binding (no local dir) has no local-file fallback and stays a documented operator
/// step (not covered here). Best-effort: a state-read error is swallowed (the node still serves).
async fn default_scope_libsql_notice(
    config: &ServerConfig,
    data_dir: &std::path::Path,
    kv: &dyn boatramp_core::kv::KvStore,
) {
    let Some(dir) = boatramp_node::default_scope::libsql_dir_for(config, data_dir) else {
        return;
    };
    let Ok(projects) = boatramp_node::default_scope::known_projects(kv).await else {
        return;
    };
    let bare = boatramp_node::default_scope::libsql_bare_default_idents(&dir, &projects);
    if !bare.is_empty() {
        tracing::warn!(
            idents = ?bare,
            "serving un-re-homed default-project libsql database(s) IN PLACE at the bare on-disk \
             layout (backward-read-compat). Run `boatramp sql rehome-default --site <site>` for each, \
             then `boatramp migrate --finalize`, to complete the re-home."
        );
    }
}

/// `MigrateOptions` for the serve-startup `--auto-migrate`: **stage** (enter the dual soak), never
/// one-shot (v0.31.0 Finding 8, HIGH-2a). One-shot would empty `unfinalized`, disengaging the
/// translating blob read-fallback. Staging keeps the old keys + the fallback live; the operator runs
/// the blob drain + libsql re-home, then `boatramp migrate --finalize`. Migration-safety rewrite: the
/// serve caller now treats any failure here as NON-fatal (logs + serves the existing layout via
/// backward-read-compat) rather than exiting.
fn auto_migrate_stage_opts() -> boatramp_core::migrate::MigrateOptions {
    boatramp_core::migrate::MigrateOptions {
        dry_run: false,
        finalize: false,
    }
}

/// Boot-time `--auto-migrate` stage, FAILURE-SAFE (the migration-safety contract): it NEVER returns an
/// error — on any failure it logs and the caller falls through to serving the EXISTING layout via
/// backward-read-compat (never a crash-loop). Runs BEFORE `build_handler_runtime`, so the stage + the
/// version flip happen while no runtime/decorator exists — the zero-stale-decorator path.
///
/// If the console wizard **armed** interactive answers ([`migrate::ARMED_ANSWERS_KEY`]), they are
/// consumed here (a collision the operator chose to SKIP proceeds, leaving that resource bare;
/// `abort` skips staging), then cleared on a successful stage. With nothing armed it is a plain stage,
/// which refuses fail-closed on any collision (logged → serve the existing layout; the operator then
/// uses `boatramp migrate --interactive` or the console wizard to resolve).
async fn auto_migrate_on_boot(
    kv: &dyn boatramp_core::kv::KvStore,
    blobs: Option<&dyn migrate::BlobScopeScanner>,
) {
    match migrate::read_armed_answers(kv).await {
        Ok(Some(answers)) => match migrate::migrate_with_answers(kv, &answers, blobs).await {
            Ok(migrate::InteractiveOutcome::Staged(report)) => {
                tracing::info!(
                    rekeyed = report.total_rekeyed(),
                    dual = report.dual,
                    "control-plane store staged to the project-scoped layout (dual soak) via \
                     --auto-migrate, honoring the armed interactive answers"
                );
                if let Err(e) = migrate::clear_armed_answers(kv).await {
                    tracing::warn!(error = %e, "could not clear the consumed armed migration answers");
                }
            }
            Ok(migrate::InteractiveOutcome::Aborted) => {
                tracing::warn!(
                    "armed migration answers requested ABORT — not staging; serving the existing \
                     layout. Clearing the armed answers."
                );
                let _ = migrate::clear_armed_answers(kv).await;
            }
            Err(e) => tracing::warn!(
                error = %e,
                "armed --auto-migrate stage could NOT complete — serving the EXISTING layout via \
                 backward-read-compat (NOT exiting). Resolve and re-arm via the console wizard or \
                 `boatramp migrate --interactive`."
            ),
        },
        Ok(None) => match migrate::migrate(kv, auto_migrate_stage_opts(), blobs).await {
            Ok(report) => tracing::info!(
                rekeyed = report.total_rekeyed(),
                dual = report.dual,
                "control-plane store staged to the project-scoped layout (dual soak) via --auto-migrate"
            ),
            Err(e) => tracing::warn!(
                error = %e,
                "--auto-migrate could NOT complete the re-home — serving the EXISTING layout via \
                 backward-read-compat instead (NOT exiting). Resolve the issue and run `boatramp \
                 migrate` (or the console wizard) when ready. See docs/default-scope-migration.md."
            ),
        },
        Err(e) => tracing::warn!(
            error = %e,
            "could not read armed migration answers at boot; serving the existing layout"
        ),
    }
}

/// Boot-time WARN enumerating any operator-answerable migration decisions that block a
/// straight-through re-home (Security L-1) — so a below-version node surfaces *why* `boatramp migrate`
/// will prompt/refuse, instead of the operator discovering it only when they run it. GENERIC: it logs
/// each pending decision's own question from [`migrate::plan`]; serve embeds no migration specifics
/// (no collision scan, no default-scope knowledge). Best-effort — a plan error is already surfaced by
/// the `status` path, so a failure here is silent.
async fn log_pending_migration_decisions(
    kv: &dyn boatramp_core::kv::KvStore,
    blobs: Option<&dyn migrate::BlobScopeScanner>,
) {
    if let Ok(plan) = migrate::plan(kv, blobs).await {
        for d in &plan.decisions {
            tracing::warn!(
                decision = %d.id,
                "a pending migration decision must be resolved before the re-home can complete \
                 (run `boatramp migrate --interactive` or the console wizard): {}",
                d.question
            );
        }
    }
}

/// `serve` module result; `Err` is [`Error`].
type Result<T> = std::result::Result<T, Error>;

// The `From<BootstrapError>` boxing conversion moved with the cluster run-entry into
// `boatramp_node::Error` (PLAN-node-library N4-B); a bootstrap error now reaches `serve::Error`
// transparently through `Assembly(#[from] boatramp_node::Error)`.

// Guard the size: the largest cluster-only reach is now `Assembly(boatramp_node::Error)`, whose
// own openraft-backed bootstrap variant stays boxed, so this enum — and `CliError` above it —
// stays under clippy's `result_large_err` threshold (128 B) without a module-wide `#[allow]`. If
// a future variant grows past it, box that one too rather than re-adding the allow.
#[cfg(feature = "cluster")]
const _: () = assert!(std::mem::size_of::<Error>() <= 128);

/// TLS mode for the public listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TlsMode {
    /// Plain HTTP (terminate TLS at an upstream proxy).
    Off,
    /// HTTPS with an operator-supplied cert/key (requires `--features tls`).
    Custom,
    /// HTTPS with automatic ACME certificates (requires `--features tls`).
    Acme,
    /// HTTPS with ACME **DNS-01** certificates, incl. wildcard preview certs
    /// (requires `--features acme-dns`).
    AcmeDns,
    /// HTTPS with a **raw-public-key** (RFC 7250) identity the client pins — an
    /// encrypted, server-authenticated control channel with no ACME, tunnel, or
    /// TLS-terminating proxy (requires `--features tls`). The client authenticates
    /// with a bearer token; the identity printed at startup is pinned client-side
    /// with `--server-pubkey`. For a first-boot / bare-metal control plane.
    Rpk,
}

/// Arguments for `boatramp serve`.
#[derive(Debug, clap::Args)]
pub struct ServeArgs {
    /// Config file format for `--config` (`boatramp.cfg`): RON or JSON,
    /// auto-detected by extension (`.json` ⇒ JSON, everything else ⇒ RON). Set
    /// explicitly when piping Nickel/JSON to a non-`.json` config path.
    #[arg(long, value_enum)]
    pub format: Option<crate::config::ConfigFormat>,

    /// Address to bind the HTTP server to (flag/env > `serve.addr` >
    /// `127.0.0.1:8080`).
    #[arg(long, env = "BOATRAMP_ADDR")]
    addr: Option<SocketAddr>,

    /// Data directory for filesystem backends (blobs in `<dir>/blobs`,
    /// metadata in `<dir>/kv`). Flag/env > `serve.data_dir` > `./data`.
    #[arg(long, env = "BOATRAMP_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Blob storage backend.
    #[arg(long, value_enum, env = "BOATRAMP_BLOBS", default_value_t = BlobBackend::Fs)]
    blobs: BlobBackend,

    /// Metadata (KV) backend.
    #[arg(long, value_enum, env = "BOATRAMP_KV", default_value_t = KvBackend::Slatedb)]
    kv: KvBackend,

    /// Compute backend selection (mailroom #26). `kubernetes` pins the Kubernetes
    /// compute backend (managed compute as native k8s StatefulSet/Service/PVC via the
    /// in-cluster API) for boatramp running AS a pod; left unset, the node still
    /// auto-detects an in-cluster environment and defaults to it there. Maps to
    /// `[compute].backend`; only effective in a build with the `k8s-backend` feature.
    #[arg(long, env = "BOATRAMP_COMPUTE_BACKEND")]
    compute_backend: Option<String>,

    /// Migrate a pre-0.2.0 (layout 1) control-plane store to the project-scoped
    /// layout at startup instead of refusing to serve. Off by default so the
    /// re-key is an explicit, one-time operator action (`boatramp migrate`).
    #[arg(long)]
    auto_migrate: bool,

    /// S3 bucket (required for `--blobs s3`).
    #[arg(long, env = "BOATRAMP_S3_BUCKET")]
    s3_bucket: Option<String>,

    /// S3 endpoint URL, e.g. a MinIO server (optional).
    #[arg(long, env = "BOATRAMP_S3_ENDPOINT")]
    s3_endpoint: Option<String>,

    /// S3 region (optional).
    #[arg(long, env = "BOATRAMP_S3_REGION")]
    s3_region: Option<String>,

    /// Use S3 path-style addressing (required by MinIO).
    #[arg(long, env = "BOATRAMP_S3_PATH_STYLE")]
    s3_path_style: bool,

    /// Run the SlateDB control-plane KV on the S3 store (`--blobs s3` config, e.g.
    /// R2) instead of local disk — durable, remote metadata for a container with
    /// no persistent volume. The LSM lives under `<bucket>/<kv-s3-prefix>`.
    #[arg(long, env = "BOATRAMP_KV_S3")]
    kv_s3: bool,

    /// Key prefix for the `--kv-s3` SlateDB store within the S3 bucket (keeps its
    /// LSM files apart from the blobs).
    #[arg(long, env = "BOATRAMP_KV_S3_PREFIX", default_value = "_kv")]
    kv_s3_prefix: String,

    /// LEGACY (v0.9.0: now redundant). Before v0.9.0 this opted a single-node cold open into
    /// repairing a torn TRAILING WAL tail. Self-heal-on-open is now the DEFAULT for the single-node
    /// control-plane store, so this flag is honored as a NO-OP with a one-line log. (On a cluster
    /// node it still opts the node-local Raft store into the tail repair — the cluster stays strict.)
    #[arg(long, env = "BOATRAMP_KV_REPAIR")]
    repair_wal: bool,

    /// Restore the pre-v0.9.0 FAIL-LOUD-on-any-torn-store behavior for the single-node control-plane
    /// SlateDB store (paranoid mode): a torn tail is NOT auto-quarantined — the node fails loud
    /// naming `kv recover` and (via C5) binds a recovery-mode listener rather than serving. Inverts
    /// the v0.9.0 default (self-heal a provably-safe trailing tail; loud only on an unsafe shape).
    /// A cluster node-local store is ALWAYS strict regardless of this flag (C8).
    #[arg(long, env = "BOATRAMP_KV_STRICT")]
    strict_kv: bool,

    /// GCS bucket (required for `--blobs gcs`).
    #[arg(long, env = "BOATRAMP_GCS_BUCKET")]
    gcs_bucket: Option<String>,

    /// GCS storage endpoint URL, e.g. a `fake-gcs-server` emulator (optional;
    /// defaults to the public GCS JSON API).
    #[arg(long, env = "BOATRAMP_GCS_ENDPOINT")]
    gcs_endpoint: Option<String>,

    /// Skip GCS credential resolution (anonymous — the emulator). Real GCS uses
    /// Application Default Credentials.
    #[arg(long, env = "BOATRAMP_GCS_ANONYMOUS")]
    gcs_anonymous: bool,

    /// Azure storage account name (required for `--blobs azure`).
    #[arg(long, env = "BOATRAMP_AZURE_ACCOUNT")]
    azure_account: Option<String>,

    /// Azure container name (required for `--blobs azure`).
    #[arg(long, env = "BOATRAMP_AZURE_CONTAINER")]
    azure_container: Option<String>,

    /// Azure storage account access key (shared-key auth; required unless
    /// `--azure-emulator`). Prefer the env var over the flag.
    #[arg(long, env = "BOATRAMP_AZURE_ACCESS_KEY")]
    azure_access_key: Option<String>,

    /// Use the Azurite emulator (well-known dev credentials + local endpoint).
    #[arg(long, env = "BOATRAMP_AZURE_EMULATOR")]
    azure_emulator: bool,

    /// Number of deploy manifests/pointers to keep in the in-memory LRU.
    #[arg(long, default_value_t = 256)]
    cache_entries: usize,

    /// Token root **private** key (hex) — this node verifies tokens *and*
    /// issues them (`/api/tokens`, OIDC exchange). Enables control-plane auth.
    /// Generate with `boatramp auth init`.
    #[arg(long, env = "BOATRAMP_AUTH_ROOT_PRIVATE_KEY")]
    auth_root_private_key: Option<String>,

    /// Token root **public** key (hex) — verify-only node (cannot issue).
    /// Enables control-plane auth. Ignored if `--auth-root-private-key` is set.
    #[arg(long, env = "BOATRAMP_AUTH_ROOT_PUBLIC_KEY")]
    auth_root_public_key: Option<String>,

    /// Single-use **bootstrap secret** enabling `POST /api/tokens/bootstrap` — mint
    /// the first control-plane token by presenting this secret (no admin bearer).
    /// Set it on a fresh deploy, run `boatramp token bootstrap`, then unset it.
    /// Rotating it re-enables bootstrap (recovery). Flag/env > `serve.bootstrap_secret`.
    #[arg(long, env = "BOATRAMP_BOOTSTRAP_SECRET")]
    bootstrap_secret: Option<String>,

    /// TLS mode for the listener.
    #[arg(long, value_enum, env = "BOATRAMP_TLS", default_value_t = TlsMode::Off)]
    tls: TlsMode,

    /// PEM certificate chain (for `--tls custom`).
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,

    /// PEM private key (for `--tls custom`).
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,

    /// Domain to obtain an ACME certificate for (repeatable; for `--tls acme`). An
    /// explicit wildcard (`*.example.com`) is issued via DNS-01. `BOATRAMP_ACME_DOMAINS`
    /// takes a comma-separated list.
    #[arg(
        long = "acme-domain",
        env = "BOATRAMP_ACME_DOMAINS",
        value_delimiter = ','
    )]
    acme_domain: Vec<String>,

    /// ACME directory URL (defaults to Let's Encrypt production).
    #[arg(
        long,
        env = "BOATRAMP_ACME_DIRECTORY",
        default_value = "https://acme-v02.api.letsencrypt.org/directory"
    )]
    acme_directory: String,

    /// Contact email for the ACME account.
    #[arg(long, env = "BOATRAMP_ACME_CONTACT")]
    acme_contact: Option<String>,

    /// Extra root CA (PEM) to trust for the ACME server (e.g. Pebble's CA).
    #[arg(long, env = "BOATRAMP_ACME_CA_CERT")]
    acme_ca_cert: Option<PathBuf>,

    /// Directory for the ACME certificate cache.
    #[arg(long, env = "BOATRAMP_ACME_CACHE", default_value = "./data/acme")]
    acme_cache: PathBuf,

    /// DNS provider for `--tls acme-dns` and `boatramp dns`
    /// (`manual` | `cloudflare` | `route53` | `oci` | …). Credentials come from the
    /// environment (see `boatramp dns --help`).
    #[arg(long, env = "BOATRAMP_ACME_DNS_PROVIDER", default_value = "manual")]
    acme_dns_provider: String,

    /// DNS provider backing the guest **`dns-publish` WRITE** capability (cap-req #24/#25) — which
    /// host-held credential performs a granted guest's DNS mutations. Mirrors `--acme-dns-provider`
    /// (`manual` | `cloudflare` | `route53` | `oci` | …); **credentials come from the ENVIRONMENT**
    /// (the same per-provider vars `boatramp dns --help` documents), NEVER the config file. **UNSET
    /// (the default) ⇒ no provider is wired ⇒ every guest `dns-publish` call fail-closes to
    /// `access-denied`** — unchanged for an operator who does not opt in. `manual` installs the
    /// credential-free Manual provider (records/echoes the intended writes) for an offline proof. The
    /// node posture `allow_guest_dns_publish` (off by default) + a per-handler `dns_publish_zones`
    /// allowlist still gate every write. Flag/env > `[serve.dns_publish].provider`. (DISTINCT from
    /// `--acme-dns-provider`, which is the ACME cert-issuance DNS credential, a separate authority.)
    #[arg(long, env = "BOATRAMP_DNS_PUBLISH_PROVIDER")]
    dns_publish_provider: Option<String>,

    /// The authoritative zone apex the `--dns-publish-provider` credential writes (e.g.
    /// `example.com`), passed to the central `validate_writable` guardrail so an apex `NS` is refused.
    /// **Required when `--dns-publish-provider` is set.** Flag/env > `[serve.dns_publish].zone_root`.
    #[arg(long, env = "BOATRAMP_DNS_PUBLISH_ZONE_ROOT")]
    dns_publish_zone_root: Option<String>,

    /// With `--tls acme-dns`, also issue a `*.deploy.<domain>` wildcard cert so
    /// the wildcard preview host form gets TLS.
    #[arg(
        long,
        env = "BOATRAMP_ACME_WILDCARD_PREVIEW",
        num_args = 0..=1,
        default_value_t = false,
        default_missing_value = "true"
    )]
    acme_wildcard_preview: bool,

    /// DNS-01 only: **maximum** seconds to wait for the `_acme-challenge` TXT to become visible in
    /// the zone before telling the CA to validate. This is a real readiness poll (resolve the record
    /// and confirm the expected value), not a blind sleep — issuance proceeds the moment the record
    /// is live, and only falls back to proceeding-anyway (the CA retries) if this elapses first.
    #[arg(long, env = "BOATRAMP_ACME_PROPAGATION_WAIT", default_value_t = 45)]
    acme_propagation_wait_secs: u64,

    /// DNS-01 only: how often (seconds) to re-check DNS while waiting for the `_acme-challenge` TXT to
    /// propagate.
    #[arg(
        long,
        env = "BOATRAMP_ACME_PROPAGATION_POLL_INTERVAL",
        default_value_t = 2
    )]
    acme_propagation_poll_interval_secs: u64,

    /// `--tls acme-dns` only: point every site's **verified custom domains**
    /// (`domain add`/`domain verify`-attached hosts; never the `*.deploy.<host>`
    /// preview wildcard, which is managed by the ACME-DNS setup above) at this
    /// address, kept converged by a leader-gated background reconcile
    /// (capability #24 Stage 6). An IPv4/IPv6 literal becomes an A/AAAA record;
    /// anything else a CNAME (e.g. a load balancer hostname) — the same
    /// convention as `dns configure-domain --target`. Unset (the default)
    /// disables the loop entirely; `dns configure-domain` remains the manual,
    /// one-shot path.
    #[arg(long, env = "BOATRAMP_DNS_TARGET")]
    dns_target: Option<String>,

    /// How often the `--dns-target` reconcile loop re-sweeps every site's
    /// verified custom domains (seconds). Ignored when `--dns-target` is unset.
    #[arg(long, env = "BOATRAMP_DNS_RECONCILE_TICK", default_value_t = 300)]
    dns_reconcile_tick_secs: u64,

    /// TTL (seconds) for the A/AAAA/CNAME records the `--dns-target` reconcile
    /// loop writes. Ignored when `--dns-target` is unset.
    #[arg(long, env = "BOATRAMP_DNS_RECONCILE_TTL", default_value_t = 300)]
    dns_reconcile_ttl: u32,

    /// Reject blob uploads larger than this many bytes (default: unlimited).
    /// Flag/env > `serve.max_upload_bytes`.
    #[arg(long, env = "BOATRAMP_MAX_UPLOAD_BYTES")]
    max_upload_bytes: Option<u64>,

    /// Abort an upload whose body stalls (no bytes received) for longer than this
    /// many seconds — slowloris protection. Flag/env > `serve.upload_idle_timeout_secs`.
    #[arg(long, env = "BOATRAMP_UPLOAD_IDLE_TIMEOUT")]
    upload_idle_timeout_secs: Option<u64>,

    /// Cap simultaneous blob uploads; further uploads get 503 until a slot frees.
    /// Flag/env > `serve.max_concurrent_uploads`.
    #[arg(long, env = "BOATRAMP_MAX_CONCURRENT_UPLOADS")]
    max_concurrent_uploads: Option<usize>,

    /// Node-wide cap on simultaneous gateway request-BUFFERING operations (the `buffer_requests`
    /// spill path, distinct from `--max-concurrent-uploads`); further buffering gets 503 until a
    /// slot frees (default 128). Each in-flight buffered body holds up to its upstream's
    /// `--max-buffer-bytes` of temp spill, so this bounds worst-case node spill at
    /// `limit × max-buffer-bytes`. Must be > 0 (the cap is a DoS bound and cannot be disabled; `0`
    /// is rejected — omit it for the default). Flag/env > `serve.max_concurrent_buffering`.
    #[arg(long, env = "BOATRAMP_MAX_CONCURRENT_BUFFERING")]
    max_concurrent_buffering: Option<usize>,

    /// In a TLS mode, also bind this plain-HTTP address (e.g. `0.0.0.0:80`) on a
    /// second listener that 308-redirects every request to HTTPS. Flag/env >
    /// `serve.http_redirect_addr`. Ignored when `--tls off`.
    #[arg(long, env = "BOATRAMP_HTTP_REDIRECT_ADDR")]
    http_redirect_addr: Option<SocketAddr>,

    /// Site to serve for a `Host` that matches no domain, instead of 404
    /// (catch-all). Flag/env > `serve.default_site`.
    #[arg(long, env = "BOATRAMP_DEFAULT_SITE")]
    default_site: Option<String>,

    /// The fleet's canonical public origin (e.g. `https://cp.example.com`) that a
    /// per-request proof-of-possession must bind to. Required for holder-bound
    /// (`cnf`/PoP) tokens; compared against a proof's origin, never a request
    /// header. Flag/env > `serve.pop_origin`.
    #[arg(long, env = "BOATRAMP_POP_ORIGIN")]
    pop_origin: Option<String>,

    /// Rate-limit cluster-wide via the control-plane KV (shared fixed-window)
    /// instead of per-node in-process buckets. Meaningful with a shared/
    /// replicated KV; adds a KV round-trip per limited request. Flag/env >
    /// `serve.cluster_rate_limit`.
    #[arg(long, env = "BOATRAMP_CLUSTER_RATE_LIMIT")]
    cluster_rate_limit: bool,

    /// **Found a brand-new cluster** from this node (the explicit, one-time
    /// genesis signal — F5). Required to bring up the first node with no seeds;
    /// refused if `[cluster].seeds` are set (a node either founds or joins, not
    /// both). A no-op once the node has durable state (restart resumes).
    #[arg(long, env = "BOATRAMP_CLUSTER_INIT")]
    cluster_init: bool,

    /// This node's own mesh base URL that peers should dial to reach it (e.g.
    /// `https://10.0.0.4:7000`). Advertised at join so the leader can replicate
    /// back. Defaults to `https://<cluster.listen>`; set it when the bind address
    /// isn't the reachable address (NAT / container / `0.0.0.0`).
    #[arg(long, env = "BOATRAMP_CLUSTER_ADVERTISE_ADDR")]
    cluster_advertise_addr: Option<String>,

    /// **Join an existing cluster** using a one-paste ticket from `cluster add`
    /// (bundles the seeds + root anchor + single-use token). Overrides
    /// `[cluster].seeds`/`root_pubkeys`/`join_token`. Mutually exclusive with
    /// `--cluster-init`.
    #[arg(long, env = "BOATRAMP_CLUSTER_JOIN")]
    cluster_join: Option<String>,

    /// Keep the local config cache coherent across processes sharing one KV
    /// (Cloudflare KV / shared SlateDB): publish each control-plane write to a
    /// changelog and poll it to invalidate just the keys peers changed.
    /// Turn on when running multiple stateless frontends
    /// over one shared store; unnecessary single-node or in a Raft cluster.
    /// Flag/env > `serve.shared_cache_coherence`.
    #[arg(long, env = "BOATRAMP_SHARED_CACHE_COHERENCE")]
    shared_cache_coherence: bool,

    /// Require a valid control-plane token to view deployment previews
    /// (`/_deploy/<id>` and `<id>.deploy.<host>`). Flag/env >
    /// `serve.protect_previews`.
    #[arg(long, env = "BOATRAMP_PROTECT_PREVIEWS")]
    protect_previews: bool,

    /// Graceful-drain hold (seconds) on SIGTERM/Ctrl-C before listeners close: the
    /// node flips `/readyz` to 503 (not `/healthz`), then keeps accepting for this
    /// long so an Anycast/ECMP load balancer health-gated on `/readyz` withdraws
    /// this node BEFORE it stops accepting connections — removing the rolling-restart
    /// connection blip. Flag/env > `[serve] drain_delay_secs` > default 5s. `0`
    /// disables the hold (close immediately on signal).
    #[arg(long = "drain-delay", env = "BOATRAMP_DRAIN_DELAY")]
    drain_delay_secs: Option<u64>,

    /// Also serve HTTP/3 (QUIC) on the same UDP port (with `--tls custom`).
    /// Requires the `http3` build feature.
    #[cfg(feature = "http3")]
    #[arg(long)]
    http3: bool,

    /// (HTTP/3 behind Anycast) Encode this node id (0-255) in the first byte of
    /// every QUIC Connection ID, so an Anycast-aware L4 load balancer can steer each
    /// H3 connection's packets back to the node that owns it (QUIC otherwise rehashes
    /// mid-connection onto another node under ECMP). The operator MUST configure the
    /// LB to route QUIC short-header packets by the first CID byte — see the Anycast
    /// how-to. Unset ⇒ quinn's default random CIDs (correct for a single / non-Anycast
    /// node). Flag/env > `[serve] anycast_node_id`. Requires the `http3` feature.
    #[cfg(feature = "http3")]
    #[arg(long, env = "BOATRAMP_ANYCAST_NODE_ID")]
    anycast_node_id: Option<u8>,

    /// (HTTP/3) Advertise HTTP/3 to clients via the `Alt-Svc` header (default true).
    /// Set `false` behind a plain Anycast VIP that has NO QUIC-aware CID steering, so
    /// clients stay on HTTP/2 over TCP (ECMP-pinned, unaffected by rehash) instead of
    /// discovering an h3 endpoint that could break mid-connection. Flag/env >
    /// `[serve] http3_advertise`. Requires the `http3` feature.
    #[cfg(feature = "http3")]
    #[arg(long, env = "BOATRAMP_HTTP3_ADVERTISE")]
    http3_advertise: Option<bool>,

    /// OIDC issuer URL for control-plane bearer-JWT auth (its JWKS is fetched at
    /// startup; tokens' scope claim must carry boatramp scopes). Requires the
    /// `oidc` build feature.
    #[cfg(feature = "oidc")]
    #[arg(long, env = "BOATRAMP_OIDC_ISSUER")]
    oidc_issuer: Option<String>,

    /// Expected JWT `aud` for OIDC auth (audience validation is skipped if unset).
    #[cfg(feature = "oidc")]
    #[arg(long, env = "BOATRAMP_OIDC_AUDIENCE")]
    oidc_audience: Option<String>,

    /// JWT claim carrying boatramp scopes for OIDC auth (default `scope`).
    #[cfg(feature = "oidc")]
    #[arg(long, env = "BOATRAMP_OIDC_SCOPE_CLAIM")]
    oidc_scope_claim: Option<String>,
}

/// Upload limits from the resolved `serve` config (flags/env/file already merged by the
/// config pipeline), falling back to the security posture's default cap: an unconfigured
/// `max_upload_bytes` is no longer unbounded. The posture's `0` means "explicitly unlimited"
/// (e.g. the `dev` profile).
fn server_limits(
    serve_cfg: &crate::config::ServeConfig,
    posture: &boatramp_core::security::SecurityPosture,
) -> boatramp_server::ServerLimits {
    boatramp_server::ServerLimits {
        max_upload_bytes: serve_cfg
            .max_upload_bytes
            .or_else(|| (posture.max_upload_bytes != 0).then_some(posture.max_upload_bytes)),
        upload_idle_timeout: serve_cfg
            .upload_idle_timeout_secs
            .map(std::time::Duration::from_secs),
        max_concurrent_uploads: serve_cfg.max_concurrent_uploads,
        max_concurrent_buffering: serve_cfg.max_concurrent_buffering,
    }
}

/// Entry point for `boatramp serve`. Resolution precedence for the overridable
/// settings is flag/env > `serve` in `boatramp.cfg` > built-in default.
/// Load this node's overlay identity from `[overlay] identity`: an `ed25519:<hex>` seed inline, or a
/// file path (load-or-generate — a missing file is created with a fresh seed, `0600`). An unset
/// identity is an error when an overlay role is configured (a stable identity is what the role's
/// peers pin).
#[cfg(feature = "overlay")]
fn load_overlay_identity(spec: Option<&str>) -> Result<boatramp_overlay::OverlaySecret> {
    use boatramp_overlay::OverlaySecret;
    let mk = |e: boatramp_overlay::OverlayIdError| {
        Error::ClusterStartup(format!("[overlay] identity: {e}"))
    };
    match spec {
        Some(s) if s.starts_with("ed25519:") => OverlaySecret::from_seed_hex(s).map_err(mk),
        Some(path) => match std::fs::read_to_string(path) {
            Ok(seed) => OverlaySecret::from_seed_hex(seed.trim()).map_err(mk),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let secret = OverlaySecret::generate().map_err(mk)?;
                let seed = secret.seed_hex();
                let perr = |e: std::io::Error| {
                    Error::ClusterStartup(format!("[overlay] identity file {path}: {e}"))
                };
                if let Some(parent) = std::path::Path::new(path).parent() {
                    std::fs::create_dir_all(parent).map_err(perr)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
                    }
                }
                // Create the key file atomically with owner-only perms (LOW-C): no write-then-chmod
                // window in which the Ed25519 seed is group/world-readable.
                #[cfg(unix)]
                {
                    use std::io::Write as _;
                    use std::os::unix::fs::OpenOptionsExt;
                    let mut f = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path)
                        .map_err(perr)?;
                    f.write_all(seed.as_bytes()).map_err(perr)?;
                }
                #[cfg(not(unix))]
                {
                    std::fs::write(path, seed.as_bytes()).map_err(perr)?;
                }
                Ok(secret)
            }
            Err(e) => Err(Error::ClusterStartup(format!("[overlay] identity file {path}: {e}"))),
        },
        None => Err(Error::ClusterStartup(
            "[overlay] with a relay/egress role requires `identity` (an ed25519:<hex> seed or a key file path)".into(),
        )),
    }
}

/// A [`boatramp_server::LiveExposers`] view over the shared reverse-ingress [`ExposerRegistry`]: the
/// control-plane directory merges currently-published `expose` services, rendering each as a target
/// whose `egress_id` is the HOLDER-BOUND exposer identity the relay verified AT REGISTRATION (the
/// pinning value the authenticated `POST /api/overlay/dial` returns) — never a data-plane-asserted
/// one. Carries this relay's self-topology for the rendered targets. Shares the SAME `ExposerRegistry`
/// handle the ingress router registers into (an `Arc` clone), so the view is always live.
#[cfg(feature = "overlay")]
struct OverlayExposerDirectory {
    registry: boatramp_overlay::ExposerRegistry,
    relay: String,
    relay_id: String,
    client_auth: String,
}

#[cfg(feature = "overlay")]
impl OverlayExposerDirectory {
    /// Render a live exposer identity as a directory target. The `egress_id` is the holder-bound id
    /// the relay verified at registration — the id a forward client pins as its E2EE `expect`.
    fn target_for(
        &self,
        exposer_id: boatramp_overlay::OverlayId,
    ) -> boatramp_server::OverlayTarget {
        boatramp_server::OverlayTarget {
            relay: self.relay.clone(),
            relay_id: self.relay_id.clone(),
            egress_id: exposer_id.to_hex(),
            client_auth: self.client_auth.clone(),
        }
    }
}

#[cfg(feature = "overlay")]
#[async_trait::async_trait]
impl boatramp_server::LiveExposers for OverlayExposerDirectory {
    async fn live_targets(&self, now_unix: u64) -> Vec<(String, boatramp_server::OverlayTarget)> {
        self.registry
            .live_exposers(now_unix)
            .await
            .into_iter()
            .map(|(service, exposer_id)| (service, self.target_for(exposer_id)))
            .collect()
    }

    async fn resolve_target(
        &self,
        service: &str,
        now_unix: u64,
    ) -> Option<boatramp_server::OverlayTarget> {
        self.registry
            .exposer_id(service, now_unix)
            .await
            .map(|exposer_id| self.target_for(exposer_id))
    }
}

/// A [`boatramp_server::PairShortCodeMint`] bridge over the shared [`boatramp_overlay::PairShortCodes`]
/// alias table (overlay follow-up #2 inc3): lets `POST /api/overlay/pair-code --short` mint into the
/// SAME table this relay's short-redeem handler resolves against (an `Arc` clone, mirroring how
/// [`OverlayExposerDirectory`] shares the `ExposerRegistry`). Mints with REAL platform randomness
/// ([`boatramp_overlay::PairShortCodes::mint`]) at this relay's configured `digits` count.
#[cfg(feature = "overlay")]
struct OverlayPairShortCodeMint {
    store: boatramp_overlay::PairShortCodes,
    digits: usize,
}

#[cfg(feature = "overlay")]
#[async_trait::async_trait]
impl boatramp_server::PairShortCodeMint for OverlayPairShortCodeMint {
    async fn mint(
        &self,
        rendezvous_id: Vec<u8>,
        expires_at: u64,
        now_unix: u64,
    ) -> std::result::Result<(String, String), String> {
        self.store
            .mint(self.digits, rendezvous_id, expires_at, now_unix)
            .await
            .map(|code| (code.digits().to_string(), code.render()))
            .map_err(|e| e.to_string())
    }
}

/// Freshness window (seconds) for an overlay enrollment possession proof — bounds how long a
/// captured (pre-spend) proof stays presentable. Matches the cluster join path's skew.
#[cfg(feature = "overlay")]
const OVERLAY_ENROLL_PROOF_MAX_SKEW_SECS: u64 = 300;

/// The in-memory per-node enrollment ledger, guarded as ONE critical section so the admit
/// (bar-revoked → refuse-spent → spend + trust) is atomic against concurrent redemptions of the same
/// invitation — mirroring the cluster's single-apply `WriteOp::MeshAdmit` check-and-set.
#[cfg(feature = "overlay")]
#[derive(Default)]
struct EnrollLedger {
    /// Spent invitation `jti`s (single-use): a replayed/already-redeemed `jti` is refused (409).
    spent: std::collections::HashSet<String>,
    /// Overlay keys (SPKI DER) barred from (re-)enrollment (the cluster's F6 revoke-bar analog).
    /// Empty in this increment — nothing populates it yet (revoking an enrolled key is a later
    /// increment); the bar is wired + checked so the Security reviewer sees the check-point and a
    /// future revoke only has to add to this set.
    revoked: std::collections::HashSet<Vec<u8>>,
    /// Next `PeerId` to register an admitted key under in the relay trust set — seeded ABOVE the
    /// static allowlist's indices, so an enrolled key is its own peer rather than extending another's.
    next_peer: boatramp_rpktls::PeerId,
}

/// Admit an enrolled overlay key into THIS node's live relay trust set, with a single-use invitation
/// ledger — the server side of `boatramp overlay join` (implements [`boatramp_server::OverlayEnroll`]).
/// Holds the SAME [`boatramp_rpktls::TrustSet`] handle the relay acceptor's verifier reads (retained
/// from [`boatramp_overlay::server_endpoint_with_trust`]), so an admit is honored live on the next
/// handshake with no endpoint rebuild — co-located control-plane + relay, like the expose
/// `ExposerRegistry` sharing.
///
/// IN-MEMORY by design (this increment is single-node): the spent-`jti` ledger AND the admitted keys
/// are LOST on restart. A KV/Raft-backed durable single-use + trust snapshot — the cluster path's
/// `WriteOp::MeshAdmit` — is the next increment.
#[cfg(feature = "overlay")]
struct OverlayEnrollState {
    trust: boatramp_rpktls::TrustSet,
    ledger: tokio::sync::Mutex<EnrollLedger>,
}

#[cfg(feature = "overlay")]
impl OverlayEnrollState {
    fn new(trust: boatramp_rpktls::TrustSet) -> Self {
        // Seed the PeerId allocator above any static allowlist entry so an admitted key never
        // collides with (extends) an existing peer's key set.
        let next_peer = trust.snapshot().keys().copied().max().map_or(0, |m| m + 1);
        Self {
            trust,
            ledger: tokio::sync::Mutex::new(EnrollLedger {
                next_peer,
                ..Default::default()
            }),
        }
    }
}

#[cfg(feature = "overlay")]
#[async_trait::async_trait]
impl boatramp_server::OverlayEnroll for OverlayEnrollState {
    async fn admit(
        &self,
        overlay_pubkey_hex: &str,
        jti: &str,
        possession_proof: &[u8],
        proof_iat: u64,
        now: u64,
    ) -> std::result::Result<boatramp_server::OverlayEnrollOutcome, String> {
        use boatramp_server::OverlayEnrollOutcome as O;

        // (1) Freshness: the proof must be stamped within the skew window — bounds how long a
        // captured (pre-spend) proof stays presentable.
        let fresh = proof_iat <= now.saturating_add(OVERLAY_ENROLL_PROOF_MAX_SKEW_SECS)
            && now <= proof_iat.saturating_add(OVERLAY_ENROLL_PROOF_MAX_SKEW_SECS);
        if !fresh {
            return Ok(O::ProofInvalid);
        }

        // (2) The enrollee is identified by the key it claims; parse it to an SPKI.
        let Ok(id) = boatramp_overlay::OverlayId::from_hex(overlay_pubkey_hex) else {
            return Ok(O::ProofInvalid);
        };
        let spki = id.to_spki();

        // (3) Possession: the proof must be a signature BY that very key over the domain-separated
        // challenge naming this `jti` — so a bearer invitation alone (without the private key) cannot
        // enroll in another key's name, and an invitation presented with a proof for a DIFFERENT key
        // (a stolen invitation) is rejected here (the proof won't match the presented key).
        let challenge = boatramp_core::cose::join_challenge(jti, overlay_pubkey_hex, proof_iat);
        if !boatramp_rpktls::verify_signature(&spki, &challenge, possession_proof) {
            return Ok(O::ProofInvalid);
        }

        // (4) Atomic admit (ONE critical section, mirroring the cluster apply's single-use CAS):
        //     bar a revoked key — WITHOUT spending the `jti`, so it stays redeemable after an
        //     un-revoke (F6) — then refuse an already-spent `jti`, else spend the `jti` and trust the
        //     key in the relay's LIVE set.
        let mut led = self.ledger.lock().await;
        if led.revoked.contains(&spki) {
            return Ok(O::Revoked);
        }
        if led.spent.contains(jti) {
            return Ok(O::TokenSpent);
        }
        led.spent.insert(jti.to_string());
        let peer = led.next_peer;
        led.next_peer = led.next_peer.saturating_add(1);
        self.trust.insert(peer, spki);
        Ok(O::Admitted)
    }
}

#[cfg(all(test, feature = "overlay"))]
mod overlay_enroll_tests {
    use super::*;
    use boatramp_core::cose::{
        LocalSigner, OverlayMemberRole, Signer, TokenAlg, join_challenge, mint_overlay_enroll,
        mint_overlay_member, verify_overlay_enroll, verify_overlay_member,
    };
    use boatramp_overlay::{OverlayPeerPolicy, OverlaySecret};
    use boatramp_server::{OverlayEnroll, OverlayEnrollOutcome};
    use std::collections::BTreeSet;

    const NOW: u64 = 1_000_000;

    /// An enroll state over a MUTUAL-PIN relay trust set seeded with one other allowlisted id (so the
    /// retained set starts non-empty, exercising the real `server_endpoint_with_trust` wiring), plus a
    /// handle to that same live set.
    fn state_with_seed() -> (OverlayEnrollState, boatramp_rpktls::TrustSet) {
        let relay_secret = OverlaySecret::generate().unwrap();
        let seeded = OverlaySecret::generate().unwrap().id();
        let (_ep, trust) = boatramp_overlay::server_endpoint_with_trust(
            &relay_secret,
            &OverlayPeerPolicy::Allowlist(BTreeSet::from([seeded])),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        (OverlayEnrollState::new(trust.clone()), trust)
    }

    /// A valid possession proof: `secret` signs `join_challenge(jti, its_pubkey, iat)`.
    fn proof_for(secret: &OverlaySecret, jti: &str, iat: u64) -> (String, Vec<u8>) {
        let pubkey = secret.id().to_hex();
        let challenge = join_challenge(jti, &pubkey, iat);
        let sig = secret.rpk_identity().unwrap().sign(&challenge).unwrap();
        (pubkey, sig)
    }

    /// invite → join → admit: a fresh key with a valid invitation enrolls, the `jti` is spent, a
    /// member assertion verifies, and the key is thereafter in the relay's live trust set.
    #[tokio::test]
    async fn invite_join_admits_spends_and_trusts() {
        let root = LocalSigner::generate(TokenAlg::Ed25519);
        let (state, trust) = state_with_seed();

        // invite: the overlay-enroll invitation `overlay invite` / POST /api/overlay/invite produce.
        let token = mint_overlay_enroll(OverlayMemberRole::Device, "svc/db", 300, NOW, &root)
            .await
            .unwrap();
        let v = verify_overlay_enroll(&token, &root.public_key(), NOW).unwrap();

        // join: a fresh key proves possession and is admitted.
        let enrollee = OverlaySecret::generate().unwrap();
        let (pubkey, sig) = proof_for(&enrollee, &v.jti, NOW);
        assert!(
            trust.peer_for_key(&enrollee.id().to_spki()).is_none(),
            "the enrollee must not be trusted before admit"
        );
        let out = state.admit(&pubkey, &v.jti, &sig, NOW, NOW).await.unwrap();
        assert_eq!(out, OverlayEnrollOutcome::Admitted);

        // the key is thereafter in the relay's LIVE trust set (a subsequent handshake would accept it
        // — see `quic::retained_trust_set_admits_a_key_live` for the end-to-end handshake).
        assert!(
            trust.peer_for_key(&enrollee.id().to_spki()).is_some(),
            "the admitted key must be in the relay's live trust set"
        );

        // a root-signed member assertion is mintable + verifies (what the handler returns).
        let member = mint_overlay_member(
            &enrollee.id().to_public(),
            v.role,
            &v.scope,
            3600,
            NOW,
            &root,
        )
        .await
        .unwrap();
        let vm = verify_overlay_member(&member, &root.public_key(), NOW).unwrap();
        assert_eq!(vm.member_key, enrollee.id().to_hex());
        assert_eq!(vm.scope, "svc/db");
        assert_eq!(vm.role, OverlayMemberRole::Device);

        // the `jti` is SPENT: a replay with the SAME jti (even a fresh valid proof) is refused.
        let (pk2, sig2) = proof_for(&enrollee, &v.jti, NOW);
        let replay = state.admit(&pk2, &v.jti, &sig2, NOW, NOW).await.unwrap();
        assert_eq!(
            replay,
            OverlayEnrollOutcome::TokenSpent,
            "a spent jti must be refused (single-use)"
        );
    }

    /// NEGATIVE (b): a stolen invitation presented with a possession proof for a DIFFERENT key is
    /// rejected — an attacker can only enroll a key it holds, never a victim's. RED without the
    /// possession-proof check (step 3): the admit would trust the victim's key.
    #[tokio::test]
    async fn stolen_token_with_proof_for_a_different_key_is_rejected() {
        let (state, trust) = state_with_seed();
        let jti = "jti-stolen";
        let victim = OverlaySecret::generate().unwrap();
        let attacker = OverlaySecret::generate().unwrap();
        // The proof is signed by the ATTACKER but presents the VICTIM's key → mismatch.
        let victim_pub = victim.id().to_hex();
        let challenge = join_challenge(jti, &victim_pub, NOW);
        let bad_sig = attacker.rpk_identity().unwrap().sign(&challenge).unwrap();
        let out = state
            .admit(&victim_pub, jti, &bad_sig, NOW, NOW)
            .await
            .unwrap();
        assert_eq!(out, OverlayEnrollOutcome::ProofInvalid);
        // Nothing was trusted and the jti was NOT spent (a proof failure never admits or spends).
        assert!(trust.peer_for_key(&victim.id().to_spki()).is_none());
    }

    /// NEGATIVE (c-analog): a stale `proof_iat` outside the freshness window is rejected — bounds how
    /// long a captured proof stays presentable. RED without the freshness check (step 1).
    #[tokio::test]
    async fn stale_proof_iat_is_rejected() {
        let (state, _trust) = state_with_seed();
        let jti = "jti-stale";
        let enrollee = OverlaySecret::generate().unwrap();
        let stale_iat = NOW - (OVERLAY_ENROLL_PROOF_MAX_SKEW_SECS + 1);
        let (pubkey, sig) = proof_for(&enrollee, jti, stale_iat);
        let out = state
            .admit(&pubkey, jti, &sig, stale_iat, NOW)
            .await
            .unwrap();
        assert_eq!(out, OverlayEnrollOutcome::ProofInvalid);
    }

    /// NEGATIVE (revoke-bar, F6 analog): a barred key is refused WITHOUT spending the jti, so once
    /// un-revoked its invitation still redeems. RED without the revoked check (step 4a).
    #[tokio::test]
    async fn a_revoked_key_is_barred_without_spending_the_jti() {
        let (state, _trust) = state_with_seed();
        let jti = "jti-revoked";
        let enrollee = OverlaySecret::generate().unwrap();
        state
            .ledger
            .lock()
            .await
            .revoked
            .insert(enrollee.id().to_spki());
        let (pubkey, sig) = proof_for(&enrollee, jti, NOW);
        let out = state.admit(&pubkey, jti, &sig, NOW, NOW).await.unwrap();
        assert_eq!(out, OverlayEnrollOutcome::Revoked);
        // The jti was NOT spent: once un-revoked, the same invitation still redeems.
        state.ledger.lock().await.revoked.clear();
        let (pk2, sig2) = proof_for(&enrollee, jti, NOW);
        let out2 = state.admit(&pk2, jti, &sig2, NOW, NOW).await.unwrap();
        assert_eq!(
            out2,
            OverlayEnrollOutcome::Admitted,
            "a revoked-then-un-revoked key's invitation must still redeem (jti not spent while barred)"
        );
    }
}

/// Stand up this node's overlay forward-flow serve roles from `[overlay]` (the server side of
/// `boatramp forward`): a relay/ingress (`relay_listen`) that capability-gates client dials and
/// forwards them blind to the routed egress, and/or an egress/terminator (`egress_listen`) that
/// fronts local backend services. Each runs as a background accept loop. A no-op when `[overlay]`
/// is absent or declares neither listener.
///
/// Returns the control-plane [`OverlayDirectory`] AND, when this node runs a relay, the
/// [`boatramp_server::OverlayEnroll`] admit hook holding the relay's LIVE trust set (so
/// `POST /api/overlay/enroll` can trust an enrolled key into it).
#[cfg(feature = "overlay")]
async fn spawn_overlay_roles(
    config: &ServerConfig,
    serve_cfg: &crate::config::ServeConfig,
) -> Result<(
    boatramp_server::OverlayDirectory,
    Option<std::sync::Arc<dyn boatramp_server::OverlayEnroll>>,
)> {
    use boatramp_core::cose::TokenPublicKey;
    use boatramp_overlay::{
        ExposerRegistry, OverlayId, OverlayPeerPolicy, OverlaySecret,
        PAIR_SHORT_CODE_DIGITS_DEFAULT, PAIR_SHORT_CODE_DIGITS_MAX, PAIR_SHORT_CODE_DIGITS_MIN,
        PairRendezvous, PairShortCodes, PairingParkMode, PathMode, RelayClientAuth,
        run_egress_router, run_forwarding_router, run_ingress_router, server_endpoint,
        server_endpoint_with_trust,
    };
    use std::collections::{BTreeMap, BTreeSet};

    let Some(ov) = &config.overlay else {
        return Ok((boatramp_server::OverlayDirectory::default(), None));
    };
    if ov.relay_listen.is_none() && ov.egress_listen.is_none() {
        return Ok((boatramp_server::OverlayDirectory::default(), None)); // declared no role
    }

    let secret = load_overlay_identity(ov.identity.as_deref())?;
    // The dial-capability trust root: explicit, else the control-plane auth root.
    let trust_spec = ov
        .trust_root
        .clone()
        .or_else(|| serve_cfg.auth_root_public_key.clone())
        .ok_or_else(|| {
            Error::ClusterStartup(
                "[overlay] needs a `trust_root` (or serve.auth_root_public_key) to verify dial capabilities".into(),
            )
        })?;
    let trust_root = TokenPublicKey::from_hex(&trust_spec)
        .map_err(|e| Error::ClusterStartup(format!("[overlay] trust_root: {e}")))?;
    let enc = ov.encryption_required.unwrap_or(true);
    let overlay_id = secret.id();

    // Egress/terminator: front local backends for the services this node declares.
    if let Some(bind) = ov.egress_listen {
        let mut services: BTreeMap<String, std::net::SocketAddr> = BTreeMap::new();
        for s in &ov.services {
            let backend = s.backend.ok_or_else(|| {
                Error::ClusterStartup(format!("[overlay] service {:?} needs a `backend`", s.name))
            })?;
            services.insert(s.name.clone(), backend);
        }
        let ep = server_endpoint(&secret, &OverlayPeerPolicy::AcceptAny, bind)
            .map_err(|e| Error::ClusterStartup(format!("[overlay] egress listen {bind}: {e}")))?;
        let egress_secret = OverlaySecret::from_seed_hex(&secret.seed_hex())
            .map_err(|e| Error::ClusterStartup(format!("[overlay] identity: {e}")))?;
        let trust = trust_root.clone();
        let resolve = move |s: &str| services.get(s).copied();
        tracing::info!(%bind, overlay_id = %overlay_id.to_hex(), services = ov.services.len(), "overlay: serving egress/terminator");
        tokio::spawn(run_egress_router(
            ep,
            egress_secret,
            resolve,
            trust,
            enc,
            PathMode::Relay,
        ));
    }

    // Relay/ingress: accept enrolled clients and forward to the routed egress, blind. Also build
    // the service DIRECTORY (service → {this relay's endpoint + id, the route's egress id}) that the
    // control-plane `/api/overlay/*` routes serve for self-serve `boatramp forward svc/<name>`.
    let mut directory: Vec<(String, boatramp_server::OverlayTarget)> = Vec::new();
    // The live reverse-ingress view + this node's expose-relay topology, set only when the relay opts
    // into accepting exposed services (`accept_exposed`); merged into the control-plane directory so
    // the self-serve forward/expose paths see currently-published services.
    let mut exposers: Option<std::sync::Arc<dyn boatramp_server::LiveExposers>> = None;
    let mut expose_relay: Option<boatramp_server::ExposeRelay> = None;
    // The overlay-enrollment admit hook, set when a relay is stood up: it holds the relay's LIVE
    // trust set so `POST /api/overlay/enroll` can trust an enrolled key into it.
    let mut enroll: Option<std::sync::Arc<dyn boatramp_server::OverlayEnroll>> = None;
    if let Some(bind) = ov.relay_listen {
        let mut clients = BTreeSet::new();
        for c in &ov.allowed_clients {
            clients.insert(OverlayId::from_hex(c).map_err(|e| {
                Error::ClusterStartup(format!("[overlay] allowed_client {c}: {e}"))
            })?);
        }
        // Client-auth posture (Security Blocker #1 / Option A). EXPLICIT — never inferred from an
        // empty allowlist (the empty→accept-any inference was a fail-closed→fail-open-on-omission
        // footgun). `capability-only` = AcceptAny at TLS + the capability gate + egress re-authz;
        // `mutual-pin` = the allowlist RPK pin as a strictly-more-restrictive pre-filter. A relay with
        // neither a posture nor any allowed_clients is a HARD ERROR (we will not guess open).
        let (policy, client_auth, client_auth_str) = match ov.client_auth.as_deref() {
            Some("capability-only") => (
                OverlayPeerPolicy::AcceptAny,
                RelayClientAuth::CapabilityOnly,
                "capability-only",
            ),
            Some("mutual-pin") => {
                if clients.is_empty() {
                    return Err(Error::ClusterStartup(
                        "[overlay] client_auth = \"mutual-pin\" needs a non-empty `allowed_clients` \
                         to pin (or use \"capability-only\")"
                            .into(),
                    ));
                }
                (
                    OverlayPeerPolicy::Allowlist(clients),
                    RelayClientAuth::MutualPin,
                    "mutual-pin",
                )
            }
            Some(other) => {
                return Err(Error::ClusterStartup(format!(
                    "[overlay] client_auth {other:?} is unknown (want \"capability-only\" or \
                     \"mutual-pin\")"
                )));
            }
            // Back-compat: a non-empty allowlist with no explicit posture is the mutual-pin it always
            // was (the strictly-more-restrictive choice). An EMPTY allowlist with no posture is the
            // footgun — refuse rather than silently flip to accept-any.
            None if !clients.is_empty() => (
                OverlayPeerPolicy::Allowlist(clients),
                RelayClientAuth::MutualPin,
                "mutual-pin",
            ),
            None => {
                return Err(Error::ClusterStartup(
                    "[overlay] a relay needs an explicit `client_auth` (\"capability-only\" or \
                     \"mutual-pin\"); with neither a posture nor any `allowed_clients` it would \
                     accept any client, which must be opted into, never defaulted"
                        .into(),
                ));
            }
        };
        let relay_id_hex = overlay_id.to_hex();
        let mut routes: BTreeMap<String, (std::net::SocketAddr, OverlayId, bool)> = BTreeMap::new();
        for r in &ov.routes {
            let addr = r.egress.ok_or_else(|| {
                Error::ClusterStartup(format!(
                    "[overlay] route {:?} needs an `egress` address",
                    r.service
                ))
            })?;
            let id = r.egress_id.as_deref().ok_or_else(|| {
                Error::ClusterStartup(format!(
                    "[overlay] route {:?} needs an `egress_id`",
                    r.service
                ))
            })?;
            let eid = OverlayId::from_hex(id).map_err(|e| {
                Error::ClusterStartup(format!("[overlay] route egress_id {id}: {e}"))
            })?;
            routes.insert(r.service.clone(), (addr, eid, enc));
            directory.push((
                r.service.clone(),
                boatramp_server::OverlayTarget {
                    relay: bind.to_string(),
                    relay_id: relay_id_hex.clone(),
                    egress_id: id.to_string(),
                    client_auth: client_auth_str.to_string(),
                },
            ));
        }
        // Build the relay accept endpoint AND retain its LIVE rpktls trust set (`relay_trust`), so the
        // enroll handler can admit a key into the SAME set the acceptor verifies against — honored
        // live on the next handshake with no endpoint rebuild. (Distinct from `trust_root`, the
        // dial-capability verify ANCHOR the routers below enforce.)
        let (ep, relay_trust) = server_endpoint_with_trust(&secret, &policy, bind)
            .map_err(|e| Error::ClusterStartup(format!("[overlay] relay listen {bind}: {e}")))?;
        enroll = Some(std::sync::Arc::new(OverlayEnrollState::new(relay_trust)));
        let trust = trust_root.clone();
        let resolve = move |s: &str| routes.get(s).copied();
        // Reverse ingress (`boatramp expose`): when the relay opts into `accept_exposed`, run the
        // ingress router (which ALSO admits exposer registrations into an in-memory registry and
        // bridges forward clients down a parked exposer connection). Otherwise the forward-only relay.
        if ov.accept_exposed.unwrap_or(false) {
            // Per-relay operator choice for the pairing PARK service (owner decision): OPEN (the
            // default) keeps today's unauthenticated park unchanged; AUTHENTICATED requires the
            // parking accepter to present a holder-bound `overlay-pairing-park` capability + prove
            // possession, exactly like `accept_exposed`'s exposer-registration path. A HARD ERROR on
            // an unknown value (never silently falls back to open — the same discipline as
            // `client_auth`).
            let pairing_park = match ov.pairing_park.as_deref() {
                None | Some("open") => PairingParkMode::Open,
                Some("authenticated") => PairingParkMode::Authenticated,
                Some(other) => {
                    return Err(Error::ClusterStartup(format!(
                        "[overlay] pairing_park {other:?} is unknown (want \"open\" or \
                         \"authenticated\")"
                    )));
                }
            };
            let pairing_park_server = match pairing_park {
                PairingParkMode::Open => boatramp_server::PairingParkMode::Open,
                PairingParkMode::Authenticated => boatramp_server::PairingParkMode::Authenticated,
            };
            let relay_secret = OverlaySecret::from_seed_hex(&secret.seed_hex())
                .map_err(|e| Error::ClusterStartup(format!("[overlay] identity: {e}")))?;
            let registry = ExposerRegistry::new();
            // Share the SAME registry handle (an `Arc`) with the control plane: the directory's live
            // view + the expose relay topology for `POST /api/overlay/expose`. The directory publishes
            // each live exposer's HOLDER-BOUND `exposer_id` (set at registration) as the pinned
            // egress id — the data-plane relay never rewrites it, so it cannot steer the pin.
            exposers = Some(std::sync::Arc::new(OverlayExposerDirectory {
                registry: registry.clone(),
                relay: bind.to_string(),
                relay_id: relay_id_hex.clone(),
                client_auth: client_auth_str.to_string(),
            }));
            // The pairing rendezvous (overlay follow-up #2, inc2) shares this ingress relay: NAT'd
            // peers meet here under a single-use `bropair1` code, bridged blind — the same park-and-
            // bridge machinery as reverse ingress. In-memory + single-node this increment.
            let rendezvous = PairRendezvous::new();
            // The pairing SHORT-CODE alias table (overlay follow-up #2 inc3): a human-typeable
            // alternative to `bropair1…`, shared with the control plane so `POST /api/overlay/pair-code
            // --short` mints into the SAME table this relay's short-redeem handler resolves against.
            // `pair_short_code_digits` is operator-tunable (floor/ceiling enforced), default 8.
            let short_codes = PairShortCodes::new();
            let short_code_digits = ov
                .pair_short_code_digits
                .unwrap_or(PAIR_SHORT_CODE_DIGITS_DEFAULT)
                .clamp(PAIR_SHORT_CODE_DIGITS_MIN, PAIR_SHORT_CODE_DIGITS_MAX);
            expose_relay = Some(boatramp_server::ExposeRelay {
                relay: bind.to_string(),
                relay_id: relay_id_hex.clone(),
                trust_root: trust_spec.clone(),
                client_auth: client_auth_str.to_string(),
                pair_short_codes: Some(std::sync::Arc::new(OverlayPairShortCodeMint {
                    store: short_codes.clone(),
                    digits: short_code_digits,
                })),
                pairing_park: pairing_park_server,
            });
            tracing::info!(%bind, overlay_id = %overlay_id.to_hex(), routes = ov.routes.len(), ?client_auth, ?pairing_park, "overlay: serving relay/ingress (accepting exposed services + pairing rendezvous)");
            tokio::spawn(run_ingress_router(
                ep,
                relay_secret,
                trust,
                client_auth,
                registry,
                rendezvous,
                short_codes,
                short_code_digits,
                resolve,
                pairing_park,
            ));
        } else {
            tracing::info!(%bind, overlay_id = %overlay_id.to_hex(), routes = ov.routes.len(), ?client_auth, "overlay: serving relay/ingress");
            tokio::spawn(run_forwarding_router(ep, trust, client_auth, resolve));
        }
    }
    Ok((
        boatramp_server::OverlayDirectory::from_entries(directory)
            .with_max_dial_ttl(ov.max_dial_ttl_secs)
            .with_exposers(exposers)
            .with_expose_relay(expose_relay),
        enroll,
    ))
}

/// Default graceful-drain hold (seconds) before listeners close on shutdown
/// (PLAN-anycast AC-1) — long enough for a BGP/LB `/readyz` health poll to fail and
/// withdraw the Anycast route, and for in-flight requests to finish. Overridable via
/// `--drain-delay` / `[serve] drain_delay_secs`.
const DEFAULT_DRAIN_DELAY_SECS: u64 = 5;

/// Resolve the graceful-drain hold (AC-1): `--drain-delay` / `BOATRAMP_DRAIN_DELAY`
/// wins over `[serve] drain_delay_secs`, else [`DEFAULT_DRAIN_DELAY_SECS`].
fn resolve_drain_delay(
    args: &ServeArgs,
    serve_cfg: &crate::config::ServeConfig,
) -> std::time::Duration {
    std::time::Duration::from_secs(
        args.drain_delay_secs
            .or(serve_cfg.drain_delay_secs)
            .unwrap_or(DEFAULT_DRAIN_DELAY_SECS),
    )
}

/// Resolve the per-node Anycast QUIC Connection-ID node id (AC-3): `--anycast-node-id`
/// wins over `[serve] anycast_node_id`. `None` ⇒ default random CIDs (non-Anycast).
#[cfg(feature = "http3")]
fn resolve_anycast_node_id(args: &ServeArgs, serve_cfg: &crate::config::ServeConfig) -> Option<u8> {
    args.anycast_node_id.or(serve_cfg.anycast_node_id)
}

/// Resolve whether to advertise HTTP/3 via `Alt-Svc` (AC-3): `--http3-advertise` wins
/// over `[serve] http3_advertise`, default `true` (advertise).
#[cfg(feature = "http3")]
fn resolve_http3_advertise(args: &ServeArgs, serve_cfg: &crate::config::ServeConfig) -> bool {
    args.http3_advertise
        .or(serve_cfg.http3_advertise)
        .unwrap_or(true)
}

/// PLAN-anycast AC-2 decision (pure): is `--tls acme` (TLS-ALPN-01) refused in this
/// posture? `true` iff clustered — TLS-ALPN-01 validation can land on any node, but
/// only the order node holds the challenge cert, so it fails behind Anycast.
// Called only on the `cluster`-gated serve path; the pure core is still compiled (and
// unit-tested) in every tier, so a lean build without `cluster` would see it unused.
#[cfg_attr(not(feature = "cluster"), allow(dead_code))]
fn acme_tls_refused_under_cluster(clustered: bool, tls: TlsMode) -> bool {
    clustered && matches!(tls, TlsMode::Acme)
}

/// PLAN-anycast AC-2 (security-review F1): TLS-ALPN-01 has two MORE entry points than the node-wide
/// `--tls acme` above, both live on `--tls acme-dns` and neither caught by [`acme_tls_refused_under_cluster`]:
/// does an enabled `[serve.on_demand_tls]` use the TLS-ALPN-01 challenge, INCLUDING the silent default?
/// [`OnDemandChallenge`](crate::config::OnDemandChallenge) defaults to `TlsAlpn01`, so `enabled = true`
/// with no explicit `challenge` issues tenant certs via TLS-ALPN-01 on the `:443` edge. The ephemeral
/// `acme-tls/1` challenge cert lives in a NODE-LOCAL in-memory slot (the `CertCache.challenge` map —
/// only ISSUED certs replicate), so it is unreachable when the Anycast VIP lands the CA's validation
/// handshake on another node.
#[cfg_attr(not(feature = "cluster"), allow(dead_code))]
fn on_demand_tls_uses_alpn01(on_demand: Option<&crate::config::OnDemandTlsConfig>) -> bool {
    on_demand.is_some_and(|c| {
        c.enabled && matches!(c.challenge, crate::config::OnDemandChallenge::TlsAlpn01)
    })
}

/// PLAN-anycast AC-2 (security-review F1): does any `[serve.control_plane_tls]` override obtain its
/// control-plane cert via TLS-ALPN-01? Same node-local challenge-cert constraint as
/// [`on_demand_tls_uses_alpn01`]. `ControlPlaneChallenge` defaults to `Dns01`, so this is opt-in per
/// entry (an empty / all-DNS-01 list is Anycast-safe).
#[cfg_attr(not(feature = "cluster"), allow(dead_code))]
fn control_plane_tls_uses_alpn01(
    control_plane_tls: &[crate::config::ControlPlaneDomainTls],
) -> bool {
    control_plane_tls
        .iter()
        .any(|e| matches!(e.challenge, crate::config::ControlPlaneChallenge::TlsAlpn01))
}

/// PLAN-anycast AC-2 (security-review F1): the TLS-ALPN-01 **config entry points** (beyond `--tls acme`)
/// refused in a clustered posture — `[serve.on_demand_tls]` and/or `[serve.control_plane_tls]`. Returns
/// the offending config keys (named in the refusal message / asserted in tests); empty ⇒ nothing to
/// refuse. The challenge cert is node-local, so neither can satisfy an `acme-tls/1` validation the VIP
/// may land on a different node — refuse at startup, same as `--tls acme`, steering to DNS-01.
#[cfg_attr(not(feature = "cluster"), allow(dead_code))]
fn tls_alpn01_entrypoints_refused_under_cluster(
    clustered: bool,
    on_demand_alpn01: bool,
    control_plane_alpn01: bool,
) -> Vec<&'static str> {
    if !clustered {
        return Vec::new();
    }
    let mut v = Vec::new();
    if on_demand_alpn01 {
        v.push("[serve.on_demand_tls]");
    }
    if control_plane_alpn01 {
        v.push("[serve.control_plane_tls]");
    }
    v
}

/// PLAN-anycast AC-6 decision (pure): the set of Anycast-unsafe config codes implied
/// by the three signals, so the decision is unit-testable without building a full
/// `ServeArgs`. Empty ⇒ nothing to warn about.
#[cfg_attr(not(feature = "cluster"), allow(dead_code))]
fn anycast_unsafe_warning_codes(
    node_local_fs_blobs: bool,
    per_node_rate_limit: bool,
    h3_advertised_without_node_id: bool,
    tls_alpn01_entrypoint: bool,
) -> Vec<&'static str> {
    let mut codes = Vec::new();
    if node_local_fs_blobs {
        codes.push("node-local-fs-blobs");
    }
    if per_node_rate_limit {
        codes.push("per-node-rate-limit");
    }
    if h3_advertised_without_node_id {
        codes.push("h3-advertised-without-node-id");
    }
    // security-review F1: a TLS-ALPN-01 issuance entry point (`[serve.on_demand_tls]` with the
    // TLS-ALPN-01 challenge incl. the default, or a `[serve.control_plane_tls]` tls-alpn-01 override)
    // under cluster. The startup refusal ([`tls_alpn01_entrypoints_refused_under_cluster`]) normally
    // preempts this (it is fatal), so this is defense-in-depth / self-check completeness: the AC-6 set
    // must name every Anycast-unsafe signal so the decision stays observable and unit-tested.
    if tls_alpn01_entrypoint {
        codes.push("tls-alpn-01-entrypoint-under-cluster");
    }
    codes
}

/// PLAN-anycast AC-6 startup self-check: on a clustered node bound to a non-loopback
/// address (the Anycast posture — any node may front the VIP), warn LOUD on config
/// combinations that are NOT Anycast-safe. Defense in depth — none of these is fatal
/// here (AC-2 already refuses `--tls acme`); they are the silent-misconfig traps the
/// Anycast deployment contract (AC-5) documents. Returns the warning codes it emitted
/// ([`anycast_unsafe_warning_codes`]) so the decision is observable in tests.
#[cfg(feature = "cluster")]
fn warn_anycast_unsafe_config(
    args: &ServeArgs,
    serve_cfg: &crate::config::ServeConfig,
    blob_args: &BlobArgs,
    cluster_rate_limit: bool,
) -> Vec<&'static str> {
    // HTTP/3 behind Anycast rehashes mid-connection unless the LB steers QUIC by the CID node id.
    #[cfg(feature = "http3")]
    let h3_unsteered = args.http3
        && resolve_http3_advertise(args, serve_cfg)
        && resolve_anycast_node_id(args, serve_cfg).is_none();
    #[cfg(not(feature = "http3"))]
    let h3_unsteered = {
        let _ = (args, serve_cfg);
        false
    };
    // security-review F1: a TLS-ALPN-01 issuance entry point behind the VIP (node-local challenge
    // cert). The startup refusal preempts this on the live path, but the self-check names it for
    // completeness (and in case the refusal is ever relaxed per the "revisit" note).
    let tls_alpn01_entrypoint = on_demand_tls_uses_alpn01(serve_cfg.on_demand_tls.as_ref())
        || control_plane_tls_uses_alpn01(&serve_cfg.control_plane_tls);
    let codes = anycast_unsafe_warning_codes(
        blob_args.blobs == BlobBackend::Fs,
        !cluster_rate_limit,
        h3_unsteered,
        tls_alpn01_entrypoint,
    );
    for code in &codes {
        match *code {
            // Node-local `fs` blobs are not shared across PoPs — a request landing on another node
            // can't read a blob only this node wrote. Anycast needs a SHARED object store.
            "node-local-fs-blobs" => tracing::warn!(
                "anycast: blob backend is node-local `fs`, which is NOT shared across PoPs — a \
                 request served by another node behind the VIP cannot read blobs only this node \
                 holds. Use a shared object store (`--blobs s3|gcs|azure`). See the Anycast how-to."
            ),
            // Per-node rate-limit buckets under-count behind Anycast (each node counts only the
            // share ECMP steers to it); the KV-backed cluster-wide limiter counts fleet-wide.
            "per-node-rate-limit" => tracing::warn!(
                "anycast: rate limiting uses PER-NODE in-process buckets, which under-count behind \
                 a VIP (each node sees only its ECMP share). Enable cluster-wide KV-backed limiting \
                 (`--cluster-rate-limit` / `[serve] cluster_rate_limit`)."
            ),
            "h3-advertised-without-node-id" => tracing::warn!(
                "anycast: HTTP/3 is served AND advertised (Alt-Svc) but no `--anycast-node-id` is \
                 set, so QUIC uses random Connection IDs. An ECMP rehash can then deliver a \
                 connection's packets to a different node and break it. Set `--anycast-node-id` + \
                 configure the LB to steer QUIC by the first CID byte, OR disable advertisement \
                 (`--http3-advertise false`) so clients stay on HTTP/2 over TCP."
            ),
            // security-review F1: a TLS-ALPN-01 issuance path whose ephemeral challenge cert is
            // node-local (never replicated), so the CA's `acme-tls/1` validation landing on another
            // node behind the VIP fails. The startup refusal normally preempts this.
            "tls-alpn-01-entrypoint-under-cluster" => tracing::warn!(
                "anycast: a TLS-ALPN-01 ACME issuance entry point is enabled \
                 (`[serve.on_demand_tls]` with the TLS-ALPN-01 challenge — the DEFAULT when \
                 `challenge` is unset — and/or a `[serve.control_plane_tls]` `tls-alpn-01` override). \
                 Its ephemeral challenge cert is node-local, so an `acme-tls/1` validation the VIP \
                 steers to another node cannot complete. Use the DNS-01 challenge instead \
                 (`challenge = \"dns-01\"` + an ACME DNS provider)."
            ),
            _ => {}
        }
    }
    codes
}

pub async fn run(args: ServeArgs, config: &ServerConfig) -> Result<()> {
    let serve_cfg = config.serve.clone().unwrap_or_default();
    // cap-req #27: a `[serve.dns_providers]` list needs the ACME/provider adapters, pulled only by the
    // `acme-dns` feature. On a build without it the list is parsed (the config struct is always present)
    // but cannot be wired — log a prominent no-op warning rather than silently ignoring it.
    #[cfg(not(feature = "acme-dns"))]
    if !serve_cfg.dns_providers.is_empty() {
        tracing::warn!(
            count = serve_cfg.dns_providers.len(),
            "[serve.dns_providers] is configured but this build lacks the `acme-dns` feature — \
             the multi-zone DNS provider registry is NOT wired (no-op)",
        );
    }
    // Resolve the operator security posture once (profile preset + overrides);
    // absent `[security]` ⇒ the strict `multi-tenant` default. Threaded into
    // `ServerOptions` so it reaches the cluster path too.
    let security = config.security.clone().unwrap_or_default();
    let posture = security.resolve()?;
    // Node-absolute project-gateway egress-host allowlist (two-tier gateway / 0.37.0): the global
    // admin's floor, set once for the serve process (read at the gateway serve decision for a project
    // raw-target match). Both serve paths reach here (the comment above).
    boatramp_server::set_gateway_egress_allow(security.gateway_egress_allow);
    // Server-level options, read from the resolved `serve` config (the pipeline already
    // merged flags/env/file). Resolved before the `serve` fields below are consumed.
    let mut options = boatramp_server::ServerOptions {
        limits: server_limits(&serve_cfg, &posture),
        default_site: serve_cfg.default_site.clone(),
        pop_origin: serve_cfg.pop_origin.clone(),
        protect_previews: serve_cfg.protect_previews,
        posture,
        // The listener terminates TLS in any non-`Off` mode; used to derive the
        // request scheme when X-Forwarded-Proto isn't trusted. (`--tls` is a runtime
        // selector, not a config field.)
        served_over_tls: !matches!(args.tls, TlsMode::Off),
        bootstrap_secret: serve_cfg.bootstrap_secret.clone(),
        ..Default::default()
    };
    // The `[serve.kv.sql]` connection config (resolved by the pipeline) — read early so the
    // DERIVED coordination model is known BEFORE the cluster dispatch / any store open (kv-sql WS4).
    let sql_kv_cfg = serve_cfg.kv.as_ref().and_then(|k| k.sql.clone());
    // The backend's DECLARED writer model (UX-C4 / C1 / C7): a multi-writer backend (Postgres/MySQL)
    // self-coordinates — N stateless nodes share one DB, no Raft — which auto-implies shared-mode
    // cache coherence + cluster-wide rate limiting, and REFUSES a Raft cluster alongside it.
    // (`--kv` is a runtime backend selector, not a config field.)
    let multi_writer = declared_kv_writer_model(args.kv, sql_kv_cfg.as_ref())
        == boatramp_core::kv::WriterModel::MultiWriter;
    // Cluster-wide rate limiting: the resolved config value, OR auto-on under a multi-writer
    // backend (the N-node shared topology — per-node buckets would under-count). (UX-C4.)
    let cluster_rate_limit = serve_cfg.cluster_rate_limit || multi_writer;
    let addr = serve_cfg
        .addr
        .unwrap_or_else(|| "127.0.0.1:8080".parse().expect("valid default addr"));

    // Overlay forward-flow serve roles (IU-8/IU-10 server side): stand up a relay/ingress and/or
    // egress/terminator from `[overlay]` so a remote `boatramp forward` can reach in-cluster
    // services. Spawned before the mode fork so it applies to both the plain-serve and cluster
    // paths; a no-op when `[overlay]` is absent or declares no listener.
    #[cfg(feature = "overlay")]
    {
        let (directory, enroll) = spawn_overlay_roles(config, &serve_cfg).await?;
        options.overlay_directory = directory;
        options.overlay_enroll = enroll;
    }
    // cap-req #25 — the dns-publish SERVE-WIRING fix. v0.51.0 shipped the guest `dns-publish` (write)
    // capability + the 3-layer gate + the 11 provider adapters, but NOTHING installed a provider
    // source into the serve binding seam (`boatramp_server::dns_publish::install_provider_source`), so
    // `provider_source()` was always `None`, `maybe_attach` attached no binding, and EVERY guest
    // `dns-publish` call fail-closed to `access-denied` — in dev AND prod. Install the operator-
    // configured host-held writer here, mirroring `--acme-dns-provider` (creds from env) and the READ
    // capability's `dns_resolve_override` install. UNSET (the default) ⇒ nothing wired ⇒ fail-closed
    // (unchanged). Both serve paths (plain + cluster) reach this before the mode fork, and it is
    // before any guest invocation. The posture `allow_guest_dns_publish` + the per-handler
    // `dns_publish_zones` allowlist still gate every write.
    #[cfg(all(feature = "dns-publish", feature = "acme-dns"))]
    {
        let dp_provider = args.dns_publish_provider.clone().or_else(|| {
            serve_cfg
                .dns_publish
                .as_ref()
                .and_then(|d| d.provider.clone())
        });
        let dp_zone_root = args.dns_publish_zone_root.clone().or_else(|| {
            serve_cfg
                .dns_publish
                .as_ref()
                .and_then(|d| d.zone_root.clone())
        });
        // cap-req #27: the `list` sentinel selects the `[serve.dns_providers]` multi-zone registry for
        // guest writes instead of a single env-seeded provider. The registry needs the control-plane KV
        // (not built yet here), so its install is DEFERRED to `serve_assembled` (post-KV); skip the
        // single-env install for it. Every other value keeps the unchanged single-env install.
        if dp_provider.as_deref() == Some("list") {
            tracing::debug!(
                target: "boatramp::dns::publish",
                "dns-publish: provider `list` selects the [serve.dns_providers] registry — \
                 deferring install to the post-KV serve pass",
            );
        } else {
            crate::dns_publish_serve::install_dns_publish_source(
                dp_provider.as_deref(),
                dp_zone_root.as_deref(),
            )
            .await?;
        }
    }
    // Implicit host routing (first-label `<site>.host` / sole-site at root) is a
    // dev / single-operator convenience: enable it when the posture allows, or
    // unconditionally on a loopback bind (only local clients reach it, so there
    // is no host-spoofing exposure). Strict `multi-tenant` on a public bind keeps
    // it off, so an unmatched host resolves only to `default_site` or 404.
    options.implicit_routing = options.posture.allow_implicit_routing || addr.ip().is_loopback();
    // Embedded web console (`[serve.console]`): when the operator enabled it,
    // mount the baked-in SPA at the configured host+path. Needs the `console`
    // build feature; enabling it without the feature is a logged no-op.
    if let Some(console) = serve_cfg.console.as_ref().filter(|c| c.enabled) {
        #[cfg(feature = "console")]
        {
            options.console = Some(boatramp_server::console::ConsoleMount::resolve(
                console.host.clone(),
                console.path.clone(),
            ));
        }
        #[cfg(not(feature = "console"))]
        {
            let _ = console;
            tracing::warn!(
                "[serve.console] enabled but this build lacks the `console` feature — \
                 the console is not served"
            );
        }
    }
    let data_dir = serve_cfg
        .data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("./data"));

    // Cloud blob-change notification provisioning config (FA-5b2): the tier + the
    // account id that scopes a provisioned queue policy. Read before `storage` so
    // the notify-enabled S3 backend + its provider share one AWS config.
    let notify_tier = serve_cfg.blob_notify_tier;
    let notify_account = serve_cfg.blob_notify_account_id.clone();
    // `blob_args` carries no credential yet — the node-level sealed base S3 credential (#505) is
    // resolved from the `[secrets]` store, which needs the control-plane KV + envelope. Both are
    // built AFTER the cluster-mode fork below (single-node here; the Raft control-plane KV inside
    // `run_cluster` for a cluster), so the blob build is deferred to each path's `build_blobs_with_sealed_cred`
    // call, once its KV/envelope exist. This keeps ONE credential source honored on both paths without
    // opening a stray store or reading the base key from the ambient env when a sealed source is set.
    let s3_credential_cfg = serve_cfg.s3_credential.clone();
    // The blob backend + its per-backend options come from the resolved `[serve]` config (the
    // pipeline already merged `--blobs`/`BOATRAMP_BLOBS`/file with flag>env>file precedence; a
    // defaulted `--blobs fs` is absent from the flag layer, so a `[serve].blobs` is honoured —
    // the old `var_os` explicit-set probe is subsumed). Unset ⇒ `fs`. `boatramp blob migrate`
    // reads the SAME `[serve]` fields from its `--from`/`--to` config files.
    let blob_args = BlobArgs {
        blobs: serve_cfg.blobs.unwrap_or(BlobBackend::Fs),
        s3_bucket: serve_cfg.s3_bucket.clone(),
        s3_endpoint: serve_cfg.s3_endpoint.clone(),
        s3_region: serve_cfg.s3_region.clone(),
        s3_path_style: serve_cfg.s3_path_style,
        s3_credential: None,
        gcs_bucket: serve_cfg.gcs_bucket.clone(),
        gcs_endpoint: serve_cfg.gcs_endpoint.clone(),
        gcs_anonymous: serve_cfg.gcs_anonymous,
        azure_account: serve_cfg.azure_account.clone(),
        azure_container: serve_cfg.azure_container.clone(),
        azure_access_key: serve_cfg.azure_access_key.clone(),
        azure_emulator: serve_cfg.azure_emulator,
    };

    // UX-C4 self-contradiction refusal: a MULTI-WRITER SQL backend (self-coordinating) configured
    // ALONGSIDE a Raft cluster is meaningless (`run_cluster` never uses the configured KV backend).
    // Refuse LOUD here — BEFORE any store opens or mesh binds — naming both sides + the cure.
    if let Some(msg) = multi_writer_cluster_refusal(
        multi_writer,
        config.cluster.is_some(),
        args.cluster_init,
        args.cluster_join.is_some(),
    ) {
        return Err(Error::ContradictoryCoordination(msg));
    }

    // PLAN-anycast AC-2 + AC-6: a clustered node is the Anycast posture (any node may front the VIP).
    #[cfg(feature = "cluster")]
    {
        let clustered =
            config.cluster.is_some() || args.cluster_init || args.cluster_join.is_some();
        // AC-2: `--tls acme` is TLS-ALPN-01 — the CA's validation connection can land on any node,
        // but only the order-initiating node holds the challenge cert, so it fails behind Anycast.
        // Refuse LOUD (DNS-01 / cluster certs are the Anycast-safe modes).
        if acme_tls_refused_under_cluster(clustered, args.tls) {
            return Err(Error::AcmeTlsAlpnUnderCluster);
        }
        // AC-2 (security-review F1): TLS-ALPN-01 has two MORE entry points, both on `--tls acme-dns`
        // and neither caught above — an enabled `[serve.on_demand_tls]` whose challenge is TLS-ALPN-01
        // (the DEFAULT when `challenge` is unset) and a `[serve.control_plane_tls]` `tls-alpn-01`
        // override. Both rely on the node-local challenge cert, so both break behind Anycast. Refuse
        // the same way, naming the offending key(s) and steering to DNS-01.
        let refused_alpn01 = tls_alpn01_entrypoints_refused_under_cluster(
            clustered,
            on_demand_tls_uses_alpn01(serve_cfg.on_demand_tls.as_ref()),
            control_plane_tls_uses_alpn01(&serve_cfg.control_plane_tls),
        );
        if !refused_alpn01.is_empty() {
            return Err(Error::TlsAlpn01EntrypointUnderCluster(
                refused_alpn01.join(" + "),
            ));
        }
        // AC-6: a non-loopback bind in a clustered posture is almost certainly behind a shared/VIP
        // front end; warn (loud, not fatal) on the Anycast-UNSAFE config combinations so a silent
        // misconfiguration surfaces at startup.
        if clustered && !addr.ip().is_loopback() {
            warn_anycast_unsafe_config(&args, &serve_cfg, &blob_args, cluster_rate_limit);
        }
    }

    // Cluster mode: triggered by a `[cluster]` config section OR the founding/
    // joining flags (`--cluster-init` / `--cluster-join <ticket>`), so a node can
    // join with just a ticket and no config file. The control-plane KvStore +
    // messaging then come from the embedded-Raft cluster node.
    #[cfg(feature = "cluster")]
    if config.cluster.is_some() || args.cluster_init || args.cluster_join.is_some() {
        let cluster_cfg = config.cluster.clone().unwrap_or_else(|| {
            // No `[cluster]` section: synthesize defaults (a flag-only bring-up).
            // The mesh binds the default port on the same host as `serve.addr`.
            crate::config::ClusterConfig {
                listen: synthesized_mesh_listen(addr),
                root_pubkeys: Vec::new(),
                seeds: Vec::new(),
                join_token: None,
                store_dir: None,
                mesh: None,
            }
        });
        // PLAN-serve-single-cluster-parity Stage C (reverse lift #4 — per-project blob backends; #6 —
        // node-level sealed base S3 cred via a `boatramp:` KV-ref): both are now SUPPORTED on the cluster
        // path. Their sealed `boatramp:` creds resolve against the REPLICATED control-plane KV, which does
        // not exist at blob-build time HERE (the blob backend is built BEFORE the Raft node — it feeds
        // `build_node`'s cross-node messaging payload store). Rather than REFUSE up front, DEFER: the KV-
        // dependent wiring is built in `run_cluster`'s post-KV pass once `node.kv` is up. `[serve.blob_
        // backends]` is deferred wholesale (those backends feed only the serve tail); the per-project
        // builder fail-closes there on a kindless/unresolvable backend, same as single-node. For the base
        // cred, a `boatramp:` ref is DEFERRED too — the early backend built here is UNCREDENTIALED (it
        // only backs messaging payload spill), and the post-KV pass resolves the sealed cred against
        // `node.kv` and REBUILDS the guest-serving backend. The envelope-only forms (`env:`/bare, posture-
        // gated) still resolve HERE (they never touch the KV), so their own errors (unset var, posture-
        // denied) surface UNWRAPPED. Absent source ⇒ the ambient AWS env chain (unchanged).
        //
        // `base_blob_args` is the UNDECORATED, uncredentialed base `BlobArgs` carried into `run_cluster`
        // so the post-KV pass can rebuild the sealed serving backend (for a `boatramp:` ref) and wire the
        // cloud minter at parity with single-node.
        let base_blob_args = blob_args.clone();
        let defer_base_cred = s3_credential_cfg.as_ref().is_some_and(|cfg| {
            boatramp_node::s3_credential::boatramp_ref_name(&cfg.secret_access_key).is_some()
        });
        let mut cluster_blob_args = blob_args;
        if let Some(cfg) = s3_credential_cfg.as_ref() {
            if defer_base_cred {
                tracing::info!(
                    "cluster: deferring the sealed `boatramp:` base S3 credential to the post-KV pass \
                     (it resolves against the replicated control-plane KV once that store is up)"
                );
            } else {
                let envelope = serve_secrets_envelope(config.secrets.as_ref(), &data_dir)?;
                let cred = boatramp_node::s3_credential::resolve_s3_credential(
                    cfg,
                    // No replicated control-plane KV yet on this path; a `boatramp:` ref is DEFERRED
                    // above (not resolved here), so an empty in-memory store is a correct stand-in for
                    // the `env:`/bare forms (which never touch the KV).
                    Arc::new(boatramp_core::kv::MemoryKv::new()),
                    envelope,
                    options.posture.allow_env_secret_refs,
                    &boatramp_core::env::SystemEnv,
                )
                .await
                .map_err(|e| Error::S3Ingress(e.to_string()))?;
                cluster_blob_args.s3_credential = Some(cred);
            }
        }
        // For a deferred `boatramp:` base cred the early backend is UNCREDENTIALED and backs only
        // messaging payload spill, so skip blob-change WATCH provisioning on it — the post-KV serving
        // rebuild provisions the watch correctly against the sealed backend.
        let built_blobs = if defer_base_cred {
            build_blobs(&cluster_blob_args, &data_dir, None, None).await?
        } else {
            build_blobs(&cluster_blob_args, &data_dir, notify_tier, notify_account).await?
        };
        return run_cluster(
            args,
            config,
            cluster_cfg,
            addr,
            data_dir,
            built_blobs,
            base_blob_args,
            options,
        )
        .await;
    }
    #[cfg(not(feature = "cluster"))]
    if config.cluster.is_some() {
        return Err(Error::NoClusterSupport);
    }

    // `--kv-s3` runs the SlateDB control-plane store on the S3 object store (R2),
    // reusing the resolved `[serve].s3_*` addressing (bucket/endpoint/region/path-style) +
    // AWS-env credentials, so a volumeless container keeps durable metadata. (`--kv-s3` and
    // its prefix are runtime kv-backend selectors, not config fields.)
    let slate_s3 = args.kv_s3.then(|| boatramp_node::backends::SlateKvS3 {
        bucket: serve_cfg.s3_bucket.clone().unwrap_or_default(),
        endpoint: serve_cfg.s3_endpoint.clone(),
        region: serve_cfg.s3_region.clone(),
        path_style: serve_cfg.s3_path_style,
        prefix: args.kv_s3_prefix.clone(),
    });
    // Cold-open recovery policy (v0.9.0 KV-recovery, C8/C11). This `run` is the SINGLE-NODE path
    // (the `:672` dispatch already forked cluster → `run_cluster`), so the DEFAULT is self-heal a
    // provably-safe trailing torn WAL tail; `--strict-kv` / `BOATRAMP_KV_STRICT=1` restores the
    // pre-v0.9.0 fail-loud. (The cluster node-local Raft store opens in `run_cluster` and stays
    // strict — C8 — with its own opt-in `--repair-wal`.)
    let kv_policy = if args.strict_kv {
        boatramp_core::kv::KvOpenPolicy::Strict
    } else {
        boatramp_core::kv::KvOpenPolicy::SelfHeal
    };
    // C11 — log the active mode EVERY boot, so a torn-tail outcome is always attributable.
    match kv_policy {
        boatramp_core::kv::KvOpenPolicy::SelfHeal => tracing::info!(
            "control-plane KV open policy: SELF-HEAL (default) — a provably-safe trailing torn WAL \
             tail is auto-quarantined on open; an unsafe shape fails loud. `--strict-kv` opts out."
        ),
        boatramp_core::kv::KvOpenPolicy::Strict => tracing::info!(
            "control-plane KV open policy: STRICT (`--strict-kv`/BOATRAMP_KV_STRICT) — a torn store \
             fails loud into recovery mode; no auto-quarantine."
        ),
    }
    // C11 — a stale `--repair-wal` / `BOATRAMP_KV_REPAIR=1` is now redundant (self-heal is the
    // default); honor it as a NO-OP with a one-line log, never silently change its meaning.
    if args.repair_wal && !args.strict_kv {
        tracing::info!(
            "note: `--repair-wal` / `BOATRAMP_KV_REPAIR=1` is now the DEFAULT self-heal on the \
             single-node control plane — the flag/env is redundant (honored as a no-op)."
        );
    }
    // Close-in-progress breadcrumb (v0.11.0 UX C8b): if the PREVIOUS graceful close was cut short (a
    // `{root}/CLOSING.json` survived, i.e. fly SIGKILLed mid-close), WARN and point at `kill_timeout`.
    // Runs BEFORE build_kv so it is surfaced even on the recovery-mode path (a cut-short close is the
    // usual cause of the torn state). Read-and-clear (one-shot); best-effort.
    #[cfg(feature = "slatedb")]
    if args.kv == boatramp_node::backends::KvBackend::Slatedb
        && take_kv_close_breadcrumb(&data_dir, slate_s3.as_ref()).await
    {
        tracing::warn!(
            "control-plane KV: the PREVIOUS graceful close was CUT SHORT (a close-in-progress \
             breadcrumb survived) — fly likely SIGKILLed mid-close before the frontier was advanced. \
             The next cold open may self-heal a torn tail (lossless-for-acked by v0.11.0 fsync + \
             auto-recovery). Raise fly `kill_timeout` and `[serve.kv] close_deadline` to cover the \
             measured drain+close time."
        );
    }
    // `--kv sql` connection config (`sql_kv_cfg`) was resolved early (near the top of `run`) so the
    // writer-model / coordination could be derived before the cluster dispatch; reuse it here.
    let kv_backend = match boatramp_node::backends::build_kv(
        args.kv,
        &data_dir,
        slate_s3.as_ref(),
        kv_policy,
        sql_kv_cfg.as_ref(),
    )
    .await
    {
        Ok(backend) => backend,
        // A FATAL control-plane KV open must NOT bare-`exit(1)` into a PaaS crash-loop. The route is
        // backend-specific (C5 for SlateDB, C4 for SQL), encoded in `kv_open_failure_route` so the
        // policy is pure + unit-testable.
        Err(e) => match kv_open_failure_route(args.kv) {
            // C5 — SlateDB: bind the recovery-mode listener (503 for sites, 200 for probes,
            // diagnosis on `/api/kv-status`) with the SlateDB-specific `DEGRADED.json` diagnostic.
            KvOpenFailureRoute::SlatedbRecovery => {
                return enter_kv_recovery_mode(addr, &data_dir, slate_s3.as_ref(), &e.to_string())
                    .await;
            }
            // C4 — SQL (or a shared-DB unreachable at open): route to the SAME generic
            // recovery/readiness listener with a backend-appropriate diagnostic, not an exit.
            KvOpenFailureRoute::SqlRecovery => {
                return enter_sql_recovery_mode(addr, sql_kv_cfg.as_ref(), &e.to_string()).await;
            }
            // Memory never fails to open; Cloudflare KV has no local store to recover — propagate.
            KvOpenFailureRoute::Propagate => return Err(e.into()),
        },
    };
    // Shared-mode coherence: when several processes share one KV, publish each write to a changelog
    // over the *uncached* backend and poll it to invalidate peer-changed keys. AUTO-ON under a
    // multi-writer backend (UX-C4 derive-not-flag); the standalone `--shared-cache-coherence` flag is
    // DEPRECATED (honored, with a one-line note, for the legacy shared-SlateDB/Cloudflare topology).
    let flag_shared = serve_cfg.shared_cache_coherence;
    if flag_shared && multi_writer {
        tracing::info!(
            "note: `--shared-cache-coherence` / `[serve].shared_cache_coherence` is DEPRECATED and \
             now REDUNDANT — a multi-writer backend auto-enables shared-mode cache coherence."
        );
    } else if flag_shared {
        tracing::info!(
            "note: `--shared-cache-coherence` is DEPRECATED — it is now DERIVED from the backend's \
             writer model (auto-on for a multi-writer SQL backend). Honored here for the legacy \
             shared-SlateDB / Cloudflare-KV topology."
        );
    }
    let shared_coherence = flag_shared || multi_writer;
    let changelog = shared_coherence
        .then(|| Arc::new(Changelog::new(kv_backend.clone(), CHANGELOG_RETENTION_SECS)));
    // MF-3 stale-authz fence: the cross-node correctness FLOOR for the authz/crown-jewel keyspace in
    // multi-writer `shared` mode (replaces the 300s backstop for authz state). Built ONLY for a
    // multi-writer backend; single-writer / Raft never constructs one and its authz path is
    // unchanged. Shared (by `Arc`) between the authorizer (confirms it on a read-through) and the
    // cache poller (trips it when it cannot reach the store).
    let authz_fence = multi_writer.then(|| {
        Arc::new(boatramp_core::cache_coherence::AuthzFence::new(
            authz_fence_bound(),
        ))
    });
    // MF-3 (extended): the GraphQL registry keyspace gets its OWN fence instance — same primitive,
    // same bound, same seam — because confirming one keyspace's currency cannot soundly vouch for
    // another (a shared instance warmed by frequent policy reads would let registry staleness grow
    // unbounded). A stale registry read would keep serving an `@edgeHidden` field on a peer that
    // missed the invalidation — the same stale-confidentiality hole as a stale policy.
    let graphql_fence = multi_writer.then(|| {
        Arc::new(boatramp_core::cache_coherence::AuthzFence::new(
            authz_fence_bound(),
        ))
    });
    // Front the metadata store with an LRU so hot reads stay in memory.
    let mut cached = CachedKv::new(kv_backend.clone(), args.cache_entries);
    if let Some(changelog) = &changelog {
        cached = cached.with_publisher(changelog.clone());
    }
    let kv: Arc<dyn KvStore> = Arc::new(cached);

    // #505: with the control-plane KV + `[secrets]` envelope now available, resolve the node-level
    // sealed base S3 credential (if configured) and build the blob backend with it. Absent ⇒ the
    // ambient AWS env chain (non-breaking). A configured sealed ref with no `[secrets]` envelope is a
    // fail-closed startup error (never a silent env fallback).
    let (built_blobs, sealed_s3_credential) = build_blobs_with_sealed_cred(
        &blob_args,
        s3_credential_cfg.as_ref(),
        serve_cfg.blob_fallback.as_ref(),
        &data_dir,
        kv.clone(),
        config.secrets.as_ref(),
        options.posture.allow_env_secret_refs,
        notify_tier,
        notify_account,
    )
    .await?;
    // The resolved sealed credential is consumed ONLY by the cloud blob-upload minter wiring below,
    // which is gated on a `blob-upload-*` cloud feature; when none is compiled (e.g. a plain `cluster`
    // build) the binding is otherwise unused. Discard it explicitly there to keep the build warning-free
    // without dropping the fail-closed resolution above (still runs for its startup-error side effect).
    #[cfg(not(any(
        feature = "blob-upload-aws",
        feature = "blob-upload-gcs",
        feature = "blob-upload-azure"
    )))]
    let _ = &sealed_s3_credential;
    let storage = built_blobs.storage.clone();

    // Multi-zone DNS provider registry (cap-req #27): resolve `[serve.dns_providers]` now that the
    // (single-node) control-plane KV + `[secrets]` envelope exist, so a `boatramp:` token ref unseals.
    // `None` ⇒ the list is empty and the single env-seeded provider path is used unchanged.
    #[cfg(feature = "acme-dns")]
    let dns_registry = resolve_dns_registry(
        &serve_cfg,
        config.secrets.as_ref(),
        &data_dir,
        kv.clone(),
        options.posture.allow_env_secret_refs,
    )
    .await?;

    // Blob-backend migration Part 2: a prominent startup WARNING while `[serve.blob_fallback]` is
    // active. Fallback is a bounded TRANSITION mode, not a steady state — the one live hazard is a
    // guest deleting its OWN object during the window (a primary-delete + a read fallback can
    // transiently resurrect it, within-tenant only — the key scheme is preserved). Name it
    // explicitly and point at the drain-then-drop doctrine.
    if let Some(fb) = serve_cfg.blob_fallback.as_ref() {
        tracing::warn!(
            secondary = %blob_fallback_identity(fb),
            "blob_fallback active — TRANSITION mode; drain with 'boatramp blob migrate', then remove \
             [serve].blob_fallback and restart the node. A guest deleting its own object during this \
             window can be transiently resurrected on read."
        );
    }

    // Per-project blob backends (PLAN-per-project-blob-backend): build each project's RAW backend with
    // its OWN sealed credential now that the control-plane `kv` + `[secrets]` envelope exist. FAIL
    // CLOSED — an unresolvable backend ERRORS the serve, never a silent fallback (invariant 4). Empty
    // (the common case) ⇒ no overrides (byte-identical). The handler runtime decorates + overlays them
    // on the global default. (The cluster path refused a non-empty map earlier.)
    let per_project_blob_backends = build_per_project_blob_backends(
        &serve_cfg.blob_backends,
        kv.clone(),
        config.secrets.as_ref(),
        &data_dir,
        options.posture.allow_env_secret_refs,
    )
    .await?;

    // Layout guard (0.2.0): refuse to serve a store still on the pre-project layout
    // 1 — a half-read store would silently drop sites/functions/compute. The operator
    // migrates explicitly (`boatramp migrate`); `--auto-migrate` opts into an in-place
    // one-shot migration here. A `2-dual` store serves fine (reads are off the new
    // keys) and only needs a later `boatramp migrate --finalize` to reclaim old keys.
    // Migration-safety (Finding-8 rewrite): `serve` NEVER runs a data re-home as a boot side effect,
    // and NEVER exits on a below-version store. A store below the current schema version is served on
    // its EXISTING layout via the data-plane backward-read-compat decorators (KV/blob/libsql installed
    // in the handler-runtime build), so rolling this binary is a no-op and nothing appears to vanish;
    // the operator re-homes deliberately with the explicit, dry-runnable, reversible `boatramp migrate`.
    // Feature A: the DEFAULT-project blob scanner over the RAW (undecorated) global object backend
    // built above, so the data-aware collision gate can prove a commingle has no blob footprint at
    // `--auto-migrate` boot (a colliding scope is a known-project name, which the backward-compat
    // decorator passes through anyway — but `storage` here is the undecorated backend regardless).
    let boot_blob_scanner = migrate::StorageBlobScopeScanner::new(storage.clone());
    let boot_blobs: Option<&dyn migrate::BlobScopeScanner> = Some(&boot_blob_scanner);
    match migrate::status(kv.as_ref()).await? {
        migrate::Status::Ready => {}
        migrate::Status::Dual => tracing::warn!(
            "control-plane store is in the dual soak window; the translating blob read-fallback is \
             active. Complete the default-scope re-home — `boatramp sql rehome-default` (libsql) + \
             `boatramp blob rehome` then `--finalize` (blob) — then `boatramp migrate --finalize` to \
             reclaim the old-layout keys (it verifies blob + libsql are re-homed first)"
        ),
        migrate::Status::NeedsMigration => {
            if args.auto_migrate {
                // Stage at boot (operator opt-in), BEFORE build_handler_runtime — honoring any armed
                // console-wizard answers — and FAILURE-SAFE: never exits; on failure serves the
                // existing layout via backward-read-compat. See `auto_migrate_on_boot`.
                auto_migrate_on_boot(kv.as_ref(), boot_blobs).await;
            } else {
                tracing::warn!(
                    "control-plane store is BELOW the current schema version — serving its EXISTING \
                     (un-migrated) layout via backward-read-compat, so rolling this binary is a no-op \
                     and nothing is lost. Re-home when ready: `boatramp migrate --dry-run` to preview, \
                     `boatramp migrate` (or `--interactive`) to stage (reversible with `boatramp \
                     migrate --abort`), then `boatramp migrate --finalize`. (`serve` without \
                     --auto-migrate never re-homes.)"
                );
                log_pending_migration_decisions(kv.as_ref(), boot_blobs).await;
            }
        }
    }
    // Finding-8 migration-safety: a below-version default project's LOCAL libsql databases are now
    // served IN PLACE at their bare on-disk layout by the open-path resolver (no empty-DB
    // auto-create), so this is a LOG, never a refusal — the node stays up. (A REMOTE sqld binding has
    // no local-file fallback and stays a documented operator step; it is not auto-guarded here.)
    default_scope_libsql_notice(config, &data_dir, kv.as_ref()).await;

    // Handle for a final flush on graceful shutdown (SHUT-1): `kv` is moved into
    // the deploy store below; this clone reaches its backing store's `flush`.
    let kv_handle = kv.clone();
    // Rate-limit windows are coordination state, not config: they must NOT be
    // cached (a stale window would count wrong), so the limiter uses the
    // *uncached* backend directly. Resolved here into the SharedServe
    // `cluster_rate_limit_kv` input; `serve_assembled` sets it on `options`.
    let cluster_rate_limit_kv: Option<Arc<dyn KvStore>> =
        cluster_rate_limit.then(|| kv_backend.clone());
    // The dynamic daemon-config runtime, built here so SIGHUP and the shared-store
    // changelog can **wake** an immediate reload (push-driven convergence) rather
    // than relying on the runtime's backstop tick.
    let daemon_runtime = Arc::new(boatramp_server::DaemonRuntime::new(
        boatramp_server::config_baseline(&options),
    ));
    options.daemon_runtime = Some(daemon_runtime.clone());
    // Boot snapshot of the KV degraded state for `GET /api/kv-status` (v0.9.0 KV-recovery, C6): if a
    // self-heal-on-open quarantined a torn tail this boot, the store wrote a DEGRADED.json breadcrumb
    // — surface it on the running (store-UP) server too, not only via `boatramp kv status`.
    #[cfg(feature = "slatedb")]
    {
        options.kv_degraded = read_kv_degraded_best_effort(&data_dir, slate_s3.as_ref()).await;
    }
    // Shared-mode coordination (kv-sql WS4): a non-Raft single-leader election (C1) + positive
    // control-plane identity/liveness (UX-C1), plus the backend-aware `kv-status` descriptor (C7).
    // Both coordination primitives run over the UNCACHED `kv_backend` (coordination state must never
    // be cached — a stale cached lease/roster would be wrong). SINGLE-WRITER keeps the always-true
    // leader gate + coordination "none" EXACTLY as before.
    let node_id = boatramp_core::shared_mode::random_node_id();
    // INVARIANT: every leader-gated singleton reachable in shared mode must be idempotent /
    // CAS-deduped — the CAS-lease permits a brief two-leader window; do not add a non-idempotent
    // singleton here (e.g. ACME order creation stays cluster/Raft-only).
    let (is_leader_gate, leader_lease): (
        boatramp_server::CronLeaderGate,
        Option<Arc<boatramp_core::shared_mode::LeaderLease>>,
    ) = if multi_writer {
        let lease = Arc::new(boatramp_core::shared_mode::LeaderLease::new(
            kv_backend.clone(),
            node_id.clone(),
            boatramp_core::shared_mode::DEFAULT_LEASE_TTL,
        ));
        let gate = lease.gate();
        spawn_leader_lease(lease.clone());
        (gate, Some(lease))
    } else {
        (Arc::new(|| true), None)
    };
    // UX-C1: on a shared SQL KV, stamp/read the control-plane id + heartbeat this node into the
    // member roster, then report in the startup banner. Best-effort — a probe failure never crashes
    // the node (the store already opened; this is observability, not a correctness gate).
    let cp_report = if multi_writer {
        let identity = Arc::new(boatramp_core::shared_mode::ControlPlaneIdentity::new(
            kv_backend.clone(),
            node_id.clone(),
            boatramp_core::shared_mode::DEFAULT_MEMBER_WINDOW,
        ));
        match identity.join().await {
            Ok(report) => {
                tracing::info!("{}", report.banner());
                spawn_member_heartbeat(identity.clone());
                Some(report)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "shared control-plane identity probe failed on open (continuing; commingle / \
                     split-brain is NOT reported this boot)"
                );
                None
            }
        }
    } else {
        None
    };
    options.kv_coordination = Some(build_kv_status_info(
        args.kv,
        sql_kv_cfg.as_ref(),
        multi_writer,
        &data_dir,
        slate_s3.as_ref(),
        &node_id,
        cp_report.as_ref(),
    ));
    if let Some(changelog) = changelog {
        // Both authz-keyspace fences (policy + GraphQL registry) are tripped by an unreachable poll.
        let fences: Vec<Arc<boatramp_core::cache_coherence::AuthzFence>> =
            [authz_fence.clone(), graphql_fence.clone()]
                .into_iter()
                .flatten()
                .collect();
        spawn_cache_poller(changelog, kv.clone(), Some(daemon_runtime.clone()), fences);
    }
    // Periodic control-plane KV checkpoint + graceful-close budget (v0.9.0 KV-recovery, C1/C12).
    // The cadence advances the durable frontier so the self-heal-on-open trailing-tail loss window
    // stays bounded (default-ON, dirty-gated no-op when idle); the close budget bounds the graceful
    // shutdown. Both come from the resolved `[serve.kv.slatedb]` (the pipeline merged env/file;
    // `KvConfig` maps a `Some(0)` to "disabled"/the default).
    let kv_cfg = serve_cfg.kv.clone().unwrap_or_default();
    let (kv_checkpoint_interval, kv_close_deadline) =
        (kv_cfg.checkpoint_interval(), kv_cfg.close_deadline());
    spawn_kv_checkpoint(kv.clone(), kv_checkpoint_interval);
    // Supervised online maintenance GC (kv-data-observability durable fix): reclaim the stale
    // manifest/compactions objects the embedded GC leaks when it dies on its first transient error.
    // Runs over the UNCACHED `kv_backend` (the reclaim is a store-physical op; the LRU is irrelevant)
    // — a SlateDB writer runs it, every other backend is a cheap no-op. See `spawn_kv_maintenance_gc`.
    let (kv_gc_interval, kv_gc_min_age) = (kv_cfg.gc_interval(), kv_cfg.gc_min_age());
    spawn_kv_maintenance_gc(kv_backend.clone(), kv_gc_interval, kv_gc_min_age);
    // MF-3/MF-4 — in multi-writer `shared` mode the authorizer gets the fence + the UNCACHED backing
    // store so it can read the authz keyspace THROUGH the cache (fence) and FAIL CLOSED (shed) when
    // the shared DB is unreachable. Single-writer passes `None` → the authz path is unchanged.
    let shared_authz = authz_fence
        .as_ref()
        .map(|fence| boatramp_node::auth::SharedAuthz {
            backing: kv_backend.clone(),
            fence: fence.clone(),
        });
    // On-demand per-SNI TLS (cap-req 03) — single-node GAINS it with the forward serve-path
    // consolidation (PLAN forward gaps 1/2/3). The STATIC cert set stays the FILESYSTEM refresh
    // (`CertRefresh::Local`); the optional per-SNI engine is built only for `--tls acme-dns` +
    // `[serve.on_demand_tls] enabled`, over a `KvCertStore` on the single-node control-plane `kv`
    // (envelope-wrapped when `[secrets]` is set — cert-at-rest encryption), an always-`|| true` leader
    // (one node), and `kv` as the ACME-account store. The engine itself is built in the shared AcmeDns
    // serve arm (where the DNS provider is in scope) and reaches `spawn_listeners` via the deferred-
    // listener spawn there (anti-inert — the omission that motivated this consolidation).
    #[cfg(feature = "acme-dns")]
    let cert_refresh = CertRefresh::Local;
    #[cfg(feature = "acme-dns")]
    let on_demand: Option<OnDemandBuild> = match serve_cfg.on_demand_tls.clone() {
        Some(od_cfg) if single_node_on_demand_enabled(args.tls, Some(&od_cfg)) => {
            let cert_envelope = build_cert_envelope(config.secrets.as_ref(), &data_dir)?;
            let cert_store: Arc<dyn boatramp_core::cert::CertStore> = match &cert_envelope {
                Some(envelope) => Arc::new(boatramp_core::cert::KvCertStore::with_envelope(
                    kv.clone(),
                    envelope.clone(),
                )),
                None => Arc::new(boatramp_core::cert::KvCertStore::new(kv.clone())),
            };
            Some(OnDemandBuild {
                cfg: od_cfg,
                cert_store,
                is_leader: Arc::new(|| true),
                account_kv: kv.clone(),
                account_envelope: cert_envelope,
            })
        }
        _ => None,
    };

    // MF-3 (extended) GraphQL registry fence (+ uncached backing): wired into the handler runtime
    // AFTER assembly, inside `serve_assembled`. Multi-writer only; single-writer leaves it unchanged.
    let registry_fence: Option<(
        Arc<dyn KvStore>,
        Arc<boatramp_core::cache_coherence::AuthzFence>,
    )> = graphql_fence.map(|fence| (kv_backend.clone(), fence));

    // Cloud blob-upload minter (M4): single-node wires it (the cluster path fills this in a sequenced
    // follow-up — Stage C). Carried as a SharedServe input so the wiring is ONE code path.
    #[cfg(any(
        feature = "blob-upload-aws",
        feature = "blob-upload-gcs",
        feature = "blob-upload-azure"
    ))]
    let cloud_blob_upload = serve_cfg
        .s3_ingress_cloud
        .clone()
        .map(|cloud| CloudBlobUpload {
            blob_args: blob_args.clone(),
            cloud,
            // #505: the SAME sealed base credential the blob backend uses (if any).
            sealed_credential: sealed_s3_credential.clone(),
            mint_max_ttl_secs: serve_cfg
                .s3_ingress_mint_max_ttl_secs
                .unwrap_or(boatramp_node::config::DEFAULT_S3_INGRESS_MINT_MAX_TTL_SECS),
            mint_max_bytes: serve_cfg.s3_ingress_mint_max_bytes,
        });

    // Graceful-shutdown epilogue (single-node): the close-in-progress breadcrumb (UX C8b) + the
    // leader-lease resign (C1), run around the shared `quiesce_and_close` in `serve_assembled`.
    let shutdown_kv = args.kv;
    #[cfg(feature = "slatedb")]
    let pre_data_dir = data_dir.clone();
    #[cfg(feature = "slatedb")]
    let pre_slate_s3 = slate_s3.clone();
    #[cfg(feature = "slatedb")]
    let post_data_dir = data_dir.clone();
    #[cfg(feature = "slatedb")]
    let post_slate_s3 = slate_s3.clone();
    let on_pre_close: Option<ShutdownHook> = Some(Box::new(move || {
        Box::pin(async move {
            #[cfg(feature = "slatedb")]
            if shutdown_kv == boatramp_node::backends::KvBackend::Slatedb {
                write_kv_close_breadcrumb(&pre_data_dir, pre_slate_s3.as_ref()).await;
            }
            #[cfg(not(feature = "slatedb"))]
            let _ = &shutdown_kv;
            // Resign the leader lease so a successor takes over at once (best-effort).
            if let Some(lease) = &leader_lease {
                lease.resign().await;
            }
        })
    }));
    let on_post_close: Option<ShutdownHookClean> = Some(Box::new(move |close_clean: bool| {
        Box::pin(async move {
            #[cfg(feature = "slatedb")]
            if close_clean && shutdown_kv == boatramp_node::backends::KvBackend::Slatedb {
                clear_kv_close_breadcrumb(&post_data_dir, post_slate_s3.as_ref()).await;
            }
            #[cfg(not(feature = "slatedb"))]
            let _ = close_clean;
        })
    }));

    // ONE shared serve tail. The single-node SUBSTRATE (local KV, self-heal, CAS-lease election,
    // checkpoint/GC) was built above + migration/default-scope already ran; every genuine single-vs-
    // cluster difference below is a SharedServe field, so a capability can never be wired on one serve
    // path and silently omitted from the other.
    serve_assembled(SharedServe {
        addr,
        config,
        data_dir,
        args,
        options,
        built_blobs,
        per_project_blob_backends,
        kv,
        kv_handle,
        close_deadline: kv_close_deadline,
        is_leader: is_leader_gate,
        node_id: 0,
        messaging: None,
        shared_authz,
        cluster_rate_limit_kv,
        deployment: boatramp_server::s3_ingress::config::Deployment::SingleNode,
        registry_fence,
        mesh_control_builder: None,
        startup_blob_backend: Some(blob_args.blobs),
        #[cfg(feature = "acme-dns")]
        cert_refresh,
        #[cfg(feature = "acme-dns")]
        on_demand,
        #[cfg(feature = "acme-dns")]
        dns_registry,
        #[cfg(any(
            feature = "blob-upload-aws",
            feature = "blob-upload-gcs",
            feature = "blob-upload-azure"
        ))]
        cloud_blob_upload,
        raft_shutdown: None,
        on_pre_close,
        on_post_close,
    })
    .await
}

/// The deferred cluster mesh-control builder: `options.mesh_control` is built from the
/// post-`configure_auth` issuer, which only exists inside [`serve_assembled`], so the cluster path
/// hands in a builder closure over its `node` instead of a finished value.
type MeshControlBuilder = Box<
    dyn FnOnce(&boatramp_server::ServerOptions) -> Arc<dyn boatramp_server::MeshControl> + Send,
>;
/// A graceful-shutdown hook run BEFORE the shared `quiesce_and_close` (single-node: close-in-progress
/// breadcrumb + leader-lease resign).
type ShutdownHook =
    Box<dyn FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send>;
/// A graceful-shutdown hook run AFTER `quiesce_and_close`, given the clean-close flag (single-node:
/// clear the breadcrumb on a clean close).
type ShutdownHookClean =
    Box<dyn FnOnce(bool) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send>;

/// The forked serve SUBSTRATE threaded into the ONE shared serve tail [`serve_assembled`]. `run` builds
/// the single-node values (local KV, always-`|| true` leader, no messaging, filesystem cert refresh,
/// `SingleNode`); `run_cluster` builds the cluster values (replicated KV, Raft leader + messaging,
/// replicated cert refresh, `MultiNode`). Every genuine single-vs-cluster divergence is one of these
/// fields — so a capability can never again be wired on one serve path and silently omitted from the
/// other, because there is exactly ONE tail. `per_project_blob_backends` + `deployment` are carried as
/// INPUTS so the sequenced Stage-C cluster lift populates them without re-forking the tail.
struct SharedServe<'a> {
    addr: SocketAddr,
    config: &'a ServerConfig,
    data_dir: PathBuf,
    args: ServeArgs,
    options: boatramp_server::ServerOptions,
    built_blobs: boatramp_node::blobs::BuiltBlobs,
    per_project_blob_backends: std::collections::HashMap<String, Arc<dyn boatramp_core::Storage>>,
    kv: Arc<dyn KvStore>,
    /// The handle used to close the store cleanly on graceful shutdown (the single-node cached `kv`
    /// clone, or the cluster node-local durable Raft store).
    kv_handle: Arc<dyn KvStore>,
    close_deadline: std::time::Duration,
    is_leader: boatramp_server::CronLeaderGate,
    node_id: u64,
    messaging: Option<Arc<dyn boatramp_core::messaging::Messaging>>,
    shared_authz: Option<boatramp_node::auth::SharedAuthz>,
    /// Already resolved per path: `Some(store)` ⇒ set `options.cluster_rate_limit_kv` (the uncached
    /// single-node backend, or the replicated RaftKv); `None` ⇒ leave it unset.
    cluster_rate_limit_kv: Option<Arc<dyn KvStore>>,
    deployment: boatramp_server::s3_ingress::config::Deployment,
    /// Single-node multi-writer only: wire the GraphQL registry fence (+ uncached backing) into the
    /// handler runtime after assembly. `None` on cluster / single-writer.
    registry_fence: Option<(
        Arc<dyn KvStore>,
        Arc<boatramp_core::cache_coherence::AuthzFence>,
    )>,
    /// Cluster only: builds `options.mesh_control` from the post-`configure_auth` issuer.
    mesh_control_builder: Option<MeshControlBuilder>,
    /// `Some(backend)` ⇒ the single-node "starting boatramp" startup log (naming the effective blob
    /// backend); `None` ⇒ the cluster "serving public traffic" log.
    startup_blob_backend: Option<BlobBackend>,
    #[cfg(feature = "acme-dns")]
    cert_refresh: CertRefresh,
    #[cfg(feature = "acme-dns")]
    on_demand: Option<OnDemandBuild>,
    /// The resolved multi-zone DNS provider registry (`[serve.dns_providers]`, cap-req #27), or `None`
    /// when the list is empty (⇒ the single env-seeded provider path). Threaded to BOTH the ACME DNS-01
    /// issuer (`serve_acme_dns`) and the guest `dns-publish` writer (install below).
    #[cfg(feature = "acme-dns")]
    dns_registry: Option<Arc<boatramp_acme::routing::RoutingDnsProvider>>,
    #[cfg(any(
        feature = "blob-upload-aws",
        feature = "blob-upload-gcs",
        feature = "blob-upload-azure"
    ))]
    cloud_blob_upload: Option<CloudBlobUpload>,
    /// Cluster only: shut down Raft BEFORE the store close (coordination correctness).
    raft_shutdown: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    /// Single-node only: run BEFORE `quiesce_and_close`.
    on_pre_close: Option<ShutdownHook>,
    /// Single-node only: run AFTER `quiesce_and_close` with the clean-close flag.
    on_post_close: Option<ShutdownHookClean>,
}

/// The ONE forward serve tail shared by `run` (single-node) and `run_cluster`: rate-limit KV → SIGHUP
/// → `configure_auth` → OIDC + `enforce_auth_bind` → (cluster) mesh-control → `assemble` → registry
/// fence → startup banner → listeners / redirect / s3-ingress → (single-node) cloud blob-upload →
/// `match --tls` (its AcmeDns arm is the unified `serve_acme_dns`, driven by `cert_refresh` +
/// `on_demand`) → graceful shutdown (`quiesce_and_close`, bracketed by the per-path hooks). The forked
/// substrate (local vs Raft KV/mesh) stays in each caller; MANDATORY: cluster behavior unchanged.
#[allow(clippy::too_many_lines)]
async fn serve_assembled(s: SharedServe<'_>) -> Result<()> {
    let config = s.config;
    let data_dir = s.data_dir;
    let args = s.args;
    let addr = s.addr;
    let mut options = s.options;
    let built_blobs = s.built_blobs;
    let per_project_blob_backends = s.per_project_blob_backends;
    let kv = s.kv;
    let kv_handle = s.kv_handle;
    let close_deadline = s.close_deadline;
    let is_leader = s.is_leader;
    let node_id = s.node_id;
    let messaging = s.messaging;
    let shared_authz = s.shared_authz;
    let cluster_rate_limit_kv = s.cluster_rate_limit_kv;
    let deployment = s.deployment;
    let registry_fence = s.registry_fence;
    let mesh_control_builder = s.mesh_control_builder;
    let startup_blob_backend = s.startup_blob_backend;
    #[cfg(feature = "acme-dns")]
    let cert_refresh = s.cert_refresh;
    #[cfg(feature = "acme-dns")]
    let on_demand = s.on_demand;
    #[cfg(feature = "acme-dns")]
    let dns_registry = s.dns_registry;
    #[cfg(any(
        feature = "blob-upload-aws",
        feature = "blob-upload-gcs",
        feature = "blob-upload-azure"
    ))]
    let cloud_blob_upload = s.cloud_blob_upload;
    let raft_shutdown = s.raft_shutdown;
    let on_pre_close = s.on_pre_close;
    let on_post_close = s.on_post_close;

    let serve_cfg = config.serve.clone().unwrap_or_default();
    let storage = built_blobs.storage.clone();

    // PLAN-anycast AC-1: the graceful-drain hold the serve loops honor (flip `/readyz` to 503, then
    // keep accepting this long so an Anycast/LB withdraws this node before listeners close). Carried
    // in `options` so both the plaintext (`serve_with`) and TLS (`serve_router_over_tls`) paths read
    // it; the `Readiness` handle in `options` is already shared with the router's `/readyz`.
    options.drain_delay = resolve_drain_delay(&args, &serve_cfg);

    // Opt-in dedicated control-surface listener (PLAN-control-listener). Translate the node-config
    // `[serve.control_listen]` enum into the server-side `ControlListenTarget` carried on `options`, so
    // the ONE shared serve tail — BOTH the plaintext (`serve_with`) and TLS (`serve_router_over_tls`)
    // paths, single-node AND cluster — serves the control surface (`/api` + console + `/mcp`) on the
    // dedicated listener and removes it from the public listener. Absent ⇒ `None` (merged onto the public
    // listener, unchanged). The `Unix` mode string was validated octal `<= 0o777` at load; absent ⇒ 0600.
    options.control_listen = serve_cfg.control_listen.as_ref().map(|c| match c {
        crate::config::ControlListen::Tcp(addr) => boatramp_server::ControlListenTarget::Tcp(*addr),
        crate::config::ControlListen::Unix { path, mode, group } => {
            boatramp_server::ControlListenTarget::Unix {
                path: path.clone(),
                mode: mode
                    .as_deref()
                    .and_then(crate::config::parse_octal_mode)
                    .unwrap_or(crate::config::DEFAULT_CONTROL_SOCKET_MODE),
                group: group.clone(),
            }
        }
    });

    // Cluster-wide rate limiting (already resolved per path to the right store).
    if let Some(rl_kv) = cluster_rate_limit_kv {
        options.cluster_rate_limit_kv = Some(rl_kv);
    }
    // Control-plane auth. The only per-path difference is `shared_authz` (multi-writer single-node vs
    // `None` everywhere else), carried as a field.
    let auth = boatramp_node::auth::configure_auth(
        serve_cfg.signer.as_ref(),
        serve_cfg.auth_root_private_key.clone(),
        serve_cfg.auth_root_public_key.clone(),
        &mut options,
        kv.clone(),
        shared_authz,
    )
    .await?;
    // `[serve.control_listen]` serve-time validation (L5) against the RESOLVED addresses: `addr` here
    // is the flag/env/config-resolved public bind, which config-load validation cannot see. A dedicated
    // TCP control address must not collide (wildcard-aware) with any other listener this node binds.
    {
        let tls_on = !matches!(args.tls, TlsMode::Off);
        let others = control_listen_others(
            &serve_cfg,
            effective_mesh_listen(
                config.cluster.as_ref(),
                args.cluster_init || args.cluster_join.is_some(),
                addr,
            ),
            tls_on,
        );
        boatramp_node::control_listen::validate_control_listen_runtime(
            addr,
            options.control_listen.as_ref(),
            &others,
            tls_on,
        )?;
    }
    // Fail-closed (H1): don't expose an unauthenticated control surface on a public bind. Checked where
    // the control surface ACTUALLY lives — the public `addr` when merged, the dedicated TCP address or
    // the socket mode when `[serve.control_listen]` splits it off.
    boatramp_node::control_listen::enforce_control_surface_bind(
        addr,
        options.control_listen.as_ref(),
        &auth,
        &options.posture,
    )?;
    // THE single fail-early point for `[serve.control_listen]`: BIND the dedicated control listener NOW
    // — after the pure validation + auth guards above, and BEFORE any background work this tail starts
    // (the SIGHUP reloader, the OIDC JWKS refresher, node assembly, `[serve.listeners]`, the HTTP→HTTPS
    // redirect, the S3-ingress face, the ACME / ACME-DNS machinery the TLS variants start, the
    // scheduler). A bind/chmod/chown failure therefore returns here with nothing to tear down, and the
    // node never serves with the control surface silently re-merged onto the public edge. The bound
    // listener rides `options.control_bound` down to whichever serve tail runs it (`serve_with` /
    // `serve_router_over_tls`), which serves it without binding again.
    if let Some(target) = options.control_listen.as_ref() {
        let bound = boatramp_server::bind_control_listener(target)
            .await
            .map_err(|e| Error::Serve(e.into()))?;
        options.control_bound = boatramp_server::PreboundControlListener::new(bound);
    }
    // SIGHUP force-reloads the daemon config (the cluster ApplyObserver already handles replicated
    // `daemon/*` writes; this is the manual override). Both paths set `options.daemon_runtime` above.
    spawn_sighup_reload(kv.clone(), options.daemon_runtime.clone());
    // OIDC → token exchange verifier (starts its background JWKS refresher).
    configure_oidc(&args, &mut options).await?;
    // Cluster mesh control hook (`POST /api/cluster/join` + `/rotate-key`): built from the
    // post-`configure_auth` root signer (`options.issuer`), so the cluster hands in a builder closure.
    if let Some(build_mesh_control) = mesh_control_builder {
        options.mesh_control = Some(build_mesh_control(&options));
    }
    // Node-graph assembly — the SAME `boatramp_node::assemble` both paths converge on. The cluster
    // differences are the `NodeInput` fields (Raft messaging, Raft `is_leader`, node id, per-project
    // blob backends).
    let boatramp_node::RunningNode {
        deploy,
        handlers,
        auth,
        options,
        reconcile,
    } = boatramp_node::assemble(boatramp_node::NodeInput {
        config,
        data_dir: data_dir.as_path(),
        storage,
        per_project_blob_backends,
        kv,
        auth,
        options,
        serve_addr: Some(addr),
        watch_provider: built_blobs.watch_provider.clone(),
        provision_tier: built_blobs.provision_tier,
        messaging,
        is_leader,
        node_id,
        // `boatramp serve` re-execs itself for compute workers (the child is boatramp).
        worker_exe: None,
    })
    .await?;

    // MF-3 (extended) — wire the GraphQL registry fence + uncached backing into the handler runtime
    // (single-node multi-writer only; `None` on cluster / single-writer).
    #[cfg(feature = "handlers")]
    if let Some((backing, fence)) = registry_fence {
        handlers.set_registry_fence(backing, fence);
    }
    #[cfg(not(feature = "handlers"))]
    let _ = registry_fence;

    // Startup banner (per path: the single-node line names the effective blob backend).
    match startup_blob_backend {
        Some(blobs) => tracing::info!(
            blobs = ?blobs, blobs_flag = ?args.blobs, kv = ?args.kv, tls = ?args.tls,
            auth = !auth.is_disabled(), "starting boatramp"
        ),
        None => tracing::info!(tls = ?args.tls, "cluster: serving public traffic"),
    }

    // Host-owned inbound-TCP listeners (PLAN-handler-tcp-inbound). DEFERRED into the AcmeDns arm (so a
    // listener that opts in shares the ONE on-demand engine — cap-req 03 #4); spawned here with no
    // on-demand resolver for every other mode (and every non-acme-dns build).
    #[cfg(all(feature = "tcp-listener", feature = "acme-dns"))]
    let defer_listeners = matches!(args.tls, TlsMode::AcmeDns);
    #[cfg(all(feature = "tcp-listener", not(feature = "acme-dns")))]
    let defer_listeners = false;
    #[cfg(feature = "tcp-listener")]
    if !defer_listeners {
        spawn_listeners(
            &serve_cfg.listeners,
            &options.posture,
            &handlers,
            &deploy,
            None,
            // No `--acme-domain` control-plane cert source in non-acme-dns modes; a `use_node_cert`
            // listener fails closed here regardless (no on-demand engine).
            None,
        );
    }
    // In a TLS mode, optionally bind a second plain-HTTP listener that redirects to HTTPS.
    #[cfg(feature = "tls")]
    if !matches!(args.tls, TlsMode::Off)
        && let Some(redirect_addr) = serve_cfg.http_redirect_addr
    {
        spawn_http_redirect(redirect_addr, deploy.clone(), options.posture);
    }
    // Optionally bind the dedicated local S3-ingress listener. `deployment` is the per-path field:
    // single-node always admits (ephemeral root ok); cluster REQUIRES the cluster-uniform secret file.
    if let Some(s3_addr) = serve_cfg.s3_ingress_addr {
        spawn_s3_ingress(
            s3_addr,
            deploy.clone(),
            &auth,
            &options,
            serve_cfg.s3_ingress_secret_file.clone(),
            deployment,
            &serve_cfg.s3_ingress_containers,
            #[cfg(feature = "blob-upload")]
            &handlers,
            #[cfg(feature = "blob-upload")]
            serve_cfg.s3_ingress_public_url.clone(),
            #[cfg(feature = "blob-upload")]
            serve_cfg
                .s3_ingress_mint_max_ttl_secs
                .unwrap_or(boatramp_node::config::DEFAULT_S3_INGRESS_MINT_MAX_TTL_SECS),
            #[cfg(feature = "blob-upload")]
            serve_cfg.s3_ingress_mint_max_bytes,
        )?;
    }
    // Cloud blob-upload minter (M4): single-node populates this; the cluster side is a sequenced
    // follow-up (Stage C) that fills the SAME input — never a re-fork of this tail.
    #[cfg(any(
        feature = "blob-upload-aws",
        feature = "blob-upload-gcs",
        feature = "blob-upload-azure"
    ))]
    if let Some(cbu) = cloud_blob_upload {
        wire_cloud_blob_upload(
            &handlers,
            &cbu.blob_args,
            cbu.cloud,
            cbu.sealed_credential.as_ref(),
            cbu.mint_max_ttl_secs,
            cbu.mint_max_bytes,
        )
        .await?;
    }

    // cap-req #27: install the registry-backed guest `dns-publish` provider source when the operator
    // selected the `[serve.dns_providers]` multi-zone registry via `--dns-publish-provider list`
    // (`[serve.dns_publish].provider = "list"`). Done HERE — post-KV, before serving — because the
    // registry is resolved against the control-plane KV; the pre-fork install handled every single-env
    // case and deliberately skipped `list`. The node posture `allow_guest_dns_publish` + the per-handler
    // `dns_publish_zones` allowlist still gate every write; routing (incl. the apex-NS guardrail) is
    // per-record via the registry's longest-suffix selection.
    #[cfg(all(feature = "dns-publish", feature = "acme-dns"))]
    {
        let dp_provider = args.dns_publish_provider.clone().or_else(|| {
            serve_cfg
                .dns_publish
                .as_ref()
                .and_then(|d| d.provider.clone())
        });
        if dp_provider.as_deref() == Some("list") {
            match dns_registry.clone() {
                Some(registry) => {
                    crate::dns_publish_serve::install_dns_publish_registry_source(registry);
                }
                None => return Err(Error::DnsPublishNoProviders),
            }
        }
    }

    // Stage-5 fail-closed footgun guard: `require_channel_bound_tokens` can only be
    // satisfied on the mutual-RPK listener (`--tls rpk`), which requests a client
    // raw-public-key cert to bind the token's `cnf` to the channel. On any other TLS
    // mode there is no channel key, so EVERY control-plane token is refused (correct
    // fail-closed, but a silent lockout if unintended). Warn loudly at startup.
    if options.posture.require_channel_bound_tokens && !matches!(args.tls, TlsMode::Rpk) {
        tracing::warn!(
            tls = ?args.tls,
            "require_channel_bound_tokens is on but this listener is not `--tls rpk`: no TLS \
             client key is presented to bind, so every control-plane token will be refused \
             (fail-closed). Serve with `--tls rpk`, or disable require_channel_bound_tokens."
        );
    }
    // `[serve.on_demand_tls]` runs only under `--tls acme-dns` (the per-SNI engine needs the ACME DNS
    // provider that mode builds). Under any other mode an enabled section is inert, so say so — the
    // same treatment as `require_channel_bound_tokens` without `--tls rpk` above — and clear the
    // per-zone cap a previous on-demand run published, so `domain ls` shows none.
    #[cfg(feature = "acme-dns")]
    if !matches!(args.tls, TlsMode::AcmeDns) {
        if on_demand_enabled_but_inert(args.tls, serve_cfg.on_demand_tls.as_ref()) {
            tracing::warn!(
                tls = ?args.tls,
                "[serve.on_demand_tls] enabled = true has no effect: on-demand TLS runs only under \
                 `--tls acme-dns`, so no certificate is issued per SNI on this node. Serve with \
                 `--tls acme-dns`, or set enabled = false."
            );
        }
        let kv = deploy.kv().clone();
        tokio::spawn(async move {
            crate::on_demand_tls::publish_zone_cap(kv.as_ref(), None).await;
        });
    }
    // TLS dispatch. Off/Custom/Acme/Rpk are identical on both paths; the AcmeDns arm is the ONE
    // unified `serve_acme_dns` driven by `cert_refresh` (filesystem vs replicated static set) +
    // `on_demand` (the per-SNI engine ingredients) — the Pair-1 consolidation, single by construction.
    let serve_result = match args.tls {
        TlsMode::Off => boatramp_server::serve_with(addr, deploy, auth, handlers, options)
            .await
            .map_err(Error::Serve),
        TlsMode::Custom => {
            serve_custom(
                &args,
                addr,
                deploy,
                auth,
                handlers,
                options,
                #[cfg(feature = "http3")]
                resolve_anycast_node_id(&args, &serve_cfg),
                #[cfg(feature = "http3")]
                resolve_http3_advertise(&args, &serve_cfg),
            )
            .await
        }
        TlsMode::Acme => {
            serve_acme(
                &args,
                addr,
                deploy,
                auth,
                handlers,
                options,
                #[cfg(feature = "acme-dns")]
                dns_registry,
                #[cfg(feature = "acme-dns")]
                &serve_cfg.cert_sources,
            )
            .await
        }
        TlsMode::Rpk => serve_rpk(&args, addr, deploy, auth, handlers, options, &data_dir).await,
        #[cfg(feature = "acme-dns")]
        TlsMode::AcmeDns => {
            serve_acme_dns(
                &args,
                addr,
                deploy,
                auth,
                handlers,
                options,
                cert_refresh,
                on_demand,
                dns_registry,
                #[cfg(feature = "tcp-listener")]
                &serve_cfg.listeners,
                &serve_cfg.control_plane_tls,
                &serve_cfg.cert_sources,
                #[cfg(feature = "http3")]
                resolve_anycast_node_id(&args, &serve_cfg),
                #[cfg(feature = "http3")]
                resolve_http3_advertise(&args, &serve_cfg),
            )
            .await
        }
        #[cfg(not(feature = "acme-dns"))]
        TlsMode::AcmeDns => serve_acme_dns(&args, addr, deploy, auth, handlers, options).await,
    };

    // Graceful shutdown (Part A). The single-node breadcrumb/lease epilogue and the cluster Raft
    // shutdown are the only per-path differences; both run around the ONE `quiesce_and_close`.
    if let Some(pre) = on_pre_close {
        pre().await;
    }
    let close_clean = quiesce_and_close(kv_handle, reconcile, raft_shutdown, close_deadline).await;
    if let Some(post) = on_post_close {
        post(close_clean).await;
    } else {
        let _ = close_clean;
    }
    serve_result
}

/// Build the `[secrets]` key envelope from `[secrets]` config (mirrors `boatramp-node`'s private
/// `build_secrets_envelope`, kept in lockstep). `None` ⇒ no envelope (cleartext at rest / no sealed
/// secret store). Reachable from both `run` and `run_cluster` (unlike the cluster+acme-dns-gated
/// `build_cert_envelope`), so the #505 credential resolver can unseal on either path.
fn serve_secrets_envelope(
    secrets: Option<&crate::config::SecretsConfig>,
    data_dir: &Path,
) -> Result<Option<Arc<dyn boatramp_core::envelope::KeyEnvelope>>> {
    use boatramp_server::envelope::{EnvelopeSpec, build_envelope};
    let Some(cfg) = secrets else {
        return Ok(None);
    };
    let spec = match cfg.envelope.as_str() {
        "" => EnvelopeSpec::None,
        "local" => EnvelopeSpec::Local {
            kek_file: cfg
                .kek_file
                .clone()
                .unwrap_or_else(|| data_dir.join("secrets/kek")),
        },
        "vault" => {
            let v = cfg.vault.as_ref().ok_or_else(|| {
                Error::Envelope(
                    "secrets.envelope = \"vault\" needs a [secrets.vault] section".into(),
                )
            })?;
            let token = std::env::var(&v.token_env).map_err(|_| {
                Error::Envelope(format!("Vault token env `{}` is not set", v.token_env))
            })?;
            EnvelopeSpec::Vault {
                addr: v.addr.clone(),
                key: v.key.clone(),
                token,
            }
        }
        other => {
            return Err(Error::Envelope(format!(
                "unknown secrets.envelope {other:?} (want \"local\" or \"vault\")"
            )));
        }
    };
    build_envelope(spec).map_err(|e| Error::Envelope(e.to_string()))
}

/// Resolve the `[serve.dns_providers]` multi-zone DNS provider registry (cap-req #27) against the
/// control-plane `kv` + the `[secrets]` envelope — the SAME post-KV seam + fail-closed posture as the
/// sealed base S3 credential. `None` ⇒ the list is empty, so the caller uses the single env-seeded
/// provider path unchanged (full backward-compat). Shared by the single-node (`run`) and cluster
/// (`run_cluster`) paths; a `boatramp:` ref resolves against whichever control-plane KV each path has
/// at this point (local KV single-node; the replicated `node.kv` post-KV on a cluster).
#[cfg(feature = "acme-dns")]
async fn resolve_dns_registry(
    serve_cfg: &crate::config::ServeConfig,
    secrets: Option<&crate::config::SecretsConfig>,
    data_dir: &Path,
    kv: Arc<dyn KvStore>,
    allow_env_secret_refs: bool,
) -> Result<Option<Arc<boatramp_acme::routing::RoutingDnsProvider>>> {
    if serve_cfg.dns_providers.is_empty() {
        return Ok(None);
    }
    let envelope = serve_secrets_envelope(secrets, data_dir)?;
    crate::dns_providers::build_routing_registry(
        &serve_cfg.dns_providers,
        kv,
        envelope,
        allow_env_secret_refs,
    )
    .await
}

/// Resolve the node-level sealed base S3 credential (#505) — if `[serve.s3_credential]` is set —
/// against the control-plane `kv` + the `[secrets]` envelope, inject it into a copy of `blob_args`,
/// build the blob backend, and return the resolved credential (so the SAME sealed credential also wires
/// the AWS cloud minter). Shared by the single-node (`run`) and cluster (`run_cluster`) paths so ONE
/// credential source is honored identically on both once each has its control-plane KV. Absent source
/// ⇒ the ambient AWS env chain (unchanged), and `Ok((_, None))`. A configured sealed ref with no
/// `[secrets]` envelope fails closed (a startup error), never a silent env fallback.
#[allow(clippy::too_many_arguments)]
async fn build_blobs_with_sealed_cred(
    blob_args: &BlobArgs,
    s3_credential_cfg: Option<&boatramp_node::config::S3CredentialConfig>,
    blob_fallback: Option<&boatramp_node::config::BlobFallbackConfig>,
    data_dir: &Path,
    kv: Arc<dyn KvStore>,
    secrets: Option<&crate::config::SecretsConfig>,
    allow_env_secret_refs: bool,
    notify_tier: Option<boatramp_core::blob_notify::ProvisionTier>,
    notify_account: Option<String>,
) -> Result<(
    boatramp_node::blobs::BuiltBlobs,
    Option<boatramp_node::s3_credential::SealedS3Credential>,
)> {
    let mut effective = blob_args.clone();
    let mut resolved = None;
    if let Some(cfg) = s3_credential_cfg {
        let envelope = serve_secrets_envelope(secrets, data_dir)?;
        let cred = boatramp_node::s3_credential::resolve_s3_credential(
            cfg,
            kv.clone(),
            envelope,
            allow_env_secret_refs,
            &boatramp_core::env::SystemEnv,
        )
        .await
        .map_err(|e| Error::S3Ingress(e.to_string()))?;
        tracing::info!(
            access_key_id = %cred.access_key_id(),
            "sourcing the base S3 credential from the [secrets] sealed store ([serve.s3_credential])"
        );
        effective.s3_credential = Some(cred.clone());
        // The resolved credential is returned so the SAME sealed base credential wires the AWS cloud
        // minter. Only the PRIMARY's credential is returned — the fallback SECONDARY is a read-only
        // drain source and is NEVER handed to the minter.
        resolved = Some(cred);
    }

    // Zero-downtime backend switch (blob-backend migration Part 2): when `[serve.blob_fallback]` is
    // configured, build a read-only SECONDARY and wrap `FallbackStorage(primary, secondary)`. The
    // secondary resolves its OWN sealed base S3 credential through the SAME `resolve_s3_credential`
    // path (same fail-closed posture, no second parser); it is discarded from `resolved` above so it
    // never reaches the minter.
    #[cfg(feature = "fallback")]
    if let Some(fb) = blob_fallback {
        let mut secondary_args = secondary_blob_args(fb);
        if let Some(cfg) = fb.s3_credential.as_ref() {
            let envelope = serve_secrets_envelope(secrets, data_dir)?;
            let cred = boatramp_node::s3_credential::resolve_s3_credential(
                cfg,
                kv,
                envelope,
                allow_env_secret_refs,
                &boatramp_core::env::SystemEnv,
            )
            .await
            .map_err(|e| Error::S3Ingress(e.to_string()))?;
            tracing::info!(
                access_key_id = %cred.access_key_id(),
                "sourcing the SECONDARY (blob_fallback) base S3 credential from the [secrets] sealed store"
            );
            secondary_args.s3_credential = Some(cred);
        }
        let timeout = std::time::Duration::from_secs(
            fb.secondary_timeout_secs
                .unwrap_or(boatramp_node::config::DEFAULT_BLOB_FALLBACK_TIMEOUT_SECS),
        );
        let built = boatramp_node::blobs::build_blobs_with_fallback(
            &effective,
            Some((&secondary_args, timeout)),
            data_dir,
            notify_tier,
            notify_account,
        )
        .await?;
        return Ok((built, resolved));
    }
    // Silence the unused binding on a `--no-default-features` build with no blob backend (no
    // `fallback` feature ⇒ the block above is cfg'd out).
    #[cfg(not(feature = "fallback"))]
    let _ = blob_fallback;

    let built = build_blobs(&effective, data_dir, notify_tier, notify_account).await?;
    Ok((built, resolved))
}

// NOTE: `cluster_per_project_backend_refusal` (the old up-front cluster refusal of `[serve.blob_
// backends]`) was REMOVED in PLAN-serve-single-cluster-parity Stage C — the cluster path now DEFERS the
// per-project build to `run_cluster`'s post-KV pass (reverse lift #4) instead of refusing. The fail-
// closed semantics for genuinely-invalid configs (kindless / unresolvable credential) live in
// `build_per_project_blob_backends` below and run on BOTH paths.

/// Build the per-project blob backends from `[serve.blob_backends]` (PLAN-per-project-blob-backend).
///
/// Each project's RAW (undecorated) backend is built with ITS OWN sealed base S3 credential, resolved
/// under THAT project's sealed store ([`resolve_s3_credential_for_project`], invariant 1 — authority
/// bound to the project, never a global artifact). **FAIL CLOSED** (invariant 4): a declared backend
/// whose kind is unset, or whose credential/bucket cannot be resolved/built, ERRORS the serve — it is
/// never silently dropped or fallen back to the global/another project's backend (that would leak
/// objects across the intended boundary). The returned map is RAW; the handler runtime wraps each in
/// the SAME decorator stack as the global (MarkerHeadCache + opt-in HedgedStorage) and overlays them on
/// the global default. Per-project blob-change WATCH provisioning is out of scope for this cut (built
/// with `notify_tier: None`), so a per-project S3 backend's `blob` trigger needs a self-watching
/// backend or a follow-up provider. The project keys are host-config (validated at config load), never
/// guest input.
async fn build_per_project_blob_backends(
    configs: &std::collections::BTreeMap<String, boatramp_node::config::BlobBackendConfig>,
    kv: Arc<dyn KvStore>,
    secrets: Option<&crate::config::SecretsConfig>,
    data_dir: &Path,
    allow_env_secret_refs: bool,
) -> Result<std::collections::HashMap<String, Arc<dyn boatramp_core::Storage>>> {
    let mut out: std::collections::HashMap<String, Arc<dyn boatramp_core::Storage>> =
        std::collections::HashMap::new();
    for (project, cfg) in configs {
        // Fail closed: a per-project backend MUST name its kind — a forgotten `blobs` would otherwise
        // build an `fs` backend at the SHARED node dir that does NOT physically isolate the project.
        let Some(kind) = cfg.blobs else {
            return Err(Error::S3Ingress(format!(
                "[serve.blob_backends.{project}] must set `blobs` (fs/s3/gcs/azure); a per-project \
                 backend with no kind would not isolate the project's blobs"
            )));
        };
        let mut blob_args = BlobArgs {
            blobs: kind,
            s3_bucket: cfg.s3_bucket.clone(),
            s3_endpoint: cfg.s3_endpoint.clone(),
            s3_region: cfg.s3_region.clone(),
            s3_path_style: cfg.s3_path_style,
            s3_credential: None,
            gcs_bucket: None,
            gcs_endpoint: None,
            gcs_anonymous: false,
            azure_account: None,
            azure_container: None,
            azure_access_key: None,
            azure_emulator: false,
        };
        // Resolve the per-project sealed base S3 credential under THIS project's sealed store
        // (invariant 1). Absent ⇒ the ambient AWS env chain (same posture as the global default). A
        // configured-but-unresolvable credential is a fail-closed startup error (invariant 4).
        if let Some(cred_cfg) = cfg.s3_credential.as_ref() {
            let envelope = serve_secrets_envelope(secrets, data_dir)?;
            let cred = boatramp_node::s3_credential::resolve_s3_credential_for_project(
                cred_cfg,
                boatramp_core::project::ProjectRef::new(project),
                kv.clone(),
                envelope,
                allow_env_secret_refs,
                &boatramp_core::env::SystemEnv,
            )
            .await
            .map_err(|e| {
                Error::S3Ingress(format!("[serve.blob_backends.{project}] credential: {e}"))
            })?;
            tracing::info!(
                project = %project,
                access_key_id = %cred.access_key_id(),
                "sourcing the per-project base S3 credential from the [secrets] sealed store \
                 ([serve.blob_backends])"
            );
            blob_args.s3_credential = Some(cred);
        }
        // Build the backend — fail-closed: a missing bucket / a disabled backend feature ERRORS here
        // (never a silent fallback). No watch provisioning for a per-project backend in this cut.
        let built = build_blobs(&blob_args, data_dir, None, None)
            .await
            .map_err(|e| {
                Error::S3Ingress(format!("[serve.blob_backends.{project}] backend: {e}"))
            })?;
        out.insert(project.clone(), built.storage);
    }
    Ok(out)
}

/// A short human identity for a `[serve.blob_fallback]` secondary — the backend plus its
/// bucket/path/endpoint — for the startup WARNING and CLI resolved-identity echo. Never renders a
/// credential.
fn blob_fallback_identity(fb: &boatramp_node::config::BlobFallbackConfig) -> String {
    use boatramp_node::backends::BlobBackend;
    match fb.blobs.unwrap_or(BlobBackend::Fs) {
        BlobBackend::Fs => "fs (data_dir/blobs)".to_string(),
        BlobBackend::S3 => format!(
            "s3 bucket={} endpoint={}",
            fb.s3_bucket.as_deref().unwrap_or("?"),
            fb.s3_endpoint.as_deref().unwrap_or("(default)")
        ),
        BlobBackend::Gcs => format!(
            "gcs bucket={} endpoint={}",
            fb.gcs_bucket.as_deref().unwrap_or("?"),
            fb.gcs_endpoint.as_deref().unwrap_or("(default)")
        ),
        BlobBackend::Azure => format!(
            "azure account={} container={}",
            fb.azure_account.as_deref().unwrap_or("?"),
            fb.azure_container.as_deref().unwrap_or("?")
        ),
    }
}

/// Map a `[serve.blob_fallback]` descriptor to a [`BlobArgs`] for the read-only SECONDARY backend.
/// Mirrors the primary `BlobArgs` shape field-for-field (its `s3_credential` is resolved separately by
/// the caller). The secondary's default backend is `fs` (matching the primary's `blobs` default).
#[cfg(feature = "fallback")]
fn secondary_blob_args(fb: &boatramp_node::config::BlobFallbackConfig) -> BlobArgs {
    BlobArgs {
        blobs: fb.blobs.unwrap_or(BlobBackend::Fs),
        s3_bucket: fb.s3_bucket.clone(),
        s3_endpoint: fb.s3_endpoint.clone(),
        s3_region: fb.s3_region.clone(),
        s3_path_style: fb.s3_path_style,
        s3_credential: None,
        gcs_bucket: fb.gcs_bucket.clone(),
        gcs_endpoint: fb.gcs_endpoint.clone(),
        gcs_anonymous: fb.gcs_anonymous,
        azure_account: fb.azure_account.clone(),
        azure_container: fb.azure_container.clone(),
        azure_access_key: fb.azure_access_key.clone(),
        azure_emulator: fb.azure_emulator,
    }
}

/// How long changelog feed entries are kept (comfortably larger than the poll
/// interval so a poller can't miss entries between polls).
const CHANGELOG_RETENTION_SECS: u64 = 60;

/// Quiesce the node's background KV writers, then cleanly `close()` the control-plane store —
/// the Part-A graceful-shutdown tail, shared by the single-node (`run`) and cluster
/// (`run_cluster`) paths.
///
/// Ordering is load-bearing: every task that can write the store must be stopped BEFORE the close,
/// because `close()` marks the store closed and then flushes — a write racing the mark errors
/// `Closed` or forces a new (torn-able) WAL segment. So we:
///   1. abort+**await** all reconcile loops (compute/domain-verify/tombstone/DNS) — an abort alone
///      only requests cancellation; awaiting guarantees the task issued its last write,
///   2. (cluster only, via `raft_shutdown`) shut the Raft apply/log writer down — a write/apply
///      after the store mark would lose a committed entry or desync the log vs the state machine,
///   3. `close()` the store — freeze memtables to L0, advance the durable frontier, so a
///      subsequent cold open has an empty WAL replay range (no torn tail).
///
/// The whole tail is wrapped in a `close_deadline` timeout (v0.9.0 KV-recovery, C12: the configurable
/// `[serve.kv] close_deadline`, default [`DEFAULT_KV_CLOSE_DEADLINE_SECS`]=20s — REPLACING the old
/// hardcoded 3s, which self-exited BEFORE fly's SIGKILL grace and left the frontier UN-advanced =
/// the exact torn tail this feature prevents). A stalled close is still abandoned (a genuinely-wedged
/// close must not hang shutdown forever), but only after the generous budget, and the abandonment is
/// logged DISTINCTLY (WARN naming the deadline) so a torn tail after a graceful stop is attributable
/// to a slow close. With continuous checkpointing (C1/C2) the close is cheap, so the budget rarely
/// bites. (The scheduler + its detached children are quiesced separately, inside `serve_with`, before
/// this runs — see [`boatramp_server::SchedulerHandle`].)
async fn quiesce_and_close(
    kv_handle: Arc<dyn KvStore>,
    reconcile: Vec<tokio::task::JoinHandle<()>>,
    raft_shutdown: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    close_deadline: std::time::Duration,
) -> bool {
    let tail = async move {
        // (1) Stop every reconcile loop: abort THEN await, so none writes after this point.
        for handle in reconcile {
            handle.abort();
            let _ = handle.await;
        }
        // (2) Cluster: shut down Raft BEFORE the store close (see the doc above).
        if let Some(raft_shutdown) = raft_shutdown {
            raft_shutdown.await;
        }
        // (3) Close the store cleanly (flush memtables → L0, advance the durable frontier).
        if let Err(e) = kv_handle.close().await {
            tracing::warn!(error = %e, "control-plane store close on shutdown failed");
            false
        } else {
            // The success breadcrumb (C12): a graceful stop that logs this line advanced the frontier,
            // so a torn tail on the NEXT open cannot be blamed on this shutdown.
            tracing::info!(
                "control-plane store closed cleanly on shutdown (durable frontier advanced)"
            );
            true
        }
    };
    match tokio::time::timeout(close_deadline, tail).await {
        Ok(clean) => clean,
        Err(_) => {
            // The budget was hit: the close did NOT complete, so the durable frontier may be
            // un-advanced and the next cold open may see (and self-heal) a torn tail. Distinct WARN so
            // the operator can attribute a torn tail to a slow close and raise the budget + fly
            // `kill_timeout`. The close-in-progress breadcrumb is deliberately LEFT so the next boot
            // also WARNs (UX C8b).
            tracing::warn!(
                close_deadline_s = close_deadline.as_secs(),
                "graceful KV quiesce+close EXCEEDED the configured `[serve.kv] close_deadline` budget; \
                 abandoning the close so shutdown still proceeds — the durable frontier may be \
                 UN-ADVANCED, so the next cold open may self-heal a torn tail (lossless-for-acked by \
                 C1/C2). Raise `[serve.kv] close_deadline` and fly `kill_timeout` to cover the measured \
                 drain+close time."
            );
            false
        }
    }
}

/// Spawn the periodic control-plane KV checkpoint task (v0.9.0 KV-recovery, C1). Every `interval` it
/// calls [`KvStore::checkpoint`](boatramp_core::kv::KvStore::checkpoint) — a dirty-gated WAL→L0
/// MemTable freeze that advances the durable frontier — bounding the self-heal-on-open trailing-tail
/// loss window to at most one interval for any write not already frontier-synced by a crown-jewel
/// path. `None` ⇒ the cadence is disabled (`[serve.kv] checkpoint_interval = 0`); the crown-jewel
/// per-write frontier-sync (C2) still runs, so an acked sealed secret is still lossless-for-acked.
/// The task is detached (lives for the process); an idle checkpoint is a cheap no-op, and a failure
/// is logged and retried on the next tick (never fatal to serving).
fn spawn_kv_checkpoint(kv: Arc<dyn KvStore>, interval: Option<std::time::Duration>) {
    let Some(interval) = interval else {
        tracing::info!(
            "control-plane KV periodic checkpoint DISABLED (`[serve.kv] checkpoint_interval = 0`); \
             crown-jewel per-write frontier-sync still active"
        );
        return;
    };
    tracing::info!(
        interval_s = interval.as_secs(),
        "control-plane KV periodic checkpoint enabled (advances the durable frontier on a cadence)"
    );
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await; // consume the immediate first tick (checkpoint on the cadence, not at boot)
        loop {
            ticker.tick().await;
            if let Err(e) = kv.checkpoint().await {
                tracing::warn!(error = %e, "periodic control-plane KV checkpoint failed; retrying next tick");
            }
        }
    });
}

/// The supervised online-maintenance-GC loop body (kv-data-observability durable fix). Every
/// `interval` it calls [`KvStore::maintenance_gc`](boatramp_core::kv::KvStore::maintenance_gc) — an
/// online-safe `run_gc_once` on the SlateDB writer (a no-op for a reader / a non-SlateDB backend) —
/// reclaiming the stale manifest/compactions/WAL objects the embedded GC would. **The loop NEVER
/// exits on error — that is the entire point of the fix**: slatedb-0.16's embedded GC dispatcher runs
/// each tick as `handle(msg).await?`, so its FIRST transient error exits the run loop permanently and
/// nothing restarts it (prod grew `manifest/` to 16.5 GB). This supervisor catches the error, logs it,
/// and retries on the next tick, so a transient object-store blip can never permanently stop reclaim.
/// Factored out of [`spawn_kv_maintenance_gc`] so the survives-an-error property is unit-testable
/// without a full daemon. Loops forever; the caller spawns it detached (it lives for the process).
async fn kv_maintenance_loop(
    kv: Arc<dyn KvStore>,
    interval: std::time::Duration,
    min_age: std::time::Duration,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await; // consume the immediate first tick (reclaim on the cadence, not at boot)
    loop {
        ticker.tick().await;
        // The SlateKv override logs reclaimed bytes on success (`target: "kv_maintenance_gc"`); here we
        // only handle the error, and CRUCIALLY continue the loop so one bad tick is never terminal.
        if let Err(e) = kv.maintenance_gc(min_age).await {
            tracing::warn!(error = %e, "KV maintenance GC failed; will retry next interval");
        }
    }
}

/// Spawn the supervised online maintenance-GC task on the control-plane KV writer (kv-data-observability
/// durable fix). `interval` `None` ⇒ the task is DISABLED (`[serve.kv.slatedb] gc_interval = 0`), leaving
/// only SlateDB's (fragile, dies-on-first-error) embedded GC — logged so the operator knows reclaim is
/// unsupervised. The task is detached (lives for the process) and error-tolerant: see
/// [`kv_maintenance_loop`]. A non-SlateDB / reader store's `maintenance_gc` is a cheap no-op, so this is
/// always safe to spawn regardless of backend.
fn spawn_kv_maintenance_gc(
    kv: Arc<dyn KvStore>,
    interval: Option<std::time::Duration>,
    min_age: std::time::Duration,
) {
    let Some(interval) = interval else {
        tracing::info!(
            "control-plane KV online maintenance GC DISABLED (`[serve.kv.slatedb] gc_interval = 0`); \
             only SlateDB's embedded GC runs (which stops permanently on its first transient error)"
        );
        return;
    };
    tracing::info!(
        interval_s = interval.as_secs(),
        min_age_s = min_age.as_secs(),
        "control-plane KV online maintenance GC enabled (supervised reclaim; survives transient \
         errors and retries next interval)"
    );
    tokio::spawn(kv_maintenance_loop(kv, interval, min_age));
}

/// Best-effort read of the control-plane store's `DEGRADED.json` breadcrumb (v0.9.0 KV-recovery, C6)
/// WITHOUT opening the LSM store — used by the recovery-mode listener when the store will not open.
/// Builds the SAME object store + root the opener uses; ANY failure (store build, read) yields `None`
/// so the recovery listener still comes up with at least the open error.
#[cfg(feature = "slatedb")]
async fn read_kv_degraded_best_effort(
    data_dir: &Path,
    slate_s3: Option<&boatramp_node::backends::SlateKvS3>,
) -> Option<boatramp_core::kv::DegradedMarker> {
    use boatramp_storage::object_store::ObjectStore;
    let (store, root): (Arc<dyn ObjectStore>, String) = match slate_s3 {
        Some(s3) => (
            boatramp_storage::kv_slatedb::s3_object_store(&boatramp_storage::S3StoreConfig {
                bucket: s3.bucket.clone(),
                endpoint: s3.endpoint.clone(),
                region: s3.region.clone(),
                path_style: s3.path_style,
            })
            .ok()?,
            s3.prefix.clone(),
        ),
        None => (
            Arc::new(
                boatramp_storage::kv_slatedb::local_object_store(&data_dir.join("kv-slate"))
                    .ok()?,
            ),
            "kv".to_string(),
        ),
    };
    boatramp_storage::kv_slatedb::read_degraded_marker(&store, &root)
        .await
        .ok()
        .flatten()
}

/// Build the `(object store, root)` the control-plane KV opener uses (local `kv-slate` root `"kv"`, or
/// the configured S3 prefix) — shared by the close-in-progress breadcrumb helpers below.
#[cfg(feature = "slatedb")]
fn kv_close_store(
    data_dir: &Path,
    slate_s3: Option<&boatramp_node::backends::SlateKvS3>,
) -> Option<(Arc<dyn boatramp_storage::object_store::ObjectStore>, String)> {
    match slate_s3 {
        Some(s3) => Some((
            boatramp_storage::kv_slatedb::s3_object_store(&boatramp_storage::S3StoreConfig {
                bucket: s3.bucket.clone(),
                endpoint: s3.endpoint.clone(),
                region: s3.region.clone(),
                path_style: s3.path_style,
            })
            .ok()?,
            s3.prefix.clone(),
        )),
        None => Some((
            Arc::new(
                boatramp_storage::kv_slatedb::local_object_store(&data_dir.join("kv-slate"))
                    .ok()?,
            ),
            "kv".to_string(),
        )),
    }
}

/// The close-in-progress breadcrumb object path (v0.11.0 UX C8b): `{root}/CLOSING.json`.
#[cfg(feature = "slatedb")]
fn kv_close_breadcrumb_path(root: &str) -> boatramp_storage::object_store::path::Path {
    boatramp_storage::object_store::path::Path::from(format!("{root}/CLOSING.json"))
}

/// Write the close-in-progress breadcrumb (UX C8b): a tiny `{root}/CLOSING.json` (stamp only, NO
/// secrets — MF6) written when a graceful close STARTS. It is deleted on a clean close; a survivor on
/// the NEXT boot means the previous close was cut short (fly SIGKILL mid-close). Best-effort.
#[cfg(feature = "slatedb")]
async fn write_kv_close_breadcrumb(
    data_dir: &Path,
    slate_s3: Option<&boatramp_node::backends::SlateKvS3>,
) {
    use boatramp_storage::object_store::ObjectStoreExt;
    if let Some((store, root)) = kv_close_store(data_dir, slate_s3) {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let body = format!(
            "{{\n  \"note\": \"a graceful control-plane KV close is in progress; deleted on clean \
             completion\",\n  \"started_unix\": {stamp}\n}}\n"
        );
        if let Err(e) = store
            .put(&kv_close_breadcrumb_path(&root), body.into_bytes().into())
            .await
        {
            tracing::debug!(error = %e, "could not write the KV close-in-progress breadcrumb (non-fatal)");
        }
    }
}

/// Delete the close-in-progress breadcrumb after a clean close (UX C8b). Best-effort.
#[cfg(feature = "slatedb")]
async fn clear_kv_close_breadcrumb(
    data_dir: &Path,
    slate_s3: Option<&boatramp_node::backends::SlateKvS3>,
) {
    use boatramp_storage::object_store::ObjectStoreExt;
    if let Some((store, root)) = kv_close_store(data_dir, slate_s3) {
        let _ = store.delete(&kv_close_breadcrumb_path(&root)).await;
    }
}

/// Read AND clear the close-in-progress breadcrumb at boot (UX C8b): `true` when a PRIOR close was cut
/// short (the breadcrumb survived) — the caller WARNs and points at `kill_timeout`. Best-effort.
#[cfg(feature = "slatedb")]
async fn take_kv_close_breadcrumb(
    data_dir: &Path,
    slate_s3: Option<&boatramp_node::backends::SlateKvS3>,
) -> bool {
    use boatramp_storage::object_store::ObjectStoreExt;
    let Some((store, root)) = kv_close_store(data_dir, slate_s3) else {
        return false;
    };
    let path = kv_close_breadcrumb_path(&root);
    let present = store.head(&path).await.is_ok();
    if present {
        let _ = store.delete(&path).await;
    }
    present
}

/// Enter the RECOVERY-MODE listener (v0.9.0 KV-recovery, C5) after a FATAL control-plane KV open —
/// instead of `exit(1)` into a fly crash-loop. Reads the `DEGRADED.json` breadcrumb (best-effort,
/// no store open), builds the `GET /api/kv-status` JSON diagnostic (open error + any breadcrumb +
/// the recovery steps), and binds the recovery listener on `addr` (503 for sites, 200 for probes).
async fn enter_kv_recovery_mode(
    addr: SocketAddr,
    data_dir: &Path,
    slate_s3: Option<&boatramp_node::backends::SlateKvS3>,
    open_err: &str,
) -> Result<()> {
    tracing::error!(
        error = %open_err,
        "control-plane KV FAILED TO OPEN — entering recovery mode (binding a 503 listener, NOT \
         exiting into a crash-loop). Diagnose via `GET /api/kv-status` or `boatramp kv recover`."
    );
    #[cfg(feature = "slatedb")]
    let marker = read_kv_degraded_best_effort(data_dir, slate_s3).await;
    #[cfg(not(feature = "slatedb"))]
    let marker: Option<boatramp_core::kv::DegradedMarker> = {
        let _ = (data_dir, slate_s3);
        None
    };
    // Legibility (UX C1): surface `frontier_source` + `last_durable_seq` on the recovery-mode listener
    // too, identical local-fs/S3 — derived from any DEGRADED.json breadcrumb (a prior partial recovery;
    // usually None here, since an F2 refusal writes no marker). `null`/`"unknown"` when no breadcrumb.
    let (frontier_source, last_durable_seq) = match &marker {
        Some(m) if !m.frontier_source.is_empty() => (
            serde_json::Value::from(m.frontier_source.clone()),
            serde_json::Value::from(m.frontier),
        ),
        Some(m) => (
            serde_json::Value::from("wal_replay"),
            serde_json::Value::from(m.frontier),
        ),
        None => (serde_json::Value::from("unknown"), serde_json::Value::Null),
    };
    let kv_status_json = serde_json::to_string_pretty(&serde_json::json!({
        "state": if marker.is_some() { "degraded_after_self_heal" } else { "unbootable" },
        "error": open_err,
        "frontier_source": frontier_source,
        "last_durable_seq": last_durable_seq,
        "degraded": marker,
        // Shape-aware guidance (UX C4): the empty/torn-manifest shape now recovers IN PLACE with
        // `kv recover --apply` (last-good-generation rollback, lossless); `--adopt-volume` is reserved
        // for the torn-out-of-scope-SST shape (a clean volume snapshot).
        "recovery": "Run `boatramp kv recover` (dry-run) to diagnose — it now WORKS on the \
                     empty/torn-manifest shape and prints the last-good-generation fallback plan. \
                     `boatramp kv recover --apply` rolls back to the last-good manifest generation \
                     (or quarantines a safe trailing WAL tail) IN PLACE, non-destructively. Reserve \
                     `boatramp kv recover --adopt-volume <mounted-path>` for a torn compacted/L0 SST \
                     (adopt a clean fly volume snapshot). `boatramp kv repair` is the offline \
                     tail-only quarantine. `boatramp kv status` shows this; `--ack` clears the \
                     breadcrumb once reviewed.",
    }))
    .unwrap_or_else(|_| "{}".to_string());
    let diagnostic = boatramp_server::RecoveryDiagnostic {
        error: open_err.to_string(),
        kv_status_json,
    };
    boatramp_server::serve_recovery_mode(addr, diagnostic)
        .await
        .map_err(Error::Serve)
}

/// Classify the DECLARED writer model of the resolved KV backend WITHOUT opening it (kv-sql WS4) —
/// so the self-contradiction refusal (UX-C4) and the shared-coherence/rate-limit derivation can run
/// BEFORE the cluster dispatch / any store open. SlateDB/memory/cloudflare and `sql`+sqlite are
/// single-writer; `sql`+postgres/mysql are multi-writer (the engine self-coordinates). Mirrors
/// `build_sql_kv`'s alias set + `SqlKv::writer_model`'s declaration. Fail-safe: an unknown `sql`
/// kind classifies as SINGLE-writer (no spurious auto-shared / refusal — `build_kv` surfaces the
/// real "unknown kind" error).
fn declared_kv_writer_model(
    kv: KvBackend,
    sql: Option<&boatramp_node::config::SqlKvConfig>,
) -> boatramp_core::kv::WriterModel {
    use boatramp_core::kv::WriterModel;
    match kv {
        KvBackend::Sql => match sql.map(|c| c.kind.trim().to_ascii_lowercase()).as_deref() {
            Some("postgres" | "postgresql" | "pg" | "mysql" | "mariadb") => {
                WriterModel::MultiWriter
            }
            // "", "sqlite", "sqlite3", "libsql", or an unknown kind → single-writer (fail-safe).
            _ => WriterModel::SingleWriter,
        },
        KvBackend::Slatedb | KvBackend::Memory | KvBackend::Cloudflare => WriterModel::SingleWriter,
    }
}

/// The UX-C4 self-contradiction refusal message (pure + testable): a MULTI-WRITER SQL backend
/// (self-coordinating) configured ALONGSIDE a Raft cluster is meaningless — the DB IS the
/// coordinator, and `run_cluster` never even uses the configured KV backend. Returns the actionable
/// message to fail with (naming BOTH sides + the cure + "nothing started"), or `None` when there is
/// no contradiction: single-writer + cluster uses Raft as before, and multi-writer WITHOUT a cluster
/// scales as N stateless nodes.
fn multi_writer_cluster_refusal(
    multi_writer: bool,
    has_cluster_config: bool,
    cluster_init: bool,
    cluster_join: bool,
) -> Option<String> {
    if !multi_writer || !(has_cluster_config || cluster_init || cluster_join) {
        return None;
    }
    let mut sources = Vec::new();
    if has_cluster_config {
        sources.push("a `[cluster]` config section");
    }
    if cluster_init {
        sources.push("`--cluster-init` / `BOATRAMP_CLUSTER_INIT`");
    }
    if cluster_join {
        sources.push("`--cluster-join` / `BOATRAMP_CLUSTER_JOIN`");
    }
    Some(format!(
        "contradictory coordination configuration — NOTHING was started.\n\
         • the control-plane KV backend is a MULTI-WRITER SQL backend (`--kv sql` with a \
           Postgres/MySQL engine): it SELF-COORDINATES — N equal, stateless nodes share one database \
           and the engine serializes writes, so there is NO Raft.\n\
         • but a Raft cluster is ALSO configured ({}).\n\
         These are mutually exclusive by construction: the cluster path never uses the configured KV \
         backend, so \"multi-writer SQL + Raft\" cannot mean anything.\n\
         Cure — pick ONE coordination model:\n\
           · DROP the cluster configuration (remove `[cluster]`, `--cluster-init`, `--cluster-join`) \
             to scale with Postgres — deploy N instances against the SAME database URL, no mesh.\n\
           · OR switch the KV backend to `slatedb` (or `--kv sql` with a `sqlite` engine) to keep \
             Raft coordination.",
        sources.join(" + "),
    ))
}

/// How a FATAL control-plane KV open failure is routed (kv-sql WS4, C4/C5) — never `exit(1)` into a
/// PaaS crash-loop for a backend that can serve a recovery/readiness listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KvOpenFailureRoute {
    /// SlateDB: the recovery-mode listener with the SlateDB `DEGRADED.json` diagnostic (C5).
    SlatedbRecovery,
    /// SQL: the generic recovery/readiness listener with a SQL diagnostic (C4).
    SqlRecovery,
    /// Memory (never fails) / Cloudflare (no local store to recover): propagate the error.
    Propagate,
}

/// Classify how a `build_kv` open failure routes (pure + testable, C4/C5). SlateDB and SQL both enter
/// a 503 recovery/readiness listener instead of exiting; memory/cloudflare propagate.
fn kv_open_failure_route(kv: KvBackend) -> KvOpenFailureRoute {
    match kv {
        KvBackend::Slatedb => KvOpenFailureRoute::SlatedbRecovery,
        KvBackend::Sql => KvOpenFailureRoute::SqlRecovery,
        KvBackend::Memory | KvBackend::Cloudflare => KvOpenFailureRoute::Propagate,
    }
}

/// C4 — enter the generic recovery/readiness listener after a FATAL SQL control-plane KV open (or a
/// shared-DB unreachable at open), instead of bare-`exit(1)` into a PaaS crash-loop. The SlateDB
/// diagnostic BUILDER is SlateDB-specific; the LISTENER ([`serve_recovery_mode`]) is generic, so SQL
/// gets a backend-appropriate `/api/kv-status` diagnostic and the same 503-for-sites / 200-for-probes
/// behavior. (SQL crash recovery is the engine's own — there is no self-heal/`kv recover` here; the
/// fix is to restore DB reachability and redeploy/restart.)
async fn enter_sql_recovery_mode(
    addr: SocketAddr,
    sql: Option<&boatramp_node::config::SqlKvConfig>,
    open_err: &str,
) -> Result<()> {
    tracing::error!(
        error = %open_err,
        "SQL control-plane KV FAILED TO OPEN — entering recovery mode (binding a 503 listener, NOT \
         exiting into a crash-loop). The shared database is unreachable or rejected the open; fix \
         connectivity / credentials / `synchronous_commit=on`, then redeploy/restart. Diagnose via \
         `GET /api/kv-status`."
    );
    let kind = sql
        .map(|c| c.kind.trim())
        .filter(|k| !k.is_empty())
        .unwrap_or("sqlite")
        .to_ascii_lowercase();
    // Credential-redacted location: only the env var NAME (never the URL), or the on-disk path.
    let location = sql_kv_location(sql);
    let kv_status_json = serde_json::to_string_pretty(&serde_json::json!({
        "state": "unreachable",
        "error": open_err,
        "backend": {
            "family": "sql",
            "dialect": kind,
            "location": location,
            "connection": "failed",
        },
        "coordination": {
            // Derived but not yet joined — the store never opened.
            "mode": "shared",
            "control_plane_id": serde_json::Value::Null,
            "raft": serde_json::Value::Null,
        },
        "recovery": "The SQL control-plane database could not be opened. SQL crash recovery is the \
                     engine's own (WAL/fsync) — there is no `boatramp kv recover` for this backend. \
                     Confirm the database is reachable, the credentials/URL are correct, and (for \
                     Postgres) `synchronous_commit = on`, then redeploy/restart. The node is serving \
                     503 + Retry-After for sites (200 for health probes) and will NOT crash-loop.",
    }))
    .unwrap_or_else(|_| "{}".to_string());
    let diagnostic = boatramp_server::RecoveryDiagnostic {
        error: open_err.to_string(),
        kv_status_json,
    };
    boatramp_server::serve_recovery_mode(addr, diagnostic)
        .await
        .map_err(Error::Serve)
}

/// A credential-redacted one-line location for a `[serve.kv.sql]` backend — the on-disk path for an
/// embedded SQLite db, or the NAME of the env var that holds the URL for an external engine (never
/// the URL itself, which may carry a password). Used by `kv-status` + the SQL recovery diagnostic.
fn sql_kv_location(sql: Option<&boatramp_node::config::SqlKvConfig>) -> String {
    let Some(cfg) = sql else {
        return "sql (unconfigured)".to_string();
    };
    let kind = cfg.kind.trim();
    let kind = if kind.is_empty() { "sqlite" } else { kind };
    match kind.to_ascii_lowercase().as_str() {
        "sqlite" | "sqlite3" | "libsql" => match cfg.path.as_deref().filter(|p| !p.is_empty()) {
            Some(path) => format!("sqlite:{path}"),
            None => "sqlite (path unset)".to_string(),
        },
        other => match cfg.url_env.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(env) => format!("{other} (url from env {env})"),
            None => format!("{other} (url_env unset)"),
        },
    }
}

/// Build the backend-aware `kv-status` descriptor (Architect C7) the node bootstrap feeds into
/// `ServerOptions`, so `GET /api/kv-status` reports the REAL backend + DERIVED coordination instead
/// of the hardcoded SlateDB `manifest_latest` vocabulary. Every string is credential-redacted.
#[allow(clippy::too_many_arguments)]
fn build_kv_status_info(
    kv: KvBackend,
    sql: Option<&boatramp_node::config::SqlKvConfig>,
    multi_writer: bool,
    data_dir: &Path,
    slate_s3: Option<&boatramp_node::backends::SlateKvS3>,
    node_id: &str,
    cp_report: Option<&boatramp_core::shared_mode::ControlPlaneJoinReport>,
) -> boatramp_server::KvStatusInfo {
    let (family, dialect, location) = match kv {
        KvBackend::Slatedb => (
            "slatedb",
            None,
            match slate_s3 {
                Some(s3) => format!("s3://{}/{} (object store)", s3.bucket, s3.prefix),
                None => format!("{}", data_dir.join("kv-slate").display()),
            },
        ),
        KvBackend::Memory => ("memory", None, "in-memory (ephemeral)".to_string()),
        KvBackend::Cloudflare => ("cloudflare", None, "cloudflare-kv (REST)".to_string()),
        KvBackend::Sql => {
            let kind = sql
                .map(|c| c.kind.trim())
                .filter(|k| !k.is_empty())
                .unwrap_or("sqlite")
                .to_ascii_lowercase();
            // Normalize the dialect name for the status surface.
            let dialect = match kind.as_str() {
                "sqlite" | "sqlite3" | "libsql" => "sqlite",
                "postgres" | "postgresql" | "pg" => "postgres",
                "mysql" | "mariadb" => "mysql",
                _ => "sqlite",
            };
            ("sql", Some(dialect.to_string()), sql_kv_location(sql))
        }
    };
    // Coordination is DERIVED from the writer model × node count (never a knob). This is the
    // `run()`/shared path: a multi-writer backend ⇒ `shared`; everything else here ⇒ `none` (the
    // Raft cluster has its OWN `run_cluster` path, which leaves this descriptor unset).
    let (mode, derived_from) = if multi_writer {
        (
            "shared",
            format!(
                "multi-writer backend ({}) — N equal stateless nodes share one database; the engine \
                 serializes writes + a single-leader lease gates the singletons (no Raft)",
                dialect.as_deref().unwrap_or("sql"),
            ),
        )
    } else {
        (
            "none",
            "single-writer backend, single node — no external coordinator".to_string(),
        )
    };
    boatramp_server::KvStatusInfo {
        backend_family: family.to_string(),
        backend_dialect: dialect,
        writer_model: if multi_writer {
            "multi_writer".to_string()
        } else {
            "single_writer".to_string()
        },
        location,
        connection: "ok".to_string(),
        coordination_mode: mode.to_string(),
        coordination_derived_from: derived_from,
        control_plane_id: cp_report
            .map(boatramp_core::shared_mode::ControlPlaneJoinReport::short_id),
        this_node: multi_writer.then(|| node_id.to_string()),
        members_seen: cp_report.map(|r| r.members_seen),
    }
}

/// Spawn the shared-mode leader-lease renew loop (kv-sql WS4, C1). Ticks ONCE immediately (so a node
/// can acquire an empty/expired lease at boot without waiting a full interval), then on the
/// `renew_interval` cadence. Logs leadership TRANSITIONS both directions (acquired / lost) so a
/// failover is legible. Detached for the process lifetime; a tick error is logged + retried next
/// tick (never fatal to serving).
fn spawn_leader_lease(lease: Arc<boatramp_core::shared_mode::LeaderLease>) {
    tracing::info!(
        node = %lease.node_id(),
        "shared-mode single-leader election active (non-Raft CAS-lease over the shared SQL KV) — \
         exactly one node runs the leader-gated singletons"
    );
    tokio::spawn(async move {
        let interval = lease.renew_interval();
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut was_leader = false;
        loop {
            // The FIRST `tick()` of a `tokio::time::interval` returns immediately, so the first
            // acquire attempt happens at boot (not after one interval).
            ticker.tick().await;
            match lease.tick().await {
                Ok(is_leader) => {
                    if is_leader && !was_leader {
                        tracing::info!(node = %lease.node_id(), "shared-mode: ACQUIRED leadership");
                    } else if !is_leader && was_leader {
                        tracing::warn!(
                            node = %lease.node_id(),
                            "shared-mode: LOST leadership (lease taken over or could not renew)"
                        );
                    }
                    was_leader = is_leader;
                }
                Err(e) => tracing::warn!(
                    node = %lease.node_id(), error = %e,
                    "shared-mode leader-lease tick failed; retrying next interval"
                ),
            }
        }
    });
}

/// Spawn the shared-mode member-liveness heartbeat (kv-sql WS4, UX-C1): refresh this node's
/// `_cp/members/{node_id}` row on a cadence so a crashed node ages out of the roster and the live
/// member count stays accurate. Detached; a failure is logged + retried next tick.
fn spawn_member_heartbeat(identity: Arc<boatramp_core::shared_mode::ControlPlaneIdentity>) {
    tokio::spawn(async move {
        // Heartbeat comfortably faster than the member window so a live node never ages out.
        let interval = boatramp_core::shared_mode::DEFAULT_MEMBER_WINDOW / 3;
        let mut ticker = tokio::time::interval(interval.max(std::time::Duration::from_secs(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await; // consume the immediate tick (join() already heartbeat at boot)
        loop {
            ticker.tick().await;
            if let Err(e) = identity.heartbeat().await {
                tracing::warn!(
                    node = %identity.node_id(), error = %e,
                    "shared-mode member heartbeat failed; retrying next interval"
                );
            }
        }
    });
}

/// Drive the shared-mode cache-coherence poller: every
/// second, pop the keys peers changed; periodically trim the feed; and every few
/// minutes do a full flush as the gap backstop (rare, so no thundering herd).
/// Detached for the server's lifetime.
fn spawn_cache_poller(
    changelog: Arc<Changelog>,
    cache: Arc<dyn KvStore>,
    daemon: Option<Arc<boatramp_server::DaemonRuntime>>,
    authz_fences: Vec<Arc<boatramp_core::cache_coherence::AuthzFence>>,
) {
    use std::time::Duration;
    tokio::spawn(async move {
        let poll = Duration::from_secs(1);
        let flush_every = Duration::from_secs(300);
        let mut cursor = changelog.current_cursor().await;
        let mut since_trim = Duration::ZERO;
        let mut since_flush = Duration::ZERO;
        loop {
            tokio::time::sleep(poll).await;
            // MF-3: a CHECKED poll distinguishes a successful (possibly empty) poll from an
            // unreachable store. On an error the node can no longer confirm currency, so TRIP the
            // authz fence at once (shed sooner) rather than silently treat "no entries" as current.
            // A successful poll does NOT confirm the authz fence: the `_inval` feed is best-effort /
            // suppressible, so only a direct authz read-through (in the authorizer) may vouch for the
            // authz keyspace — keeping the fence independent of NOTIFY.
            match poll_action(changelog.poll_checked(&mut cursor).await) {
                PollAction::Nothing => {}
                PollAction::Invalidate { keys, reload } => {
                    cache.invalidate_keys(&keys);
                    // A peer wrote dynamic daemon config → wake an immediate reload.
                    if reload && let Some(daemon) = &daemon {
                        daemon.notify_reload();
                    }
                }
                PollAction::FlushAndReload { entry } => {
                    tracing::warn!(
                        %entry,
                        "shared-mode cache: an invalidation entry cannot be decoded; flushed the \
                         cache"
                    );
                    cache.invalidate_cache();
                    if let Some(daemon) = &daemon {
                        daemon.notify_reload();
                    }
                }
                PollAction::TripFences { err } => {
                    for fence in &authz_fences {
                        fence.trip();
                    }
                    tracing::warn!(%err, "shared-mode cache poll failed; tripped the authz fences");
                }
            }
            since_trim += poll;
            if since_trim >= Duration::from_secs(30) {
                changelog.trim().await;
                since_trim = Duration::ZERO;
            }
            since_flush += poll;
            if since_flush >= flush_every {
                cache.invalidate_cache();
                cursor = changelog.current_cursor().await;
                since_flush = Duration::ZERO;
            }
        }
    });
}

/// What the shared-mode cache poller does with one checked poll (see [`poll_action`]).
#[derive(Debug, PartialEq, Eq)]
enum PollAction {
    /// Nothing changed.
    Nothing,
    /// Peers changed these keys; `reload` when one is dynamic daemon config.
    Invalidate { keys: Vec<String>, reload: bool },
    /// An entry could not be decoded (a newer version wrote it): which keys changed is unknown, so
    /// drop the WHOLE cache and re-read the dynamic daemon config.
    FlushAndReload { entry: String },
    /// The store could not be READ: trip the authz fences only — no flush, so a store outage does
    /// not empty the cache every second and cold-start every read once the store returns.
    TripFences { err: String },
}

/// Decide the poller's action for one checked poll.
fn poll_action(
    polled: std::result::Result<boatramp_core::cache_coherence::Poll, boatramp_core::kv::KvError>,
) -> PollAction {
    match polled {
        Err(err) => PollAction::TripFences {
            err: err.to_string(),
        },
        Ok(p) => match p.unknown_changes {
            Some(entry) => PollAction::FlushAndReload { entry },
            None if p.changed.is_empty() => PollAction::Nothing,
            None => PollAction::Invalidate {
                reload: p.changed.iter().any(|k| k.starts_with("daemon/")),
                keys: p.changed,
            },
        },
    }
}

#[cfg(test)]
mod poll_action_tests {
    use super::*;
    use boatramp_core::cache_coherence::Poll;

    /// A READ failure trips the fences only (no flush — avoids a flush-every-second cold surge
    /// during a store outage); only an UNDECODABLE entry flushes (and reloads the daemon config).
    #[test]
    fn a_read_error_trips_fences_and_only_an_undecodable_entry_flushes() {
        assert!(matches!(
            poll_action(Err(boatramp_core::kv::KvError::Backend("down".into()))),
            PollAction::TripFences { .. }
        ));
        assert_eq!(
            poll_action(Ok(Poll {
                changed: vec!["site/a".into()],
                unknown_changes: Some("_inval/x".into()),
            })),
            PollAction::FlushAndReload {
                entry: "_inval/x".into()
            }
        );
        assert_eq!(poll_action(Ok(Poll::default())), PollAction::Nothing);
        assert_eq!(
            poll_action(Ok(Poll {
                changed: vec!["daemon/config".into()],
                unknown_changes: None,
            })),
            PollAction::Invalidate {
                keys: vec!["daemon/config".into()],
                reload: true
            }
        );
    }
}

/// The MF-3 fence bound `T` — how long a shared-mode node may serve the cached authz keyspace before
/// re-confirming it against the store. Small (a few seconds); overridable via
/// `BOATRAMP_KV_AUTHZ_FENCE_SECS` (clamped to 1..=60s), default 3s.
fn authz_fence_bound() -> std::time::Duration {
    let secs = std::env::var("BOATRAMP_KV_AUTHZ_FENCE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(3)
        .clamp(1, 60);
    std::time::Duration::from_secs(secs)
}

/// Spawn a `SIGHUP` handler that drops the control-plane KV cache, so the next
/// reads pull fresh config from the backing store — the manual "reload config"
/// signal (e.g. after another node wrote new config to the shared/replicated
/// store). No-op on non-Unix. Detached for the server's lifetime.
#[cfg(unix)]
fn spawn_sighup_reload(kv: Arc<dyn KvStore>, daemon: Option<Arc<boatramp_server::DaemonRuntime>>) {
    tokio::spawn(async move {
        let mut hup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(sig) => sig,
            Err(err) => {
                tracing::warn!(%err, "could not install SIGHUP handler");
                return;
            }
        };
        while hup.recv().await.is_some() {
            kv.invalidate_cache();
            // Wake an immediate daemon-config reload (push, not the backstop tick).
            if let Some(daemon) = &daemon {
                daemon.notify_reload();
            }
            tracing::info!("SIGHUP: invalidated config cache (next reads reload from the store)");
        }
    });
}

#[cfg(not(unix))]
fn spawn_sighup_reload(
    _kv: Arc<dyn KvStore>,
    _daemon: Option<Arc<boatramp_server::DaemonRuntime>>,
) {
}

/// In a TLS mode, spawn a detached plain-HTTP listener on `addr` that
/// 308-redirects every request to HTTPS (dual-listener) — except the HTTP
/// domain-ownership challenge, which it serves directly so an unattached host
/// can verify itself over plain `:80` before it has a cert. Fire and forget: it
/// dies with the process; bind failures are logged, not fatal, so a missing
/// privilege on `:80` doesn't take down the HTTPS server. Served through the same
/// unified `boatramp-http` stack the TLS modes use (no hyper/`axum_server`).
#[cfg(feature = "tls")]
fn spawn_http_redirect(
    addr: SocketAddr,
    deploy: DeployStore,
    posture: boatramp_core::security::SecurityPosture,
) {
    tokio::spawn(async move {
        tracing::info!(%addr, "serving HTTP→HTTPS redirect listener");
        let router = boatramp_server::http_redirect_router(deploy, posture);
        if let Err(err) =
            boatramp_server::serve_plaintext(addr, router, boatramp_server::shutdown_signal()).await
        {
            tracing::error!(%addr, %err, "HTTP redirect listener failed");
        }
    });
}

/// Build + install the M4 **cloud** blob-upload minter from the node's blob backend + the
/// `[serve.s3_ingress_cloud]` knobs (used INSTEAD of the local S3 face for a cloud-backed container).
/// Also registers the operator mint ceilings so the guest binding + operator route are wired even when
/// the local `s3_ingress_addr` listener is not enabled (a cloud-only deployment). No-op when the blob
/// backend is `fs`/in-memory (the local face handles those), or the matching cloud feature is off.
#[cfg(any(
    feature = "blob-upload-aws",
    feature = "blob-upload-gcs",
    feature = "blob-upload-azure"
))]
#[allow(clippy::too_many_arguments)]
async fn wire_cloud_blob_upload(
    handlers: &boatramp_server::HandlerRuntime,
    blob_args: &BlobArgs,
    cloud: boatramp_node::config::S3IngressCloud,
    // #505: the node-level sealed base S3 credential (if any). When set, the AWS minter's SDK config
    // signs with the sealed key rather than the ambient env chain (the SAME source the blob backend uses).
    sealed_s3_credential: Option<&boatramp_node::s3_credential::SealedS3Credential>,
    mint_max_ttl_secs: u64,
    mint_max_bytes: Option<u64>,
) -> Result<()> {
    use boatramp_server::blob_upload_minter::wiring::{CloudMinterSpec, build_cloud_minter};

    if mint_max_ttl_secs == 0 {
        return Ok(());
    }
    let spec = match blob_args.blobs {
        BlobBackend::S3 => CloudMinterSpec::Aws {
            bucket: blob_args.s3_bucket.clone().ok_or_else(|| {
                Error::S3Ingress("cloud blob-upload (S3): --s3-bucket required".into())
            })?,
            region: blob_args.s3_region.clone().unwrap_or_default(),
            endpoint: blob_args.s3_endpoint.clone(),
            force_path_style: blob_args.s3_path_style,
            role_arn: cloud.aws_role_arn.clone(),
            use_federation_token: cloud.aws_use_federation_token,
            // The STS-less presigned-only mode (Tigris/R2/MinIO): mint single-object presigned PUTs only.
            presigned_only: cloud.aws_presigned_only,
            // The sealed base credential, or `None` for the ambient AWS env chain (unchanged).
            base_credential: sealed_s3_credential.map(|c| {
                let (id, secret) = c.as_pair();
                boatramp_server::blob_upload_minter::wiring::BaseCredential::new(id, secret)
            }),
        },
        BlobBackend::Gcs => CloudMinterSpec::Gcs {
            bucket: blob_args.gcs_bucket.clone().ok_or_else(|| {
                Error::S3Ingress("cloud blob-upload (GCS): --gcs-bucket required".into())
            })?,
            endpoint: blob_args.gcs_endpoint.clone(),
        },
        BlobBackend::Azure => {
            let account = cloud
                .azure_account
                .clone()
                .or_else(|| blob_args.azure_account.clone())
                .ok_or_else(|| {
                    Error::S3Ingress("cloud blob-upload (Azure): account name required".into())
                })?;
            let service_url = cloud
                .azure_service_url
                .clone()
                .unwrap_or_else(|| format!("https://{account}.blob.core.windows.net/"));
            let container = blob_args.azure_container.clone().ok_or_else(|| {
                Error::S3Ingress("cloud blob-upload (Azure): --azure-container required".into())
            })?;
            CloudMinterSpec::Azure {
                account,
                service_url,
                container,
                hns: cloud.azure_hns,
            }
        }
        // fs / in-memory ⇒ the local S3 face mints (no cloud brokering).
        BlobBackend::Fs => return Ok(()),
    };
    let Some(minter) = build_cloud_minter(spec).await.map_err(Error::S3Ingress)? else {
        // The matching cloud feature isn't compiled in ⇒ fall back to the local face (if wired).
        return Ok(());
    };
    // Register the operator ceilings (the binding reads them from `blob_upload_config`); the cloud
    // minter overrides the actual `mint`. The face secret/endpoint are unused for a cloud minter, so a
    // throwaway ephemeral secret + a placeholder endpoint are harmless (never consulted).
    let ephemeral = boatramp_server::s3_ingress::credential::S3IngressSecret::generate()
        .map_err(|e| Error::S3Ingress(e.to_string()))?;
    handlers.set_blob_upload_minting(boatramp_server::blob_upload_minter::mint_config(
        ephemeral,
        "cloud-brokered".to_string(),
        mint_max_ttl_secs,
        mint_max_bytes,
    ));
    handlers.set_blob_upload_cloud_minter(minter);
    tracing::info!(backend = ?blob_args.blobs, "wired cloud blob-upload minter (native brokering)");
    Ok(())
}

/// Fold each operator-configured `[serve.s3_ingress_containers]` entry onto the local S3-face state,
/// translating the node-config [`S3IngressContainerPolicy`](boatramp_node::config::S3IngressContainerPolicy)
/// shape into the server [`ContainerPolicy`](boatramp_server::s3_ingress::config::ContainerPolicy)
/// (`staging_gc_ttl_secs` seconds → `Duration`). An empty slice returns the state unchanged — no policy
/// is registered, so every container keeps same-origin-only CORS + the global default caps (the current
/// behaviour). Shared by [`spawn_s3_ingress`] and its wiring test so the exact operator-config→face path
/// is what is exercised.
fn apply_s3_container_policies(
    mut state: boatramp_server::s3_ingress::config::S3IngressState,
    policies: &[boatramp_node::config::S3IngressContainerPolicy],
) -> boatramp_server::s3_ingress::config::S3IngressState {
    for p in policies {
        state = state.with_container_policy(
            &p.project,
            &p.site,
            &p.container,
            boatramp_server::s3_ingress::config::ContainerPolicy {
                cors_allowed_origins: p.cors_allowed_origins.clone(),
                max_object_bytes: p.max_object_bytes,
                max_concurrent_uploads: p.max_concurrent_uploads,
                staging_gc_ttl: p.staging_gc_ttl_secs.map(std::time::Duration::from_secs),
            },
        );
    }
    state
}

// Private serve-wiring fn; the arg count only trips the lint under `--all-features` (the 4
// `blob-upload` mint params). Grouping them would just move the churn — allow it here.
#[allow(clippy::too_many_arguments)]
fn spawn_s3_ingress(
    addr: SocketAddr,
    deploy: DeployStore,
    auth: &boatramp_server::Auth,
    options: &boatramp_server::ServerOptions,
    secret_file: Option<PathBuf>,
    deployment: boatramp_server::s3_ingress::config::Deployment,
    // Per-container policy for the local face (CORS allow-list + size/concurrency/GC caps), from
    // `[serve.s3_ingress_containers]`. Empty ⇒ no overrides (byte-for-byte current behaviour). Applies
    // to the face itself (not the mint path), so it is NOT `blob-upload`-gated.
    container_policies: &[boatramp_node::config::S3IngressContainerPolicy],
    // Guest/operator upload-mint wiring (M3): the runtime to register the mint config on (its
    // `session_signer` mints the session token), plus the public endpoint + operator ceilings. Only
    // used with the `blob-upload` feature; ignored otherwise.
    #[cfg(feature = "blob-upload")] handlers: &boatramp_server::HandlerRuntime,
    #[cfg(feature = "blob-upload")] public_url: Option<String>,
    #[cfg(feature = "blob-upload")] mint_max_ttl_secs: u64,
    #[cfg(feature = "blob-upload")] mint_max_bytes: Option<u64>,
) -> Result<()> {
    use boatramp_server::s3_ingress::listener;

    let public_key = auth.public_key().ok_or_else(|| {
        Error::S3Ingress(
            "the local S3 face needs a configured token trust anchor (enable auth)".into(),
        )
    })?;
    let secret = listener::load_ingress_secret(deployment, secret_file.as_deref())
        .map_err(|e| Error::S3Ingress(e.to_string()))?;
    // Wire guest/operator upload minting: the minter shares the SAME secret the face verifies under
    // (a clone, never a re-generate — a re-load would give a different single-node ephemeral root), and
    // targets the operator's public endpoint (else derived from the bind addr). Deny-by-default:
    // without this the `blob-upload` binding is never attached and a granted guest's `mint` fails.
    #[cfg(feature = "blob-upload")]
    if mint_max_ttl_secs > 0 {
        let endpoint_base = public_url.unwrap_or_else(|| format!("http://{addr}"));
        handlers.set_blob_upload_minting(boatramp_server::blob_upload_minter::mint_config(
            secret.clone(),
            endpoint_base,
            mint_max_ttl_secs,
            mint_max_bytes,
        ));
    }
    let guard = Arc::new(boatramp_server::UploadGuard::new(options.limits.clone()));
    // Fold each operator-configured per-container policy onto the face state BEFORE it is `Arc`'d +
    // served. Empty slice ⇒ no policies registered ⇒ same-origin-only CORS + global default caps
    // (byte-for-byte current behaviour).
    let state = listener::build_state(public_key, secret, deploy, guard)
        .with_unbound_sessions(options.posture.honour_unbound_tokens);
    let state = Arc::new(apply_s3_container_policies(state, container_policies));
    tokio::spawn(async move {
        tracing::info!(%addr, "serving local S3-ingress face (dedicated listener)");
        if let Err(err) = listener::serve_s3(addr, state, boatramp_server::shutdown_signal()).await
        {
            tracing::error!(%addr, %err, "S3-ingress listener failed");
        }
    });
    Ok(())
}

/// Bind + serve every declared host-owned inbound-TCP `[serve.listeners.<name>]`
/// (PLAN-handler-tcp-inbound), gated on the posture `allow_guest_tcp_listener`. The TWO gates to
/// dispatch: GATE 1 = this posture flag (off under multi-tenant ⇒ nothing is bound); GATE 2 = the
/// operator-declared config map iterated here. Each listener's binding config (imports / env /
/// operator-pinned tenancy) is carried in a `FunctionConfig` with an EMPTY `egress_allowlist` (the
/// Phase-1 invariant: a `tcp-connection-host` guest holds no `wasi:sockets`). Shared by the
/// single-node and cluster spawn blocks (mirrors `spawn_s3_ingress`).
/// The on-demand engine argument to [`spawn_listeners`] (cap-req 03 #4). It is the shared node
/// on-demand engine itself, so each opted-in listener mints its own PROJECT-SCOPED resolver from it
/// (`scoped_resolver`) — one issuance budget, one cluster certreq single-flight, never a second engine
/// (Security review Finding B: a listener serves only its own project's verified domains). It exists
/// only where the engine can (`acme-dns`, single-node or cluster); a build without `acme-dns` degrades
/// it to an uninhabited `Option` that is always `None`, so the on-demand branch compiles out and every
/// call site simply passes `None`.
#[cfg(all(feature = "tcp-listener", feature = "acme-dns"))]
type ListenerOnDemand = Option<std::sync::Arc<crate::on_demand_tls::OnDemandTls>>;
#[cfg(all(feature = "tcp-listener", not(feature = "acme-dns")))]
type ListenerOnDemand = Option<std::convert::Infallible>;

/// The node control-plane cert source argument to [`spawn_listeners`] (Concept 1): the SAME live,
/// hot-swappable handle the `:443` edge serves from, so a `use_node_cert` listener serves the node's
/// own `--acme-domain` cert — never through the on-demand engine. `Some` only in the `--tls acme-dns`
/// serve arm (where the `--acme-domain` set exists); `None` for every other mode, where a
/// `use_node_cert` listener fails closed anyway. Uninhabited without `acme-dns` (always `None`).
#[cfg(all(feature = "tcp-listener", feature = "acme-dns"))]
type ListenerNodeCerts = Option<crate::acme_dns::NodeCertSource>;
#[cfg(all(feature = "tcp-listener", not(feature = "acme-dns")))]
type ListenerNodeCerts = Option<std::convert::Infallible>;

#[cfg(feature = "tcp-listener")]
fn spawn_listeners(
    // Borrow only the `listeners` map (not the whole `ServeConfig`, whose other fields are moved out
    // into node assembly before this point).
    listeners: &std::collections::BTreeMap<String, boatramp_node::config::ListenerConfig>,
    posture: &boatramp_core::security::SecurityPosture,
    handlers: &boatramp_server::HandlerRuntime,
    deploy: &DeployStore,
    // The shared on-demand engine (cap-req 03 #4, Concept 2), or `None` to serve only static certs.
    on_demand: ListenerOnDemand,
    // The shared node control-plane cert source (cap-req #29, Concept 1), or `None`. A `use_node_cert`
    // listener serves THIS, not the on-demand engine.
    node_certs: ListenerNodeCerts,
) {
    // In a build without the on-demand engine the args are always-`None` uninhabited `Option`s; keep
    // them "used" so `-D warnings` stays green (the on-demand branch below is compiled out there).
    #[cfg(not(feature = "acme-dns"))]
    let _ = (&on_demand, &node_certs);
    if listeners.is_empty() {
        return;
    }
    // GATE 1 (posture): off under multi-tenant ⇒ bind NOTHING (and say so loudly, so a declared-but-
    // disabled listener is never a silent surprise). The engine's `tcp_listener_dispatch_decision`
    // ALSO refuses at dispatch (defense-in-depth), but gating here means the socket is never bound.
    if !posture.allow_guest_tcp_listener {
        tracing::warn!(
            count = listeners.len(),
            "[serve.listeners] are declared but the posture `allow_guest_tcp_listener` is OFF \
             (multi-tenant default); NOT binding any inbound-TCP listener"
        );
        return;
    }
    for (name, l) in listeners {
        // `bind` is validated non-None + the Phase-1-unsupported fields refused at config load
        // (`validate_listeners`), so a listener that reaches here is well-formed.
        let Some(bind) = l.bind else { continue };
        // Host-side TLS termination for this listener (cap-req 06): build the rustls config from the
        // listener's own cert material. A declared-TLS listener that can't be set up — a bad/missing
        // cert, or a build without the `tls` feature — is NOT bound (fail-closed; never served
        // plaintext). The key lives only inside the config, never reaching the guest.
        #[cfg(feature = "tls")]
        let tls_config = if let Some(t) = &l.tls {
            let build = || -> Result<std::sync::Arc<rustls::ServerConfig>> {
                boatramp_node::tls::install_crypto_provider();
                // The listener's own static cert is now OPTIONAL (cap-req #29): a `(cert, key)` PEM pair
                // when configured (served for `server_names` + SNI-less, and the fallback under
                // `use_node_cert`), `None` for a pure node-managed listener. A half pair is refused at
                // config load, so `(Some, None)` / `(None, Some)` never reaches here.
                let static_pem: Option<(String, String)> = match (&t.cert_file, &t.key_file) {
                    (Some(cert), Some(key)) => Some((
                        std::fs::read_to_string(cert)?,
                        std::fs::read_to_string(key)?,
                    )),
                    _ => None,
                };
                // Does this listener consume the node on-demand engine? `use_node_cert` serves the
                // NODE-MANAGED cert for its `server_names` (cap-req #29); `on_demand` issues per-SNI for
                // this project's OTHER verified domains (cap-req 03 #4, the catch-all). Either needs the
                // engine. Protocol-agnostic: the composite advertises no ALPN and knows nothing of what
                // speaks over the connection.
                #[cfg(feature = "acme-dns")]
                if t.use_node_cert || t.on_demand {
                    match on_demand.clone() {
                        Some(engine) => {
                            // Mint a PROJECT-SCOPED resolver from the shared engine (Finding B) for the
                            // Concept-2 CATCH-ALL tier: this listener issues on-demand certs only for its
                            // own project's verified domains, never another project's. The Concept-1
                            // managed tier (`use_node_cert`) does NOT go through the engine — it serves
                            // the node's control-plane cert directly from `node_certs` (the SAME source
                            // the `:443` edge serves), bounded by the `server_names` allowlist; the
                            // catch-all issuer runs for OTHER SNIs ONLY when `on_demand` is also set.
                            let scoped = engine.scoped_resolver(l.project.clone(), deploy.clone());
                            let server_names = t.server_names.clone().unwrap_or_default();
                            let managed_names: Vec<String> = if t.use_node_cert {
                                server_names.clone()
                            } else {
                                Vec::new()
                            };
                            let static_ref =
                                static_pem.as_ref().map(|(c, k)| (c.as_str(), k.as_str()));
                            let cfg = crate::acme_dns::build_listener_server_config_composite(
                                static_ref,
                                &server_names,
                                &managed_names,
                                t.on_demand, // catch_all_on_demand (Concept 2)
                                scoped,
                                // Concept 1: the node control-plane source a `use_node_cert` managed name
                                // is served from (shared with `:443`). Passed UNCONDITIONALLY, but INERT
                                // for an `on_demand`-only listener — its `managed_names` is empty, so this
                                // tier is never consulted (the SNI falls straight to the Concept-2
                                // catch-all / static tiers).
                                node_certs.clone(),
                            )?;
                            return Ok(std::sync::Arc::new(cfg));
                        }
                        // CHANGE 1: `use_node_cert` needs only a node CONTROL-PLANE cert source
                        // (`--tls acme-dns`), NOT the on-demand engine — the managed tier is served
                        // directly from `node_certs`, never through the Concept-2 engine. So when there is
                        // no on-demand engine but the node DOES have a control-plane source, build the
                        // listener composite serving from that source with NO on-demand tier (a DEAD
                        // on-demand resolver + `catch_all_on_demand = false` — the Security-cleared
                        // relaxation keeps the catch-all OFF, so a non-managed SNI fails closed). Fail
                        // closed only when there is no control-plane source at all (this node is not
                        // `--tls acme-dns`), never by silently serving a static cert as primary.
                        None if t.use_node_cert => match node_certs.clone() {
                            Some(src) => {
                                let server_names = t.server_names.clone().unwrap_or_default();
                                let static_ref =
                                    static_pem.as_ref().map(|(c, k)| (c.as_str(), k.as_str()));
                                let cfg = crate::acme_dns::build_listener_server_config_composite(
                                    static_ref,
                                    &server_names,
                                    &server_names, // managed_names (use_node_cert, Concept 1)
                                    false,         // no Concept-2 catch-all (no engine)
                                    crate::on_demand_tls::OnDemandResolver::dead(),
                                    Some(src),
                                )?;
                                return Ok(std::sync::Arc::new(cfg));
                            }
                            None => {
                                return Err(Error::NoCert(
                                    "<listener use_node_cert: this node is not serving `--tls \
                                     acme-dns`, so it has no node control-plane cert source to serve>"
                                        .into(),
                                ));
                            }
                        },
                        None => { /* on_demand-only: fall through to the static cert below */ }
                    }
                }
                // No engine wanted/available: plaintext-terminating static-cert listener (unchanged).
                // A `use_node_cert` listener on a build WITHOUT the acme-dns engine must fail closed
                // rather than silently serve a static cert.
                #[cfg(not(feature = "acme-dns"))]
                if t.use_node_cert {
                    return Err(Error::NoCert(
                        "<listener use_node_cert: this build lacks the acme-dns on-demand TLS engine>"
                            .into(),
                    ));
                }
                let (cert_pem, key_pem) = static_pem.ok_or_else(|| {
                    Error::NoCert("<listener tls: no static cert_file/key_file>".into())
                })?;
                let (certs, private_key) = boatramp_node::tls::load_cert_chain_and_key_from_pem(
                    cert_pem.as_bytes(),
                    key_pem.as_bytes(),
                )?;
                // Transport-level: one listener = one fixed cert, served regardless of SNI; no ALPN,
                // no client auth. Protocol-agnostic — nothing here depends on what runs over the TLS.
                let cfg = rustls::ServerConfig::builder()
                    .with_no_client_auth()
                    .with_single_cert(certs, private_key)?;
                Ok(std::sync::Arc::new(cfg))
            };
            match build() {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    tracing::error!(
                        listener = %name, error = %e,
                        "inbound-TLS listener setup failed; NOT binding it (serving continues)"
                    );
                    continue;
                }
            }
        } else {
            None
        };
        // No `tls` feature in this build: a plaintext listener binds as before; a TLS-declared one
        // is refused (fail-closed). `None` type-infers to the field's `Option<Arc<ServerConfig>>`.
        #[cfg(not(feature = "tls"))]
        let tls_config = if l.tls.is_some() {
            tracing::error!(
                listener = %name,
                "listener declares TLS but this build lacks the `tls` feature; NOT binding it"
            );
            continue;
        } else {
            None
        };
        // Declarative STARTTLS grammar (cap-req 06, Stage B): carried alongside the TLS material.
        // Validation already guarantees a `starttls` block implies cert+key, so the pump always has a
        // `tls_config` to upgrade into. `None` ⇒ implicit TLS / plaintext (unchanged). Under
        // `not(tls)` a TLS-declared listener already `continue`d above, so this is just `None`.
        let starttls_grammar: Option<boatramp_server::tcp_starttls::StarttlsGrammar> =
            l.tls.as_ref().and_then(|t| t.starttls.as_ref()).map(|s| {
                boatramp_server::tcp_starttls::StarttlsGrammar {
                    trigger: s.trigger.clone(),
                    response: s.response.clone(),
                    tag_capture: s.tag_capture,
                }
            });
        let fn_config = boatramp_core::function::FunctionConfig {
            imports: l.imports.clone(),
            env: l.env.clone(),
            tenancy: l.tenancy.clone(),
            // cap-req 19: per-listener outbound egress via the HOST-MEDIATED `tcp-egress` binding
            // (gated by the egress posture + SSRF floor). The listener dispatch marks its bindings
            // `host_mediated_egress_only`, so this allowlist drives ONLY the host-terminated dial —
            // the listener guest never holds raw `wasi:sockets`.
            egress_allowlist: l.egress_allowlist.clone(),
            ..Default::default()
        };
        let params = boatramp_server::tcp_listener_serve::ListenerParams {
            name: name.clone(),
            bind,
            project: l.project.clone(),
            site: l.site.clone(),
            component: l.component.clone(),
            fn_config,
            max_conns: l
                .max_conns
                .unwrap_or(boatramp_node::config::DEFAULT_LISTENER_MAX_CONNS),
            idle_timeout: std::time::Duration::from_millis(
                l.idle_timeout_ms
                    .unwrap_or(boatramp_node::config::DEFAULT_LISTENER_IDLE_TIMEOUT_MS),
            ),
            max_conn_duration: std::time::Duration::from_millis(
                l.max_conn_duration_ms
                    .unwrap_or(boatramp_node::config::DEFAULT_LISTENER_MAX_CONN_DURATION_MS),
            ),
            // Per-listener promoted-splice sub-cap (cap-req #22, Security review MEDIUM-2); absent ⇒
            // the default fraction of the node-global ceiling.
            max_promoted_splices: l
                .max_promoted_splices
                .unwrap_or(boatramp_node::config::DEFAULT_LISTENER_MAX_PROMOTED_SPLICES),
            tls: tls_config,
            starttls: starttls_grammar,
            // Session mode (cap-req 08): drive this listener's connections through the re-entrant
            // session model (no instance pinned between idle inbound batches).
            session_mode: matches!(l.mode, boatramp_node::config::ListenerMode::Session),
            // Per-source-IP connection-rate admission (cap-req 18). Default ON (brute-force
            // protection is not opt-in); an explicit `0` rate disables it.
            peer_conn_limit: {
                use boatramp_node::config::{
                    DEFAULT_LISTENER_CONN_BURST_PER_IP, DEFAULT_LISTENER_CONN_RATE_IPV6_PREFIX,
                    DEFAULT_LISTENER_CONN_RATE_MAX_TRACKED, DEFAULT_LISTENER_CONN_RATE_PER_IP,
                };
                let rate = l
                    .max_conns_per_ip_per_sec
                    .unwrap_or(DEFAULT_LISTENER_CONN_RATE_PER_IP);
                if rate > 0.0 {
                    let burst = l
                        .conn_burst_per_ip
                        .unwrap_or(DEFAULT_LISTENER_CONN_BURST_PER_IP);
                    // IPv6 is bucketed by prefix (default /64) so a /64 owner can't rotate addresses
                    // to dodge the limit; IPv4 is keyed in full (senior-architect review).
                    let ipv6_prefix = l
                        .conn_rate_ipv6_prefix
                        .unwrap_or(DEFAULT_LISTENER_CONN_RATE_IPV6_PREFIX);
                    Some(boatramp_server::peer_conn_limit::PeerConnLimiter::new(
                        rate,
                        burst,
                        DEFAULT_LISTENER_CONN_RATE_MAX_TRACKED,
                        ipv6_prefix,
                    ))
                } else {
                    None
                }
            },
            // cap-req 18 completion: trust a PROXY-protocol header to recover the real client IP
            // behind an L4 proxy. Opt-in; fail-closed when on (default off — never parse on a direct
            // listener, else a client could forge its source IP).
            proxy_protocol: l.proxy_protocol,
            // security-review MEDIUM-1: trust the header only from these proxy source CIDRs (empty ⇒
            // firewall-only mode, which config validation now permits only with `proxy_protocol_trust_any`).
            proxy_protocol_trusted_cidrs: l.proxy_protocol_trusted_cidrs.clone(),
            // senior-architect review: explicit opt-in to trust a header from ANY source (firewall-only
            // mode). Config validation refuses `proxy_protocol` + empty CIDRs unless this is set.
            proxy_protocol_trust_any: l.proxy_protocol_trust_any,
        };
        boatramp_server::tcp_listener_serve::spawn_listener(
            handlers.clone(),
            deploy.clone(),
            params,
        );
    }
}

/// Default Raft peer-mesh port when a node joins/founds with only flags (no
/// `[cluster]` section). Distinct from the public `serve.addr` port.
#[cfg(feature = "cluster")]
const DEFAULT_MESH_PORT: u16 = 7000;

/// The Raft peer-mesh address a flag-only cluster bring-up (`--cluster-init` / `--cluster-join`, no
/// `[cluster]` section) binds: the default mesh port on the same host as `serve.addr`.
#[cfg(feature = "cluster")]
fn synthesized_mesh_listen(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip(), DEFAULT_MESH_PORT)
}

/// The Raft peer-mesh address this node will bind when it runs as a cluster member: `[cluster].listen`
/// when configured; for a flag-only bring-up (`cluster_flags`), the [synthesized](synthesized_mesh_listen)
/// default; `None` on a single node.
///
/// A build WITHOUT the `cluster` feature never binds a mesh listener (a `[cluster]` section is refused
/// with `Error::NoClusterSupport` and the cluster flags have no runtime), so it is always `None` there.
#[cfg(feature = "cluster")]
fn effective_mesh_listen(
    cluster: Option<&crate::config::ClusterConfig>,
    cluster_flags: bool,
    addr: SocketAddr,
) -> Option<SocketAddr> {
    match cluster {
        Some(c) => Some(c.listen),
        None => cluster_flags.then(|| synthesized_mesh_listen(addr)),
    }
}

/// Non-`cluster` build: no Raft peer mesh is ever bound, so there is no mesh listener to
/// collision-check (see the `cluster` variant).
#[cfg(not(feature = "cluster"))]
fn effective_mesh_listen(
    _cluster: Option<&crate::config::ClusterConfig>,
    _cluster_flags: bool,
    _addr: SocketAddr,
) -> Option<SocketAddr> {
    None
}

/// Every OTHER listener this node binds, as `(description, addr)`, for the `[serve.control_listen]`
/// collision check (L5): the S3-ingress face, the HTTP→HTTPS redirect (TLS modes only — it is only
/// bound there), the Raft peer mesh (configured OR synthesized for a flag-only cluster), and each
/// `[serve.listeners]` bind.
fn control_listen_others(
    serve_cfg: &crate::config::ServeConfig,
    mesh_listen: Option<SocketAddr>,
    tls_on: bool,
) -> Vec<(String, SocketAddr)> {
    let mut others: Vec<(String, SocketAddr)> = Vec::new();
    if let Some(a) = serve_cfg.s3_ingress_addr {
        others.push(("`serve.s3_ingress_addr` (S3-ingress face)".to_string(), a));
    }
    if tls_on
        && cfg!(feature = "tls")
        && let Some(a) = serve_cfg.http_redirect_addr
    {
        others.push(("`serve.http_redirect_addr`".to_string(), a));
    }
    if let Some(mesh) = mesh_listen {
        others.push(("the cluster Raft peer mesh".to_string(), mesh));
    }
    for (name, listener) in &serve_cfg.listeners {
        if let Some(bind) = listener.bind {
            others.push((format!("`serve.listeners.{name}`"), bind));
        }
    }
    others
}

// The mesh-rotation propagation delay, the join proof-skew / member-assertion TTLs, the mesh
// key-rotation cadence parser (`parse_rotation_interval`), the `/api/cluster/*` control bridge
// (`ClusterMeshControl`), the mesh client-write authorizer (`MeshWriteAuthz`) + its builder
// (`build_mesh_write_gate`), and the daemon-config apply observer were lifted into
// `boatramp_node::cluster` with the cluster substrate run-entry (PLAN-node-library N4-B).
// `ClusterMeshControl` is re-exported (`pub`) so this module's `mesh_control_builder` closure
// still constructs it once the post-`configure_auth` root signer exists.

/// Build the configured secrets-at-rest envelope from `[secrets]`,
/// resolving a Vault token from the environment. `None` ⇒ store cleartext.
/// Reachable from BOTH serve paths' AcmeDns arm (single-node gained cert-at-rest encryption with the
/// forward consolidation — PLAN forward gap #3), so it is gated on `acme-dns` alone (not `cluster`).
#[cfg(feature = "acme-dns")]
fn build_cert_envelope(
    secrets: Option<&crate::config::SecretsConfig>,
    data_dir: &Path,
) -> Result<Option<Arc<dyn boatramp_core::envelope::KeyEnvelope>>> {
    use boatramp_server::envelope::{EnvelopeSpec, build_envelope};
    let Some(cfg) = secrets else {
        return Ok(None);
    };
    let spec = match cfg.envelope.as_str() {
        "" => EnvelopeSpec::None,
        "local" => EnvelopeSpec::Local {
            kek_file: cfg
                .kek_file
                .clone()
                .unwrap_or_else(|| data_dir.join("secrets/kek")),
        },
        "vault" => {
            let v = cfg.vault.as_ref().ok_or_else(|| {
                Error::Envelope(
                    "secrets.envelope = \"vault\" needs a [secrets.vault] section".into(),
                )
            })?;
            let token = std::env::var(&v.token_env).map_err(|_| {
                Error::Envelope(format!("Vault token env `{}` is not set", v.token_env))
            })?;
            EnvelopeSpec::Vault {
                addr: v.addr.clone(),
                key: v.key.clone(),
                token,
            }
        }
        other => {
            return Err(Error::Envelope(format!(
                "unknown secrets.envelope {other:?} (want \"local\" or \"vault\")"
            )));
        }
    };
    build_envelope(spec).map_err(|e| Error::Envelope(e.to_string()))
}

#[cfg(feature = "cluster")]
#[allow(clippy::too_many_arguments)]
async fn run_cluster(
    args: ServeArgs,
    config: &ServerConfig,
    cluster_cfg: crate::config::ClusterConfig,
    addr: SocketAddr,
    data_dir: PathBuf,
    built_blobs: boatramp_node::blobs::BuiltBlobs,
    // The UNDECORATED, uncredentialed base `BlobArgs` (PLAN-serve-single-cluster-parity Stage C): the
    // post-KV pass rebuilds the SEALED serving backend from it for a `boatramp:` base cred (reverse lift
    // #6) and wires the cloud minter from it (reverse lift #5), at parity with single-node.
    base_blob_args: BlobArgs,
    mut options: boatramp_server::ServerOptions,
) -> Result<()> {
    // ── Cluster-store open (the INJECTED store-lifecycle seam kept in the binary) ─────────────────────
    // Node-local durable Raft log/state store (distinct from the *replicated* control plane the
    // cluster serves). The caller owns this store's backend, repair policy, and checkpoint/GC/close
    // lifecycle; `boatramp_node::cluster::bootstrap` takes the OPENED handle (+ the pre-open
    // `store_dir_existed` signal) and owns the substrate bringup from there (PLAN-node-library N4-B).
    let store_dir = cluster_cfg
        .store_dir
        .clone()
        .unwrap_or_else(|| data_dir.join("raft"));
    // Whether this node's durable store dir already exists, captured BEFORE opening (which creates
    // it). A weak "has booted before" signal — NOT the resume gate: the dir is created just by
    // opening the KV, before a first join completes.
    let store_dir_existed = store_dir.exists();
    // Security M1: a cluster node NEVER self-quarantines its Raft-log tail. Auto-quarantining a
    // torn trailing Raft WAL object can regress the store below the committed index → a double-vote
    // or a log↔state-machine desync. So on the CLUSTER path we FORCE `repair = None` (strict cold
    // open — fail loud on a torn tail) regardless of `--repair-wal` / `BOATRAMP_KV_REPAIR=1`, and
    // WARN if the operator set that env/flag: the correct cluster recovery is to fail loud and
    // REJOIN from peers (which re-replicate the authoritative log), not to drop a local tail.
    if args.repair_wal {
        tracing::warn!(
            "cluster: IGNORING `--repair-wal` / `BOATRAMP_KV_REPAIR=1` on the node-local Raft \
             durable store — refusing to auto-quarantine a Raft log tail (it could regress below \
             the committed index → double-vote / log↔state-machine desync). A cluster node recovers \
             by failing loud then REJOINING peers (which re-replicate the log), not by dropping a \
             local tail. Opening STRICT."
        );
    }
    let repair: Option<boatramp_storage::kv_slatedb::RepairMode> = None;
    let durable_kv: Arc<dyn KvStore> = Arc::new(
        boatramp_storage::SlateKv::open_local_with_flush_repair(
            store_dir,
            boatramp_node::backends::CONTROL_PLANE_FLUSH,
            repair,
        )
        .await?,
    );
    // Keep a handle to force a final flush on graceful shutdown (SHUT-1): the store is moved into
    // the Raft stores inside `bootstrap`, so this clone is how we reach its `flush` after serving
    // stops (the close-lifecycle seam stays with the caller).
    let durable_kv_handle = durable_kv.clone();
    // Periodic checkpoint + graceful-close budget (v0.9.0 KV-recovery, C1/C12) for the node-local
    // durable Raft store: the cadence bounds its WAL replay tail (openraft's own flushing keeps
    // committed entries durable; this is defense-in-depth), and the close budget bounds the graceful
    // shutdown. (C8: the cluster self-heal-on-open stays STRICT — that is wired at the open site, not
    // here; the cadence/close budget are orthogonal loss-window bounds that always help.)
    let cluster_kv_cfg = config
        .serve
        .as_ref()
        .and_then(|s| s.kv.clone())
        .unwrap_or_default();
    let (kv_checkpoint_interval, kv_close_deadline) = (
        cluster_kv_cfg.checkpoint_interval(),
        cluster_kv_cfg.close_deadline(),
    );
    spawn_kv_checkpoint(durable_kv_handle.clone(), kv_checkpoint_interval);
    // Supervised online maintenance GC for the node-local durable Raft store (kv-data-observability
    // durable fix): it is a SlateDB writer too, so its embedded GC can die on a transient error and
    // leak the same manifest/compactions bytes. The online `run_gc_once` only deletes objects the
    // latest manifest no longer references (never the live log/state), exactly as the embedded GC
    // would — safe concurrent with openraft, bounded by the conservative `min_age`.
    let (kv_gc_interval, kv_gc_min_age) =
        (cluster_kv_cfg.gc_interval(), cluster_kv_cfg.gc_min_age());
    spawn_kv_maintenance_gc(durable_kv_handle.clone(), kv_gc_interval, kv_gc_min_age);

    // The Kubernetes operator designates its **ordinal-0** StatefulSet pod as the founder (via the
    // downward-API pod name) — every other ordinal joins. This designates the founder only; the
    // node *identity* is still derived from the mesh key, so it is not the reverted per-pod-identity
    // coupling. A boatramp deployment detail kept in the binary; the library run-entry takes the
    // resolved `init_requested` bool.
    let is_operator_founder =
        std::env::var("BOATRAMP_POD_NAME").is_ok_and(|name| name.rsplit('-').next() == Some("0"));
    let init_requested = args.cluster_init || is_operator_founder;

    // ── Cluster substrate bootstrap (lifted to boatramp_node::cluster, PLAN-node-library N4-B) ────────
    // Identity → startup decision (found / join / resume) → `build_node` (openraft bootstrap +
    // RaftKv) → serving peer mesh (mutual TLS / overlay) → founding bootstrap → scheduled key
    // rotation. The cluster-join authentication, the RaftKv / peer-mesh mutual-TLS posture + the
    // non-loopback empty-trust fail-closed invariant (both phases), and the key-rotation cadence are
    // byte-for-byte the former inline bootstrap — a relocation, not a trust-decision change. The
    // caller resolves the post-KV serve tail below from the returned node.
    let boatramp_node::cluster::ClusterSubstrate {
        node,
        messaging_spill,
    } = boatramp_node::cluster::bootstrap(
        boatramp_node::cluster::ClusterBootstrap {
            config,
            cluster_cfg,
            data_dir: &data_dir,
            durable_kv,
            store_dir_existed,
            cluster_join: args.cluster_join.clone(),
            init_requested,
            cluster_advertise_addr: args.cluster_advertise_addr.clone(),
        },
        &mut options,
    )
    .await?;
    // The control-plane KvStore + messaging are the cluster facades.
    let kv: Arc<dyn KvStore> = node.kv.clone();

    // ── PLAN-serve-single-cluster-parity Stage C: the DEFERRED blob pass ─────────────────────────────
    // The replicated control-plane KV (`kv` = `node.kv`) is now up — a real joined/bootstrapped store.
    // This is the ONLY point sealed `boatramp:` creds can resolve on a cluster, and it is strictly BEFORE
    // `serve_assembled` serves, so no blob backend built with an unresolved/placeholder cred is ever
    // reachable for SERVING. It mirrors the exact single-node (`run`) calls, now fed `node.kv`.
    let serve_cfg = config.serve.clone().unwrap_or_default();
    // Reverse lift #6 — node-level sealed base S3 credential via a `boatramp:` KV-ref. The early
    // (pre-`build_node`) pass built an UNCREDENTIALED base backend for a `boatramp:` ref (it backs only
    // the cross-node messaging payload store `build_node` constructed); here we resolve the sealed cred
    // against `node.kv` and REBUILD the guest-serving backend with it — FAIL CLOSED on a missing key /
    // bad envelope (the `?`), never an unsealed/empty fallback (matching single-node). `env:`/bare/absent
    // base creds were already resolved + built early (unchanged); for them we only RE-RESOLVE the cred
    // (these forms never touch the KV, so this cannot introduce a new failure mode) to hand the SAME
    // source to the cloud minter below, at parity with single-node.
    let base_is_boatramp_ref = serve_cfg.s3_credential.as_ref().is_some_and(|cfg| {
        boatramp_node::s3_credential::boatramp_ref_name(&cfg.secret_access_key).is_some()
    });
    let (built_blobs, base_sealed_credential) = if base_is_boatramp_ref {
        // Build the SEALED serving backend post-KV, mirroring single-node `build_blobs_with_sealed_cred`.
        // `blob_fallback: None` — the cluster path has never wired `[serve.blob_fallback]` (its early
        // build used plain `build_blobs`); keeping it `None` preserves that behavior uniformly.
        build_blobs_with_sealed_cred(
            &base_blob_args,
            serve_cfg.s3_credential.as_ref(),
            None,
            &data_dir,
            kv.clone(),
            config.secrets.as_ref(),
            options.posture.allow_env_secret_refs,
            serve_cfg.blob_notify_tier,
            serve_cfg.blob_notify_account_id.clone(),
        )
        .await?
    } else {
        let cred = match serve_cfg.s3_credential.as_ref() {
            Some(cfg) => {
                let envelope = serve_secrets_envelope(config.secrets.as_ref(), &data_dir)?;
                Some(
                    boatramp_node::s3_credential::resolve_s3_credential(
                        cfg,
                        kv.clone(),
                        envelope,
                        options.posture.allow_env_secret_refs,
                        &boatramp_core::env::SystemEnv,
                    )
                    .await
                    .map_err(|e| Error::S3Ingress(e.to_string()))?,
                )
            }
            None => None,
        };
        (built_blobs, cred)
    };
    // The serving object backend (REBOUND for a `boatramp:` base cred). Feeds the migration boot-scanner
    // below + `serve_assembled`'s `NodeInput.storage`.
    let storage = built_blobs.storage.clone();
    // Seal-messaging residual: BIND the cross-node messaging payload-spill handle to THIS backend — the
    // SAME sealed (post-KV-resolved) serving backend — so a `boatramp:` cluster's payload spill uses the
    // sealed credential exactly like guest serving, NEVER the uncredentialed early backend. For
    // `env:`/bare/absent base creds `built_blobs` is unchanged from the early build, so this binds the
    // identical backend those forms already used (no regression). Done HERE — after the sealed
    // resolution's fail-closed `?` above and BEFORE `serve_assembled` serves / any messaging traffic — so
    // a resolution failure simply never binds (the handle stays fail-closed), consistent with the serve
    // refusing on that failure.
    messaging_spill.bind(storage.clone());
    // The resolved base credential is consumed ONLY by the cloud blob-upload minter wiring below (gated
    // on a `blob-upload-*` cloud feature); discard it explicitly otherwise to keep a non-cloud build
    // warning-free without dropping the fail-closed resolution above.
    #[cfg(not(any(
        feature = "blob-upload-aws",
        feature = "blob-upload-gcs",
        feature = "blob-upload-azure"
    )))]
    let _ = &base_sealed_credential;
    // Reverse lift #4 — per-project blob backends (`[serve.blob_backends]`), resolved against `node.kv`
    // exactly as single-node does. Empty map (the common case) ⇒ no overrides (byte-identical). FAIL
    // CLOSED (invariant 4) inside the builder on a kindless or unresolvable backend — never a silent
    // global fallback. The handler runtime decorates + overlays them on the global default.
    let per_project_blob_backends = build_per_project_blob_backends(
        &serve_cfg.blob_backends,
        kv.clone(),
        config.secrets.as_ref(),
        &data_dir,
        options.posture.allow_env_secret_refs,
    )
    .await?;
    // Multi-zone DNS provider registry (cap-req #27): resolved HERE, the cluster's post-KV seam — the
    // only point a `boatramp:` sealed token ref can unseal against the replicated `node.kv` (same
    // reverse-lift timing as the sealed base S3 credential). `None` ⇒ the single env-seeded path.
    #[cfg(feature = "acme-dns")]
    let dns_registry = resolve_dns_registry(
        &serve_cfg,
        config.secrets.as_ref(),
        &data_dir,
        kv.clone(),
        options.posture.allow_env_secret_refs,
    )
    .await?;
    // Reverse lift #5 — cloud blob-upload minter, wired post-KV from the SAME sealed base cred, at parity
    // with single-node. `serve_assembled` performs the one wiring; `None` ⇒ unchanged (no cloud minter).
    #[cfg(any(
        feature = "blob-upload-aws",
        feature = "blob-upload-gcs",
        feature = "blob-upload-azure"
    ))]
    let cloud_blob_upload = serve_cfg
        .s3_ingress_cloud
        .clone()
        .map(|cloud| CloudBlobUpload {
            blob_args: base_blob_args.clone(),
            cloud,
            // The SAME sealed base credential the serving backend uses (if any), or `None` ⇒ the ambient
            // AWS env chain (unchanged).
            sealed_credential: base_sealed_credential.clone(),
            mint_max_ttl_secs: serve_cfg
                .s3_ingress_mint_max_ttl_secs
                .unwrap_or(boatramp_node::config::DEFAULT_S3_INGRESS_MINT_MAX_TTL_SECS),
            mint_max_bytes: serve_cfg.s3_ingress_mint_max_bytes,
        });
    // ─────────────────────────────────────────────────────────────────────────────────────────────────

    // Migration-safety (Finding-8 rewrite), cluster path — the same non-exiting discipline the
    // single-node path applies: `serve` NEVER re-homes on boot and NEVER exits on a below-version
    // store. A store below the current schema version is served on its EXISTING layout via the
    // data-plane backward-read-compat decorators, so a rolling cluster upgrade is a no-op; the operator
    // re-homes deliberately with `boatramp migrate` (through Raft consensus — idempotent + re-verifying
    // — when they choose to). No founder/joiner can be bricked by a routine binary roll.
    // Feature A: the DEFAULT-project blob scanner over the RAW global object backend (same as the
    // single-node path), so the data-aware collision gate can prove a commingle has no blob footprint.
    let boot_blob_scanner = migrate::StorageBlobScopeScanner::new(storage.clone());
    let boot_blobs: Option<&dyn migrate::BlobScopeScanner> = Some(&boot_blob_scanner);
    match migrate::status(kv.as_ref()).await? {
        migrate::Status::Ready => {}
        migrate::Status::Dual => tracing::warn!(
            "control-plane store is in the dual soak window; the translating blob read-fallback is \
             active. Complete the default-scope re-home (`boatramp sql rehome-default` + `boatramp \
             blob rehome`) then `boatramp migrate --finalize` (verifies blob + libsql first)"
        ),
        migrate::Status::NeedsMigration => {
            if args.auto_migrate {
                // Stage through the cluster (Raft consensus; idempotent + re-verifying) on boot,
                // honoring any armed console-wizard answers, FAILURE-SAFE (never exits). See
                // `auto_migrate_on_boot`.
                auto_migrate_on_boot(kv.as_ref(), boot_blobs).await;
            } else {
                tracing::warn!(
                    "control-plane store is BELOW the current schema version — serving its EXISTING \
                     (un-migrated) layout via backward-read-compat, so a rolling cluster upgrade is a \
                     no-op. Re-home when ready: `boatramp migrate` (reversible with `--abort`) then \
                     `--finalize`."
                );
                log_pending_migration_decisions(kv.as_ref(), boot_blobs).await;
            }
        }
    }
    // Finding-8 migration-safety: a below-version default project's LOCAL libsql databases are served
    // IN PLACE by the open-path resolver — a LOG, not a refusal. Use the run-level `data_dir`
    // PARAMETER — the SAME value `assemble(NodeInput { data_dir: data_dir.as_path(), … })` builds the
    // SQL backend from below — so the scan matches where the DBs live. (A remote sqld binding is a
    // no-op here and stays a documented operator step.)
    default_scope_libsql_notice(config, &data_dir, kv.as_ref()).await;

    // Cluster-wide rate limiting shares the *replicated* RaftKv across nodes. Resolved here into the
    // SharedServe `cluster_rate_limit_kv` input; `serve_assembled` sets it on `options`.
    let cluster_rate_limit_kv: Option<Arc<dyn KvStore>> = config
        .serve
        .as_ref()
        .is_some_and(|s| s.cluster_rate_limit)
        .then(|| kv.clone());

    // The Raft `is_leader` gate (cron firing + both reconcile loops run only on the leader).
    let leader_raft = node.raft.clone();
    let leader_node_id = node.node_id;
    let is_leader: boatramp_server::CronLeaderGate =
        Arc::new(move || boatramp_cluster::raft::is_leader(&leader_raft, leader_node_id));

    // The mesh control hook (`POST /api/cluster/join` + `/rotate-key`): built from the post-
    // `configure_auth` root signer (`options.issuer`), which only exists inside `serve_assembled`, so
    // hand in a builder closure over this node. The join flow mints root-signed member assertions.
    let mesh_node = node.clone();
    let mesh_control_builder: Option<MeshControlBuilder> = Some(Box::new(
        move |opts: &boatramp_server::ServerOptions| -> Arc<dyn boatramp_server::MeshControl> {
            Arc::new(boatramp_node::cluster::ClusterMeshControl {
                node: mesh_node.clone(),
                issuer: opts.issuer.clone(),
            })
        },
    ));

    // Cluster cert refresh (replicated, leader-gated) + the on-demand engine ingredients (cap-req 03).
    // The cert store/envelope are built ONLY for `--tls acme-dns` (so a non-AcmeDns cluster with a
    // misconfigured `[secrets.vault]` does not fail at startup); for every other mode a throwaway
    // `KvCertStore` (no envelope read) fills the field, which the non-AcmeDns serve arm never touches.
    #[cfg(feature = "acme-dns")]
    let (cert_refresh, on_demand) = {
        let cert_raft = node.raft.clone();
        let cert_node_id = node.node_id;
        let is_leader_certs: Arc<dyn Fn() -> bool + Send + Sync> =
            Arc::new(move || boatramp_cluster::raft::is_leader(&cert_raft, cert_node_id));
        if matches!(args.tls, TlsMode::AcmeDns) {
            // Wrap replicated cert private keys at rest when `[secrets]` is set; the envelope is reused
            // to wrap the on-demand ACME account credentials (cap-req 03 #2).
            let cert_envelope = build_cert_envelope(config.secrets.as_ref(), &data_dir)?;
            let cert_store: Arc<dyn boatramp_core::cert::CertStore> = match &cert_envelope {
                Some(envelope) => Arc::new(boatramp_core::cert::KvCertStore::with_envelope(
                    node.kv.clone(),
                    envelope.clone(),
                )),
                None => Arc::new(boatramp_core::cert::KvCertStore::new(node.kv.clone())),
            };
            let on_demand = config
                .serve
                .as_ref()
                .and_then(|s| s.on_demand_tls.clone())
                .map(|cfg| OnDemandBuild {
                    cfg,
                    cert_store: cert_store.clone(),
                    is_leader: is_leader_certs.clone(),
                    account_kv: node.kv.clone(),
                    account_envelope: cert_envelope,
                });
            (
                CertRefresh::Replicated {
                    cert_store,
                    is_leader: is_leader_certs,
                },
                on_demand,
            )
        } else {
            (
                CertRefresh::Replicated {
                    cert_store: Arc::new(boatramp_core::cert::KvCertStore::new(node.kv.clone())),
                    is_leader: is_leader_certs,
                },
                None,
            )
        }
    };

    // Graceful shutdown (Part A, cluster): shut down Raft BEFORE the node-local durable store close —
    // a write/apply after the store is marked closed would lose a committed log/state entry or desync
    // the log vs the state machine (the cluster's correctness boundary). `quiesce_and_close` (inside
    // `serve_assembled`) runs this before the close; `close()` then advances the durable frontier so
    // the next cold open replays an empty WAL range.
    let raft = node.raft.clone();
    let raft_shutdown: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
        Box::pin(async move {
            if let Err(e) = raft.shutdown().await {
                tracing::warn!(error = %e, "cluster: raft shutdown on graceful stop failed");
            } else {
                tracing::info!("cluster: raft shut down on graceful stop");
            }
        });

    // ONE shared serve tail. The forked cluster SUBSTRATE (Raft KV/log, mesh identity + trust, join/
    // bootstrap, key rotation) was built above + migration/default-scope already ran; every genuine
    // cluster-vs-single-node difference below is a SharedServe field. `per_project_blob_backends` + the
    // cloud minter are now POPULATED by the Stage-C deferred blob pass above (reverse lifts #4/#5/#6).
    serve_assembled(SharedServe {
        addr,
        config,
        data_dir,
        args,
        options,
        built_blobs,
        // PLAN-serve-single-cluster-parity Stage C (reverse lift #4): built in the post-KV pass above,
        // resolved against the replicated control-plane KV (empty map ⇒ no overrides, unchanged).
        per_project_blob_backends,
        kv,
        kv_handle: durable_kv_handle,
        close_deadline: kv_close_deadline,
        is_leader,
        node_id: node.node_id,
        messaging: Some(node.messaging.clone()),
        // Raft cluster = single-writer over a node-local store; no shared-mode authz guard.
        shared_authz: None,
        cluster_rate_limit_kv,
        deployment: boatramp_server::s3_ingress::config::Deployment::MultiNode,
        registry_fence: None,
        mesh_control_builder,
        // `None` ⇒ the cluster "serving public traffic" startup log.
        startup_blob_backend: None,
        #[cfg(feature = "acme-dns")]
        cert_refresh,
        #[cfg(feature = "acme-dns")]
        on_demand,
        // Multi-zone DNS provider registry (cap-req #27): resolved in the post-KV pass above against the
        // replicated control-plane KV; `None` ⇒ the single env-seeded provider path.
        #[cfg(feature = "acme-dns")]
        dns_registry,
        // Cloud blob-upload minter (reverse lift #5): built in the post-KV pass above from the sealed
        // base cred; `None` ⇒ unchanged (no cloud minter configured).
        #[cfg(any(
            feature = "blob-upload-aws",
            feature = "blob-upload-gcs",
            feature = "blob-upload-azure"
        ))]
        cloud_blob_upload,
        raft_shutdown: Some(raft_shutdown),
        on_pre_close: None,
        on_post_close: None,
    })
    .await
}

/// How the STATIC (wildcard/domain) cert set is refreshed by the unified AcmeDns serve arm — the
/// Pair-1 consolidation seam. Used by BOTH the init pass and the 6h renewal loop.
#[cfg(feature = "acme-dns")]
#[derive(Clone)]
enum CertRefresh {
    /// Single-node: obtain + cache each cert on the local FILESYSTEM (`obtain_all`). One node, so
    /// every pass issues directly (always the leader); the DNS-reconcile gate is `|| true`.
    Local,
    /// Cluster: the leader issues + stores each cert in the REPLICATED cert store; every node loads
    /// whatever is stored (`cluster_refresh_certs`, leader-gated). A follower awaiting the leader sees
    /// an empty set and serves nothing yet (unless on-demand fronts it); the reconcile gate is the
    /// Raft `is_leader`.
    #[cfg(feature = "cluster")]
    Replicated {
        cert_store: Arc<dyn boatramp_core::cert::CertStore>,
        is_leader: Arc<dyn Fn() -> bool + Send + Sync>,
    },
}

#[cfg(feature = "acme-dns")]
impl CertRefresh {
    /// One refresh pass over `domains`: issue (or load) the static certs, returning the `(SNI, cert)`
    /// entries to serve. Shared by the init pass and the renewal loop.
    async fn run(
        &self,
        domains: &[String],
        base: &boatramp_acme::acme::CertRequest,
        provider: &Arc<dyn boatramp_acme::dns::DnsProvider>,
        cache: &Path,
        // Concept-1 per-domain challenge routing (CHANGE 2): picks DNS-01 or TLS-ALPN-01 per domain.
        control_plane: &crate::acme_dns::ControlPlaneTls,
        // P1 rate-limit awareness: the shared per-domain obtain cooldown (same instance across the init
        // pass + the renewal loop), threaded into the per-domain obtain.
        cooldown: &crate::acme_dns::CertCooldown,
    ) -> Result<Vec<(String, boatramp_acme::acme::IssuedCert)>> {
        // A fresh obtain budget per pass (MEDIUM-2 flood backstop): the init pass, the deferred
        // TLS-ALPN-01 pass, and each renewal pass each get their own cap. The cooldown, by contrast,
        // is the shared cross-pass instance. Bundle both into the obtain context.
        let budget = crate::acme_dns::ObtainBudget::new(crate::acme_dns::MAX_OBTAINS_PER_PASS);
        let limits = crate::acme_dns::ObtainLimits {
            cooldown: Some(cooldown),
            budget: Some(&budget),
        };
        match self {
            Self::Local => {
                obtain_all(
                    domains,
                    base,
                    provider.as_ref(),
                    cache,
                    control_plane,
                    limits,
                )
                .await
            }
            #[cfg(feature = "cluster")]
            Self::Replicated {
                cert_store,
                is_leader,
            } => {
                cluster_refresh_certs(
                    cert_store,
                    domains,
                    is_leader(),
                    provider,
                    base,
                    cache,
                    control_plane,
                    limits,
                )
                .await
            }
        }
    }

    /// The leader gate for the custom-domain DNS reconcile loop: single-node is always the sole writer
    /// (`|| true`); a cluster gates on the Raft leader so only one node ever writes a zone.
    fn reconcile_gate(&self) -> Arc<dyn Fn() -> bool + Send + Sync> {
        match self {
            Self::Local => Arc::new(|| true),
            #[cfg(feature = "cluster")]
            Self::Replicated { is_leader, .. } => is_leader.clone(),
        }
    }
}

/// The single-node on-demand-TLS build decision (anti-inert guard). The per-SNI engine is built only
/// for `--tls acme-dns` AND an enabled `[serve.on_demand_tls]`. Extracted so the decision that was once
/// silently hardcoded to "never" — a `None` handed to `spawn_listeners` on the single-node path — is
/// unit-tested and can never regress back to inert.
#[cfg(feature = "acme-dns")]
fn single_node_on_demand_enabled(
    tls: TlsMode,
    cfg: Option<&boatramp_node::config::OnDemandTlsConfig>,
) -> bool {
    matches!(tls, TlsMode::AcmeDns) && cfg.is_some_and(|c| c.enabled)
}

/// Whether an enabled `[serve.on_demand_tls]` is inert because the node does not serve
/// `--tls acme-dns` (the only mode that builds the per-SNI engine): the startup WARN's condition.
#[cfg(feature = "acme-dns")]
fn on_demand_enabled_but_inert(
    tls: TlsMode,
    cfg: Option<&boatramp_node::config::OnDemandTlsConfig>,
) -> bool {
    cfg.is_some_and(|c| c.enabled) && !matches!(tls, TlsMode::AcmeDns)
}

/// Whether an empty STATIC cert set is fatal for the AcmeDns serve arm: it is, UNLESS something else
/// serves certificates — an on-demand engine issuing per SNI, or explicit `[serve.cert_sources]`.
/// This preserves the cluster follower-awaiting-leader semantics (nothing else to serve ⇒ bail with
/// `NoCertsYet`) while allowing a node served purely on-demand or by its cert sources.
#[cfg(feature = "acme-dns")]
fn no_static_certs_is_fatal(entries_empty: bool, has_other_source: bool) -> bool {
    entries_empty && !has_other_source
}

/// Whether `--tls acme-dns` must refuse to start for want of static names. The ONE rule the up-front
/// check shares with [`no_static_certs_is_fatal`]: static `--acme-domain` names are optional when an
/// on-demand engine (`[serve.on_demand_tls]` enabled) or explicit `[serve.cert_sources]` serve
/// certificates — a pure on-demand node has zero static names.
#[cfg(feature = "acme-dns")]
fn acme_dns_needs_static_names(
    no_static_names: bool,
    on_demand_enabled: bool,
    has_cert_sources: bool,
) -> bool {
    no_static_names && !on_demand_enabled && !has_cert_sources
}

/// The ingredients the unified AcmeDns serve arm needs to build the on-demand per-SNI engine (cap-req
/// 03) where the DNS provider is in scope. Single-node: a `KvCertStore` over the control-plane `kv` +
/// an always-`|| true` leader; cluster: the replicated cert store + the Raft leader (the SAME
/// `cert_store`/`is_leader` the `Replicated` refresh uses). `None` ⇒ no on-demand issuance.
#[cfg(feature = "acme-dns")]
struct OnDemandBuild {
    cfg: boatramp_node::config::OnDemandTlsConfig,
    cert_store: Arc<dyn boatramp_core::cert::CertStore>,
    is_leader: Arc<dyn Fn() -> bool + Send + Sync>,
    account_kv: Arc<dyn boatramp_core::kv::KvStore>,
    account_envelope: Option<Arc<dyn boatramp_core::envelope::KeyEnvelope>>,
}

/// The cloud blob-upload minter wiring (M4), carried as a SharedServe input so the single-node path
/// (today) and the sequenced cluster lift (Stage C) share ONE wiring site in `serve_assembled`.
#[cfg(any(
    feature = "blob-upload-aws",
    feature = "blob-upload-gcs",
    feature = "blob-upload-azure"
))]
struct CloudBlobUpload {
    blob_args: BlobArgs,
    cloud: boatramp_node::config::S3IngressCloud,
    sealed_credential: Option<boatramp_node::s3_credential::SealedS3Credential>,
    mint_max_ttl_secs: u64,
    mint_max_bytes: Option<u64>,
}

/// One leader-gated refresh pass: per domain, the leader issues (live CA, via
/// `obtain_or_load`) + stores; every node loads the stored cert. Returns the
/// `(domain, cert)` entries to serve.
// The cooldown + budget are already bundled into `limits`; the remaining args (cert store, domain
// set, leader flag, and the 4-part obtain context: provider/base/cache/control_plane) are each owned
// by a different binding at the one call site (`CertRefresh::run`), so a further wrapper struct would
// ripple into the single-node path without aiding readability. Mirrors `serve_acme_dns`'s allow.
#[allow(clippy::too_many_arguments)]
#[cfg(all(feature = "cluster", feature = "acme-dns"))]
async fn cluster_refresh_certs(
    cert_store: &Arc<dyn boatramp_core::cert::CertStore>,
    domains: &[String],
    is_leader: bool,
    provider: &Arc<dyn boatramp_acme::dns::DnsProvider>,
    base: &boatramp_acme::acme::CertRequest,
    cache: &Path,
    control_plane: &crate::acme_dns::ControlPlaneTls,
    limits: crate::acme_dns::ObtainLimits<'_>,
) -> Result<Vec<(String, boatramp_acme::acme::IssuedCert)>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // The `issue` closure yields a *typed* error (`acme_dns::Error`); the
    // refresh itself fails with `cluster_tls::Error`, propagated via `?` into
    // our `ClusterTls` variant. (See `cluster_tls::refresh_entries` — its `Fut`
    // output bound must accept this typed error, not a boxed dynamic one.)
    let entries = crate::cluster_tls::refresh_entries(
        cert_store.as_ref(),
        domains,
        is_leader,
        now,
        |domain| {
            // Pick this domain's Concept-1 solver (DNS-01 or TLS-ALPN-01) BEFORE the `async move` — it
            // owns an `Arc` (the challenge cache), so it crosses the boundary (CHANGE 2).
            let solver = control_plane.solver_for(&domain);
            let (provider, base, cache) = (provider.clone(), base.clone(), cache.to_path_buf());
            // Own the rate-limit context for this per-domain future (the leader may issue several
            // concurrently): clone the shared cooldown + the per-pass budget (both cheap Arc clones).
            let cooldown = limits.cooldown.cloned();
            let budget = limits.budget.cloned();
            async move {
                let limits = crate::acme_dns::ObtainLimits {
                    cooldown: cooldown.as_ref(),
                    budget: budget.as_ref(),
                };
                match crate::acme_dns::obtain_or_load_with(
                    &domain,
                    &base,
                    provider.as_ref(),
                    &cache,
                    solver,
                    limits,
                )
                .await
                {
                    Ok(issued) => Ok::<_, crate::acme_dns::Error>(
                        crate::cluster_tls::issued_to_stored(&issued, now),
                    ),
                    // Log the obtain outcome at the right level while the TYPED error is still
                    // visible (`ensure_cert` stringifies it into `CertError::Issue`). An expected
                    // cooldown/budget defer is info (LOW-5 — mirrors `collect_obtained`); a genuine
                    // obtain failure is a warn. `ensure_cert` then keeps serving any still-valid
                    // *stored* cert; only a domain with no valid cert anywhere reaches
                    // `refresh_entries`' skip.
                    Err(e) => {
                        match &e {
                            crate::acme_dns::Error::Quarantined {
                                retry_after_secs, ..
                            } => tracing::info!(
                                %domain,
                                retry_after_secs,
                                "cluster-tls: obtain cooling down after a recent failure; deferring \
                                 (any still-valid stored cert keeps serving)"
                            ),
                            crate::acme_dns::Error::ObtainDeferred { .. } => tracing::info!(
                                %domain,
                                "cluster-tls: per-pass obtain cap reached; deferring (any still-valid \
                                 stored cert keeps serving)"
                            ),
                            other => tracing::warn!(
                                %domain,
                                error = %other,
                                "cluster-tls: control-plane cert obtain FAILED; will retry next pass \
                                 (any still-valid stored cert keeps serving)"
                            ),
                        }
                        Err(e)
                    }
                }
            }
        },
    )
    .await?;
    Ok(entries)
}

/// Parse the `--acme-dns-provider` value into a provider kind, using the
/// `ValueEnum` spellings + aliases so **every** built-in provider (all ten) is
/// selectable at serve time — exactly as for the `dns` subcommand (the old
/// hand-rolled match knew only four). `pub(crate)` so the `dns-publish` serve-wiring
/// ([`crate::dns_publish_serve`]) reuses the SAME provider-name grammar (cap-req #25).
#[cfg(feature = "acme-dns")]
pub(crate) fn parse_dns_provider(value: &str) -> Result<crate::acme_dns::DnsProviderKind> {
    use clap::ValueEnum;
    crate::acme_dns::DnsProviderKind::from_str(value, true)
        .map_err(|_| Error::UnknownDnsProvider(value.to_string()))
}

/// Populate the explicit per-name cert SOURCES (`[serve.cert_sources]`, cert-acquisition P2) once
/// (awaited, so a BYOCert / reachable source is ready before serving), then keep them fresh on a
/// background loop — BYOCert hot-reload + DNS-01 renewal — INDEPENDENT of the `--acme-domain` batch
/// (the P1 isolation guarantee; one source's failure never touches another). Returns the shared
/// hot-swappable handle both `--tls` serve paths layer in front of their node-default resolver.
/// Shared by `serve_acme` and `serve_acme_dns` (one loop, not mirrored per path).
#[cfg(feature = "acme-dns")]
async fn init_and_spawn_explicit(
    explicit: crate::acme_dns::ExplicitCertSources,
    provider: Arc<dyn boatramp_acme::dns::DnsProvider>,
    base: boatramp_acme::acme::CertRequest,
    cache: std::path::PathBuf,
    interval: std::time::Duration,
) -> crate::acme_dns::NodeCertSource {
    use crate::acme_dns::{CertCooldown, MAX_OBTAINS_PER_PASS, ObtainBudget, ObtainLimits};
    tracing::info!(
        sources = ?explicit.names(),
        "cert-sources: initial obtain/load of the explicit, independent per-name sources"
    );
    // One shared cooldown spanning the init pass + the loop (P1 rate-limit awareness).
    let cooldown = CertCooldown::new();
    let init_budget = ObtainBudget::new(MAX_OBTAINS_PER_PASS);
    explicit
        .refresh(
            provider.as_ref(),
            &base,
            &cache,
            ObtainLimits {
                cooldown: Some(&cooldown),
                budget: Some(&init_budget),
            },
        )
        .await;
    let node = explicit.node_source();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let budget = ObtainBudget::new(MAX_OBTAINS_PER_PASS);
            explicit
                .refresh(
                    provider.as_ref(),
                    &base,
                    &cache,
                    ObtainLimits {
                        cooldown: Some(&cooldown),
                        budget: Some(&budget),
                    },
                )
                .await;
        }
    });
    node
}

/// Serve HTTPS with ACME **DNS-01** certificates (wildcards included) — the ONE handler for single-
/// node AND cluster (the Pair-1 consolidation of the old `serve_acme_dns` + `serve_cluster_acme_dns`).
/// Obtains each `--acme-domain` (and, with `--acme-wildcard-preview`, its `*.deploy.<domain>`) via the
/// configured DNS provider, serves them by SNI, renews in the background, and — when `on_demand` is set
/// — fronts per-SNI on-demand issuance (cap-req 03) through ONE shared engine (edge resolver + opted-in
/// listeners). `cert_refresh` drives the static set: `Local` on single-node (filesystem `obtain_all`),
/// `Replicated` on a cluster (the leader-gated replicated store). The live CA + DNS round-trip is the
/// integration seam (validated against a Pebble/staging directory + real zone).
#[cfg(feature = "acme-dns")]
#[allow(clippy::too_many_arguments)]
async fn serve_acme_dns(
    args: &ServeArgs,
    addr: SocketAddr,
    deploy: DeployStore,
    auth: boatramp_server::Auth,
    handlers: boatramp_server::HandlerRuntime,
    options: boatramp_server::ServerOptions,
    cert_refresh: CertRefresh,
    on_demand: Option<OnDemandBuild>,
    // The multi-zone DNS provider registry (`[serve.dns_providers]`, cap-req #27). `Some` ⇒ it IS the
    // DNS provider (routing every `_acme-challenge` write by the certificate's owner name to the
    // longest-suffix zone); `None` ⇒ the single env-seeded provider (`--acme-dns-provider`), unchanged.
    dns_registry: Option<Arc<boatramp_acme::routing::RoutingDnsProvider>>,
    // Host-owned inbound-TCP listeners whose spawn was deferred here (cap-req 03 #4) so they can share
    // the on-demand engine built below. Spawned once the resolver exists.
    #[cfg(feature = "tcp-listener")] listeners: &std::collections::BTreeMap<
        String,
        boatramp_node::config::ListenerConfig,
    >,
    // Concept-1 per-control-plane-domain challenge overrides (`[serve.control_plane_tls]`, CHANGE 2):
    // lets each `--acme-domain` be obtained via DNS-01 or TLS-ALPN-01. Empty ⇒ every domain uses the
    // `--tls acme-dns` default (DNS-01); the common path is unchanged.
    control_plane_tls: &[boatramp_node::config::ControlPlaneDomainTls],
    // cert-acquisition P2: the per-name independent cert SOURCES (`[serve.cert_sources]` — BYOCert +
    // isolated DNS-01), layered in front of the edge resolver. Empty ⇒ no P2 wiring (unchanged edge).
    cert_sources: &std::collections::BTreeMap<String, boatramp_node::config::CertSourceConfig>,
    // AC-3: the per-node Anycast QUIC Connection-ID node id (routable CIDs) + whether to advertise h3.
    #[cfg(feature = "http3")] anycast_node_id: Option<u8>,
    #[cfg(feature = "http3")] advertise_h3: bool,
) -> Result<()> {
    use boatramp_acme::acme::CertRequest;
    use std::time::Duration;

    if acme_dns_needs_static_names(
        args.acme_domain.is_empty(),
        on_demand.as_ref().is_some_and(|od| od.cfg.enabled),
        !cert_sources.is_empty(),
    ) {
        return Err(Error::NoAcmeDomainDns);
    }
    boatramp_node::tls::install_crypto_provider();

    // cap-req #27: when `[serve.dns_providers]` is configured the registry IS the provider (per-zone
    // routing for every challenge write); otherwise the single env-seeded provider path is unchanged.
    let provider: Arc<dyn boatramp_acme::dns::DnsProvider> = match dns_registry {
        Some(registry) => {
            tracing::info!(
                zones = ?registry.zones(),
                "acme-dns: using the multi-zone [serve.dns_providers] registry for DNS-01 (cap-req #27)",
            );
            registry
        }
        None => {
            let kind = parse_dns_provider(&args.acme_dns_provider)?;
            crate::acme_dns::build_provider(kind).await?.into()
        }
    };
    // On-demand per-SNI issuance (cap-req 03): build the engine HERE, where the ACME DNS provider is in
    // hand (so a `dns-01` challenge works), from the ingredients the serve path chose (single-node: a
    // KvCertStore over the local kv + an always-`|| true` leader; cluster: the replicated store + the
    // Raft leader). `on_demand_engine` is held for the whole serve; `on_demand_resolver` is its edge
    // resolver, composed with the static resolver at every config (re)build below.
    let on_demand_engine: Option<Arc<crate::on_demand_tls::OnDemandTls>> = on_demand
        .and_then(|od| {
            crate::on_demand_tls::from_serve_config(
                &od.cfg,
                deploy.clone(),
                od.cert_store,
                od.is_leader,
                Some(provider.clone()),
                od.account_kv,
                od.account_envelope,
                args.acme_ca_cert.clone(),
            )
        })
        .map(Arc::new);
    // No engine on this node (on-demand disabled or absent): clear the per-zone cap an earlier run
    // published, so `domain ls` shows none (a running engine publishes, and re-publishes, its own).
    if on_demand_engine.is_none() {
        let kv = deploy.kv().clone();
        tokio::spawn(async move {
            crate::on_demand_tls::publish_zone_cap(kv.as_ref(), None).await;
        });
    }
    // Pre-warm (v0.79.0): load every stored, still-authorized on-demand cert into the serving cache
    // BEFORE the edge accepts a connection, so a restart never fails the first handshake for a name
    // that already has a cert.
    if let Some(engine) = &on_demand_engine {
        // The names the static set and the explicit cert sources serve are never the on-demand
        // engine's: it must not issue, adopt, renew or delete their certs (on a cluster they share the
        // replicated `cert/` keyspace). Set before the pre-warm and before any handshake.
        engine.exclude_names(
            crate::acme_dns::server_domains(&args.acme_domain, args.acme_wildcard_preview)
                .into_iter()
                .chain(cert_sources.keys().cloned()),
        );
        let loaded = engine.prewarm().await;
        tracing::info!(
            target: "boatramp::acme",
            loaded,
            "on-demand TLS: pre-warmed the stored certs into the serving cache"
        );
    }
    // The public EDGE resolver (unscoped — fronts every verified domain). Listeners mint their own
    // PROJECT-SCOPED resolvers from the shared engine inside `spawn_listeners` (Finding B).
    let on_demand_resolver = on_demand_engine.as_ref().map(|e| e.resolver());
    // Concept-1 per-control-plane-domain challenge routing (CHANGE 2): the node-wide `--tls acme-dns`
    // default (DNS-01) + the `[serve.control_plane_tls]` overrides + the shared TLS-ALPN-01 challenge
    // cache the `:443` edge serves. `node_challenge` is `Some` (the edge serves the `acme-tls/1`
    // challenge) ONLY when some control-plane domain uses TLS-ALPN-01 — otherwise the common DNS-01 edge
    // is byte-for-byte unchanged. SEPARATE from `on_demand_resolver` (Concept 2).
    let control_plane = crate::acme_dns::ControlPlaneTls::from_overrides(control_plane_tls);
    let node_challenge: Option<Arc<crate::on_demand_tls::CertCache>> = control_plane
        .any_tls_alpn()
        .then(|| control_plane.challenge_cache().clone());
    let base = CertRequest {
        directory_url: args.acme_directory.clone(),
        contact_email: args.acme_contact.clone(),
        domains: Vec::new(),
        dns_ttl: 60,
        propagation_wait: Duration::from_secs(args.acme_propagation_wait_secs),
        propagation_poll_interval: Duration::from_secs(args.acme_propagation_poll_interval_secs),
        timeout: Duration::from_secs(120),
        extra_root_ca: args.acme_ca_cert.clone(),
    };
    let domains = crate::acme_dns::server_domains(&args.acme_domain, args.acme_wildcard_preview);
    let cache = args.acme_cache.clone();
    // ONE shared per-domain obtain cooldown (cert-acquisition P1 — rate-limit awareness), used by the
    // init pass, the deferred TLS-ALPN-01 pass, and the renewal loop alike, so a failing name's
    // backoff window spans all of them. Cheap `Arc` clone.
    let cert_cooldown = crate::acme_dns::CertCooldown::new();

    // cert-acquisition P2: parse `[serve.cert_sources]` into the explicit, independent per-name sources
    // (BYOCert + isolated DNS-01), populate them once (awaited) + on their OWN background loop —
    // INDEPENDENT of the `--acme-domain` batch (isolation). The shared handle is layered in FRONT of
    // the edge resolver below via the builders' `explicit` param. `None` ⇒ no sources ⇒ the edge is
    // byte-for-byte unchanged. The sources route DNS-01 through the SAME `provider` (zone-routed).
    let explicit_node: Option<crate::acme_dns::NodeCertSource> =
        match crate::acme_dns::ExplicitCertSources::from_config(cert_sources) {
            Some(explicit) => Some(
                init_and_spawn_explicit(
                    explicit,
                    provider.clone(),
                    base.clone(),
                    cache.clone(),
                    Duration::from_secs(6 * 3600),
                )
                .await,
            ),
            None => None,
        };

    // Initial pass: obtain/load the static set (cluster: the leader issues + stores; every node loads).
    // CHANGE 2: a TLS-ALPN-01 control-plane domain CANNOT be obtained before the `:443` edge is up (the
    // CA validates by connecting to it), so the initial pass obtains only the DNS-01 domains here; the
    // TLS-ALPN-01 ones are obtained by a deferred pass once the edge is accepting (below). With no
    // TLS-ALPN-01 override, `init_domains == domains` and this is the unchanged single-pass init.
    let init_domains: Vec<String> = domains
        .iter()
        .filter(|d| !control_plane.uses_tls_alpn(d))
        .cloned()
        .collect();
    let entries = cert_refresh
        .run(
            &init_domains,
            &base,
            &provider,
            &cache,
            &control_plane,
            &cert_cooldown,
        )
        .await?;
    // An empty static set with NO on-demand engine means there is nothing to serve yet — the cluster
    // follower "awaiting the leader to issue" semantics (preserved). With an on-demand engine, serve
    // purely on-demand (per-SNI issuance fronts the empty static set). A pending TLS-ALPN-01 control-
    // plane domain is likewise not-yet-fatal: the deferred pass fills it in once the edge is up.
    if no_static_certs_is_fatal(
        entries.is_empty() && !control_plane.any_tls_alpn(),
        on_demand_engine.is_some() || explicit_node.is_some(),
    ) {
        return Err(Error::NoCertsYet);
    }
    // Build the node's CONTROL-PLANE cert source (Concept 1) ONCE: parse the obtained `--acme-domain`
    // set into one `Arc<SniCertResolver>` and wrap it in a live, hot-swappable `NodeCertSource`. The
    // `:443` edge config below is built from the SAME resolver, and the renewal loop swaps a fresh set
    // into this handle (AND reloads the edge) — so a `use_node_cert` listener always serves the exact
    // cert the edge serves, never a stale snapshot. This is deliberately SEPARATE from the Concept-2
    // on-demand engine (`on_demand_resolver`), which ISSUES certs for OTHER (tenant) domains.
    let static_resolver = crate::acme_dns::sni_resolver(entries)?;
    let node_certs = crate::acme_dns::NodeCertSource::new(static_resolver.clone());
    // Deferred listener spawn (cap-req 03 #4): now that the on-demand engine + the node control-plane
    // cert source exist, bind the host-owned inbound-TCP listeners. A `use_node_cert` listener serves
    // the node control-plane cert (Concept 1) from `node_certs`; an `on_demand` listener issues per-SNI
    // through the SAME shared engine (Concept 2, one budget, one certreq single-flight).
    // `on_demand_engine` is `None` when on-demand TLS is disabled, so listeners then serve only their
    // own static cert, exactly as the non-AcmeDns path would.
    #[cfg(feature = "tcp-listener")]
    spawn_listeners(
        listeners,
        &options.posture,
        &handlers,
        &deploy,
        on_demand_engine.clone(),
        Some(node_certs.clone()),
    );
    // HTTP/3: when enabled, stand up a QUIC endpoint sharing the same certs (hot-swapped on renewal
    // below). When on-demand TLS is enabled, the config composes the static certs with the per-SNI
    // on-demand resolver (cap-req 03); otherwise it is the static resolver alone (`_maybe(_, None)`).
    // Built from the SHARED `static_resolver` so the edge and `node_certs` are the one source of truth.
    #[cfg(feature = "http3")]
    let (config, h3_endpoint) = if args.http3 {
        let (tcp, h3) = crate::acme_dns::build_server_configs_maybe_from_resolver(
            static_resolver.clone(),
            on_demand_resolver.clone(),
            node_challenge.clone(),
            explicit_node.as_ref(),
        );
        let endpoint = boatramp_server::http3_endpoint(
            addr,
            boatramp_server::quinn_server_config(h3)?,
            anycast_node_id,
        )?;
        (tcp, Some(endpoint))
    } else {
        (
            crate::acme_dns::build_server_config_maybe_from_resolver(
                static_resolver.clone(),
                on_demand_resolver.clone(),
                node_challenge.clone(),
                explicit_node.as_ref(),
            ),
            None,
        )
    };
    #[cfg(not(feature = "http3"))]
    let config = crate::acme_dns::build_server_config_maybe_from_resolver(
        static_resolver.clone(),
        on_demand_resolver.clone(),
        node_challenge.clone(),
        explicit_node.as_ref(),
    );
    let mut tls = boatramp_server::ReloadableTls::new(config);
    // The on-demand pre-handshake hook: an authorized name's stored cert (or one issued within
    // `handshake_wait_secs`) is ready before the resolver runs, so the FIRST handshake succeeds.
    // The engine skips the names the static set and the explicit cert sources serve (see
    // `exclude_names` above), so their handshakes are never held.
    if let Some(engine) = &on_demand_engine {
        tls = tls.with_sni_prepare(engine.clone());
    }

    // Background cert task: (1) a DEFERRED initial pass that obtains the TLS-ALPN-01 control-plane
    // domains once the `:443` edge is accepting (CHANGE 2 — they can't validate before the edge is up),
    // then (2) the 6h renewal loop. Both re-run the refresh, hot-swap the shared node control-plane cert
    // source (reaching `use_node_cert` listeners live), AND reload the served edge config (TCP + h3) via
    // the ONE `refresh_and_reload_edge` helper, so the edge and the listeners never diverge.
    {
        let (
            tls,
            provider,
            base,
            cache,
            domains,
            on_demand_resolver,
            renew_refresh,
            node_certs,
            control_plane,
            node_challenge,
        ) = (
            tls.clone(),
            provider.clone(),
            base.clone(),
            cache.clone(),
            domains.clone(),
            on_demand_resolver.clone(),
            cert_refresh.clone(),
            node_certs.clone(),
            control_plane.clone(),
            node_challenge.clone(),
        );
        // Share the per-domain obtain cooldown into the renewal task (same backoff window as init).
        let cooldown_renew = cert_cooldown.clone();
        // cert-acquisition P2: the explicit per-name source handle (its own loop refreshes it; the
        // edge rebuild here just re-wraps it in front so a `cert_sources` name keeps being served).
        let explicit_renew = explicit_node.clone();
        #[cfg(feature = "http3")]
        let h3_renew = h3_endpoint.clone();
        tokio::spawn(async move {
            // (1) Deferred initial TLS-ALPN-01 pass. The CA validates TLS-ALPN-01 by connecting to the
            // node's own `:443` edge, which binds in `serve_router_over_tls` (spawned ~now) — so wait
            // for it to accept, then run the FULL refresh once (DNS-01 domains load from cache; the
            // TLS-ALPN-01 ones obtain against the now-live edge) and reload. Skipped entirely when no
            // control-plane domain uses TLS-ALPN-01 (the common path is unchanged).
            if control_plane.any_tls_alpn() {
                wait_until_listening(addr).await;
                refresh_and_reload_edge(
                    &renew_refresh,
                    &domains,
                    &base,
                    &provider,
                    &cache,
                    &control_plane,
                    &cooldown_renew,
                    &node_certs,
                    &tls,
                    &on_demand_resolver,
                    &node_challenge,
                    explicit_renew.as_ref(),
                    #[cfg(feature = "http3")]
                    &h3_renew,
                )
                .await;
            }
            // (2) Periodic renewal (both DNS-01 and TLS-ALPN-01; the edge is up for the latter now).
            loop {
                tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
                refresh_and_reload_edge(
                    &renew_refresh,
                    &domains,
                    &base,
                    &provider,
                    &cache,
                    &control_plane,
                    &cooldown_renew,
                    &node_certs,
                    &tls,
                    &on_demand_resolver,
                    &node_challenge,
                    explicit_renew.as_ref(),
                    #[cfg(feature = "http3")]
                    &h3_renew,
                )
                .await;
            }
        });
    }

    // Custom-domain DNS reconcile (capability #24 Stage 6): leader-gated with the SAME gate the cert
    // refresh uses (single-node `|| true`; cluster the Raft leader) so only one node ever writes a
    // zone — no split-brain double-writes. Opt-in via `--dns-target`; unset leaves this inert and
    // `dns configure-domain` remains the manual, one-shot path.
    if let Some(target) = args.dns_target.as_deref() {
        let gate = cert_refresh.reconcile_gate();
        crate::acme_dns::spawn_dns_reconcile(
            deploy.clone(),
            provider.clone(),
            // The ledger's provider label: the adapter's own stable name (`routing` for the cap-req #27
            // multi-zone registry; the adapter name otherwise). Cosmetic — retract uses `provider`
            // directly, not a name lookup.
            provider.name().to_string(),
            crate::dns::parse_target(target),
            args.dns_reconcile_ttl,
            move || gate(),
            Duration::from_secs(args.dns_reconcile_tick_secs),
        );
    }

    tracing::info!(%addr, domains = ?domains, "serving HTTPS (ACME DNS-01)");
    serve_router_over_tls(
        addr,
        tls,
        (deploy, auth, handlers, options),
        #[cfg(feature = "http3")]
        h3_endpoint,
        #[cfg(feature = "http3")]
        advertise_h3,
    )
    .await
}

/// Obtain (or load) every domain's cert via its Concept-1 solver (DNS-01 or TLS-ALPN-01, CHANGE 2),
/// returning `(SNI-pattern, cert)` pairs.
/// Run `obtain` for every domain, collecting the successes. **ISOLATION (cert-acquisition P1):** a
/// per-domain failure is logged and SKIPPED — it never aborts the set, so every succeeding domain's
/// cert is still returned and served. (The old `?` in the obtain loop aborted the whole set the moment
/// one domain failed — the batch-poisoning outage: one un-validatable mesh-only name dropped all 9
/// public vhosts.) A `Quarantined` outcome is an expected cooldown skip (info); any other error is a
/// warn. Generic over the obtain fn so the isolation is unit-testable without a live CA.
#[cfg(feature = "acme-dns")]
async fn collect_obtained<F, Fut>(
    domains: &[String],
    mut obtain: F,
) -> Vec<(String, boatramp_acme::acme::IssuedCert)>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<
            Output = std::result::Result<boatramp_acme::acme::IssuedCert, crate::acme_dns::Error>,
        >,
{
    let mut entries = Vec::with_capacity(domains.len());
    for domain in domains {
        match obtain(domain.clone()).await {
            Ok(cert) => entries.push((domain.clone(), cert)),
            Err(crate::acme_dns::Error::Quarantined {
                retry_after_secs, ..
            }) => {
                tracing::info!(
                    domain,
                    retry_after_secs,
                    "control-plane cert obtain cooling down after a recent failure; skipping this \
                     pass and serving the other domains"
                );
            }
            Err(crate::acme_dns::Error::ObtainDeferred { .. }) => {
                tracing::info!(
                    domain,
                    "control-plane cert obtain deferred — this pass hit its global obtain cap; \
                     skipping this pass and serving the other domains (retries next pass)"
                );
            }
            Err(err) => {
                tracing::warn!(
                    domain,
                    error = %err,
                    "control-plane cert obtain FAILED; skipping this domain and serving the others \
                     (will retry after the cooldown window)"
                );
            }
        }
    }
    entries
}

#[cfg(feature = "acme-dns")]
async fn obtain_all(
    domains: &[String],
    base: &boatramp_acme::acme::CertRequest,
    provider: &dyn boatramp_acme::dns::DnsProvider,
    cache: &Path,
    control_plane: &crate::acme_dns::ControlPlaneTls,
    limits: crate::acme_dns::ObtainLimits<'_>,
) -> Result<Vec<(String, boatramp_acme::acme::IssuedCert)>> {
    // Each domain obtained independently (continue-on-failure) + cooldown/budget-gated. `async move`
    // gives the per-domain future ownership of `domain`; the other args are `Copy` `&`-refs (and
    // `limits` is itself `Copy`) whose referents outlive the sequential awaits in `collect_obtained`.
    Ok(collect_obtained(domains, |domain| async move {
        crate::acme_dns::obtain_or_load_with(
            &domain,
            base,
            provider,
            cache,
            control_plane.solver_for(&domain),
            limits,
        )
        .await
    })
    .await)
}

/// One cert refresh-and-serve pass shared by the deferred initial TLS-ALPN-01 pass AND the 6h renewal
/// loop (CHANGE 2 — consolidated so the edge-reload logic lives in ONE place): run the refresh over the
/// FULL `domains` set (DNS-01 ones load from cache, TLS-ALPN-01 ones obtain against the live `:443`
/// edge), then — on a non-empty result — hot-swap the shared `node_certs` handle FIRST (so every
/// `use_node_cert` listener serves the fresh control-plane cert on its next handshake) and rebuild +
/// reload the `:443` edge config (TCP + h3) from the SAME resolver. An empty result (a cluster follower
/// awaiting the leader) or an error is logged and left for the next tick.
#[cfg(feature = "acme-dns")]
#[allow(clippy::too_many_arguments)]
async fn refresh_and_reload_edge(
    refresh: &CertRefresh,
    domains: &[String],
    base: &boatramp_acme::acme::CertRequest,
    provider: &Arc<dyn boatramp_acme::dns::DnsProvider>,
    cache: &Path,
    control_plane: &crate::acme_dns::ControlPlaneTls,
    cooldown: &crate::acme_dns::CertCooldown,
    node_certs: &crate::acme_dns::NodeCertSource,
    tls: &boatramp_server::ReloadableTls,
    on_demand_resolver: &Option<Arc<crate::on_demand_tls::OnDemandResolver>>,
    node_challenge: &Option<Arc<crate::on_demand_tls::CertCache>>,
    // cert-acquisition P2: the explicit per-name source handle (a separate loop refreshes it); the
    // rebuilt edge config must re-wrap it in front so a `cert_sources` name keeps being served.
    explicit: Option<&crate::acme_dns::NodeCertSource>,
    #[cfg(feature = "http3")] h3_endpoint: &Option<boatramp_server::Http3Endpoint>,
) {
    match refresh
        .run(domains, base, provider, cache, control_plane, cooldown)
        .await
    {
        Ok(entries) if !entries.is_empty() => {
            let resolver = match crate::acme_dns::sni_resolver(entries) {
                Ok(r) => r,
                Err(err) => {
                    tracing::error!(%err, "acme-dns: rebuilding TLS resolver failed");
                    return;
                }
            };
            node_certs.store(resolver.clone());
            #[cfg(feature = "http3")]
            if let Some(endpoint) = h3_endpoint {
                let (tcp, h3) = crate::acme_dns::build_server_configs_maybe_from_resolver(
                    resolver.clone(),
                    on_demand_resolver.clone(),
                    node_challenge.clone(),
                    explicit,
                );
                tls.reload(tcp);
                match boatramp_server::quinn_server_config(h3) {
                    Ok(qc) => endpoint.set_server_config(Some(qc)),
                    Err(err) => tracing::error!(%err, "acme-dns: rebuilding h3 config failed"),
                }
            } else {
                tls.reload(crate::acme_dns::build_server_config_maybe_from_resolver(
                    resolver.clone(),
                    on_demand_resolver.clone(),
                    node_challenge.clone(),
                    explicit,
                ));
            }
            #[cfg(not(feature = "http3"))]
            tls.reload(crate::acme_dns::build_server_config_maybe_from_resolver(
                resolver,
                on_demand_resolver.clone(),
                node_challenge.clone(),
                explicit,
            ));
        }
        Ok(_) => {} // nothing stored yet (cluster follower awaiting the leader)
        Err(err) => tracing::error!(%err, "acme-dns: cert refresh failed"),
    }
}

/// Wait (bounded) for the node's own `:443` edge to start accepting, so a deferred TLS-ALPN-01
/// control-plane obtention (CHANGE 2) does not tell the CA to validate before the edge can answer the
/// `acme-tls/1` handshake. The edge binds in `serve_router_over_tls`, spawned concurrently with the
/// deferred task; a bounded poll-connect to the bind address (loopback for a wildcard bind) returns as
/// soon as the listener answers. If it never comes up within the budget, proceed anyway — the CA retries
/// validation, and the 6h renewal loop retries the obtention.
#[cfg(feature = "acme-dns")]
async fn wait_until_listening(addr: SocketAddr) {
    let target = if addr.ip().is_unspecified() {
        let ip = match addr.ip() {
            std::net::IpAddr::V4(_) => std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            std::net::IpAddr::V6(_) => std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        };
        SocketAddr::new(ip, addr.port())
    } else {
        addr
    };
    // ~30s budget (120 × 250ms): the edge binds within a few ms of the task spawning.
    for _ in 0..120 {
        if tokio::net::TcpStream::connect(target).await.is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    tracing::warn!(
        %addr,
        "acme-dns: the `:443` edge was not accepting within the readiness budget; obtaining \
         control-plane TLS-ALPN-01 cert(s) anyway (the CA validation / renewal loop will retry)"
    );
}

#[cfg(not(feature = "acme-dns"))]
async fn serve_acme_dns(
    _args: &ServeArgs,
    _addr: SocketAddr,
    _deploy: DeployStore,
    _auth: boatramp_server::Auth,
    _handlers: boatramp_server::HandlerRuntime,
    _options: boatramp_server::ServerOptions,
) -> Result<()> {
    Err(Error::NoAcmeDnsSupport)
}

/// Construct the OIDC verifier for `/api/auth/exchange` when `--oidc-issuer` is
/// set (fetching the issuer's JWKS now — the live network step) and
/// stash it in `options`. No-op without the `oidc` feature or the flag.
#[cfg(feature = "oidc")]
async fn configure_oidc(
    args: &ServeArgs,
    options: &mut boatramp_server::ServerOptions,
) -> Result<()> {
    let Some(issuer) = args.oidc_issuer.clone() else {
        return Ok(());
    };
    // Without an audience, a JWT minted for a different client at the
    // same issuer could be exchanged for a token. The posture can require one.
    if options.posture.oidc_require_audience && args.oidc_audience.is_none() {
        return Err(Error::OidcAudienceRequired);
    }
    let mut config = boatramp_server::OidcConfig::new(issuer);
    config.audience = args.oidc_audience.clone();
    if let Some(claim) = args.oidc_scope_claim.clone() {
        config.scope_claim = claim;
    }
    let http = reqwest::Client::new();
    let verifier = Arc::new(
        boatramp_server::OidcVerifier::from_discovery(&http, &config)
            .await
            .map_err(|err| Error::OidcSetup(err.to_string()))?,
    );
    tracing::info!(issuer = %config.issuer, "OIDC → token exchange enabled");
    // Periodically re-fetch the JWKS so an IdP key rollover is picked up without
    // a restart. Detached for the server's lifetime; fetch failures are logged.
    {
        let verifier = verifier.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
                if let Err(err) = verifier.refresh().await {
                    tracing::warn!(%err, "OIDC JWKS refresh failed (keeping current keys)");
                }
            }
        });
    }
    options.oidc_verifier = Some(verifier);
    Ok(())
}

#[cfg(not(feature = "oidc"))]
async fn configure_oidc(
    _args: &ServeArgs,
    _options: &mut boatramp_server::ServerOptions,
) -> Result<()> {
    Ok(())
}

/// The shared tail of every TLS serve variant (`serve_custom` / `serve_acme` / `serve_rpk` + the
/// unified AcmeDns arm): spawn the background scheduler, build the router (+ fast path), optionally
/// stand up + advertise HTTP/3 over a prepared QUIC endpoint, serve over `tls` until shutdown, then
/// fully quiesce the scheduler BEFORE the caller's `quiesce_and_close` closes the store (Part A — no
/// scheduler task may land a KV write into a fresh WAL segment after `close()`). Extracting this kills
/// the exact five-copy drift class that once let on-demand TLS be silently omitted from one serve path.
/// `http3_endpoint` is a prepared [`boatramp_server::Http3Endpoint`] (so an ACME path can hot-swap its
/// cert on the SAME endpoint via `set_server_config`), or `None` to serve TCP only.
#[cfg(feature = "tls")]
async fn serve_router_over_tls(
    addr: SocketAddr,
    tls: boatramp_server::ReloadableTls,
    serve: (
        DeployStore,
        boatramp_server::Auth,
        boatramp_server::HandlerRuntime,
        boatramp_server::ServerOptions,
    ),
    #[cfg(feature = "http3")] http3_endpoint: Option<boatramp_server::Http3Endpoint>,
    // AC-3: whether to advertise HTTP/3 via `Alt-Svc`. `false` behind a plain Anycast VIP without
    // QUIC-CID steering keeps clients on HTTP/2 over TCP (only consulted when an endpoint is served).
    #[cfg(feature = "http3")] advertise_h3: bool,
) -> Result<()> {
    let (deploy, auth, handlers, mut options) = serve;
    // AC-1: the drain flag (shared with the router's `/readyz`) + the drain hold, captured before
    // `options` moves into the router. The serve loops below use a drain-aware shutdown future so a
    // SIGTERM flips `/readyz` to 503 and holds the listener(s) open until the LB withdraws this node.
    let readiness = options.readiness.clone();
    let drain_delay = options.drain_delay;
    // Opt-in dedicated control-surface listener (PLAN-control-listener), taken out of `options` before
    // the router is built. `None` ⇒ the control surface (`/api` + console + `/mcp`) is merged onto the
    // public TLS listener (today). `Some` ⇒ serve the PUBLIC router (vhosts + health, no control surface)
    // on `addr` and the control-surface router on a SEPARATE listener with the SAME transport (TLS with
    // this node's reloadable cert for a `Tcp` target; a `Unix` target is always plaintext, gated by the
    // socket's filesystem permissions).
    let control_listen = options.control_listen.take();
    // The dedicated control listener was BOUND by `serve_assembled` before ANY background work started
    // (the single fail-early point); take it here. (An embedder that bound nothing gets a fresh bind —
    // still before this tail spawns the scheduler — fail-closed.)
    let control_bound = boatramp_server::take_or_bind_control_listener(
        control_listen.as_ref(),
        &options.control_bound,
    )
    .await
    .map_err(|e| Error::Serve(e.into()))?;
    // Background scheduler (consumers/crons) — must run under TLS too, not only `--tls off`; in cluster
    // mode its cron tick is gated on `is_leader`. The handle is fully quiesced on graceful shutdown
    // (below) so no scheduler task can issue a KV write after the store is closed (Part A).
    #[cfg(feature = "handlers")]
    let scheduler = handlers.spawn_scheduler(deploy.clone());
    // ONE drain-aware shutdown drives both the public listener and the dedicated control listener: the
    // public listener's shutdown future flips `fired` once the AC-1 drain hold has elapsed, and the
    // control listener stops on the same flip. `stop` is the supervisor's signal to stop one listener
    // when the other ends unexpectedly (M2).
    let (fired_tx, fired_rx) = tokio::sync::watch::channel(false);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (app, fast, control_task) = match control_listen.zip(control_bound) {
        None => {
            let (app, fast) = boatramp_server::router_with_fast(deploy, auth, handlers, options);
            (app, fast, None)
        }
        Some((target, bound)) => {
            let (public, control, fast) =
                boatramp_server::router_with_fast_split(deploy, auth, handlers, options, &target);
            // Serve the already-bound control listener: a `Tcp` listener shares this node's reloadable
            // TLS cert; a `Unix` socket ignores it (always plaintext). SUPERVISED below (an early exit
            // fails the node; its drain completes before we return).
            let task = boatramp_server::serve_bound_control_listener(
                bound,
                control,
                Some(tls.clone()),
                boatramp_server::shutdown_when_any(fired_rx.clone(), stop_rx.clone()),
            );
            (public, fast, Some(task))
        }
    };
    // Serve h3 over the prepared QUIC endpoint (sharing the port + the same router) and — unless
    // advertisement is disabled (AC-3) — advertise it (`Alt-Svc`) on the HTTPS responses so clients
    // upgrade to h3; without the header the h3 listener is never discovered and clients stay on
    // HTTP/2 over TCP. The bypass gets the same Alt-Svc so a hot-path response advertises h3
    // identically to the router. The h3 listener uses the SAME drain-aware shutdown as TCP (AC-1).
    #[cfg(feature = "http3")]
    let (app, fast) = if let Some(endpoint) = http3_endpoint {
        let app_h3 = app.clone();
        let h3_shutdown = boatramp_server::drain_aware_shutdown(readiness.clone(), drain_delay);
        tokio::spawn(async move {
            if let Err(err) =
                boatramp_server::serve_http3_endpoint(endpoint, app_h3, h3_shutdown).await
            {
                tracing::error!(%err, "HTTP/3 listener failed");
            }
        });
        if advertise_h3 {
            (
                boatramp_server::advertise_http3(app, addr.port()),
                fast.advertise_http3(addr.port()),
            )
        } else {
            tracing::info!(
                "anycast: HTTP/3 is served but Alt-Svc advertisement is disabled; clients stay on \
                 HTTP/2 over TCP"
            );
            (app, fast)
        }
    } else {
        (app, fast)
    };
    let public_shutdown = async move {
        tokio::select! {
            () = boatramp_server::drain_aware_shutdown(readiness, drain_delay) => {}
            () = boatramp_server::shutdown_when_fired(stop_rx) => {}
        }
        let _ = fired_tx.send(true);
    };
    // Supervise the optional control listener alongside the public TLS serve (M2): an early control
    // exit stops + drains the public listener and fails the node; on shutdown both drains finish before
    // the store is closed.
    let serve_result = boatramp_server::run_with_control_listener(
        boatramp_server::serve_tls(addr, tls, (app, fast), public_shutdown),
        control_task,
        fired_rx,
        stop_tx,
    )
    .await;
    // Fully quiesce the background scheduler (delivery drainer + blob watchers + in-flight crons)
    // once the serve future returns, BEFORE the caller's `quiesce_and_close` closes the store — so
    // no scheduler task can land a KV write into a fresh WAL segment after `close()` (Part A). This
    // mirrors `serve_with`, which quiesces its own scheduler on the plaintext (`--tls off`) path.
    #[cfg(feature = "handlers")]
    if let Some(handle) = scheduler {
        handle.quiesce().await;
    }
    serve_result?;
    Ok(())
}

#[cfg(feature = "tls")]
#[allow(clippy::too_many_arguments)] // the two trailing args are `http3`-only Anycast knobs (AC-3)
async fn serve_custom(
    args: &ServeArgs,
    addr: SocketAddr,
    deploy: DeployStore,
    auth: boatramp_server::Auth,
    handlers: boatramp_server::HandlerRuntime,
    options: boatramp_server::ServerOptions,
    #[cfg(feature = "http3")] anycast_node_id: Option<u8>,
    #[cfg(feature = "http3")] advertise_h3: bool,
) -> Result<()> {
    boatramp_node::tls::install_crypto_provider();
    let cert = args.tls_cert.clone().ok_or(Error::TlsCertRequired)?;
    let key = args.tls_key.clone().ok_or(Error::TlsKeyRequired)?;

    let (certs, private_key) = boatramp_node::tls::load_cert_chain_and_key(&cert, &key)?;
    let config = boatramp_node::tls::custom_server_config(certs, private_key)?;
    tracing::info!(%addr, "serving HTTPS (custom certificate)");
    // Optionally serve HTTP/3 on the same UDP port, feeding the same router. The `--tls custom` path
    // uses a STATIC cert (no renewal), so the QUIC endpoint is prepared here from the SAME cert/key and
    // handed to the shared tail, which advertises + serves it exactly as the ACME paths do. A failed
    // h3 setup is logged and serving continues over TCP (never a hard serve failure), matching the
    // prior in-task `serve_http3` error handling. `anycast_node_id` (AC-3) installs the routable-CID
    // generator when set.
    #[cfg(feature = "http3")]
    let h3_endpoint = if args.http3 {
        let build = || -> Result<boatramp_server::Http3Endpoint> {
            let (h3_certs, h3_key) = boatramp_node::tls::load_cert_chain_and_key(&cert, &key)?;
            // QUIC mandates exactly the `h3` ALPN on this listener (set by the node-library builder).
            let h3_tls = boatramp_node::tls::custom_h3_server_config(h3_certs, h3_key)?;
            Ok(boatramp_server::http3_endpoint(
                addr,
                boatramp_server::quinn_server_config(h3_tls)?,
                anycast_node_id,
            )?)
        };
        match build() {
            Ok(endpoint) => Some(endpoint),
            Err(err) => {
                tracing::error!(%err, "HTTP/3 listener failed");
                None
            }
        }
    } else {
        None
    };
    serve_router_over_tls(
        addr,
        config.into(),
        (deploy, auth, handlers, options),
        #[cfg(feature = "http3")]
        h3_endpoint,
        #[cfg(feature = "http3")]
        advertise_h3,
    )
    .await
}

/// Serve the control-plane over **RFC 7250 raw-public-key TLS** (`--tls rpk`):
/// present a persisted control-plane RPK identity the client pins, with the
/// client authenticating via a bearer token (a server-authenticated channel). No
/// ACME, tunnel, or TLS-terminating proxy — an encrypted first-boot / bare-metal
/// control plane.
///
/// The identity is a dedicated `<data-dir>/controlplane-tls.key` (Ed25519,
/// `0600`), **not** the root auth key: the root key may be remote/async
/// (KMS/HSM) while rustls needs a local synchronous signing key, and
/// cross-protocol key reuse is poor hygiene. The public-key fingerprint is
/// logged + printed at startup so the operator can pin it (`--server-pubkey`).
#[cfg(feature = "tls")]
async fn serve_rpk(
    _args: &ServeArgs,
    addr: SocketAddr,
    deploy: DeployStore,
    auth: boatramp_server::Auth,
    handlers: boatramp_server::HandlerRuntime,
    mut options: boatramp_server::ServerOptions,
    data_dir: &Path,
) -> Result<()> {
    boatramp_node::tls::install_crypto_provider();

    let key_file = data_dir.join("controlplane-tls.key");
    let identity = Arc::new(boatramp_rpktls::RpkIdentity::load_or_generate(&key_file)?);
    let fingerprint = identity.public_key_hex();

    // If this node holds the root signing key, mint a root-signed attestation of
    // this TLS identity and serve it at `/.well-known/boatramp-bootstrap-identity`
    // so a client can pin *only* the root key and learn the TLS key from the
    // attestation. A verify-only node (no issuer) skips it; the client then pins
    // the printed identity directly with `--server-pubkey`.
    if let Some(signer) = options.issuer.clone() {
        // A year: the attested key is stable across restarts (persisted key file);
        // rotating the identity re-mints a fresh attestation on next boot.
        const ATTESTATION_TTL_SECS: u64 = 365 * 24 * 60 * 60;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        match boatramp_core::cose::mint_attestation(
            &fingerprint,
            ATTESTATION_TTL_SECS,
            now,
            signer.as_ref(),
        )
        .await
        {
            Ok(att) => options.bootstrap_attestation = Some(att),
            Err(err) => {
                tracing::warn!(%err, "could not mint the bootstrap-TLS attestation; --root-pubkey pinning unavailable");
            }
        }
    }

    // Stage 5 — mutual RPK / channel-bound tokens. When the resolved posture requires
    // channel binding, the listener *requests* a client raw-public-key cert so a
    // client can present its token's holder (`cnf`) key as the TLS client identity;
    // the auth middleware then binds the bearer to that channel (presented client key
    // == the token's `cnf`). Off (the default), the listener is server-authenticated
    // only — the client authenticates with a bearer token and no client cert, exactly
    // as stages 1–4 shipped (byte-for-byte unchanged). There is no client-auth trust
    // set either way: the acceptable `cnf` keys are unknown until the bearer is read,
    // so the handshake accepts any possession-proven client key and the real check is
    // the app-layer binding.
    let require_channel_bound = options.posture.require_channel_bound_tokens;
    let config = boatramp_node::tls::rpk_server_config(identity, require_channel_bound)?;

    if require_channel_bound {
        tracing::info!(
            %addr, pubkey = %fingerprint,
            "serving HTTPS (RPK bootstrap TLS, mutual — channel-bound tokens required)"
        );
    } else {
        tracing::info!(%addr, pubkey = %fingerprint, "serving HTTPS (RPK bootstrap TLS)");
    }
    // The identity is public (not a secret); print it so the operator can copy it
    // to the client's `--server-pubkey`.
    println!(
        "control-plane RPK TLS identity — pin the client with:\n  --server-pubkey {fingerprint}"
    );

    serve_router_over_tls(
        addr,
        config.into(),
        (deploy, auth, handlers, options),
        // RPK bootstrap TLS has no HTTP/3 listener; advertise flag is moot.
        #[cfg(feature = "http3")]
        None,
        #[cfg(feature = "http3")]
        true,
    )
    .await
}

// The two trailing args (the DNS registry + the per-name `cert_sources`) are `acme-dns`-only P2
// wiring; under the feature union they bring the count to 8. A wrapper struct for two optional,
// feature-gated params would obscure more than it helps.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "tls")]
async fn serve_acme(
    args: &ServeArgs,
    addr: SocketAddr,
    deploy: DeployStore,
    auth: boatramp_server::Auth,
    handlers: boatramp_server::HandlerRuntime,
    options: boatramp_server::ServerOptions,
    // cert-acquisition P2: the multi-zone DNS registry (for an isolated DNS-01 `cert_source`) + the
    // per-name sources. `serve_acme` (TLS-ALPN-01) otherwise has no DNS provider; a `dns01` source
    // needs one, so it is passed in (zone-routed). Only compiled with `acme-dns` (DNS-01 needs it);
    // under `--tls acme` without `acme-dns`, `cert_sources` is unsupported and the edge is unchanged.
    #[cfg(feature = "acme-dns")] dns_registry: Option<
        Arc<boatramp_acme::routing::RoutingDnsProvider>,
    >,
    #[cfg(feature = "acme-dns")] cert_sources: &std::collections::BTreeMap<
        String,
        boatramp_node::config::CertSourceConfig,
    >,
) -> Result<()> {
    use futures::StreamExt;
    use rustls_acme::{AcmeConfig, caches::DirCache};

    if args.acme_domain.is_empty() {
        return Err(Error::NoAcmeDomain);
    }
    boatramp_node::tls::install_crypto_provider();

    let mut config = AcmeConfig::new(args.acme_domain.clone())
        .cache(DirCache::new(args.acme_cache.clone()))
        .directory(args.acme_directory.clone());
    if let Some(contact) = &args.acme_contact {
        config = config.contact_push(format!("mailto:{contact}"));
    }
    if let Some(ca) = &args.acme_ca_cert {
        config = config.client_tls_config(boatramp_node::tls::acme_client_config(ca)?);
    }

    let mut state = config.state();
    // Build one rustls config off the ACME state's cert resolver, advertising both the serving
    // ALPN (`h2`/`http/1.1`) and `acme-tls/1` (the node-library builder). The resolver internally
    // detects a TLS-ALPN-01 challenge ClientHello and serves the challenge cert; `serve_tls`
    // recognizes the negotiated `acme-tls/1` and completes-then-drops that handshake, serving
    // everything else as HTTP. One config, no separate acceptor — and no hyper. The ACME runtime
    // (the state stream + renewal poller) stays here, in the binary.
    //
    // cert-acquisition P2: layer the explicit, independent per-name sources (`[serve.cert_sources]` —
    // BYOCert + isolated DNS-01) IN FRONT of the rustls-acme TLS-ALPN-01 resolver. A `cert_sources`
    // name is served its OWN cert, independent of the node-wide `--tls acme` default (the mechanism
    // the mesh-only rigil cert needs — `control_plane_tls` could not provide it under `--tls acme`);
    // every `--acme-domain` name falls through to rustls-acme unchanged, including its `acme-tls/1`
    // validation handshake. Absent/empty `cert_sources` ⇒ byte-for-byte the pre-P2 resolver.
    #[cfg(feature = "acme-dns")]
    let resolver: Arc<dyn rustls::server::ResolvesServerCert> =
        match crate::acme_dns::ExplicitCertSources::from_config(cert_sources) {
            Some(explicit) => {
                // The DNS provider for an isolated DNS-01 source: the multi-zone registry when
                // configured, else the single env-seeded provider (`--acme-dns-provider`, default
                // `manual`). A missing/incapable provider surfaces as an ISOLATED per-name obtain
                // failure — it never blocks the other sources or the `--acme-domain` set.
                let provider: Arc<dyn boatramp_acme::dns::DnsProvider> = match dns_registry {
                    Some(registry) => registry,
                    None => {
                        let kind = parse_dns_provider(&args.acme_dns_provider)?;
                        crate::acme_dns::build_provider(kind).await?.into()
                    }
                };
                let base = boatramp_acme::acme::CertRequest {
                    directory_url: args.acme_directory.clone(),
                    contact_email: args.acme_contact.clone(),
                    domains: Vec::new(),
                    dns_ttl: 60,
                    propagation_wait: std::time::Duration::from_secs(
                        args.acme_propagation_wait_secs,
                    ),
                    propagation_poll_interval: std::time::Duration::from_secs(
                        args.acme_propagation_poll_interval_secs,
                    ),
                    timeout: std::time::Duration::from_secs(120),
                    extra_root_ca: args.acme_ca_cert.clone(),
                };
                let node = init_and_spawn_explicit(
                    explicit,
                    provider,
                    base,
                    args.acme_cache.clone(),
                    std::time::Duration::from_secs(6 * 3600),
                )
                .await;
                Arc::new(crate::acme_dns::ExplicitThenFallback::new(
                    node,
                    state.resolver(),
                ))
            }
            None => state.resolver(),
        };
    #[cfg(not(feature = "acme-dns"))]
    let resolver = state.resolver();
    let rustls_config = boatramp_node::tls::acme_alpn_server_config(resolver);
    tokio::spawn(async move {
        loop {
            match state.next().await {
                Some(Ok(event)) => tracing::info!("acme: {event:?}"),
                Some(Err(err)) => tracing::error!("acme error: {err}"),
                None => break,
            }
        }
    });

    tracing::info!(%addr, domains = ?args.acme_domain, "serving HTTPS (ACME)");
    serve_router_over_tls(
        addr,
        rustls_config.into(),
        (deploy, auth, handlers, options),
        // `--tls acme` (TLS-ALPN-01) serves no HTTP/3 listener; advertise flag is moot.
        #[cfg(feature = "http3")]
        None,
        #[cfg(feature = "http3")]
        true,
    )
    .await
}

#[cfg(not(feature = "tls"))]
async fn serve_custom(
    _args: &ServeArgs,
    _addr: SocketAddr,
    _deploy: DeployStore,
    _auth: boatramp_server::Auth,
    _handlers: boatramp_server::HandlerRuntime,
    _options: boatramp_server::ServerOptions,
) -> Result<()> {
    Err(Error::NoTlsSupport)
}

#[cfg(not(feature = "tls"))]
async fn serve_acme(
    _args: &ServeArgs,
    _addr: SocketAddr,
    _deploy: DeployStore,
    _auth: boatramp_server::Auth,
    _handlers: boatramp_server::HandlerRuntime,
    _options: boatramp_server::ServerOptions,
) -> Result<()> {
    Err(Error::NoTlsSupport)
}

#[cfg(not(feature = "tls"))]
async fn serve_rpk(
    _args: &ServeArgs,
    _addr: SocketAddr,
    _deploy: DeployStore,
    _auth: boatramp_server::Auth,
    _handlers: boatramp_server::HandlerRuntime,
    _options: boatramp_server::ServerOptions,
    _data_dir: &Path,
) -> Result<()> {
    Err(Error::NoTlsSupport)
}

#[cfg(test)]
mod tests {
    // cert-acquisition P1 — ISOLATION: `collect_obtained` must obtain each domain independently; one
    // domain failing (a real error OR a cooldown `Quarantined` skip) must NEVER drop the others. This
    // locks in the continue-on-failure behavior that replaced the batch-poisoning `?`-abort (which
    // dropped all 9 vhosts when one un-validatable name was added).
    #[cfg(feature = "acme-dns")]
    #[tokio::test]
    async fn collect_obtained_isolates_a_failing_domain() {
        use boatramp_acme::acme::IssuedCert;
        fn cert(tag: &str) -> IssuedCert {
            IssuedCert {
                certificate_pem: format!("CERT-{tag}"),
                private_key_pem: format!("KEY-{tag}"),
            }
        }
        let domains = vec![
            "ok1".to_string(),
            "bad".to_string(), // a genuine obtain failure
            "ok2".to_string(),
            "cooling".to_string(), // a cooldown skip (Quarantined)
        ];
        let got = super::collect_obtained(&domains, |d| async move {
            match d.as_str() {
                "bad" => Err(crate::acme_dns::Error::NoCertificates),
                "cooling" => Err(crate::acme_dns::Error::Quarantined {
                    domain: d,
                    retry_after_secs: 300,
                }),
                other => Ok(cert(other)),
            }
        })
        .await;
        let names: Vec<&str> = got.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            vec!["ok1", "ok2"],
            "a failing/cooling domain must not drop the healthy ones"
        );
        assert_eq!(
            got.iter()
                .find(|(n, _)| n == "ok1")
                .unwrap()
                .1
                .certificate_pem,
            "CERT-ok1"
        );
    }

    // Every OTHER test remaining in this module is `cluster`-gated; the import is unused
    // in a lean build (the single-node auth tests moved to `boatramp_node::auth`).
    #[cfg(feature = "cluster")]
    use super::*;

    // kv-sql WS4 classifier gates — NOT cluster-gated (pure config logic; run in every tier).
    use super::{
        KvOpenFailureRoute, declared_kv_writer_model, kv_open_failure_route,
        multi_writer_cluster_refusal,
    };
    // Per-project blob-backend fail-closed gates (PLAN-per-project-blob-backend) — NOT cluster-gated.
    use super::{Error, build_per_project_blob_backends};
    // PLAN-anycast AC-2/AC-6 pure decision cores — NOT cluster-gated (run in every tier). Explicit
    // imports alongside the cluster-only `use super::*` glob (the explicit name wins, no conflict).
    use super::{
        TlsMode, acme_tls_refused_under_cluster, anycast_unsafe_warning_codes,
        control_plane_tls_uses_alpn01, on_demand_tls_uses_alpn01,
        tls_alpn01_entrypoints_refused_under_cluster,
    };
    use boatramp_core::deploy::DeployStore;
    use boatramp_core::kv::WriterModel;
    use boatramp_node::backends::KvBackend;
    use boatramp_node::config::SqlKvConfig;
    // The `[serve.control_listen]` / s3-ingress-container tests run in EVERY tier (incl. the
    // non-`cluster` lean lane), so they cannot lean on the cluster-only `use super::*` glob.
    use std::net::SocketAddr;
    use std::sync::Arc;

    /// AC-2: `--tls acme` (TLS-ALPN-01) is refused ONLY in a clustered/Anycast posture;
    /// every Anycast-safe mode (and single-node `--tls acme`) is unaffected.
    #[test]
    fn acme_tls_alpn_refused_under_cluster_only() {
        // Clustered + `--tls acme` ⇒ refused (the AC-2 defect this closes).
        assert!(acme_tls_refused_under_cluster(true, TlsMode::Acme));
        // Single-node `--tls acme` is fine (TLS-ALPN-01 validates on the one node).
        assert!(!acme_tls_refused_under_cluster(false, TlsMode::Acme));
        // Anycast-safe modes are never refused, clustered or not.
        for tls in [
            TlsMode::Off,
            TlsMode::Custom,
            TlsMode::AcmeDns,
            TlsMode::Rpk,
        ] {
            assert!(
                !acme_tls_refused_under_cluster(true, tls),
                "{tls:?} is Anycast-safe"
            );
            assert!(!acme_tls_refused_under_cluster(false, tls));
        }
    }

    /// AC-6: the startup self-check flags exactly the Anycast-unsafe signals that are set.
    #[test]
    fn anycast_unsafe_warnings_fire_on_the_misconfig_and_stay_quiet_when_safe() {
        // A fully Anycast-safe config warns about nothing.
        assert!(anycast_unsafe_warning_codes(false, false, false, false).is_empty());

        // The classic misconfig: node-local fs blobs + per-node rate limiting + h3 advertised
        // with no CID steering + a TLS-ALPN-01 issuance entry point — all four fire, in order.
        let codes = anycast_unsafe_warning_codes(true, true, true, true);
        assert_eq!(
            codes,
            vec![
                "node-local-fs-blobs",
                "per-node-rate-limit",
                "h3-advertised-without-node-id",
                "tls-alpn-01-entrypoint-under-cluster",
            ]
        );

        // Each signal is independent.
        assert_eq!(
            anycast_unsafe_warning_codes(true, false, false, false),
            vec!["node-local-fs-blobs"]
        );
        assert_eq!(
            anycast_unsafe_warning_codes(false, false, true, false),
            vec!["h3-advertised-without-node-id"]
        );
        // security-review F1: the TLS-ALPN-01 entry-point signal is in the AC-6 set.
        assert_eq!(
            anycast_unsafe_warning_codes(false, false, false, true),
            vec!["tls-alpn-01-entrypoint-under-cluster"]
        );
    }

    /// AC-2 (security-review F1): TLS-ALPN-01 via `[serve.on_demand_tls]` (INCLUDING the silent
    /// default challenge) and via a `[serve.control_plane_tls]` `tls-alpn-01` override is refused
    /// under cluster; a non-cluster or DNS-01 config is unaffected.
    #[test]
    fn tls_alpn01_config_entrypoints_refused_under_cluster_only() {
        use boatramp_node::config::{
            ControlPlaneChallenge, ControlPlaneDomainTls, OnDemandChallenge, OnDemandTlsConfig,
        };

        // On-demand: enabled with the DEFAULT challenge is TLS-ALPN-01 (the silent-default trap).
        let od_default = OnDemandTlsConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(
            on_demand_tls_uses_alpn01(Some(&od_default)),
            "enabled on-demand defaults to TLS-ALPN-01"
        );
        // Explicit DNS-01 is Anycast-safe; disabled is not an entry point; absent is not either.
        let od_dns = OnDemandTlsConfig {
            enabled: true,
            challenge: OnDemandChallenge::Dns01,
            ..Default::default()
        };
        assert!(!on_demand_tls_uses_alpn01(Some(&od_dns)));
        let od_off = OnDemandTlsConfig {
            enabled: false,
            ..Default::default()
        };
        assert!(!on_demand_tls_uses_alpn01(Some(&od_off)));
        assert!(!on_demand_tls_uses_alpn01(None));

        // Control-plane: a `tls-alpn-01` override fires; an all-DNS-01 / empty list does not.
        let cp_alpn = [ControlPlaneDomainTls {
            domain: "cp.example".into(),
            challenge: ControlPlaneChallenge::TlsAlpn01,
        }];
        assert!(control_plane_tls_uses_alpn01(&cp_alpn));
        let cp_dns = [ControlPlaneDomainTls {
            domain: "cp.example".into(),
            challenge: ControlPlaneChallenge::Dns01,
        }];
        assert!(!control_plane_tls_uses_alpn01(&cp_dns));
        assert!(!control_plane_tls_uses_alpn01(&[]));

        // The refusal fires under cluster for either entry point (and names it), and never
        // off-cluster.
        assert_eq!(
            tls_alpn01_entrypoints_refused_under_cluster(true, true, false),
            vec!["[serve.on_demand_tls]"]
        );
        assert_eq!(
            tls_alpn01_entrypoints_refused_under_cluster(true, false, true),
            vec!["[serve.control_plane_tls]"]
        );
        assert_eq!(
            tls_alpn01_entrypoints_refused_under_cluster(true, true, true),
            vec!["[serve.on_demand_tls]", "[serve.control_plane_tls]"]
        );
        assert!(
            tls_alpn01_entrypoints_refused_under_cluster(false, true, true).is_empty(),
            "single-node / non-cluster is unaffected"
        );
        assert!(
            tls_alpn01_entrypoints_refused_under_cluster(true, false, false).is_empty(),
            "all-DNS-01 cluster config is Anycast-safe"
        );
    }

    fn sql_cfg(kind: &str) -> SqlKvConfig {
        SqlKvConfig {
            kind: kind.to_string(),
            ..Default::default()
        }
    }

    /// Forward serve-path consolidation (PLAN Stage AB2): the decision guards + `CertRefresh`.
    #[cfg(feature = "acme-dns")]
    mod consolidation {
        use super::super::{
            CertRefresh, TlsMode, acme_dns_needs_static_names, no_static_certs_is_fatal,
            on_demand_enabled_but_inert, single_node_on_demand_enabled,
        };
        use boatramp_node::config::OnDemandTlsConfig;

        fn od(enabled: bool) -> OnDemandTlsConfig {
            OnDemandTlsConfig {
                enabled,
                ..Default::default()
            }
        }

        /// An enabled `[serve.on_demand_tls]` under any mode but `--tls acme-dns` is inert, and is
        /// the startup WARN's condition; a disabled or absent section, or acme-dns, is not.
        #[test]
        fn enabled_on_demand_outside_acme_dns_is_flagged_inert() {
            for tls in [TlsMode::Off, TlsMode::Custom, TlsMode::Acme, TlsMode::Rpk] {
                assert!(on_demand_enabled_but_inert(tls, Some(&od(true))), "{tls:?}");
                assert!(
                    !on_demand_enabled_but_inert(tls, Some(&od(false))),
                    "{tls:?}"
                );
                assert!(!on_demand_enabled_but_inert(tls, None), "{tls:?}");
            }
            assert!(!on_demand_enabled_but_inert(
                TlsMode::AcmeDns,
                Some(&od(true))
            ));
        }

        /// ANTI-INERT guard: single-node MUST build the on-demand engine for `--tls acme-dns` + an
        /// enabled `[serve.on_demand_tls]` (the omission that produced the inert `None` to
        /// `spawn_listeners`), and MUST NOT otherwise.
        #[test]
        fn single_node_on_demand_decision() {
            assert!(
                single_node_on_demand_enabled(TlsMode::AcmeDns, Some(&od(true))),
                "acme-dns + enabled ⇒ engine is built (not inert None)"
            );
            assert!(!single_node_on_demand_enabled(
                TlsMode::AcmeDns,
                Some(&od(false))
            ));
            assert!(!single_node_on_demand_enabled(TlsMode::AcmeDns, None));
            // A non-acme-dns TLS mode never builds the on-demand engine.
            assert!(!single_node_on_demand_enabled(
                TlsMode::Off,
                Some(&od(true))
            ));
            assert!(!single_node_on_demand_enabled(
                TlsMode::Custom,
                Some(&od(true))
            ));
        }

        /// An empty static cert set is fatal ONLY without an on-demand engine (preserving the cluster
        /// follower-awaiting-leader `NoCertsYet`); with on-demand, serve purely on-demand.
        #[test]
        fn empty_static_set_fatal_only_without_on_demand() {
            assert!(
                no_static_certs_is_fatal(true, false),
                "empty + no on-demand ⇒ NoCertsYet (follower awaiting leader)"
            );
            assert!(
                !no_static_certs_is_fatal(true, true),
                "empty + on-demand ⇒ serve purely on-demand (not fatal)"
            );
            assert!(!no_static_certs_is_fatal(false, false));
            assert!(!no_static_certs_is_fatal(false, true));
        }

        /// Item 4 (v0.79.0): `--tls acme-dns` needs a static `--acme-domain` ONLY when nothing else
        /// serves certificates. A pure on-demand node (zero static names) and a node served by its
        /// `[serve.cert_sources]` both start; a node with none of the three refuses.
        #[test]
        fn acme_dns_static_names_are_optional_with_another_cert_source() {
            assert!(
                acme_dns_needs_static_names(true, false, false),
                "no static name, no on-demand, no cert sources ⇒ nothing to serve ⇒ refused"
            );
            assert!(
                !acme_dns_needs_static_names(true, true, false),
                "a pure on-demand node starts with zero static names"
            );
            assert!(
                !acme_dns_needs_static_names(true, false, true),
                "a node served by its cert sources starts with zero static names"
            );
            assert!(!acme_dns_needs_static_names(false, false, false));
        }

        /// `CertRefresh::Local` (single-node) is always the sole writer, so its DNS-reconcile gate is
        /// unconditionally `true`.
        #[test]
        fn local_reconcile_gate_is_always_leader() {
            assert!(CertRefresh::Local.reconcile_gate()());
        }

        /// `CertRefresh::Replicated` (cluster) reflects the Raft `is_leader` through its reconcile gate.
        #[cfg(feature = "cluster")]
        #[test]
        fn replicated_reconcile_gate_tracks_is_leader() {
            use std::sync::Arc;
            use std::sync::atomic::{AtomicBool, Ordering};
            let leader = Arc::new(AtomicBool::new(false));
            let seen = leader.clone();
            let refresh = CertRefresh::Replicated {
                cert_store: Arc::new(boatramp_core::cert::KvCertStore::new(Arc::new(
                    boatramp_core::kv::MemoryKv::new(),
                ))),
                is_leader: Arc::new(move || seen.load(Ordering::SeqCst)),
            };
            let gate = refresh.reconcile_gate();
            assert!(!gate(), "follower: not the writer");
            leader.store(true, Ordering::SeqCst);
            assert!(gate(), "leader: the reconcile gate tracks is_leader");
        }
    }

    /// PLAN-per-project-blob-backend (fail-closed #4): a per-project backend with NO `blobs` kind MUST
    /// error the serve build — never a silent `fs` backend at the shared node dir that wouldn't isolate
    /// the project's blobs.
    #[tokio::test]
    async fn per_project_backend_without_kind_fails_closed() {
        use boatramp_node::config::BlobBackendConfig;
        let mut configs = std::collections::BTreeMap::new();
        configs.insert("acme".to_string(), BlobBackendConfig::default()); // blobs: None
        let kv: std::sync::Arc<dyn boatramp_core::kv::KvStore> =
            std::sync::Arc::new(boatramp_core::kv::MemoryKv::new());
        // Can't `.expect_err` — the Ok type (`HashMap<_, Arc<dyn Storage>>`) isn't `Debug`.
        let err = match build_per_project_blob_backends(
            &configs,
            kv,
            None,
            std::path::Path::new("/tmp"),
            true,
        )
        .await
        {
            Err(e) => e,
            Ok(_) => panic!("a per-project backend with no kind must fail closed, not build"),
        };
        let msg = err.to_string();
        assert!(
            matches!(err, Error::S3Ingress(_)) && msg.contains("must set `blobs`"),
            "a kindless per-project backend must refuse the serve (never a silent fs fallback); got: {msg}"
        );
    }

    /// PLAN-per-project-blob-backend (fail-closed #4): a per-project backend whose sealed credential
    /// cannot be resolved (here an `env:` ref under a posture that forbids host-env refs) MUST error the
    /// serve build — never a silent fallback to the global/ambient chain or another project's backend.
    #[tokio::test]
    async fn per_project_backend_unresolvable_credential_fails_closed() {
        use boatramp_node::config::{BlobBackendConfig, S3CredentialConfig};
        let mut configs = std::collections::BTreeMap::new();
        configs.insert(
            "acme".to_string(),
            BlobBackendConfig {
                blobs: Some(boatramp_node::backends::BlobBackend::Fs),
                s3_credential: Some(S3CredentialConfig {
                    access_key_id: "AKIA".to_string(),
                    // An `env:` ref — refused BEFORE any backend build when the posture forbids host-env
                    // refs (multi-tenant), so this errors feature-independently (no envelope/KV needed).
                    secret_access_key: "env:NOPE_UNSET_VAR".to_string(),
                }),
                ..Default::default()
            },
        );
        let kv: std::sync::Arc<dyn boatramp_core::kv::KvStore> =
            std::sync::Arc::new(boatramp_core::kv::MemoryKv::new());
        let err = match build_per_project_blob_backends(
            &configs,
            kv,
            None,
            std::path::Path::new("/tmp"),
            false, // allow_env_secret_refs = false ⇒ an `env:` ref is refused
        )
        .await
        {
            Err(e) => e,
            Ok(_) => panic!("an unresolvable per-project credential must fail closed, not build"),
        };
        assert!(
            matches!(err, Error::S3Ingress(_)) && err.to_string().contains("acme"),
            "an unresolvable per-project credential must refuse the serve, naming the project; got: {err}"
        );
    }

    /// PLAN-serve-single-cluster-parity Stage C (reverse lift #4): a non-empty `[serve.blob_backends]` is
    /// no longer REFUSED up front on the cluster path — it is DEFERRED to `run_cluster`'s post-KV pass,
    /// where `build_per_project_blob_backends` resolves each backend against the now-up replicated KV and
    /// populates the map (exactly as single-node). This asserts the exact call the deferred pass makes:
    /// a valid per-project backend yields a POPULATED map (no up-front error), while an empty map is a
    /// no-op. (The genuinely-invalid fail-closed cases are covered by the two tests above, which run the
    /// same builder on both paths.)
    #[tokio::test]
    async fn cluster_defers_per_project_backends_and_builds_post_kv() {
        use boatramp_node::config::BlobBackendConfig;
        let kv: std::sync::Arc<dyn boatramp_core::kv::KvStore> =
            std::sync::Arc::new(boatramp_core::kv::MemoryKv::new());

        // Empty map ⇒ no overrides, no error (byte-identical to a cluster without the section).
        let empty = std::collections::BTreeMap::new();
        let built = build_per_project_blob_backends(
            &empty,
            kv.clone(),
            None,
            std::path::Path::new("/tmp"),
            true,
        )
        .await
        .expect("an empty [serve.blob_backends] builds an empty map, never an error");
        assert!(
            built.is_empty(),
            "no projects configured ⇒ empty override map"
        );

        // A valid per-project backend (fs, no sealed cred) is now BUILT on the cluster path (deferred),
        // not refused — the map is populated with the project's backend.
        let mut configs = std::collections::BTreeMap::new();
        configs.insert(
            "acme".to_string(),
            BlobBackendConfig {
                blobs: Some(boatramp_node::backends::BlobBackend::Fs),
                ..Default::default()
            },
        );
        let built = build_per_project_blob_backends(&configs, kv, None, std::path::Path::new("/tmp"), true)
            .await
            .expect("a valid per-project backend builds post-KV on the cluster path (deferred, not refused)");
        assert!(
            built.contains_key("acme") && built.len() == 1,
            "the deferred post-KV pass populates the per-project override map"
        );
    }

    /// C7/UX-C4 — the DECLARED writer model is derived WITHOUT opening the store: Postgres/MySQL are
    /// multi-writer; sqlite/empty/unknown + every non-SQL backend are single-writer (fail-safe).
    #[test]
    fn declared_writer_model_classifies_backends() {
        assert_eq!(
            declared_kv_writer_model(KvBackend::Sql, Some(&sql_cfg("postgres"))),
            WriterModel::MultiWriter
        );
        assert_eq!(
            declared_kv_writer_model(KvBackend::Sql, Some(&sql_cfg("pg"))),
            WriterModel::MultiWriter
        );
        assert_eq!(
            declared_kv_writer_model(KvBackend::Sql, Some(&sql_cfg("mysql"))),
            WriterModel::MultiWriter
        );
        assert_eq!(
            declared_kv_writer_model(KvBackend::Sql, Some(&sql_cfg("sqlite"))),
            WriterModel::SingleWriter
        );
        assert_eq!(
            declared_kv_writer_model(KvBackend::Sql, Some(&sql_cfg(""))),
            WriterModel::SingleWriter,
            "empty kind defaults to sqlite (single-writer)"
        );
        assert_eq!(
            declared_kv_writer_model(KvBackend::Sql, Some(&sql_cfg("weird"))),
            WriterModel::SingleWriter,
            "unknown kind is fail-safe single-writer (build_kv surfaces the real error)"
        );
        for b in [KvBackend::Slatedb, KvBackend::Memory, KvBackend::Cloudflare] {
            assert_eq!(declared_kv_writer_model(b, None), WriterModel::SingleWriter);
        }
    }

    /// UX-C4 — a multi-writer backend WITH any Raft-cluster signal is REFUSED, and the message names
    /// both sides + the cure + "nothing started"; every non-contradictory combination is allowed.
    #[test]
    fn multi_writer_with_cluster_is_refused() {
        // Refused: multi-writer + each cluster signal.
        for (cfg, init, join) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let msg = multi_writer_cluster_refusal(true, cfg, init, join)
                .expect("multi-writer + a cluster signal must refuse");
            assert!(msg.contains("NOTHING was started"));
            assert!(msg.to_lowercase().contains("multi-writer"));
            assert!(msg.contains("Raft"));
            assert!(msg.contains("Cure"));
        }
        // Allowed: multi-writer WITHOUT a cluster (scale as N stateless nodes).
        assert!(multi_writer_cluster_refusal(true, false, false, false).is_none());
        // Allowed: single-writer WITH a cluster (uses Raft, as before).
        assert!(multi_writer_cluster_refusal(false, true, true, true).is_none());
    }

    /// C7 — the backend-aware `kv-status` descriptor is honest per backend: a multi-writer Postgres
    /// reports family `sql` / dialect `postgres` / `multi_writer` / coordination `shared` with the
    /// cp-id + member count; SlateDB reports `slatedb` / `single_writer` / `none` and NO cp-id. The
    /// SQL location is credential-redacted (the env var NAME, never the URL).
    #[test]
    fn kv_status_descriptor_is_backend_honest() {
        use super::build_kv_status_info;
        use boatramp_core::shared_mode::ControlPlaneJoinReport;
        use std::path::Path;

        let mut pg = sql_cfg("postgres");
        pg.url_env = Some("BOATRAMP_PG_URL".to_string());
        let report = ControlPlaneJoinReport {
            control_plane_id: "7f3adeadbeef".to_string(),
            created_new: false,
            this_node: "node-x".to_string(),
            members_seen: 3,
        };
        let info = build_kv_status_info(
            KvBackend::Sql,
            Some(&pg),
            true,
            Path::new("./data"),
            None,
            "node-x",
            Some(&report),
        );
        assert_eq!(info.backend_family, "sql");
        assert_eq!(info.backend_dialect.as_deref(), Some("postgres"));
        assert_eq!(info.writer_model, "multi_writer");
        assert_eq!(info.coordination_mode, "shared");
        assert_eq!(info.control_plane_id.as_deref(), Some("cp-7f3adead"));
        assert_eq!(info.members_seen, Some(3));
        assert!(
            info.location.contains("BOATRAMP_PG_URL") && !info.location.contains("://"),
            "location names the env var, never the URL: {}",
            info.location
        );

        let slate = build_kv_status_info(
            KvBackend::Slatedb,
            None,
            false,
            Path::new("./data"),
            None,
            "node-x",
            None,
        );
        assert_eq!(slate.backend_family, "slatedb");
        assert_eq!(slate.writer_model, "single_writer");
        assert_eq!(slate.coordination_mode, "none");
        assert!(slate.control_plane_id.is_none());
    }

    /// C4 — a SQL open failure routes to the recovery listener (NOT `exit`/propagate); SlateDB keeps
    /// its own recovery route; memory/cloudflare propagate (memory never fails; CF has no local store).
    #[test]
    fn sql_open_failure_routes_to_recovery_not_exit() {
        assert_eq!(
            kv_open_failure_route(KvBackend::Sql),
            KvOpenFailureRoute::SqlRecovery,
            "a SQL open failure must enter the recovery listener, never exit(1)"
        );
        assert_eq!(
            kv_open_failure_route(KvBackend::Slatedb),
            KvOpenFailureRoute::SlatedbRecovery
        );
        assert_eq!(
            kv_open_failure_route(KvBackend::Memory),
            KvOpenFailureRoute::Propagate
        );
        assert_eq!(
            kv_open_failure_route(KvBackend::Cloudflare),
            KvOpenFailureRoute::Propagate
        );
    }

    /// **A3** — bounded close: a stalled `close()` is abandoned at the CONFIGURED `close_deadline`
    /// (v0.9.0 KV-recovery, C12 — no longer the old hardcoded 3s) so the process still makes progress
    /// on shutdown. A `KvStore` whose `close()` hangs forever must not wedge `quiesce_and_close`; it
    /// returns within ~the configured budget, not never.
    ///
    /// Mutation guarded: dropping the `tokio::time::timeout` wrapper in `quiesce_and_close` makes
    /// this test hang past its own bound and the harness kills it — i.e. the gate goes red.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn a3_stalled_close_is_abandoned_at_deadline() {
        use boatramp_core::kv::{KvError, KvStore};
        use std::sync::Arc;

        // A store whose `close()` never returns (models a wedged object-store flush).
        struct HangingKv;
        #[async_trait::async_trait]
        impl KvStore for HangingKv {
            async fn get(&self, _k: &str) -> std::result::Result<Option<Vec<u8>>, KvError> {
                Ok(None)
            }
            async fn put(&self, _k: &str, _v: Vec<u8>) -> std::result::Result<(), KvError> {
                Ok(())
            }
            async fn delete(&self, _k: &str) -> std::result::Result<(), KvError> {
                Ok(())
            }
            async fn list_prefix(&self, _p: &str) -> std::result::Result<Vec<String>, KvError> {
                Ok(Vec::new())
            }
            async fn close(&self) -> std::result::Result<(), KvError> {
                // Hang forever — the deadline in `quiesce_and_close` must abandon it.
                std::future::pending::<()>().await;
                unreachable!("close() must be abandoned at the deadline")
            }
        }

        // With the virtual clock paused, `quiesce_and_close` should still resolve — the timeout fires
        // at the CONFIGURED budget we pass in (here a short test budget). `tokio::time::timeout` on the
        // OUTER bound proves the tail itself did not hang: it must complete strictly before we give up.
        let kv: Arc<dyn KvStore> = Arc::new(HangingKv);
        let configured_budget = std::time::Duration::from_secs(7);
        let outcome = tokio::time::timeout(
            configured_budget + std::time::Duration::from_secs(2),
            super::quiesce_and_close(kv, Vec::new(), None, configured_budget),
        )
        .await;
        assert!(
            outcome.is_ok(),
            "A3: a stalled close must be abandoned at the CONFIGURED close_deadline, not hang"
        );
    }

    /// **Durable-fix gate** — the supervised maintenance-GC loop SURVIVES a `maintenance_gc` error and
    /// KEEPS RUNNING. This is the entire point of the fix: slatedb-0.16's embedded GC dispatcher runs
    /// each tick as `handle(msg).await?`, so its FIRST transient error exits the loop permanently and
    /// nothing restarts it (prod leaked `manifest/` to 16.5 GB). [`kv_maintenance_loop`] must instead
    /// catch the error, log it, and run AGAIN on the next interval. The double errors on its first call
    /// and succeeds after; the gate asserts the loop reached the later (successful) ticks — i.e. the
    /// first error did NOT terminate it.
    ///
    /// Anti-hollow mutation: change the loop's `if let Err(e) = …` to `kv.maintenance_gc(..).await?`
    /// (propagate) — the task then returns on the first error, the counter stops at 1, and this fails.
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn kv_maintenance_loop_survives_an_error_and_keeps_running() {
        use boatramp_core::kv::{KvError, KvStore};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // A store whose first `maintenance_gc` ERRORS (a transient object-store blip), then succeeds —
        // counting every call so we can see the loop kept ticking past the error.
        struct FlakyGcKv {
            calls: Arc<AtomicUsize>,
        }
        #[async_trait::async_trait]
        impl KvStore for FlakyGcKv {
            async fn get(&self, _k: &str) -> std::result::Result<Option<Vec<u8>>, KvError> {
                Ok(None)
            }
            async fn put(&self, _k: &str, _v: Vec<u8>) -> std::result::Result<(), KvError> {
                Ok(())
            }
            async fn delete(&self, _k: &str) -> std::result::Result<(), KvError> {
                Ok(())
            }
            async fn list_prefix(&self, _p: &str) -> std::result::Result<Vec<String>, KvError> {
                Ok(Vec::new())
            }
            async fn maintenance_gc(
                &self,
                _min_age: std::time::Duration,
            ) -> std::result::Result<(), KvError> {
                // Fail the FIRST tick (the exact shape the embedded GC dies on), succeed thereafter.
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Err(KvError::backend(
                        "transient object-store error on the first GC tick",
                    ))
                } else {
                    Ok(())
                }
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let kv: Arc<dyn KvStore> = Arc::new(FlakyGcKv {
            calls: calls.clone(),
        });
        let interval = std::time::Duration::from_secs(900);
        let min_age = std::time::Duration::from_secs(3600);
        let handle = tokio::spawn(super::kv_maintenance_loop(kv, interval, min_age));

        // Let the task reach its first real `ticker.tick().await` (the boot tick is consumed up front).
        tokio::task::yield_now().await;
        // Drive several intervals on the virtual clock. Tick 1 errors; the loop must continue and run
        // ticks 2, 3, 4 — so the counter climbs well past 1.
        for _ in 0..4 {
            tokio::time::advance(interval).await;
            tokio::task::yield_now().await;
        }
        handle.abort();

        let total = calls.load(Ordering::SeqCst);
        assert!(
            total >= 3,
            "the supervised loop must survive the first-tick error and keep running (ran {total} \
             ticks; a loop that exits on error would stop at 1)"
        );
    }

    /// **A2-cluster** — the Raft shutdown runs BEFORE the store close (the highest-risk ordering:
    /// a write/apply after the store mark would lose a committed entry or desync the log vs the
    /// state machine). An ordering-recording KV close + a raft-shutdown future push their order
    /// into a shared log; the gate asserts raft-shutdown precedes the store close.
    ///
    /// Anti-hollow mutation: swap the order in `quiesce_and_close` (close the store before awaiting
    /// `raft_shutdown`). Then the recorded order is `["close", "raft"]` and this assertion fails.
    #[tokio::test]
    async fn a2_cluster_raft_shuts_down_before_store_close() {
        use boatramp_core::kv::{KvError, KvStore};
        use std::sync::{Arc, Mutex};

        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        // A KV whose `close()` records "close" in the shared order log.
        struct OrderKv(Arc<Mutex<Vec<&'static str>>>);
        #[async_trait::async_trait]
        impl KvStore for OrderKv {
            async fn get(&self, _k: &str) -> std::result::Result<Option<Vec<u8>>, KvError> {
                Ok(None)
            }
            async fn put(&self, _k: &str, _v: Vec<u8>) -> std::result::Result<(), KvError> {
                Ok(())
            }
            async fn delete(&self, _k: &str) -> std::result::Result<(), KvError> {
                Ok(())
            }
            async fn list_prefix(&self, _p: &str) -> std::result::Result<Vec<String>, KvError> {
                Ok(Vec::new())
            }
            async fn close(&self) -> std::result::Result<(), KvError> {
                self.0.lock().unwrap().push("close");
                Ok(())
            }
        }

        let kv: Arc<dyn KvStore> = Arc::new(OrderKv(order.clone()));
        // The raft-shutdown future records "raft" when awaited (as the cluster path threads it).
        let raft_order = order.clone();
        let raft_shutdown: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
            Box::pin(async move {
                raft_order.lock().unwrap().push("raft");
            });

        super::quiesce_and_close(
            kv,
            Vec::new(),
            Some(raft_shutdown),
            std::time::Duration::from_secs(20),
        )
        .await;

        assert_eq!(
            *order.lock().unwrap(),
            vec!["raft", "close"],
            "A2-cluster: raft.shutdown() MUST precede the store close (else a committed entry is \
             lost or the log desyncs the state machine)"
        );
    }

    // NOTE (PLAN-node-library N4-B): `mesh_write_authz_accepts_only_a_cluster_write_capability`
    // and `rotation_interval_parses_units_and_rejects_junk` moved to `boatramp_node::cluster`'s
    // own tests alongside the `MeshWriteAuthz` / `parse_rotation_interval` items they lifted.

    /// PLAN-serve-single-cluster-parity Stage C (reverse lift #6): on the cluster serve path a
    /// `boatramp:<name>` base S3 cred is no longer REFUSED — it is DEFERRED by the up-front scheme check
    /// (`boatramp_ref_name`) to `run_cluster`'s post-KV pass, which resolves it against `node.kv`. This
    /// asserts the exact composition that pass performs (the branch itself needs a full Raft bring-up):
    /// (1) the sealed secret unseals from the now-up KV; (1b) an ABSENT secret FAILS CLOSED (no unsealed
    /// fallback); (2) a legitimate `env:` misconfig still resolves on the EARLY path and surfaces its OWN
    /// error unwrapped.
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn cluster_path_defers_boatramp_base_cred_resolves_post_kv_and_surfaces_env_errors() {
        use boatramp_core::project::ProjectRef;
        use boatramp_core::secret_store::SecretStore;
        use boatramp_node::config::S3CredentialConfig;
        use boatramp_node::s3_credential::{
            S3CredentialError, boatramp_ref_name, resolve_s3_credential,
        };
        use std::sync::Arc;

        // A passthrough envelope: seal/unseal are identity, so a `SecretStore` round-trip exercises the
        // KV keying + the resolver's unseal path without a real KEK.
        struct IdentityEnvelope;
        #[async_trait::async_trait]
        impl boatramp_core::envelope::KeyEnvelope for IdentityEnvelope {
            async fn wrap(
                &self,
                pt: &[u8],
            ) -> std::result::Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
                Ok(pt.to_vec())
            }
            async fn unwrap(
                &self,
                ct: &[u8],
            ) -> std::result::Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
                Ok(ct.to_vec())
            }
        }

        let cfg = S3CredentialConfig {
            access_key_id: "AKID-PUBLIC".to_string(),
            secret_access_key: "boatramp:tigris-key".to_string(),
        };
        // (0) The scheme check DETECTS the `boatramp:` ref — this is how the early (`run`) path decides to
        // DEFER it (rather than the old structural refusal) and how `run_cluster` picks the post-KV pass.
        assert_eq!(
            boatramp_ref_name(&cfg.secret_access_key),
            Some("tigris-key"),
            "a boatramp: ref is detected by the scheme check (⇒ deferred to the post-KV pass)"
        );

        // (1) POST-KV resolution SUCCESS: with the replicated KV up + the secret sealed under the DEFAULT
        // (operator/node) project, the post-KV pass resolves the SEALED value — exactly what single-node
        // `build_blobs_with_sealed_cred` does, now fed `node.kv`.
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        SecretStore::new(kv.clone(), Arc::new(IdentityEnvelope))
            .set(ProjectRef::DEFAULT, "tigris-key", b"SEALED-SECRET-VALUE")
            .await
            .expect("seal the base S3 secret into the (fake) replicated KV");
        let resolved = resolve_s3_credential(
            &cfg,
            kv.clone(),
            Some(Arc::new(IdentityEnvelope)),
            false, // allow_env_secret_refs: irrelevant for a boatramp: ref (it never reads host env)
            &boatramp_core::env::MapEnv::new(),
        )
        .await
        .expect("a boatramp: base cred resolves against the now-up replicated KV");
        assert_eq!(resolved.access_key_id(), "AKID-PUBLIC");
        assert_eq!(
            resolved.secret_access_key(),
            "SEALED-SECRET-VALUE",
            "the SEALED value is used (not the ambient env) — the post-KV pass honors the sealed source"
        );

        // (1b) FAIL CLOSED: the SAME ref against a KV that does NOT hold the secret errors
        // (`MissingBoatrampSecret`) — the post-KV pass REFUSES to serve, never an unsealed/empty fallback.
        let empty_kv: Arc<dyn boatramp_core::kv::KvStore> =
            Arc::new(boatramp_core::kv::MemoryKv::new());
        let err = resolve_s3_credential(
            &cfg,
            empty_kv,
            Some(Arc::new(IdentityEnvelope)),
            false,
            &boatramp_core::env::MapEnv::new(),
        )
        .await
        .expect_err("a boatramp: base cred with no sealed secret must fail closed post-KV");
        assert!(
            matches!(err, S3CredentialError::MissingBoatrampSecret(_)),
            "an absent sealed secret must refuse the serve (no unsealed fallback); got: {err}"
        );

        // (2) An `env:` misconfig (unset var) still resolves on the EARLY path — an empty in-memory
        // stand-in KV is correct because `env:` never touches the store — and surfaces its OWN error
        // UNWRAPPED (mapped via `Error::S3Ingress(e.to_string())`).
        let env_cfg = S3CredentialConfig {
            access_key_id: "AKID-PUBLIC".to_string(),
            secret_access_key: "env:UNSET_S3_SECRET_FOR_TEST".to_string(),
        };
        assert!(
            boatramp_ref_name(&env_cfg.secret_access_key).is_none(),
            "an env: ref is NOT caught by the boatramp scheme check (⇒ resolved on the early path)"
        );
        let err = resolve_s3_credential(
            &env_cfg,
            Arc::new(boatramp_core::kv::MemoryKv::new()),
            None,
            true, // allow_env_secret_refs: the dev posture, so it gets past the posture gate to `unset`
            &boatramp_core::env::MapEnv::new(),
        )
        .await
        .expect_err("an unset env var must error");
        assert_eq!(
            err,
            S3CredentialError::EnvVarUnset("UNSET_S3_SECRET_FOR_TEST".to_string())
        );
        let mapped = Error::S3Ingress(err.to_string()).to_string();
        assert!(
            mapped.contains("is not set"),
            "the env error surfaces its own message: {mapped}"
        );
    }

    /// PLAN-serve-single-cluster-parity (seal-messaging residual): the cross-node messaging payload-spill
    /// store must be bound to the SAME sealed backend as guest serving (not the uncredentialed early
    /// backend). This asserts the exact composition `run_cluster`'s post-KV pass performs — it does not
    /// need a full Raft bring-up: (1) a `boatramp:` base cred resolves against the now-up KV to a SEALED
    /// backend; (2) the spill handle (`LateStorage`) that `build_node` wired UNBOUND fails closed before
    /// the bind; (3) binding it to that sealed backend (what the pass does with `storage.clone()`) makes
    /// the spill land in the sealed backend; (4) when the sealed secret is ABSENT the resolver errors so
    /// the serve REFUSES — the handle is never bound and stays fail-closed (never an ambient fallback).
    #[cfg(feature = "cluster")]
    #[tokio::test]
    async fn cluster_post_kv_binds_messaging_spill_to_sealed_backend_and_fails_closed_when_absent()
    {
        use boatramp_cluster::messaging::LateStorage;
        use boatramp_core::project::ProjectRef;
        use boatramp_core::secret_store::SecretStore;
        use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};
        use boatramp_node::config::S3CredentialConfig;
        use boatramp_node::s3_credential::{S3CredentialError, resolve_s3_credential};
        use futures::StreamExt;
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex as StdMutex};

        // A passthrough envelope (identity seal/unseal) — exercises the KV keying + unseal path.
        struct IdentityEnvelope;
        #[async_trait::async_trait]
        impl boatramp_core::envelope::KeyEnvelope for IdentityEnvelope {
            async fn wrap(
                &self,
                pt: &[u8],
            ) -> std::result::Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
                Ok(pt.to_vec())
            }
            async fn unwrap(
                &self,
                ct: &[u8],
            ) -> std::result::Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
                Ok(ct.to_vec())
            }
        }

        // A minimal in-memory object backend — stands in for the SEALED serving backend
        // `build_blobs_with_sealed_cred` returns in the post-KV pass.
        #[derive(Default)]
        struct MemBlob {
            objects: StdMutex<HashMap<String, Vec<u8>>>,
        }
        #[async_trait::async_trait]
        impl Storage for MemBlob {
            async fn get(&self, key: &str) -> std::result::Result<GetObject, StorageError> {
                let bytes = self
                    .objects
                    .lock()
                    .unwrap()
                    .get(key)
                    .cloned()
                    .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
                let size = bytes.len() as u64;
                let body: ByteStream =
                    futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
                Ok(GetObject {
                    meta: ObjectMeta {
                        key: key.to_string(),
                        size: Some(size),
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
            ) -> std::result::Result<GetObject, StorageError> {
                self.get(key).await
            }
            async fn put(
                &self,
                key: &str,
                mut body: ByteStream,
                _: PutMeta,
            ) -> std::result::Result<ObjectMeta, StorageError> {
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
            async fn head(&self, key: &str) -> std::result::Result<ObjectMeta, StorageError> {
                let map = self.objects.lock().unwrap();
                let bytes = map
                    .get(key)
                    .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
                Ok(ObjectMeta {
                    key: key.to_string(),
                    size: Some(bytes.len() as u64),
                    ..Default::default()
                })
            }
            async fn delete(&self, key: &str) -> std::result::Result<(), StorageError> {
                self.objects.lock().unwrap().remove(key);
                Ok(())
            }
            async fn list(
                &self,
                prefix: &str,
            ) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
                Ok(self
                    .objects
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|k| k.starts_with(prefix))
                    .map(|k| ObjectMeta {
                        key: k.clone(),
                        ..Default::default()
                    })
                    .collect())
            }
        }

        let cfg = S3CredentialConfig {
            access_key_id: "AKID-PUBLIC".to_string(),
            secret_access_key: "boatramp:tigris-key".to_string(),
        };

        // (1) SEALED resolution SUCCESS against the now-up replicated KV (the post-KV pass's input).
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        SecretStore::new(kv.clone(), Arc::new(IdentityEnvelope))
            .set(ProjectRef::DEFAULT, "tigris-key", b"SEALED-SECRET-VALUE")
            .await
            .expect("seal the base S3 secret into the (fake) replicated KV");
        let resolved = resolve_s3_credential(
            &cfg,
            kv.clone(),
            Some(Arc::new(IdentityEnvelope)),
            false,
            &boatramp_core::env::MapEnv::new(),
        )
        .await
        .expect("a boatramp: base cred resolves against the now-up replicated KV");
        assert_eq!(resolved.secret_access_key(), "SEALED-SECRET-VALUE");

        // (2) The spill handle `build_node` wired UNBOUND fails closed BEFORE the post-KV bind.
        let spill = Arc::new(LateStorage::unbound());
        assert!(!spill.is_bound());
        let body: ByteStream =
            futures::stream::once(async { Ok(bytes::Bytes::from_static(b"p")) }).boxed();
        assert!(
            spill
                .put("mqp/t/1", body, PutMeta::default())
                .await
                .is_err(),
            "the unbound spill handle fails closed — never an ambient/uncredentialed fallback"
        );

        // (3) BIND the handle to the SEALED serving backend (what the post-KV pass does with
        // `messaging_spill.bind(storage.clone())`) → the spill now lands in the sealed backend.
        let sealed_backend = Arc::new(MemBlob::default());
        spill.bind(sealed_backend.clone());
        let body: ByteStream =
            futures::stream::once(async { Ok(bytes::Bytes::from_static(b"payload")) }).boxed();
        spill
            .put("mqp/orders/1", body, PutMeta::default())
            .await
            .expect("a bound spill put lands in the sealed backend");
        assert!(
            sealed_backend
                .objects
                .lock()
                .unwrap()
                .contains_key("mqp/orders/1"),
            "the spill used the SEALED backend, exactly like guest serving"
        );

        // (4) ABSENT secret: the resolver errors (`MissingBoatrampSecret`) ⇒ the serve REFUSES, so the
        // post-KV pass never runs the bind ⇒ the handle stays fail-closed (never an ambient fallback).
        let empty_kv: Arc<dyn boatramp_core::kv::KvStore> =
            Arc::new(boatramp_core::kv::MemoryKv::new());
        let err = resolve_s3_credential(
            &cfg,
            empty_kv,
            Some(Arc::new(IdentityEnvelope)),
            false,
            &boatramp_core::env::MapEnv::new(),
        )
        .await
        .expect_err("a boatramp: base cred with no sealed secret must fail closed post-KV");
        assert!(
            matches!(err, S3CredentialError::MissingBoatrampSecret(_)),
            "an absent sealed secret refuses the serve (no unsealed fallback); got: {err}"
        );
        let unbound = Arc::new(LateStorage::unbound());
        let body: ByteStream =
            futures::stream::once(async { Ok(bytes::Bytes::from_static(b"p")) }).boxed();
        assert!(
            unbound
                .put("mqp/t/1", body, PutMeta::default())
                .await
                .is_err(),
            "on a refused serve the spill handle is never bound and stays fail-closed"
        );
    }

    /// The live S3/MinIO coordinates the two cluster live gates read from the ENVIRONMENT (so the live
    /// lane injects them and the tests never hardcode a box path). `None` when any required var is unset
    /// — the caller SKIPS with a clear message, never a silent pass.
    #[cfg(feature = "cluster")]
    struct LiveS3Env {
        endpoint: String,
        access_key_id: String,
        secret_access_key: String,
        bucket: String,
        region: String,
    }

    #[cfg(feature = "cluster")]
    fn cluster_live_s3_env() -> Option<LiveS3Env> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Some(LiveS3Env {
            endpoint: var("BOATRAMP_TEST_S3_ENDPOINT")?,
            access_key_id: var("BOATRAMP_TEST_S3_ACCESS_KEY")?,
            secret_access_key: var("BOATRAMP_TEST_S3_SECRET")?,
            bucket: var("BOATRAMP_TEST_S3_BUCKET")?,
            region: var("BOATRAMP_TEST_S3_REGION").unwrap_or_else(|| "us-east-1".to_string()),
        })
    }

    /// PLAN-serve-single-cluster-parity Stage C — **LIVE GATE** (`#[ignore]`; run on lighthouse / the
    /// live lane). The REAL-backend counterpart of the in-memory mechanism tests
    /// [`cluster_defers_per_project_backends_and_builds_post_kv`] /
    /// [`cluster_post_kv_binds_messaging_spill_to_sealed_backend_and_fails_closed_when_absent`]: it
    /// swaps the `MemBlob`/`IdentityEnvelope` fakes for a REAL S3 (MinIO) backend + a REAL `[secrets]`
    /// `local`-KEK sealed store, and actually performs the per-project blob op over MinIO.
    ///
    /// It drives the production post-KV functions directly (the same ones `run_cluster` calls — a full
    /// `--cluster-init` serve in-process is impractical, so this is the smallest faithful REAL shape):
    ///   1. a REAL `local`-KEK `[secrets]` envelope (generated in a temp data dir) seals the per-project
    ///      MinIO secret into the control-plane KV under project `acme` — exactly what
    ///      `boatramp secret set` does before serve;
    ///   2. [`build_per_project_blob_backends`] resolves THAT sealed credential against the (now-up) KV
    ///      and builds the project's S3 (MinIO) backend — invariant 1, authority bound to the project;
    ///   3. a blob is written + read back THROUGH that project backend — a REAL MinIO round-trip under
    ///      the sealed cred (if the sealed secret were wrong, the authenticated PUT would fail) — then
    ///      asserted PRESENT in the project's bucket yet ABSENT from a DISTINCT default backend
    ///      (routing isolation: the object went to the project's bucket, not the global default);
    ///   4. a per-project `boatramp:` ref whose sealed secret is ABSENT FAILS CLOSED (no silent fallback).
    /// Emits `CLUSTER PER-PROJECT BLOB OK` only after all of the above pass.
    ///
    /// Live-lane env (SKIP-with-message if unset — never a silent pass): `BOATRAMP_TEST_S3_ENDPOINT`,
    /// `BOATRAMP_TEST_S3_ACCESS_KEY`, `BOATRAMP_TEST_S3_SECRET`, `BOATRAMP_TEST_S3_BUCKET` (+ optional
    /// `BOATRAMP_TEST_S3_REGION`, default `us-east-1`). Run on lighthouse:
    /// `cargo test -p boatramp --features cluster cluster_per_project_blob_live_gate -- --ignored --nocapture`
    #[cfg(feature = "cluster")]
    #[tokio::test]
    #[ignore = "live gate: needs a real S3/MinIO via BOATRAMP_TEST_S3_* env (run on lighthouse)"]
    async fn cluster_per_project_blob_live_gate() {
        use boatramp_core::project::ProjectRef;
        use boatramp_core::secret_store::SecretStore;
        use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};
        use boatramp_node::backends::BlobBackend;
        use boatramp_node::config::{BlobBackendConfig, S3CredentialConfig, SecretsConfig};
        use futures::StreamExt;
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex as StdMutex};

        let Some(s3) = cluster_live_s3_env() else {
            eprintln!(
                "skipping cluster_per_project_blob_live_gate: set BOATRAMP_TEST_S3_ENDPOINT / \
                 _ACCESS_KEY / _SECRET / _BUCKET to run against a real S3/MinIO (run on lighthouse)"
            );
            return;
        };

        // A DISTINCT in-memory DEFAULT backend stand-in (same role `MemBlob` plays in the mechanism
        // test; here the PER-PROJECT backend is the REAL one). It is observably different from the MinIO
        // project backend, so asserting the written key is NOT in it proves the per-project routing
        // landed the object in the project's bucket, not the global default.
        #[derive(Default)]
        struct MemBlob {
            objects: StdMutex<HashMap<String, Vec<u8>>>,
        }
        #[async_trait::async_trait]
        impl Storage for MemBlob {
            async fn get(&self, key: &str) -> std::result::Result<GetObject, StorageError> {
                let bytes = self
                    .objects
                    .lock()
                    .unwrap()
                    .get(key)
                    .cloned()
                    .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
                let size = bytes.len() as u64;
                let body: ByteStream =
                    futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
                Ok(GetObject {
                    meta: ObjectMeta {
                        key: key.to_string(),
                        size: Some(size),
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
            ) -> std::result::Result<GetObject, StorageError> {
                self.get(key).await
            }
            async fn put(
                &self,
                key: &str,
                mut body: ByteStream,
                _: PutMeta,
            ) -> std::result::Result<ObjectMeta, StorageError> {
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
            async fn head(&self, key: &str) -> std::result::Result<ObjectMeta, StorageError> {
                let map = self.objects.lock().unwrap();
                let bytes = map
                    .get(key)
                    .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
                Ok(ObjectMeta {
                    key: key.to_string(),
                    size: Some(bytes.len() as u64),
                    ..Default::default()
                })
            }
            async fn delete(&self, key: &str) -> std::result::Result<(), StorageError> {
                self.objects.lock().unwrap().remove(key);
                Ok(())
            }
            async fn list(
                &self,
                prefix: &str,
            ) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
                Ok(self
                    .objects
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|k| k.starts_with(prefix))
                    .map(|k| ObjectMeta {
                        key: k.clone(),
                        ..Default::default()
                    })
                    .collect())
            }
        }

        // A REAL `[secrets]` local-KEK envelope in a temp data dir — the same source `run_cluster` uses.
        let data_dir =
            std::env::temp_dir().join(format!("br-cluster-blob-gate-{}", std::process::id()));
        std::fs::create_dir_all(&data_dir).expect("create the temp data dir");
        let secrets_cfg = SecretsConfig {
            envelope: "local".to_string(),
            kek_file: None,
            vault: None,
        };
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());

        // SEAL the per-project MinIO secret under project `acme` — exactly what `boatramp secret set`
        // does; `build_per_project_blob_backends` rebuilds the SAME KEK from the same file and unseals it.
        let envelope = serve_secrets_envelope(Some(&secrets_cfg), &data_dir)
            .expect("build the local-KEK envelope")
            .expect("secrets.envelope = \"local\" yields an envelope");
        SecretStore::new(kv.clone(), envelope)
            .set(
                ProjectRef::new("acme"),
                "minio-key",
                s3.secret_access_key.as_bytes(),
            )
            .await
            .expect("seal the per-project MinIO secret into the control-plane KV");

        // (1) Build the per-project S3 (MinIO) backend via the PRODUCTION post-KV function — its sealed
        // `boatramp:` cred resolves against the now-up KV (invariant 1).
        let blob_backend_cfg = |secret_ref: &str| BlobBackendConfig {
            blobs: Some(BlobBackend::S3),
            s3_bucket: Some(s3.bucket.clone()),
            s3_endpoint: Some(s3.endpoint.clone()),
            s3_region: Some(s3.region.clone()),
            s3_path_style: true,
            s3_credential: Some(S3CredentialConfig {
                access_key_id: s3.access_key_id.clone(),
                secret_access_key: secret_ref.to_string(),
            }),
        };
        let mut configs = std::collections::BTreeMap::new();
        configs.insert("acme".to_string(), blob_backend_cfg("boatramp:minio-key"));
        let built = match build_per_project_blob_backends(
            &configs,
            kv.clone(),
            Some(&secrets_cfg),
            &data_dir,
            false,
        )
        .await
        {
            Ok(m) => m,
            Err(e) => panic!("the per-project MinIO backend must build from the sealed cred: {e}"),
        };
        let acme = built
            .get("acme")
            .expect("the acme per-project backend was built")
            .clone();
        let default: Arc<dyn Storage> = Arc::new(MemBlob::default());

        // (2) A REAL MinIO round-trip THROUGH the per-project backend under the sealed cred.
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let key = format!("boatramp-live-gate/per-project/{uniq}");
        let payload = b"per-project-sealed-minio-roundtrip".to_vec();
        let body: ByteStream = futures::stream::once({
            let p = payload.clone();
            async move { Ok(bytes::Bytes::from(p)) }
        })
        .boxed();
        acme.put(&key, body, PutMeta::default()).await.expect(
            "write a blob THROUGH the per-project MinIO backend (authenticated by the sealed cred)",
        );
        let got = acme
            .get(&key)
            .await
            .expect("read the blob back THROUGH the per-project MinIO backend");
        let mut read_body = got.body;
        let mut buf = Vec::new();
        while let Some(chunk) = read_body.next().await {
            buf.extend_from_slice(&chunk.expect("read a chunk of the per-project blob"));
        }
        assert_eq!(
            buf, payload,
            "the per-project MinIO backend round-trips the blob under the sealed cred"
        );
        acme.head(&key)
            .await
            .expect("the blob is PRESENT in the project's MinIO bucket");
        // (3) Routing isolation: the object landed in the project's bucket, NOT the global default.
        assert!(
            matches!(default.get(&key).await, Err(StorageError::NotFound(_))),
            "the blob went to the PROJECT's bucket, not the distinct global default backend"
        );
        let _ = acme.delete(&key).await; // keep the live MinIO bucket clean across reruns

        // (4) FAIL CLOSED: the SAME per-project backend with a `boatramp:` ref whose secret is NOT sealed
        // must refuse the serve (never a silent fallback to the ambient chain or another backend).
        let mut absent = std::collections::BTreeMap::new();
        absent.insert(
            "acme".to_string(),
            blob_backend_cfg("boatramp:no-such-sealed-secret"),
        );
        let err = match build_per_project_blob_backends(
            &absent,
            kv.clone(),
            Some(&secrets_cfg),
            &data_dir,
            false,
        )
        .await
        {
            Err(e) => e,
            Ok(_) => panic!("a per-project backend with an ABSENT sealed secret must fail closed"),
        };
        assert!(
            matches!(err, Error::S3Ingress(_)) && err.to_string().contains("acme"),
            "an absent sealed secret refuses the serve, naming the project; got: {err}"
        );

        let _ = std::fs::remove_dir_all(&data_dir);
        println!("CLUSTER PER-PROJECT BLOB OK");
    }

    /// PLAN-serve-single-cluster-parity (seal-messaging residual) — **LIVE GATE** (`#[ignore]`; run on
    /// lighthouse / the live lane). The REAL-backend counterpart of the in-memory mechanism test
    /// [`cluster_post_kv_binds_messaging_spill_to_sealed_backend_and_fails_closed_when_absent`]: it
    /// swaps the `MemBlob`/`IdentityEnvelope` fakes for a REAL S3 (MinIO) backend + a REAL `local`-KEK
    /// sealed store and actually PERFORMS a messaging payload SPILL over MinIO with NO ambient AWS env.
    ///
    /// It drives the production post-KV composition directly (the same functions `run_cluster` calls;
    /// `RaftMessaging::new` needs boatramp-cluster's `#[cfg(test)]`-only Raft harness, unreachable from
    /// this crate, so the spill is driven through [`boatramp_core::messaging::LogMessaging`] — whose
    /// payload-spill path over [`Storage`] is byte-for-byte the same one `RaftMessaging` uses; the
    /// cluster-specific seam under test is the [`boatramp_cluster::messaging::LateStorage`] late-bind to
    /// the SEALED backend, which IS exercised here):
    ///   1. a REAL `local`-KEK envelope seals the base MinIO secret into the KV (what `boatramp secret
    ///      set` does), and [`build_blobs_with_sealed_cred`] resolves it + builds the SEALED S3 backend;
    ///   2. the process env is SCRUBBED of the `AWS_*` credential chain — so a successful spill could
    ///      ONLY have authenticated via the sealed cred, never an ambient/uncredentialed fallback;
    ///   3. a `LateStorage` is bound to that sealed backend (what the post-KV pass does), and a
    ///      fan-out (consumer-group) message with a payload > `INLINE_MAX` is published → it SPILLS to
    ///      the sealed MinIO backend → it is consumed back successfully → its spill object is asserted
    ///      PRESENT in the MinIO bucket;
    ///   4. an UNBOUND `LateStorage` spill fails closed, and an ABSENT sealed secret fails closed.
    /// Emits `CLUSTER SEALED MESSAGING OK` only after all of the above pass.
    ///
    /// Live-lane env (SKIP-with-message if unset — never a silent pass): `BOATRAMP_TEST_S3_ENDPOINT`,
    /// `BOATRAMP_TEST_S3_ACCESS_KEY`, `BOATRAMP_TEST_S3_SECRET`, `BOATRAMP_TEST_S3_BUCKET` (+ optional
    /// `BOATRAMP_TEST_S3_REGION`). This gate REMOVES the `AWS_*` credential vars from the process env
    /// (a process-global mutation), so run it isolated — as its `--ignored` live-lane invocation does:
    /// `cargo test -p boatramp --features cluster cluster_sealed_messaging_live_gate -- --ignored --nocapture`
    #[cfg(feature = "cluster")]
    #[tokio::test]
    #[ignore = "live gate: needs a real S3/MinIO via BOATRAMP_TEST_S3_* env + scrubs AWS_* from the process env (run on lighthouse)"]
    async fn cluster_sealed_messaging_live_gate() {
        use boatramp_cluster::messaging::LateStorage;
        use boatramp_core::messaging::{
            INLINE_MAX, LogMessaging, Messaging, StartPosition, payload_key,
        };
        use boatramp_core::project::ProjectRef;
        use boatramp_core::secret_store::SecretStore;
        use boatramp_core::{PutMeta, Storage};
        use boatramp_node::config::{S3CredentialConfig, SecretsConfig};
        use boatramp_node::s3_credential::{S3CredentialError, resolve_s3_credential};
        use futures::StreamExt;
        use std::sync::Arc;
        use std::time::Duration;

        let Some(s3) = cluster_live_s3_env() else {
            eprintln!(
                "skipping cluster_sealed_messaging_live_gate: set BOATRAMP_TEST_S3_ENDPOINT / \
                 _ACCESS_KEY / _SECRET / _BUCKET to run against a real S3/MinIO (run on lighthouse)"
            );
            return;
        };

        // SCRUB the ambient AWS credential chain from the PROCESS env BEFORE building the backend: with
        // no ambient creds, a successful S3 spill round-trip can ONLY have authenticated via the SEALED
        // cred the post-KV pass bound — the exact property this gate exists to prove. Process-global;
        // this `#[ignore]` gate runs isolated on the live lane (see the run recipe above).
        for k in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_SECURITY_TOKEN",
            "AWS_PROFILE",
            "AWS_DEFAULT_PROFILE",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "AWS_ROLE_ARN",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        ] {
            // SAFETY: single-threaded setup phase of an isolated `#[ignore]` live-lane test; no other
            // thread is reading the environment concurrently.
            unsafe {
                std::env::remove_var(k);
            }
        }

        let data_dir =
            std::env::temp_dir().join(format!("br-cluster-sealed-msg-gate-{}", std::process::id()));
        std::fs::create_dir_all(&data_dir).expect("create the temp data dir");
        let secrets_cfg = SecretsConfig {
            envelope: "local".to_string(),
            kek_file: None,
            vault: None,
        };
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());

        // SEAL the base MinIO secret under the DEFAULT (operator/node) project — what `boatramp secret
        // set` does; `build_blobs_with_sealed_cred` rebuilds the same KEK and unseals it post-KV.
        let envelope = serve_secrets_envelope(Some(&secrets_cfg), &data_dir)
            .expect("build the local-KEK envelope")
            .expect("secrets.envelope = \"local\" yields an envelope");
        SecretStore::new(kv.clone(), envelope)
            .set(
                ProjectRef::DEFAULT,
                "minio-msg-key",
                s3.secret_access_key.as_bytes(),
            )
            .await
            .expect("seal the base MinIO secret into the control-plane KV");

        // (1) Build the SEALED S3 (MinIO) serving backend via the PRODUCTION post-KV function — the same
        // sealed base backend `run_cluster` binds the messaging spill to.
        let base_cred = S3CredentialConfig {
            access_key_id: s3.access_key_id.clone(),
            secret_access_key: "boatramp:minio-msg-key".to_string(),
        };
        let blob_args = BlobArgs {
            blobs: boatramp_node::backends::BlobBackend::S3,
            s3_bucket: Some(s3.bucket.clone()),
            s3_endpoint: Some(s3.endpoint.clone()),
            s3_region: Some(s3.region.clone()),
            s3_path_style: true,
            s3_credential: None,
            gcs_bucket: None,
            gcs_endpoint: None,
            gcs_anonymous: false,
            azure_account: None,
            azure_container: None,
            azure_access_key: None,
            azure_emulator: false,
        };
        let (built, resolved) = build_blobs_with_sealed_cred(
            &blob_args,
            Some(&base_cred),
            None,
            &data_dir,
            kv.clone(),
            Some(&secrets_cfg),
            false,
            None,
            None,
        )
        .await
        .expect("build the SEALED S3 (MinIO) serving backend post-KV");
        assert!(
            resolved.is_some(),
            "the base boatramp: cred resolved to a sealed credential"
        );
        let sealed_backend = built.storage;

        // (2) The `LateStorage` `build_node` wires UNBOUND fails closed BEFORE the post-KV bind.
        let spill = Arc::new(LateStorage::unbound());
        let probe: boatramp_core::ByteStream =
            futures::stream::once(async { Ok(bytes::Bytes::from_static(b"x")) }).boxed();
        assert!(
            spill
                .put("mqp/probe/0", probe, PutMeta::default())
                .await
                .is_err(),
            "the UNBOUND spill handle fails closed (never an ambient/uncredentialed fallback)"
        );
        // Bind it to the SEALED backend — exactly what `run_cluster`'s post-KV pass does.
        spill.bind(sealed_backend.clone());
        assert!(spill.is_bound());

        // (3) A REAL fan-out spill round-trip over MinIO, driven through the LateStorage-bound spill store.
        let mq_kv: Arc<dyn boatramp_core::kv::KvStore> =
            Arc::new(boatramp_core::kv::MemoryKv::new());
        let spill_store: Arc<dyn Storage> = spill.clone();
        let mq = LogMessaging::new(spill_store, mq_kv);
        let uniq = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let topic = format!("boatramp-live-gate/sealed-msg/{uniq}");
        // Register the consumer group (fan-out / retain) at the earliest position.
        assert!(
            mq.claim_grouped(
                &topic,
                "gate-consumer",
                StartPosition::Earliest,
                Duration::from_secs(60),
                10,
                5
            )
            .await
            .expect("register the fan-out consumer group")
            .is_empty(),
            "no messages published yet"
        );
        // Publish a payload > INLINE_MAX onto the grouped (retain) topic ⇒ it SPILLS to the sealed MinIO
        // backend via the bound LateStorage (grouped AND over-size both force the object-store path).
        let big = vec![0xA5u8; INLINE_MAX + 1];
        mq.publish(&topic, &big)
            .await
            .expect("publish a spilling fan-out message onto the sealed-backed spill store");
        // Consume it back — the payload is read from the sealed MinIO backend under the sealed cred.
        let got = mq
            .claim_grouped(
                &topic,
                "gate-consumer",
                StartPosition::Earliest,
                Duration::from_secs(60),
                10,
                5,
            )
            .await
            .expect("consume the spilled fan-out message back");
        assert_eq!(
            got.len(),
            1,
            "the fan-out consumer reads the published message"
        );
        assert_eq!(
            got[0].payload, big,
            "the spilled payload round-trips through the sealed MinIO backend (sealed cred used)"
        );
        assert!(
            !got[0].inline,
            "a > INLINE_MAX grouped payload took the object-store (spill) path, not the inline path"
        );
        // The spill object is PHYSICALLY present in the MinIO bucket.
        let spill_key = payload_key(&topic, &got[0].id);
        sealed_backend
            .head(&spill_key)
            .await
            .expect("the spilled payload object is present in the sealed MinIO bucket");
        let _ = sealed_backend.delete(&spill_key).await; // keep the live bucket clean across reruns

        // (4) FAIL CLOSED: the SAME base ref against a KV with no sealed secret must refuse (the serve
        // would then never bind the spill handle — it stays fail-closed, never an ambient fallback).
        let empty_kv: Arc<dyn boatramp_core::kv::KvStore> =
            Arc::new(boatramp_core::kv::MemoryKv::new());
        let envelope2 = serve_secrets_envelope(Some(&secrets_cfg), &data_dir)
            .expect("build the local-KEK envelope")
            .expect("secrets.envelope = \"local\" yields an envelope");
        let err = resolve_s3_credential(
            &base_cred,
            empty_kv,
            Some(envelope2),
            false,
            &boatramp_core::env::SystemEnv,
        )
        .await
        .expect_err("an absent sealed base secret must fail closed");
        assert!(
            matches!(err, S3CredentialError::MissingBoatrampSecret(_)),
            "an absent sealed secret refuses the serve (no ambient fallback); got: {err}"
        );

        let _ = std::fs::remove_dir_all(&data_dir);
        println!("CLUSTER SEALED MESSAGING OK");
    }

    /// Wiring: an operator `[serve.s3_ingress_containers]` entry, translated through the SAME
    /// `apply_s3_container_policies` the serve path uses, actually reaches the face — `cors_allows`
    /// echoes a LISTED origin and refuses an unlisted one, `container_policy` reflects the configured
    /// caps (seconds → `Duration`), and an unconfigured container is untouched (same-origin only). An
    /// empty config leaves the face byte-for-byte at its defaults. This is the operator path the gap
    /// was missing: before this, only `#[cfg(test)]` code ever set a policy.
    #[test]
    fn s3_ingress_container_policy_from_config_reaches_the_face() {
        use boatramp_core::cose::Signer as _;
        use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};

        // A trivial object backend — the face's `cors_allows`/`container_policy` never touch it; it
        // only satisfies the `DeployStore` constructor.
        struct NullStorage;
        #[async_trait::async_trait]
        impl Storage for NullStorage {
            async fn get(&self, _: &str) -> std::result::Result<GetObject, StorageError> {
                Err(StorageError::NotFound(String::new()))
            }
            async fn get_range(
                &self,
                _: &str,
                _: u64,
                _: Option<u64>,
            ) -> std::result::Result<GetObject, StorageError> {
                Err(StorageError::NotFound(String::new()))
            }
            async fn put(
                &self,
                _: &str,
                _: ByteStream,
                _: PutMeta,
            ) -> std::result::Result<ObjectMeta, StorageError> {
                Err(StorageError::unsupported("null"))
            }
            async fn head(&self, _: &str) -> std::result::Result<ObjectMeta, StorageError> {
                Err(StorageError::NotFound(String::new()))
            }
            async fn delete(&self, _: &str) -> std::result::Result<(), StorageError> {
                Ok(())
            }
            async fn list(&self, _: &str) -> std::result::Result<Vec<ObjectMeta>, StorageError> {
                Ok(Vec::new())
            }
        }

        fn face_state() -> boatramp_server::s3_ingress::config::S3IngressState {
            let public_key =
                boatramp_core::cose::LocalSigner::generate(boatramp_core::cose::TokenAlg::Es256)
                    .public_key();
            let secret =
                boatramp_server::s3_ingress::credential::S3IngressSecret::generate().unwrap();
            let deploy = DeployStore::new(
                Arc::new(NullStorage),
                Arc::new(boatramp_core::kv::MemoryKv::new()),
            );
            let guard = Arc::new(boatramp_server::UploadGuard::new(Default::default()));
            boatramp_server::s3_ingress::listener::build_state(public_key, secret, deploy, guard)
        }

        // One operator-configured policy (CORS + all three caps), applied via the real wiring fn.
        let policies = vec![boatramp_node::config::S3IngressContainerPolicy {
            project: "blog".into(),
            site: "main".into(),
            container: "photos".into(),
            cors_allowed_origins: vec!["https://app.example.com".into()],
            max_object_bytes: Some(1_048_576),
            max_concurrent_uploads: Some(8),
            staging_gc_ttl_secs: Some(3600),
        }];
        let state = super::apply_s3_container_policies(face_state(), &policies);

        // CORS: the listed origin is allowed (echoed), an unlisted one is not, and `*` is never a
        // member (the pre-auth preflight unions by container name).
        assert!(state.cors_allows("photos", "https://app.example.com"));
        assert!(!state.cors_allows("photos", "https://evil.example.com"));
        assert!(!state.cors_allows("photos", "*"));
        // An unconfigured container gets nothing (same-origin only).
        assert!(!state.cors_allows("videos", "https://app.example.com"));

        // Caps: the configured container reflects the overrides (seconds → Duration).
        let p = state.container_policy("blog", "main", "photos");
        assert_eq!(
            p.cors_allowed_origins,
            vec!["https://app.example.com".to_string()]
        );
        assert_eq!(p.max_object_bytes, Some(1_048_576));
        assert_eq!(p.max_concurrent_uploads, Some(8));
        assert_eq!(p.staging_gc_ttl, Some(std::time::Duration::from_secs(3600)));

        // An EMPTY config leaves the face at its defaults — no origin allowed anywhere.
        let bare = super::apply_s3_container_policies(face_state(), &[]);
        assert!(!bare.cors_allows("photos", "https://app.example.com"));
        let d = bare.container_policy("blog", "main", "photos");
        assert!(d.cors_allowed_origins.is_empty());
        // The merged policy still carries the GLOBAL default caps (never `None` out of `container_policy`).
        assert!(d.max_concurrent_uploads.is_some());
        assert!(d.staging_gc_ttl.is_some());
    }

    /// L5 gap: a FLAG-ONLY cluster (`--cluster-init`/`--cluster-join`, no `[cluster]` section) binds a
    /// SYNTHESIZED Raft mesh listener (`addr.ip():DEFAULT_MESH_PORT`). It must be in the control-listen
    /// collision set, so a control listener on that port is refused at startup instead of racing the
    /// mesh for it.
    #[cfg(feature = "cluster")]
    #[test]
    fn l5_flag_only_cluster_mesh_listener_is_collision_checked() {
        let addr: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let serve_cfg = crate::config::ServeConfig::default();
        // Flag-only cluster ⇒ the synthesized mesh listener is in the collision set.
        let mesh = super::effective_mesh_listen(None, true, addr).expect("flag-only cluster mesh");
        assert_eq!(mesh, SocketAddr::new(addr.ip(), super::DEFAULT_MESH_PORT));
        let others = super::control_listen_others(&serve_cfg, Some(mesh), false);
        assert!(others.iter().any(|(_, a)| *a == mesh), "{others:?}");
        let ctrl = boatramp_server::ControlListenTarget::Tcp(SocketAddr::new(
            addr.ip(),
            super::DEFAULT_MESH_PORT,
        ));
        assert!(matches!(
            boatramp_node::control_listen::validate_control_listen_runtime(
                addr,
                Some(&ctrl),
                &others,
                false
            ),
            Err(boatramp_node::error::Error::ControlListenCollision { .. })
        ));
        // No cluster ⇒ no mesh listener; a configured `[cluster]` wins over the synthesized default.
        assert!(super::effective_mesh_listen(None, false, addr).is_none());
        let configured = crate::config::ClusterConfig {
            listen: "10.0.0.2:7100".parse().unwrap(),
            root_pubkeys: Vec::new(),
            seeds: Vec::new(),
            join_token: None,
            store_dir: None,
            mesh: None,
        };
        assert_eq!(
            super::effective_mesh_listen(Some(&configured), true, addr),
            Some("10.0.0.2:7100".parse().unwrap())
        );
    }

    /// A build WITHOUT `cluster` binds no Raft mesh, so neither a `[cluster]` section nor the cluster
    /// flags put a (phantom) mesh listener into the `[serve.control_listen]` collision set — and the
    /// helper must compile without the cluster-only `DEFAULT_MESH_PORT` (lean-lane build regression).
    #[cfg(not(feature = "cluster"))]
    #[test]
    fn l5_non_cluster_build_has_no_mesh_listener() {
        let addr: SocketAddr = "10.0.0.2:443".parse().unwrap();
        assert!(super::effective_mesh_listen(None, true, addr).is_none());
        assert!(super::effective_mesh_listen(None, false, addr).is_none());
        let configured = crate::config::ClusterConfig {
            listen: "10.0.0.2:7100".parse().unwrap(),
            root_pubkeys: Vec::new(),
            seeds: Vec::new(),
            join_token: None,
            store_dir: None,
            mesh: None,
        };
        assert!(super::effective_mesh_listen(Some(&configured), true, addr).is_none());
    }
}
