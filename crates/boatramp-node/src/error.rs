//! Assembly errors surfaced by the node-library helpers (moved out of the
//! binary's `serve::Error`, which absorbs them via `#[from]`). Scoped to the
//! handler/SQL assembly today; grows as more of `assemble()` moves here.

/// A node-assembly error. Variants are feature-gated to the assembly path that
/// produces them, matching the crate's forwarded features.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The operator-supplied guest-egress extra-CA file (`BOATRAMP_GUEST_EGRESS_EXTRA_CA_FILE`,
    /// permitted by the `allow_guest_egress_extra_ca` posture) could not be read or held no valid
    /// PEM certificate. Fail-closed: a configured-but-broken CA is a hard error, never a silent
    /// no-trust.
    #[error("guest egress extra CA ({0})")]
    GuestEgressCa(String),
    /// A token root **private** key (hex) failed to parse, or an external signer
    /// (KMS/HSM/Vault) failed to build / resolve its public key.
    #[error("invalid auth root private key: {0}")]
    AuthPrivKey(String),
    /// A token root **public** key (hex) failed to parse.
    #[error("invalid auth root public key: {0}")]
    AuthPubKey(String),
    /// Refusing to bind a non-loopback address with control-plane auth disabled.
    /// Set auth keys, bind a loopback address, or — for local dev —
    /// relax `allow_unauthenticated_public_bind` in `[security]` (the `dev` profile).
    #[error(
        "refusing to bind {addr} with control-plane auth disabled: an \
         unauthenticated control plane must not be exposed to a non-loopback \
         address. Configure auth keys, bind a loopback address, or set the `dev` \
         security profile / `allow_unauthenticated_public_bind` for local dev"
    )]
    UnauthenticatedPublicBind { addr: std::net::SocketAddr },
    /// Refusing to serve an UNAUTHENTICATED control surface on a unix-domain control socket whose
    /// mode grants group/other access (H1): with control-plane auth disabled, the socket mode is the
    /// only gate, so a group/other-accessible socket would hand the control plane to other local
    /// principals. Owner-only (`0600`) is permitted; widening needs auth keys or the posture opt-in.
    #[error(
        "refusing to serve an unauthenticated control surface on unix socket {path:?} with mode \
         {mode:#o}: control-plane auth is disabled, so group/other bits would expose the control \
         plane to other local users. Configure auth keys, use an owner-only mode (\"0600\"), or set \
         the `dev` security profile / `allow_unauthenticated_public_bind` for local dev"
    )]
    UnauthenticatedControlSocket { path: std::path::PathBuf, mode: u32 },
    /// Refusing to serve an UNAUTHENTICATED control surface on a unix socket whose directory chain lets
    /// other local users traverse to it (H1): some platforms (BSD/macOS) do not enforce the socket
    /// file's own mode on `connect()`, so with auth disabled at least one directory on the socket's
    /// resolved path must deny group AND other traversal (e.g. a `0700` socket directory).
    #[error(
        "refusing to serve an unauthenticated control surface on a unix socket in {dir:?}: {reason}. \
         Control-plane auth is disabled and some platforms do not enforce socket-file permissions, so \
         the socket must live under a directory other users cannot traverse (e.g. mode 0700). \
         Configure auth keys, use a private directory, or set the `dev` security profile / \
         `allow_unauthenticated_public_bind` for local dev"
    )]
    UnauthenticatedControlSocketDir {
        dir: std::path::PathBuf,
        reason: String,
    },
    /// The `[serve.control_listen]` TCP address collides with another listener the node binds — the
    /// same port on the same IP, or on an overlapping wildcard (`0.0.0.0` / `[::]`) (L5). Checked at
    /// serve time against the RESOLVED addresses (CLI/env can supply `serve.addr`), fail-closed.
    #[error(
        "control listener {control} collides with {other} ({other_addr}): the dedicated control \
         listener must bind a distinct address/port (a wildcard IP overlaps every specific IP on the \
         same port)"
    )]
    ControlListenCollision {
        control: std::net::SocketAddr,
        other: String,
        other_addr: std::net::SocketAddr,
    },

    /// A handler `sql` binding named an env var that is not set.
    #[cfg(feature = "handlers")]
    #[error("handlers SQL binding: env var {0} is not set")]
    SqlEnvUnset(String),
    /// A cluster sqld `url` was set without the required `admin_url`.
    #[cfg(feature = "handlers")]
    #[error("handlers SQL binding: `url` (cluster sqld) requires `admin_url`")]
    SqlAdminUrlRequired,
    /// An unrecognised `[handlers.bindings.sql].preview_mode`.
    #[cfg(feature = "handlers")]
    #[error("handlers SQL binding: unknown preview_mode {0:?} (expected empty | branch | shared)")]
    UnknownPreviewMode(String),
    /// Reading the `preview_init` SQL script failed.
    #[cfg(feature = "handlers")]
    #[error("handlers SQL binding: reading preview_init {path:?}: {source}")]
    PreviewInitRead {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// An external database named an unrecognised engine `kind`.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[error(
        "handlers SQL binding: external database {name:?} has unknown kind {kind:?} (expected postgres | mysql)"
    )]
    SqlExternalKind { name: String, kind: String },
    /// An external database entry omitted the required `url_env`.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[error("handlers SQL binding: external database {0:?} is missing `url_env`")]
    SqlExternalUrlEnvMissing(String),
    /// Building an external database backend (pool/URL parse) failed.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[error("handlers SQL binding: external database {name:?}: {source}")]
    SqlExternalConnect {
        name: String,
        #[source]
        source: boatramp_core::sql::SqlError,
    },
    /// A managed compute-backed database (no `password_env`) was configured but no
    /// `[secrets]` envelope is set — boatramp refuses to manage a credential it
    /// cannot seal (it would otherwise store the DB password in cleartext).
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[error(
        "handlers SQL binding: managed database {0:?} needs a `[secrets]` envelope to seal its \
         generated credential — set `[secrets]` (envelope = \"local\" or \"vault\"), or supply \
         `password_env` to bring your own"
    )]
    SqlManagedNeedsSecrets(String),
    /// Generating/sealing/reading a managed compute-backed database credential failed.
    #[cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]
    #[error("handlers SQL binding: managed database {name:?}: {reason}")]
    SqlManagedCredential { name: String, reason: String },
    /// External databases were configured but this build has no external SQL
    /// engine compiled in.
    #[cfg(all(
        feature = "handlers",
        not(any(feature = "sql-postgres", feature = "sql-mysql"))
    ))]
    #[error(
        "handlers SQL binding: external database {0:?} needs an external SQL engine — rebuild with --features sql-postgres and/or sql-mysql"
    )]
    SqlExternalUnavailable(String),

    /// `--kv slatedb` selected but this build lacks SlateDB support.
    #[cfg(not(feature = "slatedb"))]
    #[error("this build has no slatedb support; rebuild with `--features slatedb`")]
    NoSlatedbSupport,
    /// `--kv cloudflare` selected but this build lacks Cloudflare KV support.
    #[cfg(not(feature = "cloudflare-kv"))]
    #[error("this build has no Cloudflare KV support; rebuild with `--features cloudflare-kv`")]
    NoCloudflareKvSupport,
    /// `--kv sql` selected but this build lacks the SQL KV backend.
    #[cfg(not(feature = "sql"))]
    #[error(
        "this build has no SQL KV support; rebuild with `--features sql` (or any build that enables it, e.g. `handlers`)"
    )]
    NoSqlSupport,
    /// The `--kv sql` backend was selected but its `[serve.kv.sql]` config (or `BOATRAMP_KV_SQL_*`
    /// env) is missing/invalid: no config at all, a missing `path` for `kind = sqlite`, a
    /// not-yet-wired engine (`postgres`/`mysql`), or an unknown `kind`.
    #[cfg(feature = "sql")]
    #[error("SQL KV backend: {0}")]
    SqlKvConfig(String),
    /// Opening the KV store (SlateDB / Cloudflare / SQL) failed.
    #[cfg(any(feature = "slatedb", feature = "cloudflare-kv", feature = "sql"))]
    #[error(transparent)]
    Kv(#[from] boatramp_core::kv::KvError),

    /// `--blobs fs` selected but this build lacks filesystem blob support.
    #[cfg(not(feature = "fs"))]
    #[error("this build has no filesystem blob support; rebuild with `--features fs`")]
    NoFsSupport,
    /// `--blobs s3` selected but this build lacks S3 support.
    #[cfg(not(feature = "s3"))]
    #[error("this build has no S3 support; rebuild with `--features s3`")]
    NoS3Support,
    /// `--blobs gcs` selected but this build lacks GCS support.
    #[cfg(not(feature = "gcs"))]
    #[error("this build has no GCS support; rebuild with `--features gcs`")]
    NoGcsSupport,
    /// `--blobs azure` selected but this build lacks Azure support.
    #[cfg(not(feature = "azure"))]
    #[error("this build has no Azure support; rebuild with `--features azure`")]
    NoAzureSupport,
    /// `--blobs s3` without `--s3-bucket`.
    #[cfg(feature = "s3")]
    #[error("--s3-bucket is required for --blobs s3")]
    S3BucketRequired,
    /// `--blobs gcs` was selected without a bucket.
    #[cfg(feature = "gcs")]
    #[error("--gcs-bucket is required for --blobs gcs")]
    GcsBucketRequired,
    /// Connecting the GCS backend failed (usually credential resolution).
    #[cfg(feature = "gcs")]
    #[error("GCS backend: {0}")]
    GcsConnect(String),
    /// `--blobs azure` was selected without an account/container.
    #[cfg(feature = "azure")]
    #[error("--azure-account and --azure-container are required for --blobs azure")]
    AzureConfigRequired,
    /// Connecting the Azure backend failed.
    #[cfg(feature = "azure")]
    #[error("Azure backend: {0}")]
    AzureConnect(String),

    /// Building the wasm handler engine failed.
    #[cfg(feature = "handlers")]
    #[error(transparent)]
    Handler(#[from] boatramp_handlers::HandlerError),

    /// Building the `[secrets]` envelope (local KEK / Vault) failed.
    #[error("secrets envelope: {0}")]
    Envelope(String),

    // ---- TLS listener config assembly (`tls` module, PLAN-node-library N4) -----
    // These Display IDENTICALLY to the binary's own `serve::Error` variants they were
    // lifted from — the binary absorbs them transparently through `serve::Error::Assembly`
    // (`#[from] boatramp_node::Error`), so an operator sees byte-for-byte the same message.
    /// A cert PEM held no certificates (custom-cert / HTTP/3 / inbound-listener loading).
    #[cfg(feature = "tls")]
    #[error("no certificates in {0}")]
    NoCert(String),
    /// A key PEM held no private key (custom-cert / HTTP/3 / inbound-listener loading).
    #[cfg(feature = "tls")]
    #[error("no private key in {0}")]
    NoPrivateKey(String),
    /// A raw-public-key TLS error building the `--tls rpk` bootstrap listener config.
    #[cfg(feature = "tls")]
    #[error(transparent)]
    RpkTls(#[from] boatramp_rpktls::RpkError),
    /// A rustls error building a TLS listener/client config (e.g. a bad cert/key pair, or
    /// adding an ACME extra-CA trust anchor).
    #[cfg(feature = "tls")]
    #[error(transparent)]
    Rustls(#[from] rustls::Error),
    /// A filesystem I/O error reading a cert/key/CA PEM, or a PEM-parse I/O error, for a TLS config.
    #[cfg(feature = "tls")]
    #[error(transparent)]
    Io(#[from] std::io::Error),

    // ---- cluster substrate run-entry (`cluster::bootstrap`, PLAN-node-library N4-B) -----
    // These Display IDENTICALLY to the binary's own `serve::Error` variants they were lifted
    // from — the binary absorbs them transparently through `serve::Error::Assembly`
    // (`#[from] boatramp_node::Error`), so an operator sees byte-for-byte the same message. The
    // binary KEEPS its own `ClusterStartup` (the `[overlay]` setup path still produces it); the
    // two variants carry the same `"cluster startup: {0}"` message, exactly as the pre-existing
    // split variants (`Io`/`RpkTls`/`Rustls`) do across the two crates.
    /// The cluster startup decision failed closed (F5) or a join could not be completed (no join
    /// token, seeds unreachable, root mismatch, a torn durable-trust read, …).
    #[cfg(feature = "cluster")]
    #[error("cluster startup: {0}")]
    ClusterStartup(String),
    /// Refusing to serve the peer mesh on a non-loopback address with an empty trust set — that
    /// would expose an unauthenticated control plane.
    #[cfg(feature = "cluster")]
    #[error(
        "refusing to serve the peer mesh on {0} (non-loopback) with an empty trust \
         set: found with --cluster-init or join with --cluster-join <ticket>"
    )]
    MeshUnconfigured(std::net::SocketAddr),
    /// Building / bootstrapping the embedded-Raft cluster node failed. Boxed (the openraft error
    /// types it wraps are large and this variant is cold) so `Error` — and `serve::Error` above it
    /// via `Assembly` — stays under clippy's `result_large_err` threshold. `#[from]` can't box, so
    /// see the manual `From` below.
    #[cfg(feature = "cluster")]
    #[error(transparent)]
    Bootstrap(Box<boatramp_cluster::node::BootstrapError>),
}

#[cfg(feature = "cluster")]
impl From<boatramp_cluster::node::BootstrapError> for Error {
    fn from(e: boatramp_cluster::node::BootstrapError) -> Self {
        Self::Bootstrap(Box::new(e))
    }
}

/// Node-assembly result alias.
pub type Result<T> = std::result::Result<T, Error>;
