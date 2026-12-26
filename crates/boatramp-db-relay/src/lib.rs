//! **The boatramp database relay** — how compute guests reach a `tenant: shared` managed
//! database server without the server ever joining a tenant's network.
//!
//! A guest connects to `<server>.shared.<domain>:<relay port>`, which resolves to the host (the
//! bridge gateway on the native backend, `host-gateway` on docker). The relay identifies the guest
//! by its source address (and, on docker, the bridge it arrived on — the backends' anti-spoof and
//! reverse-path filters make that trustworthy), checks that the guest's project holds a tenancy
//! on the server behind that port and that the login it asks for is its own, then splices the
//! connection to the server. Authentication (SCRAM) stays end to end: the relay never sees a
//! password.
//!
//! The node pushes the whole [`Policy`](policy::Policy) over a control socket every tick; a policy
//! older than its lease, or one saying the isolation is not in force, admits nothing new. When a
//! project loses its tenancy, its open sessions are reset. The relay runs as its own process
//! (`boatramp __db-relay`) so sessions outlive a node restart; a newer relay takes over the ports
//! (`SO_REUSEPORT`) while the older one drains.
//!
//! **Unix only.** The relay, its control socket, descriptor passing and the privilege drop are
//! built on Unix; elsewhere (Windows) only the portable types (the policy, the control protocol's
//! messages, the reports) are available, and [`run`] fails closed with
//! [`ErrorKind::Unsupported`](std::io::ErrorKind::Unsupported).

pub mod control;
#[cfg(unix)]
pub mod fdpass;
pub mod policy;
#[cfg(unix)]
pub mod privdrop;
pub mod proto;
#[cfg(unix)]
pub mod relay;
pub mod report;

/// Why the relay is unavailable on a platform it is not built for.
pub const UNSUPPORTED: &str = "the database relay is not supported on this platform";

pub use policy::{Engine, Guest, Listener, Policy, Server, SocketDir, Tenant, socket_path};

/// The hidden `boatramp` subcommand that runs the relay process
/// (`boatramp __db-relay --control <socket>`).
pub const SUBCOMMAND: &str = "__db-relay";
#[cfg(unix)]
pub use relay::Relay;
pub use report::{AuditEvent, TenantStats};

/// The relay process: serve `control` (a Unix socket path) until drained and idle. `socket_root`
/// is set for a privilege-dropped relay (see [`privdrop`]): the projects' socket root, reached
/// through [`privdrop::SOCKET_ROOT_FD`].
pub async fn run(
    control: &std::path::Path,
    version: &str,
    socket_root: Option<&std::path::Path>,
) -> std::io::Result<()> {
    let mut options = RunOptions::default();
    if let Some(root) = socket_root {
        options = options.socket_root(root.to_path_buf());
    }
    run_with(control, version, &options).await
}

/// How the relay process runs (see [`run_with`]).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct RunOptions {
    /// A privilege-dropped relay's projects' socket root (see [`run`]).
    pub socket_root: Option<std::path::PathBuf>,
    /// The control socket is group-accessible (0660): a node in the relay's group may push to
    /// it — the relay running as its own user under an init system (the NixOS unit).
    pub group_access: bool,
}

impl RunOptions {
    /// Set [`socket_root`](Self::socket_root).
    #[must_use]
    pub fn socket_root(mut self, root: std::path::PathBuf) -> Self {
        self.socket_root = Some(root);
        self
    }

    /// Set [`group_access`](Self::group_access).
    #[must_use]
    pub fn group_access(mut self, on: bool) -> Self {
        self.group_access = on;
        self
    }
}

/// [`run`] with [`RunOptions`]. Fails closed off Unix.
#[cfg(not(unix))]
#[allow(clippy::unused_async)]
pub async fn run_with(
    _control: &std::path::Path,
    _version: &str,
    _options: &RunOptions,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        UNSUPPORTED,
    ))
}

/// [`run`] with [`RunOptions`].
#[cfg(unix)]
pub async fn run_with(
    control: &std::path::Path,
    version: &str,
    options: &RunOptions,
) -> std::io::Result<()> {
    let relay = match &options.socket_root {
        Some(root) => Relay::new().with_socket_root_via(
            root.clone(),
            privdrop::via_fd(privdrop::SOCKET_ROOT_FD, std::path::Path::new("")),
        ),
        None => Relay::new(),
    };
    let mode = if options.group_access { 0o660 } else { 0o600 };
    control::serve_with_mode(relay, control, version, mode).await
}
