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

pub mod control;
#[cfg(unix)]
pub mod fdpass;
pub mod policy;
pub mod privdrop;
pub mod proto;
pub mod relay;

pub use policy::{Engine, Guest, Listener, Policy, Server, SocketDir, Tenant, socket_path};

/// The hidden `boatramp` subcommand that runs the relay process
/// (`boatramp __db-relay --control <socket>`).
pub const SUBCOMMAND: &str = "__db-relay";
pub use relay::{AuditEvent, Relay, TenantStats};

/// The relay process: serve `control` (a Unix socket path) until drained and idle. `socket_root`
/// is set for a privilege-dropped relay (see [`privdrop`]): the projects' socket root, reached
/// through [`privdrop::SOCKET_ROOT_FD`].
pub async fn run(
    control: &std::path::Path,
    version: &str,
    socket_root: Option<&std::path::Path>,
) -> std::io::Result<()> {
    let relay = match socket_root {
        Some(root) => Relay::new().with_socket_root_via(
            root.to_path_buf(),
            privdrop::via_fd(privdrop::SOCKET_ROOT_FD, std::path::Path::new("")),
        ),
        None => Relay::new(),
    };
    control::serve(relay, control, version).await
}
