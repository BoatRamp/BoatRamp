//! The policy the node pushes to the relay: who may reach which shared server, where to listen,
//! and how fresh the decision has to be.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The database engine behind a relay port (decides how the first bytes are inspected).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// Postgres: the client speaks first (startup packet).
    Postgres,
    /// MySQL: the server speaks first (greeting), then the client's handshake response.
    Mysql,
}

/// The login identities a tenant may present on its server: the Postgres startup `database` /
/// `user`, the MySQL handshake `user`. An empty set allows any value (no check).
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    /// Allowed database names.
    #[serde(default)]
    pub databases: BTreeSet<String>,
    /// Allowed user names.
    #[serde(default)]
    pub users: BTreeSet<String>,
}

/// One shared server, reached on one relay port.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    /// The server workload (for metrics and the audit log).
    pub name: String,
    /// Its engine.
    pub engine: Engine,
    /// Its live endpoints (`address:port` the relay dials, in order).
    pub upstream: Vec<SocketAddr>,
    /// The projects allowed to reach it, with the identities each may log in as.
    pub tenants: BTreeMap<String, Tenant>,
}

/// Where the relay accepts guests: an address (with every server's relay port), optionally bound
/// to one interface so a connection is accepted only when it arrived on that interface.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Listener {
    /// The interface the listener is bound to (`SO_BINDTODEVICE`), when set.
    pub device: Option<String>,
    /// The local address.
    pub addr: IpAddr,
}

/// A per-project socket directory: the relay serves every server the project may reach as a
/// Unix socket in it (`.s.PGSQL.<port>` / `.s.MYSQL.<port>`), and a connection on one of them
/// is that project's (the directory is mounted only into the project's own containers).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SocketDir {
    /// The host directory.
    pub dir: PathBuf,
    /// The project it belongs to.
    pub project: String,
}

/// The socket file of the server on relay `port` in a socket directory.
#[must_use]
pub fn socket_path(dir: &Path, engine: Engine, port: u16) -> PathBuf {
    dir.join(match engine {
        Engine::Postgres => format!(".s.PGSQL.{port}"),
        Engine::Mysql => format!(".s.MYSQL.{port}"),
    })
}

/// A guest the relay recognises by source address (and the interface it arrived on).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guest {
    /// Its address.
    pub ip: IpAddr,
    /// The interface its connections arrive on; `None` matches any.
    pub device: Option<String>,
    /// Its project.
    pub project: String,
    /// Its workload.
    pub workload: String,
    /// Its replica.
    pub replica: u32,
}

/// The whole picture, replaced atomically on every push.
#[non_exhaustive]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Monotonic per node process (diagnostics only).
    pub generation: u64,
    /// A policy older than this many seconds (no push since) accepts nothing new.
    pub lease_secs: u64,
    /// Whether the isolation that makes source addresses trustworthy is in force; while false,
    /// nothing new is accepted over TCP.
    pub isolation_in_force: bool,
    /// How long `isolation_in_force` holds without a newer push (shorter than the policy lease,
    /// so a wiped isolation stops admissions quickly even if pushes stall). `0` ⇒ `lease_secs`.
    #[serde(default)]
    pub isolation_lease_secs: u64,
    /// Every port of the configured relay range: the relay listens on all of them (a port with no
    /// server refuses), so no other local process can take one before a server is assigned it.
    #[serde(default)]
    pub reserve_ports: Vec<u16>,
    /// Where to accept.
    pub listeners: Vec<Listener>,
    /// Relay port → the server behind it.
    pub servers: BTreeMap<u16, Server>,
    /// The guests recognised by source address.
    pub guests: Vec<Guest>,
    /// The per-project socket directories (the `transport: unix` bindings).
    #[serde(default)]
    pub sockets: Vec<SocketDir>,
    /// The most concurrent sessions one project may hold to one server (0 ⇒ unlimited).
    pub max_sessions_per_tenant: u32,
}

/// Who a connection is, as the relay identified it.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Identity {
    /// The project.
    pub project: String,
    /// The workload.
    pub workload: String,
    /// The replica.
    pub replica: u32,
}

impl Tenant {
    /// A tenant allowed to log in as `users` to `databases` (an empty set allows any value).
    #[must_use]
    pub fn new(databases: BTreeSet<String>, users: BTreeSet<String>) -> Self {
        Self { databases, users }
    }
}

impl Server {
    /// A shared server `name` of `engine`, dialled at `upstream`, reachable by `tenants`.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        engine: Engine,
        upstream: Vec<SocketAddr>,
        tenants: BTreeMap<String, Tenant>,
    ) -> Self {
        Self {
            name: name.into(),
            engine,
            upstream,
            tenants,
        }
    }
}

impl Listener {
    /// A listener on `addr`, bound to interface `device` when set.
    #[must_use]
    pub fn new(device: Option<String>, addr: IpAddr) -> Self {
        Self { device, addr }
    }
}

impl SocketDir {
    /// Project `project`'s socket directory `dir`.
    #[must_use]
    pub fn new(dir: PathBuf, project: impl Into<String>) -> Self {
        Self {
            dir,
            project: project.into(),
        }
    }
}

impl Guest {
    /// Guest `project`/`workload`/`replica` at `ip`, arriving on `device` (`None`: any).
    #[must_use]
    pub fn new(
        ip: IpAddr,
        device: Option<String>,
        project: impl Into<String>,
        workload: impl Into<String>,
        replica: u32,
    ) -> Self {
        Self {
            ip,
            device,
            project: project.into(),
            workload: workload.into(),
            replica,
        }
    }
}

/// The name of a listener (an interface, an address, a port) as the node and the relay exchange
/// it with its socket: `<device>|<addr>|<port>` (device empty when unbound).
#[must_use]
pub fn listen_key(device: Option<&str>, addr: IpAddr, port: u16) -> String {
    format!("{}|{addr}|{port}", device.unwrap_or_default())
}

impl Policy {
    /// Every listener this policy asks for (each listener address with every server port and
    /// every reserved port), as [`listen_key`]s.
    #[must_use]
    pub fn listen_keys(&self) -> BTreeSet<String> {
        let ports: BTreeSet<u16> = self
            .servers
            .keys()
            .copied()
            .chain(self.reserve_ports.iter().copied())
            .collect();
        self.listeners
            .iter()
            .flat_map(|l| {
                ports
                    .iter()
                    .map(move |p| listen_key(l.device.as_deref(), l.addr, *p))
            })
            .collect()
    }

    /// The guest behind `ip` arriving on `device` (a device-bound guest matches only its device).
    pub fn identify(&self, device: Option<&str>, ip: IpAddr) -> Option<Identity> {
        let ip = canonical(ip);
        self.guests
            .iter()
            .find(|g| {
                canonical(g.ip) == ip
                    && g.device
                        .as_deref()
                        .is_none_or(|d| device.is_some_and(|got| got == d))
            })
            .map(|g| Identity {
                project: g.project.clone(),
                workload: g.workload.clone(),
                replica: g.replica,
            })
    }

    /// Whether `project` may still reach the server on `port` (revocation check).
    pub fn allows(&self, port: u16, project: &str) -> bool {
        self.servers
            .get(&port)
            .is_some_and(|s| s.tenants.contains_key(project))
    }
}

/// An IPv4-mapped IPv6 address as its IPv4 form (a dual-stack listener reports those).
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guest(ip: &str, device: Option<&str>, project: &str) -> Guest {
        Guest {
            ip: ip.parse().unwrap(),
            device: device.map(str::to_string),
            project: project.into(),
            workload: "web".into(),
            replica: 0,
        }
    }

    #[test]
    fn a_guest_is_identified_by_address_and_its_interface() {
        let p = Policy {
            guests: vec![
                guest("10.0.0.5", None, "acme"),
                guest("172.18.0.2", Some("boatramp-aaaaaa"), "beta"),
            ],
            ..Default::default()
        };
        assert_eq!(
            p.identify(None, "10.0.0.5".parse().unwrap())
                .unwrap()
                .project,
            "acme"
        );
        // IPv4-mapped form is the same guest.
        assert_eq!(
            p.identify(None, "::ffff:10.0.0.5".parse().unwrap())
                .unwrap()
                .project,
            "acme"
        );
        assert_eq!(
            p.identify(Some("boatramp-aaaaaa"), "172.18.0.2".parse().unwrap())
                .unwrap()
                .project,
            "beta"
        );
        // The same address arriving on another interface is nobody.
        assert!(
            p.identify(Some("boatramp-bbbbbb"), "172.18.0.2".parse().unwrap())
                .is_none()
        );
        assert!(p.identify(None, "172.18.0.2".parse().unwrap()).is_none());
        assert!(p.identify(None, "10.0.0.6".parse().unwrap()).is_none());
    }
}
