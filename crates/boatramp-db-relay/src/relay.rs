//! The relay engine: listeners, the per-connection decision, the splice, revocation.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::policy::{Engine, Identity, Policy, Server, Tenant, socket_path};
use crate::proto::{self, Opening};

/// How long the relay waits for the server's TCP connect and for a client's opening.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// The most Postgres cancel requests one project may send per second.
const CANCELS_PER_SECOND: u32 = 20;
/// The most audit events kept between two pushes (older ones are dropped and counted).
const AUDIT_CAP: usize = 1024;

/// Counters for one `(project, server)` pair.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantStats {
    /// The project (`?` for an unidentified source).
    pub project: String,
    /// The server (`?` for a port with no server).
    pub server: String,
    /// Sessions admitted.
    pub accepted: u64,
    /// Refusals by reason.
    pub refused: BTreeMap<String, u64>,
    /// Sessions reset because the tenancy went away.
    pub revoked: u64,
    /// Bytes client → server.
    pub bytes_up: u64,
    /// Bytes server → client.
    pub bytes_down: u64,
    /// Sessions open now.
    pub active: u64,
    /// MySQL sessions whose login the relay could not read (the client switched to TLS).
    pub uninspected: u64,
}

/// One audit record (an admission, a refusal, a revocation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Seconds since the Unix epoch.
    pub at: u64,
    /// `accept`, `refuse` or `revoke`.
    pub event: String,
    /// The refusal reason, when refused.
    pub reason: Option<String>,
    /// The client's address.
    pub source: String,
    /// The identified project, when identified.
    pub project: Option<String>,
    /// The identified workload, when identified.
    pub workload: Option<String>,
    /// The server, when the port names one.
    pub server: Option<String>,
}

/// Why a connection was refused (the metric label).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No policy push within the lease.
    Stale,
    /// The isolation that makes source addresses trustworthy is not in force.
    Isolation,
    /// The source is no known guest.
    UnknownSource,
    /// The port names no server.
    NoServer,
    /// The guest's project holds no tenancy on that server.
    NotATenant,
    /// The project's session cap on that server is reached.
    Cap,
    /// The server could not be reached.
    Upstream,
    /// The client's opening was malformed or too large.
    Protocol,
    /// The client asked to log in as another tenant's database or user.
    Identity,
    /// Too many cancel requests from the project.
    CancelRate,
}

impl Refusal {
    /// The metric / audit label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Stale => "stale-policy",
            Self::Isolation => "isolation-not-in-force",
            Self::UnknownSource => "unknown-source",
            Self::NoServer => "no-server",
            Self::NotATenant => "not-a-tenant",
            Self::Cap => "session-cap",
            Self::Upstream => "upstream-unreachable",
            Self::Protocol => "protocol",
            Self::Identity => "foreign-login",
            Self::CancelRate => "cancel-rate",
        }
    }
}

struct Session {
    project: String,
    port: u16,
    cancel: Arc<Notify>,
}

/// Where a connection came from: a source address on a TCP listener, or a project's socket.
#[derive(Debug, Clone)]
enum Who {
    /// A TCP peer, on the listener bound to `device`.
    Addr {
        device: Option<String>,
        peer: SocketAddr,
    },
    /// A connection on `project`'s socket at `path`.
    Socket { project: String, path: PathBuf },
}

impl Who {
    fn source(&self) -> String {
        match self {
            Self::Addr { peer, .. } => peer.to_string(),
            Self::Socket { path, .. } => format!("unix:{}", path.display()),
        }
    }
}

/// A client stream the relay can splice and reset.
trait ClientStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// End the connection abruptly (a TCP reset; a Unix socket just closes).
    fn abort(&self);
}

impl ClientStream for TcpStream {
    fn abort(&self) {
        reset(self);
    }
}

impl ClientStream for UnixStream {
    fn abort(&self) {}
}

/// A bound Unix socket listener: its task, its stop signal, and the socket file's identity
/// (device, inode), so only this relay's own file is ever removed.
struct UnixBound {
    stop: Arc<Notify>,
    file: (u64, u64),
}

/// A listener: the interface it is bound to, its address and port.
type ListenKey = (Option<String>, IpAddr, u16);

#[derive(Default)]
struct State {
    policy: Arc<Policy>,
    pushed_at: Option<Instant>,
    listeners: BTreeMap<ListenKey, (JoinHandle<()>, Arc<Notify>)>,
    unix: BTreeMap<PathBuf, UnixBound>,
    sessions: BTreeMap<u64, Session>,
    next_id: u64,
    stats: BTreeMap<(String, String), TenantStats>,
    audit: VecDeque<AuditEvent>,
    audit_dropped: u64,
    /// Per project: the start of the current one-second window and its cancel requests.
    cancels: BTreeMap<String, (Instant, u32)>,
    /// Listener tasks a drain stopped, until they have closed.
    closing: Vec<JoinHandle<()>>,
    /// When the drain began.
    drained_at: Option<Instant>,
    /// A descriptor of each listening socket (to hand the node, which holds the ports while this
    /// relay restarts or hands over).
    #[cfg(unix)]
    fds: BTreeMap<ListenKey, std::os::fd::OwnedFd>,
    /// Listening sockets the node handed over, by listener key, to listen on instead of binding.
    #[cfg(unix)]
    given: BTreeMap<String, std::os::fd::OwnedFd>,
}

/// The relay. Cheap to clone (shared state).
#[derive(Clone, Default)]
pub struct Relay {
    state: Arc<Mutex<State>>,
    draining: Arc<AtomicBool>,
    /// A dropped relay reaches the projects' socket root through a directory descriptor: socket
    /// paths under `.0` are opened under `.1` instead.
    socket_root_via: Option<Arc<(PathBuf, PathBuf)>>,
}

struct Admission {
    id: u64,
    identity: Identity,
    server: Server,
    tenant: Tenant,
    cancel: Arc<Notify>,
}

impl Relay {
    /// A relay with no policy (it accepts nothing until the first push).
    pub fn new() -> Self {
        Self::default()
    }

    /// Reach socket paths under `root` through `via` (a directory descriptor's procfs path).
    #[must_use]
    pub fn with_socket_root_via(mut self, root: PathBuf, via: PathBuf) -> Self {
        self.socket_root_via = Some(Arc::new((root, via)));
        self
    }

    /// Where the relay opens the socket at `path`.
    fn socket_at(&self, path: &std::path::Path) -> PathBuf {
        match &self.socket_root_via {
            Some(m) => match path.strip_prefix(&m.0) {
                Ok(rest) => m.1.join(rest),
                Err(_) => path.to_path_buf(),
            },
            None => path.to_path_buf(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replace the policy: bind the listeners it names (unbinding the rest) and reset every open
    /// session whose `(project, server)` it no longer allows. A listener that cannot be bound is
    /// reported (the others still apply).
    pub fn apply(&self, policy: Policy) -> Result<(), String> {
        let policy = Arc::new(policy);
        let mut errors = Vec::new();
        let mut st = self.lock();
        st.policy = policy.clone();
        st.pushed_at = Some(Instant::now());
        // Revocation: reset sessions the new policy no longer allows.
        let revoked: Vec<(u64, String, u16)> = st
            .sessions
            .iter()
            .filter(|(_, s)| !policy.allows(s.port, &s.project))
            .map(|(id, s)| (*id, s.project.clone(), s.port))
            .collect();
        for (id, project, port) in revoked {
            if let Some(s) = st.sessions.get(&id) {
                s.cancel.notify_one();
            }
            let server = server_name(&policy, port);
            st.stats
                .entry((project.clone(), server.clone()))
                .or_insert_with(|| fresh(&project, &server))
                .revoked += 1;
            push_audit(
                &mut st,
                AuditEvent {
                    at: now_secs(),
                    event: "revoke".into(),
                    reason: Some("tenancy-removed".into()),
                    source: String::new(),
                    project: Some(project),
                    workload: None,
                    server: Some(server),
                },
            );
        }
        if self.draining.load(Ordering::SeqCst) {
            return Ok(());
        }
        // Unix sockets: one per (project socket directory, server the project may reach).
        let wanted_unix: BTreeMap<PathBuf, (String, u16)> = policy
            .sockets
            .iter()
            .flat_map(|d| {
                policy
                    .servers
                    .iter()
                    .filter(|(_, s)| s.tenants.contains_key(&d.project))
                    .map(move |(port, s)| {
                        (
                            socket_path(&d.dir, s.engine, *port),
                            (d.project.clone(), *port),
                        )
                    })
            })
            .collect();
        let stale_unix: Vec<PathBuf> = st
            .unix
            .keys()
            .filter(|p| !wanted_unix.contains_key(*p))
            .cloned()
            .collect();
        for path in stale_unix {
            if let Some(bound) = st.unix.remove(&path) {
                bound.stop.notify_one();
                remove_own_socket(&self.socket_at(&path), bound.file);
            }
        }
        for (path, (project, port)) in wanted_unix {
            if st.unix.contains_key(&path) {
                continue;
            }
            match bind_unix(&self.socket_at(&path)) {
                Ok((listener, file)) => {
                    let relay = self.clone();
                    let stop = Arc::new(Notify::new());
                    let stopped = stop.clone();
                    let at = path.clone();
                    tokio::spawn(async move {
                        relay
                            .accept_unix(listener, project, at, port, stopped)
                            .await;
                    });
                    st.unix.insert(path, UnixBound { stop, file });
                }
                Err(e) => errors.push(format!("listen on {}: {e}", path.display())),
            }
        }
        // Every server's port and every reserved port of the range, on every listener address.
        let ports: std::collections::BTreeSet<u16> = policy
            .servers
            .keys()
            .copied()
            .chain(policy.reserve_ports.iter().copied())
            .collect();
        let wanted: Vec<(Option<String>, IpAddr, u16)> = policy
            .listeners
            .iter()
            .flat_map(|l| {
                ports
                    .iter()
                    .map(move |port| (l.device.clone(), l.addr, *port))
            })
            .collect();
        let stale: Vec<_> = st
            .listeners
            .keys()
            .filter(|k| !wanted.contains(k))
            .cloned()
            .collect();
        for k in stale {
            if let Some((_, stop)) = st.listeners.remove(&k) {
                stop.notify_one();
            }
            #[cfg(unix)]
            st.fds.remove(&k);
        }
        for key in wanted {
            if st.listeners.contains_key(&key) {
                continue;
            }
            // A socket the node held for this listener (a previous relay's): listen on it, so the
            // port was never free; otherwise bind anew.
            #[cfg(unix)]
            let handed = st
                .given
                .remove(&crate::policy::listen_key(key.0.as_deref(), key.1, key.2))
                .and_then(|fd| {
                    let std_listener = std::net::TcpListener::from(fd);
                    std_listener.set_nonblocking(true).ok()?;
                    TcpListener::from_std(std_listener).ok()
                });
            #[cfg(not(unix))]
            let handed: Option<TcpListener> = None;
            let bound = match handed {
                Some(l) => Ok(l),
                None => bind(key.0.as_deref(), SocketAddr::new(key.1, key.2)),
            };
            match bound {
                Ok(listener) => {
                    #[cfg(unix)]
                    {
                        use std::os::fd::AsFd;
                        if let Ok(copy) = listener.as_fd().try_clone_to_owned() {
                            st.fds.insert(key.clone(), copy);
                        }
                    }
                    let relay = self.clone();
                    let device = key.0.clone();
                    let port = key.2;
                    let stop = Arc::new(Notify::new());
                    let stopped = stop.clone();
                    let handle = tokio::spawn(async move {
                        relay.accept_loop(listener, device, port, stopped).await;
                    });
                    st.listeners.insert(key, (handle, stop));
                }
                Err(e) => errors.push(format!(
                    "listen on {}:{}{}: {e}",
                    key.1,
                    key.2,
                    key.0.map(|d| format!(" ({d})")).unwrap_or_default()
                )),
            }
        }
        // Sockets handed over for listeners this policy does not want (or that were already
        // listening) are let go.
        #[cfg(unix)]
        st.given.clear();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Stop accepting (a newer relay took over the listeners); open sessions continue.
    pub fn drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
        let mut st = self.lock();
        st.drained_at.get_or_insert_with(Instant::now);
        // The socket files stay: a newer relay has bound its own at the same paths.
        for (_, bound) in std::mem::take(&mut st.unix) {
            bound.stop.notify_one();
        }
        for (_, (handle, stop)) in std::mem::take(&mut st.listeners) {
            stop.notify_one();
            st.closing.push(handle);
        }
        #[cfg(unix)]
        st.fds.clear();
    }

    /// Take a listening socket the node held for listener `key` (see `control::Request::Give`).
    #[cfg(unix)]
    pub fn give(&self, key: String, fd: std::os::fd::OwnedFd) {
        self.lock().given.insert(key, fd);
    }

    /// The listening sockets whose keys are not in `held` (at most `fdpass::MAX_FDS`), for the
    /// node to hold.
    #[cfg(unix)]
    pub fn listener_fds(
        &self,
        held: &std::collections::BTreeSet<String>,
    ) -> Vec<(String, std::os::fd::RawFd)> {
        use std::os::fd::AsRawFd;
        let st = self.lock();
        st.fds
            .iter()
            .map(|(k, fd)| {
                (
                    crate::policy::listen_key(k.0.as_deref(), k.1, k.2),
                    fd.as_raw_fd(),
                )
            })
            .filter(|(k, _)| !held.contains(k))
            .take(crate::fdpass::MAX_FDS)
            .collect()
    }

    /// Wait until the listeners a drain stopped have closed (each first takes what already
    /// queued on it). From then on, new connections reach only a newer relay.
    pub async fn listeners_closed(&self) {
        let handles = std::mem::take(&mut self.lock().closing);
        for h in handles {
            let _ = h.await;
        }
    }

    /// Whether the relay is draining.
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// How long this relay has been draining (`None`: it is not).
    pub fn draining_for(&self) -> Option<Duration> {
        self.lock().drained_at.map(|at| at.elapsed())
    }

    /// The number of open sessions.
    pub fn sessions(&self) -> usize {
        self.lock().sessions.len()
    }

    /// Whether `project` may send another Postgres cancel request now (at most
    /// [`CANCELS_PER_SECOND`] per project per second: a cancel needs a backend's secret, which
    /// this keeps from being brute-forced).
    fn cancel_allowed(&self, project: &str) -> bool {
        let mut st = self.lock();
        let now = Instant::now();
        let entry = st.cancels.entry(project.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(1) {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= CANCELS_PER_SECOND
    }

    /// The servers' ports this relay does NOT listen on at every listener address (another
    /// process holds it, or binding failed): the node must not route consumers to them.
    pub fn unbound_ports(&self) -> Vec<u16> {
        let st = self.lock();
        st.policy
            .servers
            .keys()
            .copied()
            .filter(|port| {
                st.policy.listeners.is_empty()
                    || st.policy.listeners.iter().any(|l| {
                        !st.listeners
                            .contains_key(&(l.device.clone(), l.addr, *port))
                    })
            })
            .collect()
    }

    /// The bound Unix sockets, for diagnostics and tests.
    pub fn listening_sockets(&self) -> Vec<PathBuf> {
        self.lock().unix.keys().cloned().collect()
    }

    /// The bound listeners (address, port, device), for diagnostics and tests.
    pub fn listening(&self) -> Vec<(Option<String>, IpAddr, u16)> {
        self.lock().listeners.keys().cloned().collect()
    }

    /// The counters (cumulative since the relay started).
    pub fn stats(&self) -> Vec<TenantStats> {
        self.lock().stats.values().cloned().collect()
    }

    /// The audit events since the last call, and how many were dropped for space.
    pub fn take_audit(&self) -> (Vec<AuditEvent>, u64) {
        let mut st = self.lock();
        let dropped = std::mem::take(&mut st.audit_dropped);
        (st.audit.drain(..).collect(), dropped)
    }

    async fn accept_loop(
        self,
        listener: TcpListener,
        device: Option<String>,
        port: u16,
        stop: Arc<Notify>,
    ) {
        let spawn = |stream: TcpStream, peer: SocketAddr| {
            let relay = self.clone();
            let device = device.clone();
            tokio::spawn(async move {
                relay.serve(stream, Who::Addr { device, peer }, port).await;
            });
        };
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, peer)) => spawn(stream, peer),
                    Err(e) => {
                        tracing::warn!(%e, port, "db relay: accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
                () = stop.notified() => {
                    // Take what already queued on this listener (a client that connected before
                    // the handover), then close it: nothing queued is ever reset.
                    while let Ok(Ok((stream, peer))) =
                        tokio::time::timeout(Duration::from_millis(5), listener.accept()).await
                    {
                        spawn(stream, peer);
                    }
                    return;
                }
            }
        }
    }

    async fn accept_unix(
        self,
        listener: UnixListener,
        project: String,
        path: PathBuf,
        port: u16,
        stop: Arc<Notify>,
    ) {
        let spawn = |stream: UnixStream| {
            let relay = self.clone();
            let who = Who::Socket {
                project: project.clone(),
                path: path.clone(),
            };
            tokio::spawn(async move {
                relay.serve(stream, who, port).await;
            });
        };
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => spawn(stream),
                    Err(e) => {
                        tracing::warn!(%e, path = %path.display(), "db relay: accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
                () = stop.notified() => {
                    while let Ok(Ok((stream, _))) =
                        tokio::time::timeout(Duration::from_millis(5), listener.accept()).await
                    {
                        spawn(stream);
                    }
                    return;
                }
            }
        }
    }

    /// Decide on a new connection (identity, tenancy, freshness, caps) and register it.
    fn admit(
        &self,
        who: &Who,
        port: u16,
    ) -> Result<Admission, (Refusal, Option<Identity>, String)> {
        let mut st = self.lock();
        let policy = st.policy.clone();
        let server_label = server_name(&policy, port);
        let refuse = |r: Refusal, id: Option<Identity>| Err((r, id, server_label.clone()));
        let fresh_enough = st.pushed_at.is_some_and(|at| {
            policy.lease_secs > 0 && at.elapsed() <= Duration::from_secs(policy.lease_secs)
        });
        if !fresh_enough {
            return refuse(Refusal::Stale, None);
        }
        let identity = match who {
            Who::Addr { device, peer } => {
                // A source address is trustworthy only while the isolation behind it holds, as
                // last confirmed within its own (short) lease.
                let isolation_lease = if policy.isolation_lease_secs > 0 {
                    policy.isolation_lease_secs
                } else {
                    policy.lease_secs
                };
                let isolation_fresh = st
                    .pushed_at
                    .is_some_and(|at| at.elapsed() <= Duration::from_secs(isolation_lease));
                if !policy.isolation_in_force || !isolation_fresh {
                    return refuse(Refusal::Isolation, None);
                }
                let Some(identity) = policy.identify(device.as_deref(), peer.ip()) else {
                    return refuse(Refusal::UnknownSource, None);
                };
                identity
            }
            // The socket's directory is the project's own: the policy must still name it.
            Who::Socket { project, .. } => {
                if !policy.sockets.iter().any(|d| d.project == *project) {
                    return refuse(Refusal::UnknownSource, None);
                }
                Identity {
                    project: project.clone(),
                    workload: String::new(),
                    replica: 0,
                }
            }
        };
        let Some(server) = policy.servers.get(&port) else {
            return refuse(Refusal::NoServer, Some(identity));
        };
        let Some(tenant) = server.tenants.get(&identity.project) else {
            return refuse(Refusal::NotATenant, Some(identity));
        };
        if policy.max_sessions_per_tenant > 0 {
            let open = st
                .sessions
                .values()
                .filter(|s| s.port == port && s.project == identity.project)
                .count();
            if open >= policy.max_sessions_per_tenant as usize {
                return refuse(Refusal::Cap, Some(identity));
            }
        }
        st.next_id += 1;
        let id = st.next_id;
        let cancel = Arc::new(Notify::new());
        st.sessions.insert(
            id,
            Session {
                project: identity.project.clone(),
                port,
                cancel: cancel.clone(),
            },
        );
        Ok(Admission {
            id,
            identity,
            server: server.clone(),
            tenant: tenant.clone(),
            cancel,
        })
    }

    fn record_refusal(
        &self,
        reason: Refusal,
        identity: Option<&Identity>,
        server: &str,
        who: &Who,
    ) {
        let project = identity.map_or("?", |i| i.project.as_str()).to_string();
        let mut st = self.lock();
        *st.stats
            .entry((project.clone(), server.to_string()))
            .or_insert_with(|| fresh(&project, server))
            .refused
            .entry(reason.label().to_string())
            .or_insert(0) += 1;
        push_audit(
            &mut st,
            AuditEvent {
                at: now_secs(),
                event: "refuse".into(),
                reason: Some(reason.label().into()),
                source: who.source(),
                project: identity.map(|i| i.project.clone()),
                workload: identity.map(|i| i.workload.clone()),
                server: Some(server.to_string()),
            },
        );
    }

    fn finish(&self, id: u64) {
        self.lock().sessions.remove(&id);
    }

    async fn serve<S: ClientStream>(self, mut client: S, who: Who, port: u16) {
        let admission = match self.admit(&who, port) {
            Ok(a) => a,
            Err((reason, identity, server)) => {
                self.record_refusal(reason, identity.as_ref(), &server, &who);
                client.abort();
                return;
            }
        };
        let id = admission.id;
        let outcome = self.relay_session(&mut client, &who, &admission).await;
        if let Err(reason) = outcome {
            self.record_refusal(
                reason,
                Some(&admission.identity),
                &admission.server.name,
                &who,
            );
            client.abort();
        }
        self.finish(id);
        let key = (
            admission.identity.project.clone(),
            admission.server.name.clone(),
        );
        if let Some(s) = self.lock().stats.get_mut(&key) {
            s.active = s.active.saturating_sub(u64::from(outcome.is_ok()));
        }
    }

    /// Connect the server, check the opening, splice. `Err` is a refusal before the splice.
    async fn relay_session<S: ClientStream>(
        &self,
        client: &mut S,
        who: &Who,
        a: &Admission,
    ) -> Result<(), Refusal> {
        let mut uninspected = false;
        let mut upstream = match a.server.engine {
            Engine::Postgres => {
                // The client speaks first: read and check its opening BEFORE the server is
                // dialled, so a refused or idle client never costs the server a connection.
                let (raw, opening) =
                    tokio::time::timeout(STEP_TIMEOUT, proto::read_pg_opening(client))
                        .await
                        .map_err(|_| Refusal::Protocol)?
                        .map_err(|_| Refusal::Protocol)?;
                check_login(&a.tenant, &opening)?;
                if opening == Opening::PgCancel && !self.cancel_allowed(&a.identity.project) {
                    return Err(Refusal::CancelRate);
                }
                let mut upstream = dial(&a.server.upstream).await.ok_or(Refusal::Upstream)?;
                upstream
                    .write_all(&raw)
                    .await
                    .map_err(|_| Refusal::Upstream)?;
                upstream
            }
            Engine::Mysql => {
                let mut upstream = dial(&a.server.upstream).await.ok_or(Refusal::Upstream)?;
                let greeting =
                    tokio::time::timeout(STEP_TIMEOUT, proto::read_mysql_packet(&mut upstream))
                        .await
                        .map_err(|_| Refusal::Upstream)?
                        .map_err(|_| Refusal::Upstream)?;
                client
                    .write_all(&greeting)
                    .await
                    .map_err(|_| Refusal::Protocol)?;
                let first = tokio::time::timeout(STEP_TIMEOUT, proto::read_mysql_packet(client))
                    .await
                    .map_err(|_| Refusal::Protocol)?
                    .map_err(|_| Refusal::Protocol)?;
                let opening = proto::mysql_opening(&first).map_err(|_| Refusal::Protocol)?;
                uninspected = opening == Opening::MysqlTls;
                check_login(&a.tenant, &opening)?;
                upstream
                    .write_all(&first)
                    .await
                    .map_err(|_| Refusal::Upstream)?;
                upstream
            }
        };
        {
            let mut st = self.lock();
            let project = a.identity.project.clone();
            let s = st
                .stats
                .entry((project.clone(), a.server.name.clone()))
                .or_insert_with(|| fresh(&project, &a.server.name));
            s.accepted += 1;
            s.active += 1;
            s.uninspected += u64::from(uninspected);
            push_audit(
                &mut st,
                AuditEvent {
                    at: now_secs(),
                    event: "accept".into(),
                    reason: None,
                    source: who.source(),
                    project: Some(a.identity.project.clone()),
                    workload: Some(a.identity.workload.clone()),
                    server: Some(a.server.name.clone()),
                },
            );
        }
        let (up, down) = tokio::select! {
            r = tokio::io::copy_bidirectional(client, &mut upstream) => r.unwrap_or((0, 0)),
            () = a.cancel.notified() => {
                // Revoked: reset both ends (never a graceful close the client could mistake for
                // a server-side shutdown).
                client.abort();
                reset(&upstream);
                (0, 0)
            }
        };
        let mut st = self.lock();
        if let Some(s) = st
            .stats
            .get_mut(&(a.identity.project.clone(), a.server.name.clone()))
        {
            s.bytes_up += up;
            s.bytes_down += down;
        }
        Ok(())
    }
}

/// Whether the opening logs in as one of the tenant's own identities.
fn check_login(tenant: &Tenant, opening: &Opening) -> Result<(), Refusal> {
    // An empty allowed set admits nothing (fail closed): the node always names the logins.
    let allowed = |set: &std::collections::BTreeSet<String>, v: &str| set.contains(v);
    match opening {
        Opening::PgStartup(params) => {
            let user = params.get("user").ok_or(Refusal::Protocol)?;
            // Postgres defaults the database to the user name.
            let database = params.get("database").unwrap_or(user);
            if allowed(&tenant.users, user) && allowed(&tenant.databases, database) {
                Ok(())
            } else {
                Err(Refusal::Identity)
            }
        }
        Opening::MysqlLogin { user } => {
            if allowed(&tenant.users, user) {
                Ok(())
            } else {
                Err(Refusal::Identity)
            }
        }
        Opening::PgCancel | Opening::MysqlTls => Ok(()),
    }
}

async fn dial(upstream: &[SocketAddr]) -> Option<TcpStream> {
    for addr in upstream {
        if let Ok(Ok(s)) = tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = s.set_nodelay(true);
            return Some(s);
        }
    }
    None
}

/// Close `s` with a TCP reset.
fn reset(s: &TcpStream) {
    let _ = socket2::SockRef::from(s).set_linger(Some(Duration::ZERO));
}

/// A listening socket on `addr`, `SO_REUSEPORT` (a newer relay can take over the port while this
/// one drains) and, when `device` is set, bound to that interface.
fn bind(device: Option<&str>, addr: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    if let Some(device) = device {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        socket.bind_device(Some(device.as_bytes()))?;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = device;
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "binding to an interface needs Linux",
            ));
        }
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

/// A Unix socket listener at `path`, reachable by every uid (the directory is what limits who
/// can reach it), replacing a stale socket file left there; returns it with the file's identity.
fn bind_unix(path: &std::path::Path) -> std::io::Result<(UnixListener, (u64, u64))> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "a non-socket file is in the way",
            ));
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    let meta = std::fs::metadata(path)?;
    Ok((listener, (meta.dev(), meta.ino())))
}

/// Remove the socket file at `path` if it is still the one this relay bound.
fn remove_own_socket(path: &std::path::Path, file: (u64, u64)) {
    use std::os::unix::fs::MetadataExt;
    if std::fs::symlink_metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == file) {
        let _ = std::fs::remove_file(path);
    }
}

fn server_name(policy: &Policy, port: u16) -> String {
    policy
        .servers
        .get(&port)
        .map_or_else(|| "?".to_string(), |s| s.name.clone())
}

fn fresh(project: &str, server: &str) -> TenantStats {
    TenantStats {
        project: project.to_string(),
        server: server.to_string(),
        ..Default::default()
    }
}

fn push_audit(st: &mut State, event: AuditEvent) {
    if st.audit.len() >= AUDIT_CAP {
        st.audit.pop_front();
        st.audit_dropped += 1;
    }
    st.audit.push_back(event);
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
