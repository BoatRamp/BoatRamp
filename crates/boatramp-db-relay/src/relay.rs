//! The relay engine: listeners, the per-connection decision, the splice, revocation.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::policy::{Engine, Identity, Policy, Server, Tenant};
use crate::proto::{self, Opening};

/// How long the relay waits for the server's TCP connect and for a client's opening.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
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
        }
    }
}

struct Session {
    project: String,
    port: u16,
    cancel: Arc<Notify>,
}

/// A listener: the interface it is bound to, its address and port.
type ListenKey = (Option<String>, IpAddr, u16);

#[derive(Default)]
struct State {
    policy: Arc<Policy>,
    pushed_at: Option<Instant>,
    listeners: BTreeMap<ListenKey, (JoinHandle<()>, Arc<Notify>)>,
    sessions: BTreeMap<u64, Session>,
    next_id: u64,
    stats: BTreeMap<(String, String), TenantStats>,
    audit: VecDeque<AuditEvent>,
    audit_dropped: u64,
}

/// The relay. Cheap to clone (shared state).
#[derive(Clone, Default)]
pub struct Relay {
    state: Arc<Mutex<State>>,
    draining: Arc<AtomicBool>,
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
        let wanted: Vec<(Option<String>, IpAddr, u16)> = policy
            .listeners
            .iter()
            .flat_map(|l| {
                policy
                    .servers
                    .keys()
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
        }
        for key in wanted {
            if st.listeners.contains_key(&key) {
                continue;
            }
            match bind(key.0.as_deref(), SocketAddr::new(key.1, key.2)) {
                Ok(listener) => {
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
        for (_, (_, stop)) in std::mem::take(&mut st.listeners) {
            stop.notify_one();
        }
    }

    /// Whether the relay is draining.
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// The number of open sessions.
    pub fn sessions(&self) -> usize {
        self.lock().sessions.len()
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
                relay.serve(stream, peer, device, port).await;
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

    /// Decide on a new connection (identity, tenancy, freshness, caps) and register it.
    fn admit(
        &self,
        device: Option<&str>,
        peer: SocketAddr,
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
        if !policy.isolation_in_force {
            return refuse(Refusal::Isolation, None);
        }
        let Some(identity) = policy.identify(device, peer.ip()) else {
            return refuse(Refusal::UnknownSource, None);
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
        peer: SocketAddr,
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
                source: peer.to_string(),
                project: identity.map(|i| i.project.clone()),
                workload: identity.map(|i| i.workload.clone()),
                server: Some(server.to_string()),
            },
        );
    }

    fn finish(&self, id: u64) {
        self.lock().sessions.remove(&id);
    }

    async fn serve(
        self,
        mut client: TcpStream,
        peer: SocketAddr,
        device: Option<String>,
        port: u16,
    ) {
        let admission = match self.admit(device.as_deref(), peer, port) {
            Ok(a) => a,
            Err((reason, identity, server)) => {
                self.record_refusal(reason, identity.as_ref(), &server, peer);
                reset(&client);
                return;
            }
        };
        let id = admission.id;
        let outcome = self.relay_session(&mut client, peer, &admission).await;
        if let Err(reason) = outcome {
            self.record_refusal(
                reason,
                Some(&admission.identity),
                &admission.server.name,
                peer,
            );
            reset(&client);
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
    async fn relay_session(
        &self,
        client: &mut TcpStream,
        peer: SocketAddr,
        a: &Admission,
    ) -> Result<(), Refusal> {
        let mut upstream = dial(&a.server.upstream).await.ok_or(Refusal::Upstream)?;
        let mut uninspected = false;
        match a.server.engine {
            Engine::Postgres => {
                let (raw, opening) =
                    tokio::time::timeout(STEP_TIMEOUT, proto::read_pg_opening(client))
                        .await
                        .map_err(|_| Refusal::Protocol)?
                        .map_err(|_| Refusal::Protocol)?;
                check_login(&a.tenant, &opening)?;
                upstream
                    .write_all(&raw)
                    .await
                    .map_err(|_| Refusal::Upstream)?;
            }
            Engine::Mysql => {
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
            }
        }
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
                    source: peer.to_string(),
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
                reset(client);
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
    let allowed =
        |set: &std::collections::BTreeSet<String>, v: &str| set.is_empty() || set.contains(v);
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
