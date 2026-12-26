//! The node side of the host-side database relay ([`boatramp_db_relay`]): the stable relay port of
//! each shared managed-database server, the policy built every tick from control-plane state
//! (verified tenancies, server endpoints, the backends' guest registries), and the supervisor that
//! keeps one `boatramp __db-relay` process running and pushes it the policy.
//!
//! The relay is a separate, detached process: a node restart or upgrade leaves it — and every
//! session it carries — running. On start the node adopts the relay it finds (same protocol and
//! version), or starts a newer one that takes over the listening ports (`SO_REUSEPORT`) before the
//! old one is told to drain.

#![cfg(any(feature = "sql-postgres", feature = "sql-mysql"))]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use boatramp_core::compute::{BackendRegistry, ReplicaPhase};
use boatramp_core::deploy::DeployStore;
use boatramp_core::envelope::KeyEnvelope;
use boatramp_core::kv::KvStore;
use boatramp_core::project::{DEFAULT_PROJECT, ProjectRef};
use boatramp_db_relay::control::{self, Request, Response};
use boatramp_db_relay::policy::{Engine, Guest, Listener, Policy, Server, Tenant};
use boatramp_db_relay::privdrop;
use boatramp_storage::ExternalSqlKind;
use boatramp_storage::tenant_provision::{
    dynamic_role_name, rls_app_role_name, tenant_db_name, tenant_owner_role_name, tenant_role_name,
};

use crate::config::{ExternalDatabaseConfig, TenantIsolation};
use crate::managed_sql::{CredState, ManagedSqlCredentials};

/// How often the node pushes the relay its policy.
pub const TICK: Duration = Duration::from_secs(2);
/// How long a pushed policy stays valid without a newer push (a node gone for longer leaves the
/// relay refusing every new connection).
pub const LEASE: Duration = Duration::from_secs(20);

/// The KV prefix of the persisted relay port of each shared server (`db-relay-port/<server>`).
pub const PORT_PREFIX: &str = "db-relay-port/";

/// The relay's settings (`[compute]`: `db_relay`, `db_relay_ports`,
/// `db_relay_max_sessions_per_tenant`).
#[derive(Debug, Clone)]
pub struct RelaySettings {
    /// The range relay ports are allocated from (one per shared server, kept for good).
    pub ports: std::ops::RangeInclusive<u16>,
    /// The internal DNS domain (`<alias>.shared.<domain>`).
    pub domain: String,
    /// The most concurrent sessions one project may hold to one server (0 ⇒ unlimited).
    pub max_sessions_per_tenant: u32,
    /// How long a pushed policy stays valid without a newer push.
    pub lease: Duration,
    /// The host directory holding each project's socket directory (`<root>/<project>`) for
    /// `transport: unix` bindings; `None` serves no sockets.
    pub socket_root: Option<std::path::PathBuf>,
}

/// The host directory holding the projects' database socket directories.
#[must_use]
pub fn socket_root(data_dir: &std::path::Path) -> std::path::PathBuf {
    boatramp_core::compute::db_socket_root(data_dir)
}

/// A project's socket directory under `root` (mounted at `DB_SOCKET_DIR` in its containers).
#[must_use]
pub fn project_socket_dir(root: &std::path::Path, project: &str) -> std::path::PathBuf {
    root.join(project)
}

pub use crate::config::parse_db_relay_ports as parse_port_range;

/// The relay port of shared server `server`: its persisted port, or the lowest free one in
/// `range`, claimed atomically (compare-and-swap) and kept for good — running consumers carry it
/// in their environment.
pub async fn relay_port(
    kv: &Arc<dyn KvStore>,
    server: &str,
    range: &std::ops::RangeInclusive<u16>,
) -> Result<u16, String> {
    // Serialized on this node (the DSN path and the policy builder may ask at once); the
    // compare-and-swap settles a key written meanwhile by anyone else.
    static ALLOCATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = ALLOCATE.lock().await;
    let key = format!("{PORT_PREFIX}{server}");
    let parse = |v: &[u8]| {
        std::str::from_utf8(v)
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
    };
    for _ in 0..8 {
        if let Some(port) = kv
            .get_fresh(&key)
            .await
            .map_err(|e| e.to_string())?
            .as_deref()
            .and_then(parse)
        {
            return Ok(port);
        }
        let mut taken = BTreeSet::new();
        for k in kv
            .list_prefix(PORT_PREFIX)
            .await
            .map_err(|e| e.to_string())?
        {
            if let Some(port) = kv
                .get_fresh(&k)
                .await
                .map_err(|e| e.to_string())?
                .as_deref()
                .and_then(parse)
            {
                taken.insert(port);
            }
        }
        let Some(port) = range.clone().find(|p| !taken.contains(p)) else {
            return Err(format!(
                "no free database relay port left in {}-{} (compute.db_relay_ports)",
                range.start(),
                range.end()
            ));
        };
        if kv
            .compare_and_swap(&key, None, port.to_string().into_bytes())
            .await
            .map_err(|e| e.to_string())?
        {
            return Ok(port);
        }
    }
    Err(format!(
        "allocating a database relay port for {server} kept racing; retry"
    ))
}

/// One shared server as configured: its workload and the binding that describes it.
struct SharedServerConfig {
    workload: String,
    binding: ExternalDatabaseConfig,
}

/// Every shared managed server known to the configuration (a node binding's `compute`, and the
/// derived server of every `tenant: shared` declaration in any project).
async fn shared_servers(
    databases: &BTreeMap<String, ExternalDatabaseConfig>,
    deploy: &DeployStore,
) -> Vec<SharedServerConfig> {
    let mut out: BTreeMap<String, ExternalDatabaseConfig> = BTreeMap::new();
    for cfg in databases.values() {
        if let Some(compute) = cfg.compute.as_deref().filter(|c| !c.is_empty())
            && cfg.is_managed_credential()
            && matches!(cfg.tenant, TenantIsolation::Shared)
            && ExternalSqlKind::parse(&cfg.kind).is_some()
        {
            out.entry(compute.to_string())
                .or_insert_with(|| cfg.clone());
        }
    }
    if let Ok(projects) = deploy.list_projects().await {
        for owner in projects {
            let Ok(declarations) = deploy
                .list_project_databases(ProjectRef::new(&owner.name))
                .await
            else {
                continue;
            };
            for db in &declarations {
                let lowered = crate::managed_db_declare::lower(&owner.name, db);
                if matches!(lowered.tenant, TenantIsolation::Shared)
                    && ExternalSqlKind::parse(&lowered.kind).is_some()
                {
                    let derived =
                        crate::managed_db_declare::derived_workload(&owner.name, &db.name);
                    out.entry(derived).or_insert(lowered);
                }
            }
        }
    }
    out.into_iter()
        .map(|(workload, binding)| SharedServerConfig { workload, binding })
        .collect()
}

/// Server → (project → tenant idents) for every tenancy whose credential carries a valid
/// ownership marker of the project's CURRENT incarnation (a leftover or foreign credential key
/// counts for nothing). Read with cached (not linearizable) reads: this runs every tick.
async fn verified_tenancies(
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
) -> Result<BTreeMap<String, BTreeMap<String, BTreeSet<String>>>, String> {
    let creds = ManagedSqlCredentials::new(kv.clone(), envelope.clone());
    let prefix = boatramp_core::managed_sql_state::CRED_PREFIX;
    let mut out: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    for key in kv.list_prefix(prefix).await.map_err(|e| e.to_string())? {
        let Some(rest) = key.strip_prefix(prefix) else {
            continue;
        };
        let mut segs = rest.splitn(4, '/');
        let (Some(project), Some(server), Some(ident)) = (segs.next(), segs.next(), segs.next())
        else {
            continue; // a two-segment key is a server's own credential, not a tenancy
        };
        if project.is_empty() || server.is_empty() || ident.is_empty() || project == DEFAULT_PROJECT
        {
            continue;
        }
        if segs.next().is_some() {
            continue; // the owner credential of a tenancy; its primary key decides
        }
        let workload = format!("{server}/{ident}");
        if matches!(
            creds.state_cached(project, &workload).await,
            Ok(CredState::Owned { .. })
        ) {
            out.entry(server.to_string())
                .or_default()
                .entry(project.to_string())
                .or_default()
                .insert(ident.to_string());
        }
    }
    Ok(out)
}

/// Which shared servers' relay ports the relay is known to listen on (from its last answer). A
/// consumer is routed to a server only while its port is listed here: a port another process
/// holds (a squatter that would collect the logins sent to it) or a relay that is not running
/// gets the consumer no DSN at all (it waits).
#[derive(Clone, Default, Debug)]
pub struct RelayAvailability {
    inner: Arc<std::sync::RwLock<Option<Answered>>>,
}

/// When the relay last answered, and the servers' ports it listens on.
type Answered = (std::time::Instant, BTreeSet<u16>);

/// A guest address (and its device) → the replicas claiming it.
type Claims = BTreeMap<(std::net::IpAddr, Option<String>), BTreeSet<(String, String, u32)>>;

/// How long one relay answer vouches for its ports.
const AVAILABILITY_TTL: Duration = Duration::from_secs(20);

impl RelayAvailability {
    /// Record the relay's answer: these ports are listened on.
    pub fn set(&self, bound: BTreeSet<u16>) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((std::time::Instant::now(), bound));
    }

    /// Whether the relay listens on `port`, per a recent answer.
    #[must_use]
    pub fn is_available(&self, port: u16) -> bool {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|(at, bound)| at.elapsed() <= AVAILABILITY_TTL && bound.contains(&port))
    }

    /// Always available (tests that run no relay).
    #[must_use]
    pub fn always() -> Self {
        let a = Self::default();
        a.set((0..=u16::MAX).collect());
        a
    }
}

/// The guests whose address (on its device) exactly one replica claims, each once: an address
/// claimed by several replicas (a stale record next to a new one) names no one.
fn drop_ambiguous(mut guests: Vec<Guest>) -> Vec<Guest> {
    let mut claims: Claims = BTreeMap::new();
    for g in &guests {
        claims.entry((g.ip, g.device.clone())).or_default().insert((
            g.project.clone(),
            g.workload.clone(),
            g.replica,
        ));
    }
    guests.retain(|g| {
        claims
            .get(&(g.ip, g.device.clone()))
            .is_some_and(|c| c.len() == 1)
    });
    let mut seen = BTreeSet::new();
    guests.retain(|g| seen.insert((g.ip, g.device.clone())));
    guests
}

/// Build the relay policy from control-plane state.
pub struct PolicyBuilder {
    /// The control-plane store.
    pub deploy: DeployStore,
    /// Its KV.
    pub kv: Arc<dyn KvStore>,
    /// Unseals ownership markers.
    pub envelope: Arc<dyn KeyEnvelope>,
    /// The node's `[handlers.sql]` bindings.
    pub databases: BTreeMap<String, ExternalDatabaseConfig>,
    /// The compute backends (guest registries, listeners).
    pub backends: BackendRegistry,
    /// The relay settings.
    pub settings: RelaySettings,
}

impl PolicyBuilder {
    /// The policy for generation `generation`. A tenancy read failure is an `Err`: the caller
    /// pushes nothing, so the relay keeps its last policy until the lease expires, then refuses.
    pub async fn build(&self, generation: u64) -> Result<Policy, String> {
        let mut guests: Vec<Guest> = Vec::new();
        let mut listeners: BTreeSet<Listener> = BTreeSet::new();
        let mut isolation_in_force = true;
        for backend in self.backends.values() {
            let Some(endpoints) = backend.relay_endpoints().await else {
                continue;
            };
            isolation_in_force &= endpoints.isolation_in_force;
            for (device, addr) in endpoints.listeners.iter().cloned() {
                listeners.insert(Listener { device, addr });
            }
            for g in backend.relay_guests().await {
                // A native guest is recognised only on the backend's own listener device.
                let device = g
                    .device
                    .or_else(|| endpoints.listeners.iter().find_map(|(d, _)| d.clone()));
                guests.push(Guest {
                    ip: g.ip,
                    device,
                    project: g.project,
                    workload: g.workload,
                    replica: g.replica,
                });
            }
        }
        // An address claimed by more than one replica (a stale record next to a new one) names no
        // one: drop it rather than pick.
        let guests = drop_ambiguous(guests);
        let tenancies = verified_tenancies(&self.kv, &self.envelope).await?;
        let states = self
            .deploy
            .list_all_replica_states()
            .await
            .map_err(|e| e.to_string())?;
        let default_bound = self.default_consumers().await;
        let mut servers = BTreeMap::new();
        for shared in shared_servers(&self.databases, &self.deploy).await {
            let Some(kind) = ExternalSqlKind::parse(&shared.binding.kind) else {
                continue;
            };
            let engine = match kind {
                ExternalSqlKind::Postgres => Engine::Postgres,
                ExternalSqlKind::Mysql => Engine::Mysql,
            };
            let port = relay_port(&self.kv, &shared.workload, &self.settings.ports).await?;
            let upstream: Vec<SocketAddr> = states
                .iter()
                .filter(|s| {
                    s.handle.project == DEFAULT_PROJECT
                        && s.handle.workload == shared.workload
                        && s.phase == ReplicaPhase::Running
                })
                .filter_map(|s| {
                    let ip = s.endpoint.host.parse::<std::net::IpAddr>().ok()?;
                    Some(SocketAddr::new(ip, s.endpoint.port))
                })
                .collect();
            let base_db = shared.binding.database.clone().unwrap_or_default();
            let mut tenants = BTreeMap::new();
            for (project, idents) in tenancies.get(&shared.workload).into_iter().flatten() {
                let mut t = Tenant::default();
                // The credential key carries the tenant's sanitized identity, the input of every
                // derived name.
                // The logins the tenant's DSNs carry (both engines; for MySQL the user is the only
                // identity the relay can read): its runtime and owner roles and the per-replica
                // dynamic roles of its guests.
                for ident in idents {
                    t.databases.insert(tenant_db_name(&base_db, ident));
                    t.users.insert(tenant_role_name(&shared.workload, ident));
                    t.users
                        .insert(tenant_owner_role_name(&shared.workload, ident));
                    for g in guests.iter().filter(|g| &g.project == project) {
                        let instance = boatramp_core::compute::compute_instance_id(
                            &g.project,
                            &g.workload,
                            g.replica,
                        );
                        t.users
                            .insert(dynamic_role_name(&shared.workload, ident, &instance));
                    }
                }
                tenants.insert(project.clone(), t);
            }
            // The `default` project reaches its own server only through a workload bound to it
            // (its tenant is the server's own database).
            if default_bound.contains(&shared.workload) {
                let mut t = Tenant::default();
                t.databases.insert(base_db.clone());
                // The default tenant's logins: the binding's user (the server's own), and the
                // non-superuser app role under the `rls_session` opt-in.
                t.users
                    .insert(shared.binding.user.clone().unwrap_or_default());
                t.users.insert(rls_app_role_name(&base_db));
                tenants.insert(DEFAULT_PROJECT.to_string(), t);
            }
            servers.insert(
                port,
                Server {
                    name: shared.workload.clone(),
                    engine,
                    upstream,
                    tenants,
                },
            );
        }
        // Every tenant project gets its socket directory (its sockets exist only for the servers
        // it may reach; a container mounts it only when one of its bindings asks for `unix`).
        let sockets = match &self.settings.socket_root {
            Some(root) => servers
                .values()
                .flat_map(|s: &Server| s.tenants.keys())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|project| boatramp_db_relay::SocketDir {
                    dir: project_socket_dir(root, project),
                    project: project.clone(),
                })
                .collect(),
            None => Vec::new(),
        };
        Ok(Policy {
            generation,
            lease_secs: self.settings.lease.as_secs().max(1),
            isolation_in_force,
            // The isolation flag is confirmed every tick; it holds for three ticks.
            isolation_lease_secs: (TICK.as_secs() * 3).max(1),
            reserve_ports: self.settings.ports.clone().collect(),
            listeners: listeners.into_iter().collect(),
            servers,
            guests,
            sockets,
            max_sessions_per_tenant: self.settings.max_sessions_per_tenant,
        })
    }

    /// The shared servers a `default`-project workload is bound to.
    async fn default_consumers(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let Ok(workloads) = self
            .deploy
            .list_compute_workloads(ProjectRef::DEFAULT)
            .await
        else {
            return out;
        };
        for wl in workloads {
            let Ok(Some(spec)) = self.deploy.get_compute_spec(&wl.active).await else {
                continue;
            };
            for b in spec
                .bindings
                .iter()
                .filter(|b| b.kind == boatramp_core::compute::BindingKind::Sql)
            {
                if let Ok(Some(cfg)) = crate::managed_db_declare::resolve_binding(
                    &self.databases,
                    &self.deploy,
                    DEFAULT_PROJECT,
                    &b.name,
                )
                .await
                    && matches!(cfg.tenant, TenantIsolation::Shared)
                    && let Some(compute) = cfg.compute.filter(|c| !c.is_empty())
                {
                    out.insert(compute);
                }
            }
        }
        out
    }
}

/// Keeps one relay process running and pushes it the policy.
pub struct RelaySupervisor {
    dir: PathBuf,
    exe: PathBuf,
    version: String,
    current: tokio::sync::Mutex<Option<PathBuf>>,
    /// Relays handed over and draining: they still get every policy (a revocation must reset
    /// their open sessions too) until they exit.
    draining: tokio::sync::Mutex<Vec<PathBuf>>,
    /// An externally supervised relay's control socket: pushed to, never started or replaced.
    external: Option<PathBuf>,
    /// The projects' socket root (`transport: unix`), handed to a privilege-dropped relay.
    socket_root: Option<PathBuf>,
    /// The relay's listening sockets, held by the node too: while a relay crashes, restarts or
    /// hands over, its ports stay bound (connections queue) and no other process can take them.
    held: tokio::sync::Mutex<Held>,
    /// The dropped relay's dedicated uid/gid (set once a relay was started unprivileged): each
    /// project's socket directory is given to it before a policy naming it is pushed.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    relay_ids: std::sync::Mutex<Option<(u32, u32)>>,
    /// How long a handed-over relay may drain before it is ended (its remaining sessions with it).
    drain_deadline: Duration,
    /// The relays this node may end, by control socket: a pidfd pinned when this process
    /// spawned it (before it could be reaped), or — for one a previous process of this node
    /// spawned — from the kernel's record of who listens on its socket (`SO_PEERCRED`), checked
    /// to run as the relay's uid. Never from anything a relay reports. An external relay has none.
    pinned: std::sync::Mutex<BTreeMap<PathBuf, std::sync::Arc<privdrop::ProcessHandle>>>,
    /// When this node told each draining relay to drain (its own clock, never the relay's).
    drain_started: std::sync::Mutex<BTreeMap<PathBuf, std::time::Instant>>,
}

/// How long a relay handed over from (an older version) keeps carrying its open sessions before
/// the node ends it: long-lived pooled connections would otherwise keep an old relay — and its
/// code — running indefinitely. Clients reconnect through the new relay.
pub const DRAIN_DEADLINE: Duration = Duration::from_secs(3600);

/// The listening sockets the node holds for the relay (see [`RelaySupervisor`]).
#[derive(Default)]
struct Held {
    /// By listener key (`boatramp_db_relay::policy::listen_key`).
    fds: BTreeMap<String, std::os::fd::OwnedFd>,
    /// The relay (control socket, pid) last handed these sockets.
    given_to: Option<(PathBuf, u32)>,
}

/// `keys` and `fds` in messages of at most `fdpass::MAX_FDS` descriptors.
fn chunks(
    keys: Vec<String>,
    fds: Vec<std::os::fd::OwnedFd>,
) -> Vec<(Vec<String>, Vec<std::os::fd::OwnedFd>)> {
    let mut out = Vec::new();
    let mut keys = keys.into_iter();
    let mut fds = fds.into_iter();
    loop {
        let k: Vec<_> = keys
            .by_ref()
            .take(boatramp_db_relay::fdpass::MAX_FDS)
            .collect();
        if k.is_empty() {
            return out;
        }
        let f: Vec<_> = fds.by_ref().take(k.len()).collect();
        out.push((k, f));
    }
}

impl RelaySupervisor {
    /// A supervisor keeping its relay's sockets and log under `dir` (created 0700), starting
    /// relays from `exe` (`<exe> __db-relay --control <socket>`).
    pub fn new(dir: PathBuf, exe: PathBuf) -> Self {
        Self {
            dir,
            exe,
            version: env!("CARGO_PKG_VERSION").to_string(),
            current: tokio::sync::Mutex::new(None),
            draining: tokio::sync::Mutex::new(Vec::new()),
            external: None,
            socket_root: None,
            held: tokio::sync::Mutex::new(Held::default()),
            relay_ids: std::sync::Mutex::new(None),
            drain_deadline: DRAIN_DEADLINE,
            pinned: std::sync::Mutex::new(BTreeMap::new()),
            drain_started: std::sync::Mutex::new(BTreeMap::new()),
        }
    }

    fn pins(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<PathBuf, std::sync::Arc<privdrop::ProcessHandle>>> {
        self.pinned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The uid a relay this supervisor starts runs as: its dedicated uid when dropped, else this
    /// process's. `None`: unknown (it is then never ended).
    fn relay_uid(&self) -> Option<u32> {
        match self.dropped_ids() {
            Ok(Some((uid, _))) => Some(uid),
            Ok(None) => Some(privdrop::node_ids().0),
            Err(_) => None,
        }
    }

    /// Pin the relay listening on `socket` — one a previous process of this node started, found
    /// in this node's own control directory — from the kernel's record of who listens there
    /// (`SO_PEERCRED`), only if that process runs as the relay's uid (and is not this process).
    /// An external relay is never pinned.
    fn pin_listener(&self, socket: &Path) {
        if self.external.is_some() || self.pins().contains_key(socket) {
            return;
        }
        let Some(uid) = self.relay_uid() else { return };
        let Ok((pid, peer_uid)) = control::peer_credentials(socket) else {
            return;
        };
        if peer_uid != uid || pid == std::process::id() || pid <= 1 {
            return;
        }
        let Ok(handle) = privdrop::ProcessHandle::open(pid) else {
            return;
        };
        // Pinned first, then checked: the pidfd names one process for good, so the checks below
        // are about the process it names (a pid reused meanwhile fails them, or the signal later).
        if privdrop::process_runs_as(pid, uid)
            && control::peer_credentials(socket).is_ok_and(|(p, u)| p == pid && u == uid)
        {
            self.pins()
                .insert(socket.to_path_buf(), std::sync::Arc::new(handle));
        }
    }

    /// End handed-over relays after `deadline` of draining instead of [`DRAIN_DEADLINE`].
    #[must_use]
    pub fn with_drain_deadline(mut self, deadline: Duration) -> Self {
        self.drain_deadline = deadline;
        self
    }

    /// The projects' socket root the relay serves `transport: unix` sockets under.
    #[must_use]
    pub fn with_socket_root(mut self, root: PathBuf) -> Self {
        self.socket_root = Some(root);
        self
    }

    /// A supervisor for a relay someone else runs (an init-system unit) at `socket`: the node only
    /// pushes it the policy; a relay of another protocol is refused (the init system upgrades it).
    pub fn external(socket: PathBuf) -> Self {
        let mut s = Self::new(PathBuf::new(), PathBuf::new());
        s.external = Some(socket);
        s
    }

    /// The relay version this supervisor requires (default: this binary's); a running relay of
    /// another version is handed over from.
    #[must_use]
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    /// The node's record of the relay in use (in the node-owned state directory).
    fn current_file(&self) -> PathBuf {
        self.dir.join("current")
    }

    /// The uid/gid the relays this supervisor starts drop to (`None`: they are not dropped — the
    /// node is not root, there is no socket root, or the relay is someone else's).
    fn dropped_ids(&self) -> Result<Option<(u32, u32)>, String> {
        if self.external.is_some() || self.socket_root.is_none() || !privdrop::is_root() {
            return Ok(None);
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
        #[cfg(target_os = "linux")]
        {
            let cached = *self
                .relay_ids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match cached {
                Some(ids) => Ok(Some(ids)),
                None => self.check_relay_ids().map(Some),
            }
        }
    }

    /// The relay's dedicated uid/gid, looked up (and re-checked against the accounts) now: at
    /// every relay start. One no longer dedicated raises the critical `db_relay_uid` alert and
    /// the relay is not started.
    #[cfg(target_os = "linux")]
    fn check_relay_ids(&self) -> Result<(u32, u32), String> {
        let source = boatramp_core::health_alert::DB_RELAY_UID_SOURCE;
        match privdrop::relay_ids(&self.dir.join("relay-ids")) {
            Ok(ids) => {
                boatramp_core::health_alert::held_records::report(source, []);
                *self
                    .relay_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ids);
                Ok(ids)
            }
            Err(e) => {
                let why = format!("the database relay's uid: {e}");
                tracing::error!(%why, "db relay: not started");
                boatramp_core::health_alert::held_records::report(source, [why.clone()]);
                *self
                    .relay_ids
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                Err(why)
            }
        }
    }

    /// The relays' control sockets: the only directory a dropped relay owns here.
    fn control_dir(&self) -> PathBuf {
        self.dir.join("ctl")
    }

    async fn status(path: &Path) -> Option<Response> {
        control::request(path, &Request::Status).await.ok()
    }

    /// The control socket of a running relay of our protocol and version: the one in use, the one
    /// a previous node process left running (adopted, sessions untouched), or a new one (taking
    /// over from an older relay, which is told to drain once the new one holds the ports).
    async fn ensure(&self, policy: &Policy) -> Result<PathBuf, String> {
        if let Some(socket) = &self.external {
            return match Self::status(socket).await {
                Some(s) if s.protocol == control::PROTOCOL => Ok(socket.clone()),
                Some(s) => Err(format!(
                    "the database relay at {} speaks protocol {} (this node: {})",
                    socket.display(),
                    s.protocol,
                    control::PROTOCOL
                )),
                None => Err(format!(
                    "the database relay at {} does not answer (is its unit running?)",
                    socket.display()
                )),
            };
        }
        let mut current = self.current.lock().await;
        if let Some(path) = current.as_ref()
            && Self::status(path).await.is_some()
        {
            return Ok(path.clone());
        }
        // The state directory is the node's (0700) — reclaimed if an earlier release gave it to
        // the relay — and so are the record and the log in it.
        if let Some(parent) = self.dir.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        privdrop::reclaim_dir(&self.dir, privdrop::node_ids(), 0o700)
            .map_err(|e| format!("prepare {}: {e}", self.dir.display()))?;
        // Leftovers an earlier build's relay could plant here (a symlink, a hard link) are
        // removed, never followed: the node then writes its own files.
        for name in ["current", "relay.log", "relay-ids"] {
            privdrop::clear_foreign(&self.dir.join(name))
                .map_err(|e| format!("clear {name}: {e}"))?;
        }
        let previous = privdrop::read_nofollow(&self.current_file())
            .ok()
            .map(|p| PathBuf::from(p.trim()));
        // Relays a previous node process handed over from may still be draining: keep pushing
        // them the policy (revocations) until they exit. Only sockets count — a symlink is never
        // followed (and `control` connects without following one).
        let mut found = Vec::new();
        for dir in [self.control_dir(), self.dir.clone()] {
            if let Ok(entries) = std::fs::read_dir(&dir) {
                found.extend(entries.flatten().map(|e| e.path()));
            }
        }
        {
            use std::os::unix::fs::FileTypeExt;
            let mut draining = self.draining.lock().await;
            for path in found {
                let is_relay = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("relay-") && n.ends_with(".sock"))
                    && std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket());
                if is_relay
                    && Some(&path) != previous.as_ref()
                    && !draining.contains(&path)
                    && Self::status(&path).await.is_some_and(|s| s.draining)
                {
                    // Its drain deadline runs from now (this process did not see it start).
                    self.pin_listener(&path);
                    self.drain_started
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .entry(path.clone())
                        .or_insert_with(std::time::Instant::now);
                    draining.push(path);
                }
            }
        }
        let mut old = None;
        if let Some(prev) = previous {
            match Self::status(&prev).await {
                Some(s)
                    if s.protocol == control::PROTOCOL
                        && s.version == self.version
                        && !s.draining =>
                {
                    tracing::info!(
                        pid = s.pid,
                        sessions = s.sessions,
                        "db relay: adopted the running relay"
                    );
                    *current = Some(prev.clone());
                    return Ok(prev);
                }
                Some(s) => old = Some((prev, s)),
                None => {}
            }
        }
        let socket = self.control_dir().join(format!(
            "relay-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis())
        ));
        self.spawn(&socket)?;
        let mut ready = false;
        for _ in 0..100 {
            if Self::status(&socket).await.is_some() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if !ready {
            return Err("the database relay did not come up".into());
        }
        // Hand over: the new relay holds the ports first (the node's sockets, else bound anew),
        // then the old one drains.
        let answer = self
            .push_to(&socket, policy)
            .await
            .map_err(|e| format!("push to the new relay: {e}"))?;
        if let Some(e) = answer.error {
            tracing::warn!(%e, "db relay: the new relay could not bind every listener");
        }
        if let Some((path, status)) = old {
            tracing::info!(
                old_version = %status.version,
                old_pid = status.pid,
                sessions = status.sessions,
                "db relay: handing over to a newer relay; the old one drains"
            );
            self.pin_listener(&path);
            let _ = control::request(&path, &Request::Drain).await;
            self.drain_started
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(path.clone(), std::time::Instant::now());
            self.draining.lock().await.push(path);
        }
        privdrop::write_nofollow(
            &self.current_file(),
            socket.to_string_lossy().as_bytes(),
            0o600,
        )
        .map_err(|e| format!("record the relay socket: {e}"))?;
        *current = Some(socket.clone());
        Ok(socket)
    }

    fn spawn(&self, socket: &Path) -> Result<(), String> {
        // The log is the node's: opened here (never through a symlink) and passed as stderr.
        let log = privdrop::append_nofollow(&self.dir.join("relay.log"), 0o600)
            .map_err(|e| format!("open the relay log: {e}"))?;
        let mut cmd = std::process::Command::new(&self.exe);
        cmd.arg(boatramp_db_relay::SUBCOMMAND)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(log);
        // A node running as root starts the relay unprivileged: its own dedicated uid with only
        // CAP_NET_RAW (interface-bound listeners) and CAP_NET_BIND_SERVICE, owning only its
        // control directory and the projects' socket directories, reached through descriptors
        // opened before the drop.
        #[cfg(target_os = "linux")]
        let dropped = match (&self.socket_root, privdrop::is_root()) {
            (Some(root), true) => {
                use std::os::unix::process::CommandExt;
                let ids = self.check_relay_ids()?;
                privdrop::own_dir(&self.control_dir(), ids, 0o700)
                    .map_err(|e| format!("give the relay its control directory: {e}"))?;
                if let Some(parent) = root.parent() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("create {}: {e}", parent.display()))?;
                }
                privdrop::own_dir(root, privdrop::node_ids(), 0o711)
                    .map_err(|e| format!("prepare the socket root: {e}"))?;
                if let Ok(entries) = std::fs::read_dir(root) {
                    for name in entries
                        .flatten()
                        .filter_map(|e| e.file_name().into_string().ok())
                    {
                        if let Err(e) = privdrop::own_socket_dir(root, &name, ids) {
                            tracing::warn!(%e, project = %name, "db relay: socket directory not given");
                        }
                    }
                }
                let dir = std::ffi::CString::new(self.control_dir().as_os_str().as_encoded_bytes())
                    .map_err(|e| e.to_string())?;
                let root_c = std::ffi::CString::new(root.as_os_str().as_encoded_bytes())
                    .map_err(|e| e.to_string())?;
                let name = socket.file_name().ok_or("relay socket name")?;
                cmd.arg("--control")
                    .arg(privdrop::via_fd(privdrop::CONTROL_DIR_FD, Path::new(name)))
                    .arg("--socket-root")
                    .arg(root);
                // SAFETY: `drop_in_child` makes only async-signal-safe syscalls, in the forked
                // child before exec.
                unsafe {
                    cmd.pre_exec(move || privdrop::drop_in_child(&dir, &root_c, ids.0, ids.1));
                }
                true
            }
            _ => false,
        };
        #[cfg(not(target_os = "linux"))]
        let dropped = false;
        if !dropped {
            std::fs::create_dir_all(self.control_dir())
                .map_err(|e| format!("create the relay control directory: {e}"))?;
            cmd.arg("--control").arg(socket);
        }
        // Its own session: a node restart (or its process group being signalled) leaves it, and
        // the sessions it carries, running.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("start the database relay ({}): {e}", self.exe.display()))?;
        // Pinned now, before the reaper can reap it: the only way this node ever signals it.
        match privdrop::ProcessHandle::open(child.id()) {
            Ok(handle) => {
                self.pins()
                    .insert(socket.to_path_buf(), std::sync::Arc::new(handle));
            }
            Err(e) => {
                tracing::warn!(error = %e, "db relay: cannot pin the relay (it is never ended)");
            }
        }
        // Reaped when it exits (a drained relay, one ended past its drain deadline, a crash), so
        // no exited relay lingers as a zombie of the node.
        std::thread::Builder::new()
            .name("db-relay-reaper".into())
            .spawn(move || {
                let _ = child.wait();
            })
            .map(|_| ())
            .map_err(|e| format!("watch the database relay: {e}"))
    }

    /// Push `policy` to the relay at `socket`, handing it the listening sockets the node holds
    /// first if it has not had them (a relay started since), and holding the sockets of its new
    /// listeners from its answer. Sockets of listeners the policy no longer has are let go.
    async fn push_to(&self, socket: &Path, policy: &Policy) -> std::io::Result<Response> {
        // A dropped relay creates each project's socket in that project's directory: give it
        // the directories first (the root stays the node's).
        let ids = self.dropped_ids().map_err(std::io::Error::other)?;
        if let (Some(ids), Some(root)) = (ids, &self.socket_root) {
            for dir in &policy.sockets {
                if dir.dir.parent() == Some(root.as_path())
                    && let Some(name) = dir.dir.file_name().and_then(|n| n.to_str())
                    && let Err(e) = privdrop::own_socket_dir(root, name, ids)
                {
                    tracing::warn!(%e, project = %dir.project, "db relay: socket directory not given");
                }
            }
        }
        let mut held = self.held.lock().await;
        let wanted = policy.listen_keys();
        held.fds.retain(|k, _| wanted.contains(k));
        let pid = control::request(socket, &Request::Status).await?.pid;
        let target = Some((socket.to_path_buf(), pid));
        if held.given_to != target && !held.fds.is_empty() {
            let mut keys = Vec::new();
            let mut fds = Vec::new();
            for (key, fd) in &held.fds {
                use std::os::fd::AsFd;
                // Only a listening socket bound as its key says is ever handed on.
                if !boatramp_db_relay::fdpass::listens_for(fd.as_fd(), key) {
                    continue;
                }
                if let Ok(copy) = fd.try_clone() {
                    keys.push(key.clone());
                    fds.push(copy);
                }
            }
            for (keys, fds) in chunks(keys, fds) {
                let answer = control::exchange(socket, &Request::Give { keys }, fds).await?;
                if let Some(e) = answer.0.error {
                    tracing::warn!(%e, "db relay: the relay refused the held sockets");
                }
            }
        }
        held.given_to = target;
        let (answer, fds) = control::exchange(
            socket,
            &Request::Push {
                policy: Box::new(policy.clone()),
                held: held.fds.keys().cloned().collect(),
            },
            Vec::new(),
        )
        .await?;
        for (key, fd) in answer.fds.iter().cloned().zip(fds) {
            use std::os::fd::AsFd;
            // Held only if it is the listening socket its key names (a relay is not trusted to
            // hand the node anything else).
            if wanted.contains(&key) && boatramp_db_relay::fdpass::listens_for(fd.as_fd(), &key) {
                held.fds.insert(key, fd);
            }
        }
        Ok(answer)
    }

    /// End the draining relay at `socket` that overran its drain deadline — only through the
    /// pidfd this node pinned for it ([`Self::pinned`]), and only while the kernel says that very
    /// process listens on the socket (`SO_PEERCRED`) and it runs as the relay's uid. Nothing the
    /// relay reports (its pid, its draining state) is used. Whether it was ended. Linux only.
    fn end_drained(&self, socket: &Path) -> bool {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = socket;
            false
        }
        #[cfg(target_os = "linux")]
        {
            let Some(handle) = self.pins().get(socket).cloned() else {
                return false;
            };
            let Some(uid) = self.relay_uid() else {
                return false;
            };
            let pid = handle.pid();
            let serving =
                control::peer_credentials(socket).is_ok_and(|(p, u)| p == pid && u == uid);
            if !serving || !privdrop::process_runs_as(pid, uid) || pid == std::process::id() {
                tracing::warn!(
                    pid,
                    "db relay: a drained relay overran its deadline but is not provably the relay \
                     this node started; not ending it"
                );
                return false;
            }
            match handle.kill() {
                Ok(()) => {
                    tracing::warn!(
                        pid,
                        "db relay: a handed-over relay overran its drain deadline; ended it"
                    );
                    let _ = std::fs::remove_file(socket);
                    self.pins().remove(socket);
                    true
                }
                Err(e) => {
                    tracing::warn!(pid, error = %e, "db relay: cannot end a drained relay");
                    false
                }
            }
        }
    }

    /// Push `policy` to every draining relay (revocations reach the sessions they carry), forget
    /// the ones that have exited, and end the ones past their drain deadline.
    async fn push_draining(&self, policy: &Policy) {
        let mut draining = self.draining.lock().await;
        let mut alive = Vec::new();
        for path in draining.drain(..) {
            let Ok(_answer) = control::request(
                &path,
                &Request::Push {
                    policy: Box::new(policy.clone()),
                    held: Vec::new(),
                },
            )
            .await
            else {
                self.forget(&path);
                continue;
            };
            let overdue = self
                .drain_started
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&path)
                .is_some_and(|at| at.elapsed() >= self.drain_deadline);
            if overdue && self.end_drained(&path) {
                self.forget(&path);
                continue;
            }
            alive.push(path);
        }
        *draining = alive;
    }

    fn forget(&self, socket: &Path) {
        self.pins().remove(socket);
        self.drain_started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(socket);
    }

    /// Push `policy` (starting or adopting the relay as needed); the relay's answer.
    pub async fn push(&self, policy: &Policy) -> Result<Response, String> {
        let socket = self.ensure(policy).await?;
        // Draining relays still apply revocations to the sessions they carry; one that has exited
        // (its last session ended) is forgotten.
        self.push_draining(policy).await;
        match self.push_to(&socket, policy).await {
            Ok(answer) => Ok(answer),
            Err(e) => {
                // Gone: start (or adopt) one again next time.
                *self.current.lock().await = None;
                Err(format!("push to the database relay: {e}"))
            }
        }
    }
}

/// Record what a push told about the relay's ports (fail closed): a server port the relay does
/// not listen on — or every port, without an answer — routes no consumer and raises the
/// `port_unavailable` alert. Returns the unbound ports.
pub fn note_push(
    policy: &Policy,
    answer: Option<&boatramp_db_relay::control::Response>,
    availability: &RelayAvailability,
) -> BTreeSet<u16> {
    let unbound: BTreeSet<u16> = match answer {
        Some(answer) => answer.unbound.iter().copied().collect(),
        None => policy.servers.keys().copied().collect(),
    };
    availability.set(
        policy
            .servers
            .keys()
            .copied()
            .filter(|p| !unbound.contains(p))
            .collect(),
    );
    boatramp_core::compute::port_claims::set_unbound("database relay", unbound.iter().copied());
    if !unbound.is_empty() {
        tracing::error!(
            ports = ?unbound,
            "db relay: not listening on these servers' ports (held by another process, or the \
             relay is down): their consumers get no DSN until it binds"
        );
    }
    unbound
}

/// Run the relay loop until the process exits: every `tick`, while this node leads, build the
/// policy and push it; record the relay's counters and forward its audit events.
pub fn spawn(
    builder: PolicyBuilder,
    supervisor: RelaySupervisor,
    availability: RelayAvailability,
    is_leader: impl Fn() -> bool + Send + Sync + 'static,
    tick: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut generation = 0u64;
        let mut interval = tokio::time::interval(tick);
        loop {
            interval.tick().await;
            if !is_leader() {
                continue;
            }
            generation += 1;
            let policy = match builder.build(generation).await {
                Ok(p) => p,
                Err(e) => {
                    // Nothing pushed: the relay keeps the last policy until its lease runs out.
                    tracing::error!(%e, "db relay: cannot build the policy (tenancies unreadable?)");
                    continue;
                }
            };
            if policy.servers.is_empty() && policy.guests.is_empty() {
                continue; // nothing to relay on this node
            }
            let push = supervisor.push(&policy).await;
            note_push(&policy, push.as_ref().ok(), &availability);
            match push {
                Ok(answer) => {
                    if let Some(e) = &answer.error {
                        tracing::warn!(%e, "db relay: policy applied with errors");
                    }
                    for ev in &answer.audit {
                        tracing::info!(
                            target: "boatramp::db_relay::audit",
                            event = %ev.event,
                            reason = ev.reason.as_deref().unwrap_or(""),
                            source = %ev.source,
                            project = ev.project.as_deref().unwrap_or(""),
                            workload = ev.workload.as_deref().unwrap_or(""),
                            server = ev.server.as_deref().unwrap_or(""),
                            "db relay"
                        );
                    }
                    if answer.audit_dropped > 0 {
                        tracing::warn!(
                            dropped = answer.audit_dropped,
                            "db relay: audit events dropped"
                        );
                    }
                    boatramp_core::compute::db_relay_metrics::record(
                        answer
                            .stats
                            .iter()
                            .map(|s| boatramp_core::compute::db_relay_metrics::Row {
                                project: s.project.clone(),
                                server: s.server.clone(),
                                accepted: s.accepted,
                                refused: s.refused.clone(),
                                revoked: s.revoked,
                                bytes_up: s.bytes_up,
                                bytes_down: s.bytes_down,
                                active: s.active,
                                uninspected: s.uninspected,
                            })
                            .collect(),
                    );
                }
                Err(e) => tracing::error!(%e, "db relay: push failed"),
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_core::kv::MemoryKv;

    /// A relay that answers every push with `give` attached (keys and descriptors), as a
    /// compromised relay could: the node holds only the listening sockets the keys name.
    fn fake_relay(
        path: &Path,
        give: Vec<(String, std::os::fd::OwnedFd)>,
    ) -> std::thread::JoinHandle<()> {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            use std::os::fd::AsRawFd;
            for stream in listener.incoming().take(4) {
                let Ok(stream) = stream else { return };
                let Ok((line, _)) = boatramp_db_relay::fdpass::recv(&stream) else {
                    continue;
                };
                let push = serde_json::from_slice::<Request>(&line)
                    .is_ok_and(|r| matches!(r, Request::Push { .. }));
                let (keys, fds): (Vec<String>, Vec<i32>) = if push {
                    give.iter().map(|(k, f)| (k.clone(), f.as_raw_fd())).unzip()
                } else {
                    (Vec::new(), Vec::new())
                };
                let answer = serde_json::json!({
                    "protocol": control::PROTOCOL, "version": "fake", "pid": 4242,
                    "generation": 0, "sessions": 0, "draining": false, "listening": [],
                    "unbound": [], "stats": [], "audit": [], "audit_dropped": 0,
                    "error": null, "fds": keys,
                });
                let _ = boatramp_db_relay::fdpass::send(
                    &stream,
                    &serde_json::to_vec(&answer).unwrap(),
                    &fds,
                );
            }
        })
    }

    /// A fake relay that reports being `pid`, draining for ages (as a compromised relay could).
    #[cfg(target_os = "linux")]
    fn lying_relay(path: &Path, pid: u32) -> std::thread::JoinHandle<()> {
        let listener = std::os::unix::net::UnixListener::bind(path).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(8) {
                let Ok(stream) = stream else { return };
                if boatramp_db_relay::fdpass::recv(&stream).is_err() {
                    continue;
                }
                let answer = serde_json::json!({
                    "protocol": control::PROTOCOL, "version": "fake", "pid": pid,
                    "generation": 0, "sessions": 1, "draining": true, "draining_secs": 999_999,
                    "listening": [], "unbound": [], "stats": [], "audit": [], "audit_dropped": 0,
                    "error": null, "fds": [],
                });
                let _ = boatramp_db_relay::fdpass::send(
                    &stream,
                    &serde_json::to_vec(&answer).unwrap(),
                    &[],
                );
            }
        })
    }

    /// R3-M1 — the node never signals a pid a relay reports. A draining relay past its deadline
    /// that names another process (here a `sleep` the test owns: in production sshd, a database,
    /// the node) is not ended, whether this node pinned nothing for it or pinned a process other
    /// than the one the kernel says listens on its socket.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_relay_reporting_a_foreign_pid_is_never_signalled() {
        let mut victim = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("relay-lying.sock");
        let _fake = lying_relay(&sock, victim.id());
        let supervisor =
            RelaySupervisor::new(dir.path().join("state"), PathBuf::from("/nonexistent"))
                .with_drain_deadline(Duration::ZERO);
        let alive = |v: &mut std::process::Child| v.try_wait().ok().flatten().is_none();
        // 1. Not pinned by this node: never ended, whatever it reports.
        supervisor.draining.lock().await.push(sock.clone());
        supervisor.drain_started.lock().unwrap().insert(
            sock.clone(),
            std::time::Instant::now() - Duration::from_secs(5),
        );
        supervisor.push_draining(&Policy::default()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(alive(&mut victim), "a reported pid is never signalled");
        // 2. Pinned to a process that is not the one listening on the socket (the kernel says
        //    the test process listens there): not ended either.
        supervisor.pins().insert(
            sock.clone(),
            std::sync::Arc::new(privdrop::ProcessHandle::open(victim.id()).unwrap()),
        );
        supervisor.push_draining(&Policy::default()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            alive(&mut victim),
            "a pinned process that does not listen there is not ended"
        );
        // 3. Rediscovery never pins the listener when it is this very process.
        supervisor.pins().clear();
        supervisor.pin_listener(&sock);
        assert!(supervisor.pins().is_empty(), "this process is never pinned");
        let _ = victim.kill();
        let _ = victim.wait();
    }

    #[tokio::test]
    async fn the_node_holds_only_listening_sockets_the_relay_names() {
        use std::os::fd::OwnedFd;
        let good = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let good_port = good.local_addr().unwrap().port();
        let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let bait = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(bait.local_addr().unwrap()).unwrap();
        let stream_port = stream.local_addr().unwrap().port();
        let key =
            |p: u16| boatramp_db_relay::policy::listen_key(None, "127.0.0.1".parse().unwrap(), p);
        let third = 1 + good_port
            .max(other.local_addr().unwrap().port())
            .max(stream_port);
        let give: Vec<(String, OwnedFd)> = vec![
            (key(good_port), OwnedFd::from(good)),
            // A listening socket, but on another port than its key says.
            (key(third), OwnedFd::from(other)),
            // A connected stream under the key of its own local port.
            (key(stream_port), OwnedFd::from(stream)),
        ];
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("relay.sock");
        let _fake = fake_relay(&sock, give);
        let supervisor = RelaySupervisor::external(sock);
        let policy = Policy {
            listeners: vec![Listener {
                device: None,
                addr: "127.0.0.1".parse().unwrap(),
            }],
            reserve_ports: vec![good_port, third, stream_port],
            ..Policy::default()
        };
        supervisor.push(&policy).await.expect("push");
        let held: Vec<String> = supervisor.held.lock().await.fds.keys().cloned().collect();
        assert_eq!(
            held,
            vec![key(good_port)],
            "only the named listening socket is held"
        );
    }

    #[test]
    fn a_port_range_is_first_dash_last() {
        assert_eq!(parse_port_range("15432-15531"), Some(15432..=15531));
        assert_eq!(parse_port_range(" 2000 - 2000 "), Some(2000..=2000));
        assert_eq!(parse_port_range("3000-2000"), None);
        assert_eq!(parse_port_range("0-10"), None);
        assert_eq!(parse_port_range("x"), None);
    }

    struct RevEnvelope;
    #[async_trait::async_trait]
    impl KeyEnvelope for RevEnvelope {
        async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
            Ok(p.iter().rev().copied().collect())
        }
        async fn unwrap(
            &self,
            w: &[u8],
        ) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
            Ok(w.iter().rev().copied().collect())
        }
    }

    /// The policy names exactly the database each tenant's DSN logs in to (the same derivation
    /// as provisioning), and only tenancies minted by the project's current incarnation.
    #[tokio::test]
    async fn the_policy_names_each_tenant_s_own_database_and_nothing_foreign() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::managed_sql::create_test_projects(&kv, &["acme", "globex"]).await;
        let dir = tempfile::tempdir().unwrap();
        let deploy = DeployStore::new(
            Arc::new(boatramp_storage::FsStorage::new(dir.path().to_path_buf())),
            kv.clone(),
        );
        let envelope: Arc<dyn KeyEnvelope> = Arc::new(RevEnvelope);
        let binding = ExternalDatabaseConfig {
            kind: "postgres".into(),
            compute: Some("pg".into()),
            database: Some("appdb".into()),
            user: Some("app".into()),
            tenant: TenantIsolation::Shared,
            ..Default::default()
        };
        let names = |project: &str| {
            crate::tenant_sql::tenant_names(TenantIsolation::Shared, "pg", "appdb", project, false)
        };
        // acme: a tenancy minted by its current incarnation (as provisioning does).
        let creds = ManagedSqlCredentials::new(kv.clone(), envelope.clone());
        let acme_ident = boatramp_storage::tenant_provision::sanitize_ident("acme");
        creds
            .mint("acme", &format!("pg/{acme_ident}"), true)
            .await
            .unwrap();
        // globex: a leftover key with no valid ownership marker.
        let globex_ident = boatramp_storage::tenant_provision::sanitize_ident("globex");
        kv.put(
            &format!("managed-sql-cred/globex/pg/{globex_ident}"),
            b"sealed".to_vec(),
        )
        .await
        .unwrap();
        let builder = PolicyBuilder {
            deploy,
            kv: kv.clone(),
            envelope,
            databases: BTreeMap::from([("app".to_string(), binding)]),
            backends: BackendRegistry::new(),
            settings: RelaySettings {
                ports: 20100..=20110,
                domain: "boatramp.internal".into(),
                max_sessions_per_tenant: 8,
                lease: LEASE,
                socket_root: Some(PathBuf::from("/srv/dbsock")),
            },
        };
        let policy = builder.build(1).await.unwrap();
        // Each tenant project gets its socket directory, and nothing else does.
        let dirs: Vec<(String, PathBuf)> = policy
            .sockets
            .iter()
            .map(|d| (d.project.clone(), d.dir.clone()))
            .collect();
        assert_eq!(
            dirs,
            vec![("acme".to_string(), PathBuf::from("/srv/dbsock/acme"))],
            "one socket directory per tenant project, none for a leftover credential"
        );
        let server = policy.servers.values().next().expect("the shared server");
        assert_eq!(server.name, "pg");
        assert_eq!(server.engine, Engine::Postgres);
        assert_eq!(
            server.tenants.keys().collect::<Vec<_>>(),
            vec!["acme"],
            "a leftover credential is no tenancy"
        );
        assert_eq!(
            server.tenants["acme"].databases,
            BTreeSet::from([names("acme").database]),
            "the database the tenant's DSN names"
        );
        assert_eq!(policy.max_sessions_per_tenant, 8);
        assert_eq!(policy.lease_secs, LEASE.as_secs());
    }

    #[test]
    fn an_address_claimed_twice_names_no_one() {
        let g = |ip: &str, dev: &str, project: &str, replica: u32| Guest {
            ip: ip.parse().unwrap(),
            device: Some(dev.to_string()),
            project: project.to_string(),
            workload: "web".to_string(),
            replica,
        };
        let kept = drop_ambiguous(vec![
            g("10.0.0.5", "br", "acme", 0),
            g("10.0.0.5", "br", "globex", 0),
            g("10.0.0.6", "br", "acme", 1),
            g("10.0.0.6", "br", "acme", 1),
            g("10.0.0.5", "other", "acme", 0),
        ]);
        let got: Vec<(String, String)> = kept
            .iter()
            .map(|g| (g.ip.to_string(), g.device.clone().unwrap()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("10.0.0.6".to_string(), "br".to_string()),
                ("10.0.0.5".to_string(), "other".to_string())
            ]
        );
    }

    #[tokio::test]
    async fn each_server_keeps_one_distinct_port() {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let range = 20000..=20002;
        let a = relay_port(&kv, "pg", &range).await.unwrap();
        let b = relay_port(&kv, "mysql", &range).await.unwrap();
        assert_ne!(a, b);
        assert_eq!(relay_port(&kv, "pg", &range).await.unwrap(), a, "stable");
        let _ = relay_port(&kv, "third", &range).await.unwrap();
        assert!(
            relay_port(&kv, "fourth", &range).await.is_err(),
            "range exhausted"
        );
    }
}
