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
#[cfg(not(unix))]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use boatramp_core::compute::{BackendRegistry, ReplicaPhase};
use boatramp_core::deploy::DeployStore;
use boatramp_core::envelope::KeyEnvelope;
use boatramp_core::kv::KvStore;
use boatramp_core::project::{DEFAULT_PROJECT, ProjectRef};
#[cfg(not(unix))]
use boatramp_db_relay::control::Response;
use boatramp_db_relay::policy::{Engine, Guest, Listener, Policy, Server, Tenant};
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
/// A global KV family ([`boatramp_core::migrate::GLOBAL_FAMILIES`]): no migration moves it.
pub const PORT_PREFIX: &str = boatramp_core::migrate::DB_RELAY_PORT_PREFIX;

/// The relay's settings (`[compute]`: `db_relay`, `db_relay_ports`,
/// `db_relay_max_sessions_per_tenant`).
#[derive(Debug, Clone)]
#[non_exhaustive]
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

impl RelaySettings {
    /// Settings allocating relay ports from `ports`, naming servers under `domain`, with a policy
    /// lease of `lease`: no per-tenant session cap and no socket directories (see the `with_*`).
    #[must_use]
    pub fn new(
        ports: std::ops::RangeInclusive<u16>,
        domain: impl Into<String>,
        lease: Duration,
    ) -> Self {
        Self {
            ports,
            domain: domain.into(),
            max_sessions_per_tenant: 0,
            lease,
            socket_root: None,
        }
    }

    /// At most `max` concurrent sessions per project and server (`0` ⇒ unlimited).
    #[must_use]
    pub fn with_max_sessions_per_tenant(mut self, max: u32) -> Self {
        self.max_sessions_per_tenant = max;
        self
    }

    /// Serve `transport: unix` sockets under `root` (`<root>/<project>`).
    #[must_use]
    pub fn with_socket_root(mut self, root: std::path::PathBuf) -> Self {
        self.socket_root = Some(root);
        self
    }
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
#[non_exhaustive]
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
    /// A builder over the control plane (`deploy`, its `kv`, the `envelope` that unseals
    /// ownership markers), the node's `[handlers.sql]` `databases`, its compute `backends`, and
    /// the relay `settings`.
    #[must_use]
    pub fn new(
        deploy: DeployStore,
        kv: Arc<dyn KvStore>,
        envelope: Arc<dyn KeyEnvelope>,
        databases: BTreeMap<String, ExternalDatabaseConfig>,
        backends: BackendRegistry,
        settings: RelaySettings,
    ) -> Self {
        Self {
            deploy,
            kv,
            envelope,
            databases,
            backends,
            settings,
        }
    }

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
                listeners.insert(Listener::new(device, addr));
            }
            for g in backend.relay_guests().await {
                // A native guest is recognised only on the backend's own listener device.
                let device = g
                    .device
                    .or_else(|| endpoints.listeners.iter().find_map(|(d, _)| d.clone()));
                guests.push(Guest::new(g.ip, device, g.project, g.workload, g.replica));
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
                Server::new(shared.workload.clone(), engine, upstream, tenants),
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
                .map(|project| {
                    boatramp_db_relay::SocketDir::new(project_socket_dir(root, project), project)
                })
                .collect(),
            None => Vec::new(),
        };
        let mut policy = Policy::default();
        policy.generation = generation;
        policy.lease_secs = self.settings.lease.as_secs().max(1);
        policy.isolation_in_force = isolation_in_force;
        // The isolation flag is confirmed every tick; it holds for three ticks.
        policy.isolation_lease_secs = (TICK.as_secs() * 3).max(1);
        policy.reserve_ports = self.settings.ports.clone().collect();
        policy.listeners = listeners.into_iter().collect();
        policy.servers = servers;
        policy.guests = guests;
        policy.sockets = sockets;
        policy.max_sessions_per_tenant = self.settings.max_sessions_per_tenant;
        Ok(policy)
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

#[cfg(unix)]
mod supervisor;
#[cfg(unix)]
pub use supervisor::RelaySupervisor;

/// How long a relay handed over from (an older version) keeps carrying its open sessions before
/// the node ends it: long-lived pooled connections would otherwise keep an old relay — and its
/// code — running indefinitely. Clients reconnect through the new relay.
pub const DRAIN_DEADLINE: Duration = Duration::from_secs(3600);

/// Off Unix the relay does not run (it is built on Unix sockets, descriptor passing and the
/// privilege drop): this supervisor never starts or reaches one, and every push fails, so no
/// consumer is routed through a relay (fail closed).
#[cfg(not(unix))]
#[derive(Debug, Default)]
pub struct RelaySupervisor;

#[cfg(not(unix))]
impl RelaySupervisor {
    /// See the Unix supervisor.
    pub fn new(_dir: PathBuf, _exe: PathBuf) -> Self {
        Self
    }

    /// See the Unix supervisor.
    pub fn external(_socket: PathBuf) -> Self {
        Self
    }

    /// See the Unix supervisor.
    #[must_use]
    pub fn with_socket_root(self, _root: PathBuf) -> Self {
        self
    }

    /// See the Unix supervisor.
    #[must_use]
    pub fn with_version(self, _version: impl Into<String>) -> Self {
        self
    }

    /// See the Unix supervisor.
    #[must_use]
    pub fn with_drain_deadline(self, _deadline: Duration) -> Self {
        self
    }

    /// Always fails: the relay is not supported here.
    #[allow(clippy::unused_async)]
    pub async fn push(&self, _policy: &Policy) -> Result<Response, String> {
        Err(boatramp_db_relay::UNSUPPORTED.into())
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

/// The metrics row of one tenant's counters in a relay report.
fn metrics_row(
    s: &boatramp_db_relay::TenantStats,
) -> boatramp_core::compute::db_relay_metrics::Row {
    let mut row = boatramp_core::compute::db_relay_metrics::Row::default();
    row.project.clone_from(&s.project);
    row.server.clone_from(&s.server);
    row.accepted = s.accepted;
    row.refused.clone_from(&s.refused);
    row.revoked = s.revoked;
    row.bytes_up = s.bytes_up;
    row.bytes_down = s.bytes_down;
    row.active = s.active;
    row.uninspected = s.uninspected;
    row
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
                        answer.stats.iter().map(metrics_row).collect(),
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
    use std::path::PathBuf;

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
        let g = |ip: &str, dev: &str, project: &str, replica: u32| {
            Guest::new(
                ip.parse().unwrap(),
                Some(dev.to_string()),
                project,
                "web",
                replica,
            )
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
