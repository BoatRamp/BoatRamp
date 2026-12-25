//! **Per-project L3 isolation on the native container bridge** — the live gate (Linux + root + a
//! bridge + nftables; ignored by default).
//!
//! Every native container hangs off ONE bridge, so without a filter any container reaches any
//! other by IP. This drives the REAL path — `reconcile_once` with the native `ContainerBackend`
//! (anti-spoof enforced), the shipped `ManagedDbDsnResolver` + `ManagedDbEnv`, a shared managed
//! Postgres under `default` — and probes from INSIDE each container's network namespace
//! (`nsenter -n`, so every packet leaves through that container's own bridge port):
//!
//! - project A's container reaches its own sibling (TCP + ICMP);
//! - A cannot reach project B's container (TCP + ICMP), nor B reach A;
//! - the shared server is a guest of the `default` project like any other: no other project
//!   reaches it, not even one provisioned as its tenant (cross-project reach to a shared server is
//!   not part of this release), and it cannot open a connection to them;
//! - a wiped or flushed table is back within one tick;
//! - an export/import one-shot reaches exactly the database it was started against;
//! - removing B's workload drops its port from the isolation table.
//!
//! Skips (passes) when `BOATRAMP_BIN` is absent. Run as root with a `br-boatramp` bridge
//! (10.0.0.1/24), `nft`, `nsenter`, `ping`, `conntrack`, and `br_netfilter` loadable (`modprobe`):
//! the gate fails without it unless `BOATRAMP_TEST_ALLOW_NO_BR_NETFILTER=1` (local runs only).
//! ```sh
//! sudo -E BOATRAMP_BIN=target/debug/boatramp cargo test -p boatramp-node \
//!   --features sql-postgres --test native_project_isolation_live -- --ignored \
//!   --test-threads=1 --nocapture
//! ```

#![cfg(target_os = "linux")]
#![cfg(feature = "sql-postgres")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use boatramp_container::{AntiSpoof, ContainerBackend, VethNetwork};
use boatramp_core::compute::{
    AlwaysActive, BackendKind, BackendPolicy, BackendRegistry, BindingKind, ComputeBackend,
    ComputeBinding, ComputeSpec, ComputeWorkload, Node, PlacementConstraints, ReplicaPhase,
    RootSource, reconcile_once,
};
use boatramp_core::deploy::DeployStore;
use boatramp_core::envelope::{EnvelopeError, KeyEnvelope};
use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_core::project::{DEFAULT_PROJECT, ProjectRef};
use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};
use boatramp_node::config::{
    ExternalDatabaseConfig, ManagedDbPrivilege, TenantIsolation, TenantScope,
};
use boatramp_node::managed_db_dsn::ManagedDbDsnResolver;
use boatramp_node::managed_sql::{
    ManagedDbEnv, ManagedSqlCredentials, auto_register_managed_db_workloads,
};
use bytes::Bytes;
use futures::StreamExt;

#[path = "support/offline_images.rs"]
mod offline_images;

const SERVER: &str = "pg";
const BINDING: &str = "app";
const PROJECT_A: &str = "isoa";
const PROJECT_B: &str = "isob";
const PROJECT_C: &str = "isoc";
const WEB: &str = "web";
const CLIENT: &str = "client";
/// C's workload started after A's second replica is released (it may get that address).
const REUSE: &str = "reuse";
const WEB_PORT: u16 = 8080;
const IMAGE: &str = "pgvector/pgvector:pg16";
/// The bridge gateway (the default `10.0.0.0/24` subnet's `.1`).
const GATEWAY: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 0, 1);
/// `br_netfilter`'s switch for bridged IPv4 through the IP hooks, and every knob the gate saves
/// and restores.
const BR_NF_IPTABLES: &str = "/proc/sys/net/bridge/bridge-nf-call-iptables";
/// Set only for a local run on a host without `br_netfilter`: the gate then runs the hairpin step
/// in the one mode the host has instead of failing (the CI VM never sets it).
const ALLOW_NO_BR_NETFILTER: &str = "BOATRAMP_TEST_ALLOW_NO_BR_NETFILTER";
const BR_NF_KNOBS: [&str; 3] = [
    BR_NF_IPTABLES,
    "/proc/sys/net/bridge/bridge-nf-call-ip6tables",
    "/proc/sys/net/bridge/bridge-nf-call-arptables",
];
/// A host port declared as a guest-reachable host service, and one that is not.
const HOST_ALLOWED: u16 = 18081;
const HOST_OTHER: u16 = 18082;

/// A tiny TCP listener (perl is Essential on the Debian-based image): accepts and answers, then
/// keeps each connection open until the client closes it (a forked child per connection), so a
/// connection the gate holds stays established in conntrack.
const LISTENER: &str = "use IO::Socket::INET; $SIG{CHLD} = 'IGNORE'; my $s = \
     IO::Socket::INET->new(LocalPort => 8080, Listen => 16, ReuseAddr => 1) or die \"listen: $!\"; \
     while (my $c = $s->accept) { print $c \"ok\\n\"; $c->flush; if (!fork) { 1 while <$c>; \
     exit } close $c }";

struct RevEnvelope;
#[async_trait]
impl KeyEnvelope for RevEnvelope {
    async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        Ok(p.iter().rev().copied().collect())
    }
    async fn unwrap(&self, w: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        Ok(w.iter().rev().copied().collect())
    }
}

/// A storage that serves nothing (the Image path never reads it).
struct NoBlobs;
#[async_trait]
impl Storage for NoBlobs {
    async fn get(&self, _key: &str) -> Result<GetObject, StorageError> {
        let body: ByteStream = futures::stream::once(async { Ok(Bytes::new()) }).boxed();
        Ok(GetObject {
            meta: ObjectMeta {
                key: String::new(),
                size: Some(0),
                content_type: None,
                etag: None,
            },
            body,
        })
    }
    async fn get_range(&self, _: &str, _: u64, _: Option<u64>) -> Result<GetObject, StorageError> {
        Err(StorageError::unsupported("range"))
    }
    async fn put(&self, _: &str, _: ByteStream, _: PutMeta) -> Result<ObjectMeta, StorageError> {
        Err(StorageError::unsupported("put"))
    }
    async fn head(&self, _: &str) -> Result<ObjectMeta, StorageError> {
        Err(StorageError::NotFound(String::new()))
    }
    async fn delete(&self, _: &str) -> Result<(), StorageError> {
        Ok(())
    }
    async fn list(&self, _: &str) -> Result<Vec<ObjectMeta>, StorageError> {
        Ok(Vec::new())
    }
}

fn shared_binding() -> ExternalDatabaseConfig {
    ExternalDatabaseConfig {
        kind: "postgres".into(),
        compute: Some(SERVER.into()),
        database: Some("appdb".into()),
        user: Some("app".into()),
        tenant: TenantIsolation::Shared,
        tenant_scope: TenantScope::Project,
        connect_timeout_secs: Some(10),
        ..Default::default()
    }
}

/// A listener workload; `bound` adds the shared-DB binding (its launch provisions the tenant).
fn spec(bound: bool) -> ComputeSpec {
    let mut b = ComputeSpec::builder(RootSource::Image(IMAGE.into()), 1, 128, WEB_PORT)
        .entrypoint(vec!["perl".into(), "-e".into(), LISTENER.into()]);
    if bound {
        let env = BTreeMap::from([("DATABASE_URL".to_string(), "{{sql.dsn}}".to_string())]);
        b = b.env(env).bindings(vec![
            ComputeBinding::new(BindingKind::Sql).with_name(BINDING),
        ]);
    }
    b.build()
}

async fn register(deploy: &DeployStore, project: &str, name: &str, replicas: u32, bound: bool) {
    let id = deploy
        .put_compute_spec(&spec(bound))
        .await
        .expect("store spec");
    deploy
        .set_compute_workload(
            ProjectRef::new(project),
            &ComputeWorkload {
                version: 1,
                name: name.into(),
                active: id,
                replicas,
                placement: PlacementConstraints::default(),
                priority: Default::default(),
            },
        )
        .await
        .expect("register workload");
}

/// The container id the backend derives (short names: verbatim `<project>-<workload>-<n>`).
fn cid(project: &str, workload: &str, replica: u32) -> String {
    if project == DEFAULT_PROJECT {
        format!("{workload}-{replica}")
    } else {
        format!("{project}-{workload}-{replica}")
    }
}

/// The container's pid1 (its network namespace is where every probe starts).
fn pid_of(id: &str) -> Result<u32, String> {
    boatramp_container::criu::find_pid1(Path::new(&format!(
        "/sys/fs/cgroup/boatramp/{id}/cgroup.procs"
    )))
    .ok_or_else(|| format!("no running container {id}"))
}

/// Run `argv` on the host; `true` iff it exits 0.
fn host(argv: &[&str]) -> bool {
    std::process::Command::new(argv[0])
        .args(&argv[1..])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// A peer on ANOTHER host interface that routes the compute subnet through the host (like a
/// docker network, the uplink or an overlay): netns `brroute`, `172.31.99.2`, via veth `rtp0`.
const ROUTED_PEER: &str = "172.31.99.2";

fn setup_routed_peer() -> Result<(), String> {
    for argv in [
        &["ip", "netns", "add", "brroute"][..],
        &[
            "ip", "link", "add", "rtp0", "type", "veth", "peer", "name", "rtp1",
        ],
        &["ip", "link", "set", "rtp1", "netns", "brroute"],
        &["ip", "addr", "add", "172.31.99.1/30", "dev", "rtp0"],
        &["ip", "link", "set", "rtp0", "up"],
        &[
            "ip",
            "-n",
            "brroute",
            "addr",
            "add",
            "172.31.99.2/30",
            "dev",
            "rtp1",
        ],
        &["ip", "-n", "brroute", "link", "set", "rtp1", "up"],
        &[
            "ip",
            "-n",
            "brroute",
            "route",
            "add",
            "10.0.0.0/24",
            "via",
            "172.31.99.1",
        ],
        &["sysctl", "-qw", "net.ipv4.ip_forward=1"],
    ] {
        if !host(argv) {
            return Err(format!("routed peer setup failed at {argv:?}"));
        }
    }
    Ok(())
}

fn teardown_routed_peer() {
    host(&["ip", "netns", "del", "brroute"]);
    host(&["ip", "link", "del", "rtp0"]);
}

fn ns_run(id: &str, argv: &[&str]) -> Result<bool, String> {
    let pid = pid_of(id)?.to_string();
    let out = std::process::Command::new("nsenter")
        .args(["-t", &pid, "-n", "--"])
        .args(argv)
        .output()
        .map_err(|e| format!("nsenter: {e}"))?;
    Ok(out.status.success())
}

/// A TCP connect from inside `from` to `ip:port` (5 s budget).
fn tcp(from: &str, ip: &str, port: u16) -> Result<bool, String> {
    ns_run(
        from,
        &[
            "timeout",
            "5",
            "bash",
            "-c",
            &format!("exec 3<>/dev/tcp/{ip}/{port}"),
        ],
    )
}

/// One ICMP echo from inside `from` to `ip` (2 s budget).
fn icmp(from: &str, ip: &str) -> Result<bool, String> {
    ns_run(from, &["ping", "-c", "1", "-W", "2", ip])
}

/// A reachability that must HOLD: retried (a loaded host may be slow), never a single shot.
async fn must_reach(what: &str, probe: impl Fn() -> Result<bool, String>) -> Result<(), String> {
    for _ in 0..30 {
        if probe()? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(format!("{what}: expected to get through, never did"))
}

/// A reachability that must be BLOCKED. Each is asserted right after a `must_reach` from the same
/// source, so a block is the filter, not a not-yet-up network.
fn must_block(what: &str, probe: impl Fn() -> Result<bool, String>) -> Result<(), String> {
    if probe()? {
        return Err(format!("{what}: got through, must be blocked"));
    }
    Ok(())
}

async fn ip_of(
    deploy: &DeployStore,
    project: &str,
    workload: &str,
    replica: u32,
) -> Result<String, String> {
    let states = deploy
        .list_replica_states(ProjectRef::new(project), workload)
        .await
        .map_err(|e| e.to_string())?;
    states
        .iter()
        .find(|s| s.handle.replica == replica && s.phase == ReplicaPhase::Running)
        .map(|s| s.endpoint.host.clone())
        .ok_or_else(|| format!("{project}/{workload}/{replica} is not running"))
}

/// Kernel settings changed for one step, restored when the guard goes (on every path out).
/// Setting them fails loudly: a step relying on them must not run silently without them.
struct SysctlGuard(Vec<(&'static str, String)>);

impl SysctlGuard {
    /// Set every knob, or fail naming the one that could not be read, written or read back (the
    /// knobs already changed are restored when the partial guard drops).
    fn set(knobs: &[(&'static str, &str)]) -> Result<Self, String> {
        let mut guard = Self(Vec::new());
        for (path, value) in knobs {
            let old = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            guard.0.push((*path, old.trim().to_string()));
            std::fs::write(path, value).map_err(|e| format!("write {value} to {path}: {e}"))?;
            let now = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
            if now.trim() != *value {
                return Err(format!(
                    "{path} reads {:?} after writing {value}",
                    now.trim()
                ));
            }
        }
        Ok(guard)
    }
}

#[test]
fn a_sysctl_guard_refuses_a_knob_it_could_not_set() {
    let dir = tempfile::tempdir().expect("tempdir");
    let knob: &'static str = Box::leak(
        dir.path()
            .join("knob")
            .display()
            .to_string()
            .into_boxed_str(),
    );
    std::fs::write(knob, "60\n").unwrap();
    {
        let _g = SysctlGuard::set(&[(knob, "600")]).expect("a writable knob is set");
        assert_eq!(std::fs::read_to_string(knob).unwrap(), "600");
    }
    assert_eq!(
        std::fs::read_to_string(knob).unwrap(),
        "60",
        "restored on drop"
    );
    // A knob that accepts the write but does not keep it (reads back something else).
    assert!(SysctlGuard::set(&[(knob, "600"), ("/dev/null", "600")]).is_err());
    assert_eq!(
        std::fs::read_to_string(knob).unwrap(),
        "60",
        "a partial set is undone"
    );
    // A knob that does not exist.
    let missing: &'static str = Box::leak(
        dir.path()
            .join("missing/knob")
            .display()
            .to_string()
            .into_boxed_str(),
    );
    assert!(SysctlGuard::set(&[(missing, "600")]).is_err());
}

impl Drop for SysctlGuard {
    fn drop(&mut self) {
        for (path, value) in &self.0 {
            let _ = std::fs::write(path, value);
        }
    }
}

/// A child process killed (and reaped) when the guard goes, on every path out of a step.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The tracked connections in which `ip` takes the tuple position `flag` names (`-s`/`-d`:
/// original source/destination, `-r`/`-q`: reply source/destination), one line each.
fn conntrack_entries(flag: &str, ip: &str) -> Vec<String> {
    std::process::Command::new("conntrack")
        .args(["-L", flag, ip])
        .stderr(std::process::Stdio::null())
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn table() -> String {
    std::process::Command::new("nft")
        .args([
            "list",
            "table",
            "bridge",
            boatramp_container::isolation::ISOLATION_TABLE,
        ])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Linux + root + a bridge + nftables (privileged live seam)"]
async fn native_projects_are_isolated_and_one_shots_reach_only_their_target() {
    let Some(bin) = std::env::var_os("BOATRAMP_BIN") else {
        eprintln!(
            "native_project_isolation_live: set BOATRAMP_BIN (root, br-boatramp, nft) to run"
        );
        return;
    };
    let bridge = std::env::var("CONTAINER_BRIDGE").unwrap_or_else(|_| "br-boatramp".into());
    let subnet = std::env::var("CONTAINER_SUBNET").unwrap_or_else(|_| "10.0.0.0/24".into());
    boatramp_container::probe_nft_bridge()
        .expect("this gate needs usable nftables (bridge family)");
    // Bridged frames through the IP hooks too (`br_netfilter`, loaded on any docker host): the
    // host table must not cut same-project traffic then. The gate loads the module when it can, so
    // the hairpin step below runs both with and without bridged frames in the IP hooks; the
    // original state is restored (and a module the gate loaded unloaded) at teardown.
    let br_nf = Path::new(BR_NF_IPTABLES);
    let br_nf_preloaded = br_nf.exists();
    let br_nf_loaded_here =
        !br_nf_preloaded && host(&["modprobe", "br_netfilter"]) && br_nf.exists();
    let br_nf_saved: Vec<(&str, String)> = BR_NF_KNOBS
        .iter()
        .filter_map(|k| Some((*k, std::fs::read_to_string(k).ok()?)))
        .collect();
    if br_nf_loaded_here {
        // A freshly loaded module defaults to filtering bridged frames everywhere; the main body
        // runs as it would on a host without it, and the hairpin step toggles it.
        for k in BR_NF_KNOBS {
            let _ = std::fs::write(k, "0");
        }
        eprintln!("br_netfilter loaded by the gate: the hairpin step runs in both modes");
    } else if br_nf_preloaded {
        std::fs::write(br_nf, "1").expect("enable bridge-nf-call-iptables");
        eprintln!("br_netfilter: bridged frames pass the IP hooks");
    } else if std::env::var_os(ALLOW_NO_BR_NETFILTER).is_some() {
        eprintln!(
            "br_netfilter not available ({ALLOW_NO_BR_NETFILTER} set): the bridged path through \
             the IP hooks is not exercised"
        );
    } else {
        panic!(
            "br_netfilter is not available (no {BR_NF_IPTABLES}, and `modprobe br_netfilter` \
             failed): the hairpin step must run with bridged frames both in and out of the IP \
             hooks. Set {ALLOW_NO_BR_NETFILTER}=1 only for a local run on a host without it."
        );
    }

    let data_dir = std::env::temp_dir().join(format!("boatramp-native-iso-{}", std::process::id()));
    let backend = Arc::new(
        ContainerBackend::new(
            Arc::new(NoBlobs),
            data_dir.clone(),
            bridge.clone(),
            &subnet,
            PathBuf::from(bin),
        )
        .expect("backend")
        .with_antispoof(AntiSpoof::Enforced)
        // No release quarantine (the node uses 30 s): the release-then-reuse step needs the
        // released address to be handed out again at once.
        .with_ip_authority(
            boatramp_core::ipam::IpAuthority::new(&subnet)
                .expect("ip authority")
                .with_release_cooldown(Duration::ZERO),
        )
        // The node's wiring: one fabric for the bridge, guarding the host to DNS plus the
        // declared host-service ports.
        .with_isolation_fabric(
            boatramp_container::isolation::IsolationFabric::new(&subnet, GATEWAY)
                .with_host_services(&bridge, BTreeSet::from([HOST_ALLOWED])),
        ),
    );
    // Two host listeners on the gateway: a declared host service, and anything else.
    for port in [HOST_ALLOWED, HOST_OTHER] {
        let l = std::net::TcpListener::bind((GATEWAY, port)).expect("bind a host listener");
        std::thread::spawn(move || for _ in l.incoming() {});
    }
    offline_images::prestage(&data_dir, backend.userns_base());
    let mut backends = BackendRegistry::new();
    backends.insert(
        "container".into(),
        backend.clone() as Arc<dyn ComputeBackend>,
    );
    let support = backend.source_support();
    let node = Node {
        id: 1,
        region: None,
        labels: BTreeMap::new(),
        free_vcpus: 16,
        free_mem_mib: 16384,
        backends: vec![
            BackendKind::new("container", backend.capabilities().isolation)
                .with_persistent_volumes(backend.capabilities().persistent_volumes)
                .with_accepted_sources(support.accepted_sources)
                .with_private_registry_credential(support.private_registry_credential)
                .with_primary_source(support.primary_source),
        ],
    };

    let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
    let store = tempfile::tempdir().expect("tempdir");
    let deploy = DeployStore::new(
        Arc::new(boatramp_storage::FsStorage::new(store.path().to_path_buf())),
        kv.clone(),
    );
    let envelope: Arc<dyn KeyEnvelope> = Arc::new(RevEnvelope);
    for name in [PROJECT_A, PROJECT_B, PROJECT_C] {
        deploy
            .put_project(&boatramp_core::project::Project {
                version: 1,
                name: name.to_string(),
                created_at: 1,
                meta: Default::default(),
                config: Default::default(),
                secrets_ref: None,
            })
            .await
            .expect("create project");
    }
    let databases = BTreeMap::from([(BINDING.to_string(), shared_binding())]);
    auto_register_managed_db_workloads(&deploy, &databases).await;
    let managed_env = ManagedDbEnv::from_config(
        &databases,
        ManagedSqlCredentials::new(kv.clone(), envelope.clone()),
        ManagedDbPrivilege::Rootless,
        deploy.clone(),
        BTreeSet::new(),
    );
    let dsn = ManagedDbDsnResolver::wrap(
        None,
        databases.clone(),
        deploy.clone(),
        kv.clone(),
        envelope.clone(),
        None,
    );
    let reconcile = || async {
        let report = reconcile_once(
            &deploy,
            &backends,
            std::slice::from_ref(&node),
            &BackendPolicy::default(),
            &AlwaysActive,
            Some(&dsn),
            Some(&managed_env),
            None,
            None,
            boatramp_core::compute::BinPackTuning::default(),
            None,
            None,
        )
        .await
        .expect("reconcile pass");
        if !report.errors.is_empty() {
            eprintln!("reconcile: {:?}", report.errors);
        }
    };
    let running = |project: &'static str, workload: &'static str, n: u32| {
        let deploy = deploy.clone();
        async move {
            let states = deploy
                .list_replica_states(ProjectRef::new(project), workload)
                .await
                .unwrap_or_default();
            states
                .iter()
                .filter(|s| s.phase == ReplicaPhase::Running)
                .count() as u32
                >= n
        }
    };

    let a0 = cid(PROJECT_A, WEB, 0);
    let b0 = cid(PROJECT_B, WEB, 0);
    let c0 = cid(PROJECT_C, WEB, 0);
    let pg = cid(DEFAULT_PROJECT, SERVER, 0);

    let outcome: Result<(), String> = async {
        // 1. The shared server, and the projects' listeners (A ×2, B, C) — nobody provisioned yet.
        register(&deploy, PROJECT_A, WEB, 2, false).await;
        register(&deploy, PROJECT_B, WEB, 1, false).await;
        register(&deploy, PROJECT_C, WEB, 1, false).await;
        let mut up = false;
        for _ in 0..120 {
            reconcile().await;
            if running(DEFAULT_PROJECT, SERVER, 1).await
                && running(PROJECT_A, WEB, 2).await
                && running(PROJECT_B, WEB, 1).await
                && running(PROJECT_C, WEB, 1).await
            {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !up {
            return Err("the workloads never all came up".into());
        }
        let ip_a1 = ip_of(&deploy, PROJECT_A, WEB, 1).await?;
        let ip_a0 = ip_of(&deploy, PROJECT_A, WEB, 0).await?;
        let ip_b0 = ip_of(&deploy, PROJECT_B, WEB, 0).await?;
        let ip_pg = ip_of(&deploy, DEFAULT_PROJECT, SERVER, 0).await?;
        eprintln!(
            "== up: a0={ip_a0} a1={ip_a1} b0={ip_b0} pg={ip_pg} ==\n{}",
            table()
        );

        // 2. Same project: TCP + ICMP get through (also the positive control for every block).
        must_reach("A -> its own sibling (TCP)", || tcp(&a0, &ip_a1, WEB_PORT)).await?;
        must_reach("A -> its own sibling (ICMP)", || icmp(&a0, &ip_a1)).await?;
        must_reach("the shared server answers (control, from the host)", || {
            Ok(std::process::Command::new("timeout")
                .args(["5", "bash", "-c", &format!("exec 3<>/dev/tcp/{ip_pg}/5432")])
                .status()
                .map(|s| s.success())
                .unwrap_or(false))
        })
        .await?;
        // The host guard: a declared host service on the gateway is reachable, any other port
        // on it is not.
        must_reach("A -> a declared host service", || {
            tcp(&a0, &GATEWAY.to_string(), HOST_ALLOWED)
        })
        .await?;
        must_block("A -> an undeclared host port", || {
            tcp(&a0, &GATEWAY.to_string(), HOST_OTHER)
        })?;
        // 2b. Host-routed traffic INTO the bridge (review MEDIUM-1): a peer on another host
        //     interface reaches no guest (TCP, ICMP), while a guest-opened flow to it gets its
        //     replies (control: the route works).
        setup_routed_peer()?;
        must_reach("A -> a routed peer (ICMP, guest-opened)", || {
            icmp(&a0, ROUTED_PEER)
        })
        .await?;
        must_block("a routed peer -> A (TCP)", || {
            Ok(host(&[
                "ip",
                "netns",
                "exec",
                "brroute",
                "timeout",
                "5",
                "bash",
                "-c",
                &format!("exec 3<>/dev/tcp/{ip_a0}/{WEB_PORT}"),
            ]))
        })?;
        must_block("a routed peer -> A (ICMP)", || {
            Ok(host(&[
                "ip", "netns", "exec", "brroute", "ping", "-c", "1", "-W", "2", &ip_a0,
            ]))
        })?;
        // 3. Across projects: nothing, in either direction.
        must_block("A -> B's container (TCP)", || tcp(&a0, &ip_b0, WEB_PORT))?;
        must_block("A -> B's container (ICMP)", || icmp(&a0, &ip_b0))?;
        must_block("B -> A's container (TCP)", || tcp(&b0, &ip_a0, WEB_PORT))?;
        // 3b. A wiped ruleset (a firewall reload dropping boatramp's tables) is back within ONE
        //     tick: delete every boatramp table, see A reach B (the tables are what blocked it),
        //     one reconcile pass, and A -> B is blocked again with the anti-spoof filters back.
        let boatramp_tables = || -> Vec<(String, String)> {
            let out = std::process::Command::new("nft")
                .args(["list", "tables"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            out.lines()
                .filter_map(|l| {
                    let mut w = l.split_whitespace().skip(1);
                    Some((w.next()?.to_string(), w.next()?.to_string()))
                })
                .filter(|(_, name)| {
                    name == "boatramp_iso"
                        || name == "boatramp_iso_host"
                        || name.starts_with("brl2-")
                })
                .collect()
        };
        // Settle first (the table is current), so the tick after the wipe has nothing new to
        // apply: only the wipe check can bring the tables back.
        reconcile().await;
        let reapplied = || {
            boatramp_core::compute::isolation_metrics::REAPPLIED_AFTER_WIPE
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let steady = reapplied();
        reconcile().await;
        reconcile().await;
        if reapplied() != steady {
            return Err(
                "the in-force check failed on an untouched table (it would re-apply every tick)"
                    .into(),
            );
        }
        // A flushed table (kept, sets kept, chains emptied) counts as wiped too.
        let host_rules = || {
            std::process::Command::new("nft")
                .args(["-j", "list", "table", "inet", "boatramp_iso_host"])
                .output()
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .matches("{\"rule\":")
                        .count()
                })
                .unwrap_or(0)
        };
        let full = host_rules();
        if full == 0 || !host(&["nft", "flush", "table", "inet", "boatramp_iso_host"]) {
            return Err(format!("could not flush the host table ({full} rules)"));
        }
        reconcile().await;
        if host_rules() != full {
            return Err(format!(
                "a flushed host table was not restored within one tick ({} of {full} rules)",
                host_rules()
            ));
        }
        let installed = boatramp_tables();
        if !installed.iter().any(|(_, n)| n.starts_with("brl2-")) {
            return Err(format!("no anti-spoof filter installed: {installed:?}"));
        }
        for (family, name) in &installed {
            if !host(&["nft", "delete", "table", family, name]) {
                return Err(format!("could not delete table {family} {name}"));
            }
        }
        must_reach("A -> B with the tables wiped (control)", || {
            tcp(&a0, &ip_b0, WEB_PORT)
        })
        .await?;
        reconcile().await;
        must_block("A -> B one tick after a wipe", || {
            tcp(&a0, &ip_b0, WEB_PORT)
        })?;
        let mut back = boatramp_tables();
        back.sort();
        let mut want = installed.clone();
        want.sort();
        if back != want {
            return Err(format!(
                "one tick after a wipe the tables are {back:?}, expected {want:?}"
            ));
        }
        eprintln!("== a wiped ruleset is back within one tick ==");
        // 3c. A host-published port (DNAT on the host to A's second replica): A's own guest
        //     reaches it through the host (a same-project DNAT hairpin), B's guest does not.
        let dnat = format!(
            "table ip boatramp_gate_dnat {{\n  chain pre {{\n    type nat hook prerouting priority -100; policy accept;\n    ip daddr {GATEWAY} tcp dport 18100 dnat to {ip_a1}:{WEB_PORT}\n  }}\n}}\n"
        );
        let installed = {
            use std::io::Write;
            std::process::Command::new("nft")
                .args(["-f", "-"])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .ok()
                .and_then(|mut c| {
                    c.stdin.take()?.write_all(dnat.as_bytes()).ok()?;
                    c.wait().ok()
                })
                .is_some_and(|st| st.success())
        };
        if !installed {
            return Err("could not install the gate's DNAT rule".into());
        }
        // Both with and without bridged frames in the IP hooks, when the gate can switch it.
        let modes: Vec<Option<&str>> = if Path::new(BR_NF_IPTABLES).exists() {
            vec![Some("0"), Some("1")]
        } else {
            vec![None]
        };
        let mut hairpin = Ok(());
        for mode in &modes {
            if let Some(v) = mode {
                let set = std::fs::write(BR_NF_IPTABLES, v)
                    .and_then(|()| std::fs::read_to_string(BR_NF_IPTABLES));
                if set.as_deref().map(str::trim).ok() != Some(*v) {
                    host(&["nft", "delete", "table", "ip", "boatramp_gate_dnat"]);
                    return Err(format!(
                        "could not switch bridge-nf-call-iptables to {v}: {set:?}"
                    ));
                }
            }
            let tag = mode.map_or(String::new(), |v| format!(" (bridge-nf-call-iptables={v})"));
            hairpin = async {
                must_reach(
                    &format!("A -> a host-published port forwarding to A (same project){tag}"),
                    || tcp(&a0, &GATEWAY.to_string(), 18100),
                )
                .await?;
                must_block(
                    &format!("B -> a host-published port forwarding to A (another project){tag}"),
                    || tcp(&b0, &GATEWAY.to_string(), 18100),
                )
            }
            .await;
            if hairpin.is_err() {
                break;
            }
        }
        // Back to the main body's mode (off when the gate loaded the module, on otherwise).
        if Path::new(BR_NF_IPTABLES).exists() {
            let _ = std::fs::write(BR_NF_IPTABLES, if br_nf_loaded_here { "0" } else { "1" });
        }
        if let Err(e) = hairpin {
            host(&["nft", "delete", "table", "ip", "boatramp_gate_dnat"]);
            return Err(e);
        }
        if modes.len() == 2 {
            // Required by the CI VM harness: both br_netfilter modes ran and passed.
            println!(
                "HAIRPIN-BOTH-MODES-OK: same-project hairpin reached and cross-project blocked \
                 with bridge-nf-call-iptables=0 and =1"
            );
        }
        // 3d. Releasing a guest forgets EVERY tracked connection it was part of — also a hairpin,
        //     where it appears only as the reply side (the client talks to the gateway, the
        //     source-NAT makes the gateway the client): otherwise whoever gets the address next
        //     inherits A's connection.
        let held = std::process::Command::new("nsenter")
            .args(["-t", &pid_of(&a0)?.to_string(), "-n", "--"])
            .args(["timeout", "300", "bash", "-c"])
            .arg("exec 3<>/dev/tcp/10.0.0.1/18100; sleep 280")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn the held hairpin: {e}"))?;
        let held = KillOnDrop(held);
        let mut tracked = false;
        for _ in 0..60 {
            if conntrack_entries("-r", &ip_a1)
                .iter()
                .any(|l| l.contains("ESTABLISHED") && l.contains("dport=18100"))
            {
                tracked = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        host(&["nft", "delete", "table", "ip", "boatramp_gate_dnat"]);
        if !tracked {
            return Err(format!(
                "the held hairpin to {ip_a1} never showed up in conntrack (established, {ip_a1} \
                 as its reply side)"
            ));
        }
        // Keep a half-closed entry from expiring on its own while a slow pool releases the
        // guest (the defaults are 60 s / 30 s), so only the flush can remove it.
        let timeouts = SysctlGuard::set(&[
            ("/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_close_wait", "600"),
            ("/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_last_ack", "600"),
        ])
        .map_err(|e| format!("raising the conntrack timeouts for the release step: {e}"))?;
        // Snapshot right before the release: the held hairpin is tracked with A1 as its reply
        // side, so an empty table afterwards is the flush's doing.
        let before = conntrack_entries("-r", &ip_a1);
        if !before
            .iter()
            .any(|l| l.contains("ESTABLISHED") && l.contains("dport=18100"))
        {
            return Err(format!(
                "just before the release the held hairpin is no longer tracked: {before:?}"
            ));
        }
        // Release A's second replica (scale A to one).
        register(&deploy, PROJECT_A, WEB, 1, false).await;
        let mut released = false;
        for _ in 0..60 {
            reconcile().await;
            let gone = ip_of(&deploy, PROJECT_A, WEB, 1).await.is_err();
            if gone && pid_of(&cid(PROJECT_A, WEB, 1)).is_err() {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !released {
            return Err("A's second replica was never released".into());
        }
        for flag in ["-s", "-d", "-r", "-q"] {
            let left = conntrack_entries(flag, &ip_a1);
            if !left.is_empty() {
                return Err(format!(
                    "released address {ip_a1} is still tracked ({flag}): {left:?}"
                ));
            }
        }
        drop(held);
        drop(timeouts);
        // Another project's guest launched now may be given the released address: it never joins
        // A's hairpin set and reaches no guest of A.
        register(&deploy, PROJECT_C, REUSE, 1, false).await;
        let mut reuse_up = false;
        for _ in 0..60 {
            reconcile().await;
            if running(PROJECT_C, REUSE, 1).await {
                reuse_up = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !reuse_up {
            return Err("C's reuse workload never came up".into());
        }
        let reuse = cid(PROJECT_C, REUSE, 0);
        let ip_reuse = ip_of(&deploy, PROJECT_C, REUSE, 0).await?;
        eprintln!("== released {ip_a1}; C's new guest is {ip_reuse} ==");
        if ip_reuse != ip_a1 {
            return Err(format!(
                "C's new guest got {ip_reuse}, not the released {ip_a1}: the reuse is not exercised"
            ));
        }
        let host_table = std::process::Command::new("nft")
            .args(["list", "table", "inet", boatramp_container::isolation::HOST_TABLE])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        // Each hairpin address set's elements (nft may wrap a long list over several lines).
        let shared = host_table.split("elements = {").skip(1).find_map(|rest| {
            let elements = rest.split('}').next().unwrap_or_default();
            let set: BTreeSet<&str> = elements
                .split(|c: char| !(c.is_ascii_digit() || c == '.'))
                .filter(|t| !t.is_empty())
                .collect();
            (set.contains(ip_a0.as_str()) && set.contains(ip_reuse.as_str()))
                .then(|| elements.trim().to_string())
        });
        if let Some(set) = shared {
            return Err(format!(
                "C's guest {ip_reuse} shares a hairpin set with A's {ip_a0}: {{ {set} }}"
            ));
        }
        must_block("C's guest on a released address -> A's container", || {
            tcp(&reuse, &ip_a0, WEB_PORT)
        })?;

        // 4. The shared server is a `default` guest: no other project reaches it — not even A
        //    once a workload of A is provisioned as its tenant — and it opens nothing to them.
        register(&deploy, PROJECT_A, CLIENT, 1, true).await;
        let mut provisioned = false;
        for _ in 0..60 {
            reconcile().await;
            if running(PROJECT_A, CLIENT, 1).await {
                reconcile().await; // the tick after the credential exists
                provisioned = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !provisioned {
            return Err("A's bound workload never came up (tenant not provisioned)".into());
        }
        eprintln!("== A provisioned ==\n{}", table());
        for (what, from) in [("A", &a0), ("B", &b0), ("C", &c0)] {
            must_block(
                &format!("{what} -> the shared server (another project)"),
                || tcp(from, &ip_pg, 5432),
            )?;
        }
        must_block("A -> shared server (ICMP)", || icmp(&a0, &ip_pg))?;
        must_block("shared server -> A (server-initiated)", || {
            tcp(&pg, &ip_a0, WEB_PORT)
        })?;
        must_block("A -> B's container, after provisioning (TCP)", || {
            tcp(&a0, &ip_b0, WEB_PORT)
        })?;

        // 5b. An export/import one-shot (argv wrapped in `sh -c`, as the MySQL import paths run)
        //     reaches exactly the database its target hint names — and no other guest.
        let oneshot = |hint: Option<String>, ip: String, port: u16| {
            let backend = backend.clone();
            async move {
                let mut env = Vec::new();
                if let Some(h) = hint {
                    env.push((boatramp_core::compute::EPHEMERAL_TARGET_ENV.to_string(), h));
                }
                let argv = vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    format!("exec 2>&1; timeout 5 bash -c 'exec 3<>/dev/tcp/{ip}/{port}'"),
                ];
                let mut out = futures::io::Cursor::new(Vec::new());
                let code = backend
                    .run_ephemeral(IMAGE, &argv, &env, None, &mut out)
                    .await
                    .map_err(|e| format!("one-shot: {e}"))?;
                eprintln!(
                    "one-shot -> {ip}:{port}: exit {code}: {}",
                    String::from_utf8_lossy(out.get_ref()).trim()
                );
                Ok::<bool, String>(code == 0)
            }
        };
        let target = Some(format!("{ip_pg}:5432"));
        let mut reached = false;
        for _ in 0..10 {
            if oneshot(target.clone(), ip_pg.clone(), 5432).await? {
                reached = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !reached {
            return Err("a one-shot never reached the database its hint names".into());
        }
        if oneshot(target.clone(), ip_b0.clone(), WEB_PORT).await? {
            return Err("a one-shot reached a guest other than its target".into());
        }
        if oneshot(None, ip_pg.clone(), 5432).await? {
            return Err("a one-shot without a bridge target reached a guest".into());
        }

        // 6. Cleanup: B's workload removed → its port leaves the table.
        let b_port = VethNetwork::for_vm(&b0, &bridge).host_veth;
        if !table().contains(&b_port) {
            return Err(format!(
                "B's port {b_port} was never in the isolation table"
            ));
        }
        deploy
            .delete_compute_workload(ProjectRef::new(PROJECT_B), WEB)
            .await
            .map_err(|e| e.to_string())?;
        let mut dropped = false;
        for _ in 0..30 {
            reconcile().await;
            if !table().contains(&b_port) {
                dropped = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !dropped {
            return Err(format!(
                "B's port {b_port} stayed in the isolation table after removal"
            ));
        }
        Ok(())
    }
    .await;

    teardown_routed_peer();
    for (p, w) in [
        (DEFAULT_PROJECT, SERVER),
        (PROJECT_A, WEB),
        (PROJECT_A, CLIENT),
        (PROJECT_B, WEB),
        (PROJECT_C, WEB),
        (PROJECT_C, REUSE),
    ] {
        if let Ok(states) = deploy.list_replica_states(ProjectRef::new(p), w).await {
            for s in states {
                let _ = backend.stop(&s.handle).await;
            }
        }
    }
    let _ = std::process::Command::new("nft")
        .args([
            "delete",
            "table",
            "bridge",
            boatramp_container::isolation::ISOLATION_TABLE,
        ])
        .status();
    let _ = std::process::Command::new("nft")
        .args([
            "delete",
            "table",
            "inet",
            boatramp_container::isolation::HOST_TABLE,
        ])
        .status();
    let _ = std::fs::remove_dir_all(&data_dir);
    for (knob, value) in &br_nf_saved {
        let _ = std::fs::write(knob, value.trim());
    }
    if br_nf_loaded_here {
        host(&["modprobe", "-r", "br_netfilter"]);
    }

    outcome.expect("per-project isolation on the native bridge");
    println!(
        "NATIVE PROJECT ISOLATION OK: same-project reach, no cross-project TCP or ICMP in either \
         direction, only declared host services on the host, nothing routed in from another \
         interface, a same-project host hairpin works and a cross-project one does not, a released \
         address keeps no tracked connection, a removed workload leaves the table"
    );
    println!(
        "NATIVE SHARED SERVER + ONE-SHOT ISOLATION OK: a shared managed server is a default-project \
         guest no other project reaches (provisioned tenants included); a one-shot reaches only its \
         target"
    );
}
