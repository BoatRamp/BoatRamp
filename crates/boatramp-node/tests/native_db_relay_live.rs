//! **The host-side database relay on the native bridge** — the live gate (Linux, root, a bridge
//! and nftables; ignored by default). A shared managed Postgres (a `default` guest) serves tenants
//! in two projects ONLY through the relay on the bridge gateway (`boatramp __db-relay`, supervised
//! by the node code under test). Every probe runs from inside a guest's network namespace
//! (`nsenter -n`, the host's `psql`), so the relay sees the guest's own address:
//!
//! - each tenant writes its own database through its injected relay DSN;
//! - a login to another tenant's database is refused at the relay, and so is a project with no
//!   tenancy (both metered);
//! - the server cannot open a connection to a consumer;
//! - while the isolation tables are wiped the relay admits nothing new; once a tick re-applied
//!   them it does again;
//! - removing a project's tenancy resets its open session within a tick;
//! - every tenant database holds exactly its own rows.
//!
//! Skips (passes) unless `BOATRAMP_BIN` is set. Run as root with a `br-boatramp` bridge
//! (10.0.0.1/24), `nft`, `nsenter` and `psql` on the host.

#![cfg(target_os = "linux")]
#![cfg(feature = "sql-postgres")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use boatramp_container::{AntiSpoof, ContainerBackend};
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
use boatramp_node::db_relay::{PolicyBuilder, RelaySettings, RelaySupervisor};
use boatramp_node::managed_db_dsn::{ManagedDbDsnResolver, RelayDsn};
use boatramp_node::managed_sql::{
    ManagedDbEnv, ManagedSqlCredentials, auto_register_managed_db_workloads,
};
use bytes::Bytes;
use futures::StreamExt;

#[path = "support/offline_images.rs"]
mod offline_images;

const SERVER: &str = "pg";
const BINDING: &str = "app";
const DATABASE: &str = "appdb";
const PROJECT_A: &str = "rlna";
const PROJECT_B: &str = "rlnb";
const PROJECT_C: &str = "rlnc";
/// A tenant reaching the server over its project's Unix socket (`transport: unix`).
const PROJECT_D: &str = "rlnd";
const CLIENT: &str = "client";
const IMAGE: &str = "pgvector/pgvector:pg16";
const GATEWAY: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 0, 1);
const PORTS: std::ops::RangeInclusive<u16> = 15432..=15440;
const LISTENER: &str = "use IO::Socket::INET; my $s = IO::Socket::INET->new(LocalPort => 8080, \
     Listen => 16, ReuseAddr => 1) or die \"listen: $!\"; my @held; while (my $c = $s->accept) { push @held, $c }";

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
        database: Some(DATABASE.into()),
        user: Some("app".into()),
        tenant: TenantIsolation::Shared,
        tenant_scope: TenantScope::Project,
        connect_timeout_secs: Some(10),
        ..Default::default()
    }
}

fn spec(bound: bool) -> ComputeSpec {
    let mut b = ComputeSpec::builder(RootSource::Image(IMAGE.into()), 1, 128, 8080)
        .entrypoint(vec!["perl".into(), "-e".into(), LISTENER.into()]);
    if bound {
        let env = BTreeMap::from([
            ("DATABASE_URL".to_string(), "{{sql.dsn}}".to_string()),
            (
                "MIGRATION_URL".to_string(),
                "{{sql.migration_dsn}}".to_string(),
            ),
        ]);
        b = b.env(env).bindings(vec![
            ComputeBinding::new(BindingKind::Sql).with_name(BINDING),
        ]);
    }
    b.build()
}

/// A `transport: unix` client: writes its own database over its project's socket, then records
/// whether the socket directory is writable.
fn unix_spec() -> ComputeSpec {
    let env = BTreeMap::from([
        ("DATABASE_URL".to_string(), "{{sql.dsn}}".to_string()),
        (
            "MIGRATION_URL".to_string(),
            "{{sql.migration_dsn}}".to_string(),
        ),
    ]);
    let script = r#"
until psql "$MIGRATION_URL" -v ON_ERROR_STOP=1 -qc "CREATE TABLE IF NOT EXISTS probe(who text, v text)"; do sleep 2; done
until psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qc "INSERT INTO probe VALUES ('rlnd', 'unix-write')"; do sleep 2; done
if touch /run/boatramp/db/planted 2>/dev/null; then echo rw > /tmp/mount; else echo ro > /tmp/mount; fi
exec perl -e 'use IO::Socket::INET; my $s = IO::Socket::INET->new(LocalPort => 8080, Listen => 16, ReuseAddr => 1) or die; my @held; while (my $c = $s->accept) { push @held, $c }'
"#;
    ComputeSpec::builder(RootSource::Image(IMAGE.into()), 1, 128, 8080)
        .entrypoint(vec!["bash".into(), "-c".into(), script.into()])
        .env(env)
        .bindings(vec![
            ComputeBinding::new(BindingKind::Sql)
                .with_name(BINDING)
                .with_transport(Some(boatramp_core::compute::SqlTransport::Unix)),
        ])
        .build()
}

async fn register(deploy: &DeployStore, project: &str, bound: bool) {
    register_spec(deploy, project, &spec(bound)).await;
}

async fn register_spec(deploy: &DeployStore, project: &str, spec: &ComputeSpec) {
    let id = deploy.put_compute_spec(spec).await.expect("store spec");
    deploy
        .set_compute_workload(
            ProjectRef::new(project),
            &ComputeWorkload {
                version: 1,
                name: CLIENT.into(),
                active: id,
                replicas: 1,
                placement: PlacementConstraints::default(),
                priority: Default::default(),
            },
        )
        .await
        .expect("register workload");
}

fn cid(project: &str, workload: &str) -> String {
    if project == DEFAULT_PROJECT {
        format!("{workload}-0")
    } else {
        format!("{project}-{workload}-0")
    }
}

fn pid_of(id: &str) -> Result<u32, String> {
    boatramp_container::criu::find_pid1(Path::new(&format!(
        "/sys/fs/cgroup/boatramp/{id}/cgroup.procs"
    )))
    .ok_or_else(|| format!("no running container {id}"))
}

/// The value of `key` in the container's pid1 environment (the injected DSN).
fn env_of(id: &str, key: &str) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{}/environ", pid_of(id).ok()?)).ok()?;
    raw.split(|b| *b == 0)
        .filter_map(|kv| std::str::from_utf8(kv).ok())
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")).map(str::to_string))
}

/// `psql` (the host's) from inside `id`'s network namespace, connecting to the relay on the
/// gateway (`PGHOSTADDR`: no DNS involved here). `Ok(stdout)` on success.
fn psql_in(id: &str, url: &str, sql: &str) -> Result<String, String> {
    let pid = pid_of(id)?.to_string();
    let out = std::process::Command::new("nsenter")
        .args([
            "-t",
            &pid,
            "-n",
            "--",
            "psql",
            url,
            "-v",
            "ON_ERROR_STOP=1",
            "-qtAc",
            sql,
        ])
        .env("PGHOSTADDR", GATEWAY.to_string())
        .env("PGCONNECT_TIMEOUT", "5")
        .output()
        .map_err(|e| format!("nsenter psql: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// `url` with its database replaced by `db`.
fn with_database(url: &str, db: &str) -> String {
    let (head, tail) = url.rsplit_once('/').expect("a DSN with a database");
    let query = tail
        .split_once('?')
        .map(|(_, q)| format!("?{q}"))
        .unwrap_or_default();
    format!("{head}/{db}{query}")
}

/// Whether process `pid` is alive (not gone, not a zombie awaiting its parent).
fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .and_then(|(_, rest)| rest.chars().next())
            .is_some_and(|state| state != 'Z' && state != 'X')
    })
}

fn tcp(from: &str, ip: &str, port: u16) -> bool {
    let Ok(pid) = pid_of(from) else { return false };
    std::process::Command::new("nsenter")
        .args([
            "-t",
            &pid.to_string(),
            "-n",
            "--",
            "timeout",
            "5",
            "bash",
            "-c",
        ])
        .arg(format!("exec 3<>/dev/tcp/{ip}/{port}"))
        .status()
        .is_ok_and(|s| s.success())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Linux + root + a bridge + nftables + psql (privileged live seam)"]
async fn native_guests_reach_a_shared_database_only_through_the_relay() {
    let Some(bin) = std::env::var_os("BOATRAMP_BIN") else {
        eprintln!("native_db_relay_live: set BOATRAMP_BIN (root, br-boatramp, nft) to run");
        return;
    };
    let bin = PathBuf::from(bin);
    let bridge = std::env::var("CONTAINER_BRIDGE").unwrap_or_else(|_| "br-boatramp".into());
    let subnet = std::env::var("CONTAINER_SUBNET").unwrap_or_else(|_| "10.0.0.0/24".into());
    boatramp_container::probe_nft_bridge().expect("this gate needs usable nftables");
    let data_dir =
        std::env::temp_dir().join(format!("boatramp-native-relay-{}", std::process::id()));
    let backend = Arc::new(
        ContainerBackend::new(
            Arc::new(NoBlobs),
            data_dir.clone(),
            bridge.clone(),
            &subnet,
            bin.clone(),
        )
        .expect("backend")
        .with_antispoof(AntiSpoof::Enforced)
        .with_isolation_fabric(
            boatramp_container::isolation::IsolationFabric::new(&subnet, GATEWAY)
                .with_host_services(&bridge, PORTS.collect::<BTreeSet<u16>>()),
        ),
    );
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
    for name in [PROJECT_A, PROJECT_B, PROJECT_C, PROJECT_D] {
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
    let availability = boatramp_node::db_relay::RelayAvailability::default();
    let dsn = ManagedDbDsnResolver::wrap(
        None,
        databases.clone(),
        deploy.clone(),
        kv.clone(),
        envelope.clone(),
        None,
    )
    .with_db_relay(Some(RelayDsn {
        domain: "boatramp.internal".into(),
        ports: PORTS,
        availability: availability.clone(),
    }));
    let builder = PolicyBuilder {
        deploy: deploy.clone(),
        kv: kv.clone(),
        envelope: envelope.clone(),
        databases: databases.clone(),
        backends: backends.clone(),
        settings: RelaySettings {
            ports: PORTS,
            domain: "boatramp.internal".into(),
            max_sessions_per_tenant: 64,
            lease: Duration::from_secs(20),
            socket_root: Some(boatramp_core::compute::db_socket_root(&data_dir)),
        },
    };
    let relay_dir = tempfile::tempdir().expect("relay dir");
    // Leftovers of an earlier layout (the relay owned this directory then): symlinks where the
    // node writes its record and log. They are removed, never written through.
    let bait_file = data_dir.join("bait-not-to-touch");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    std::fs::write(&bait_file, "untouched").expect("bait");
    for name in ["current", "relay.log"] {
        std::os::unix::fs::symlink(&bait_file, relay_dir.path().join(name)).expect("plant");
    }
    // As the node does: the relay starts unprivileged (this gate runs as root).
    // In a cell so the node process it stands for can "exit" (step 7) — dropping it closes the
    // listening sockets it holds, as a node process exiting does.
    let supervisor_cell = std::cell::RefCell::new(Some(std::sync::Arc::new(
        RelaySupervisor::new(relay_dir.path().to_path_buf(), bin.clone())
            .with_socket_root(boatramp_core::compute::db_socket_root(&data_dir)),
    )));
    // A descriptor of the node process without close-on-exec (as a leaky library might leave
    // one): the relay must not inherit it (step 0b checks its descriptors).
    std::fs::create_dir_all(&data_dir).expect("data dir");
    let leaked = std::fs::File::create(data_dir.join("node-private")).expect("leak a descriptor");
    {
        use std::os::fd::AsRawFd;
        // SAFETY: clearing FD_CLOEXEC on a descriptor this test owns.
        assert_eq!(
            unsafe { libc::fcntl(leaked.as_raw_fd(), libc::F_SETFD, 0) },
            0
        );
    }
    let generation = std::sync::atomic::AtomicU64::new(0);
    let push = || async {
        let g = generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let policy = builder.build(g).await.expect("build the relay policy");
        let supervisor = supervisor_cell
            .borrow()
            .clone()
            .expect("the node's supervisor");
        let answer = supervisor
            .push(&policy)
            .await
            .expect("push the relay policy");
        boatramp_node::db_relay::note_push(&policy, Some(&answer), &availability);
        answer
    };
    // Replicas the reconcile relaunched because their rendered env changed: none should be, since
    // every consumer launches only once its DSN renders.
    let rotated: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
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
        rotated.lock().unwrap().extend(report.env_rotated);
    };
    let refused =
        |answer: &boatramp_db_relay::control::Response, project: &str, reason: &str| -> u64 {
            answer
                .stats
                .iter()
                .filter(|s| s.project == project)
                .filter_map(|s| s.refused.get(reason))
                .sum()
        };
    let running = |project: &'static str, workload: &'static str| {
        let deploy = deploy.clone();
        async move {
            deploy
                .list_replica_states(ProjectRef::new(project), workload)
                .await
                .unwrap_or_default()
                .iter()
                .any(|s| s.phase == ReplicaPhase::Running)
        }
    };
    let a = cid(PROJECT_A, CLIENT);
    let b = cid(PROJECT_B, CLIENT);
    let c = cid(PROJECT_C, CLIENT);
    let pg = cid(DEFAULT_PROJECT, SERVER);
    let mut long_session: Option<std::process::Child> = None;

    let outcome: Result<(), String> = async {
        register(&deploy, PROJECT_A, true).await;
        register(&deploy, PROJECT_B, true).await;
        register(&deploy, PROJECT_C, false).await;
        register_spec(&deploy, PROJECT_D, &unix_spec()).await;
        let mut up = false;
        for _ in 0..120 {
            reconcile().await;
            push().await;
            if running(DEFAULT_PROJECT, SERVER).await
                && running(PROJECT_A, CLIENT).await
                && running(PROJECT_B, CLIENT).await
                && running(PROJECT_C, CLIENT).await
                // A consumer launched before its tenancy existed is relaunched once its DSN
                // renders; wait for the rendered one.
                && [&a, &b].iter().all(|id| {
                    env_of(id, "DATABASE_URL").is_some_and(|u| !u.contains("{{"))
                })
            {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !up {
            for (p, w) in [
                (DEFAULT_PROJECT, SERVER),
                (PROJECT_A, CLIENT),
                (PROJECT_B, CLIENT),
                (PROJECT_C, CLIENT),
            ] {
                eprintln!(
                    "{p}/{w}: {:?}",
                    deploy
                        .list_replica_states(ProjectRef::new(p), w)
                        .await
                        .map(|v| v
                            .iter()
                            .map(|s| (s.phase, s.readiness.clone(), s.endpoint.clone()))
                            .collect::<Vec<_>>())
                );
            }
            eprintln!("A env: {:?}", env_of(&a, "DATABASE_URL"));
            eprintln!("creds: {:?}", kv.list_prefix("managed-sql-cred/").await);
            return Err("the workloads never all came up".into());
        }
        let urls = |id: &str| -> Result<(String, String), String> {
            Ok((
                env_of(id, "DATABASE_URL").ok_or("no DATABASE_URL")?,
                env_of(id, "MIGRATION_URL").ok_or("no MIGRATION_URL")?,
            ))
        };
        let (a_rt, a_mig) = urls(&a)?;
        let (b_rt, b_mig) = urls(&b)?;
        if !a_rt.contains(".shared.boatramp.internal:") {
            return Err(format!("A's DSN does not name the relay: {a_rt:?}"));
        }
        // 1. Each tenant writes its own database through the relay (the server comes up first).
        let mut wrote = false;
        for _ in 0..60 {
            push().await;
            if psql_in(&a, &a_mig, "CREATE TABLE IF NOT EXISTS probe(who text)").is_ok()
                && psql_in(&b, &b_mig, "CREATE TABLE IF NOT EXISTS probe(who text)").is_ok()
            {
                wrote = true;
                break;
            }
            reconcile().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !wrote {
            return Err(format!(
                "a tenant never reached its database through the relay: A {:?}",
                psql_in(&a, &a_mig, "SELECT 1")
            ));
        }
        psql_in(
            &a,
            &a_mig,
            &format!("INSERT INTO probe VALUES ('{PROJECT_A}')"),
        )?;
        psql_in(
            &b,
            &b_mig,
            &format!("INSERT INTO probe VALUES ('{PROJECT_B}')"),
        )?;
        if std::fs::read_to_string(&bait_file).ok().as_deref() != Some("untouched") {
            return Err("the node wrote through a leftover symlink".into());
        }
        for name in ["current", "relay.log"] {
            let m = std::fs::symlink_metadata(relay_dir.path().join(name))
                .map_err(|e| format!("{name}: {e}"))?;
            if !m.file_type().is_file() {
                return Err(format!("{name} is not the node's own file"));
            }
        }
        eprintln!("== both tenants wrote through the relay ==");
        // 0b. The relay runs as its OWN uid (never root, never the shared `nobody`) with only
        //     CAP_NET_RAW + CAP_NET_BIND_SERVICE, holds no descriptor of the node beyond its two
        //     directories and its log, and owns only its control directory and the projects'
        //     socket directories: the state directory (record, log, uid record) and the socket
        //     root stay root's.
        let relay_pid = push().await.pid;
        let status = std::fs::read_to_string(format!("/proc/{relay_pid}/status"))
            .map_err(|e| format!("relay status: {e}"))?;
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(|v| v.split_whitespace().map(str::to_string).collect::<Vec<_>>())
                .unwrap_or_default()
        };
        let cap_eff = field("CapEff:")
            .first()
            .map(|v| u64::from_str_radix(v, 16).unwrap_or(u64::MAX));
        let uids = field("Uid:");
        let relay_uid: u32 = uids.first().and_then(|u| u.parse().ok()).unwrap_or(0);
        if relay_uid == 0
            || relay_uid == 65534
            || uids.iter().any(|u| *u != relay_uid.to_string())
            || cap_eff != Some((1 << 10) | (1 << 13))
            || field("NoNewPrivs:").first().map(String::as_str) != Some("1")
        {
            return Err(format!(
                "the relay is not dropped to a dedicated uid:\n{status}"
            ));
        }
        for fd in std::fs::read_dir(format!("/proc/{relay_pid}/fd"))
            .map_err(|e| e.to_string())?
            .flatten()
        {
            let n: i32 = fd.file_name().to_string_lossy().parse().unwrap_or(-1);
            let target = std::fs::read_link(fd.path()).unwrap_or_default();
            let t = target.to_string_lossy();
            let ok = match n {
                0 | 1 => t == "/dev/null",
                2 => t.ends_with("/relay.log"),
                3 => t.ends_with("/ctl"),
                4 => t.ends_with("/compute/dbsock"),
                _ => {
                    t.starts_with("socket:")
                        || t.starts_with("anon_inode:")
                        || t.starts_with("pipe:")
                }
            };
            if !ok {
                return Err(format!(
                    "the relay holds an unexpected descriptor {n} -> {t}"
                ));
            }
        }
        {
            use std::os::unix::fs::MetadataExt;
            let meta = |p: &std::path::Path| {
                std::fs::symlink_metadata(p)
                    .map(|m| (m.uid(), m.mode() & 0o7777, m.file_type().is_symlink()))
                    .map_err(|e| format!("{}: {e}", p.display()))
            };
            let rd = relay_dir.path();
            let root = boatramp_core::compute::db_socket_root(&data_dir);
            let expect = [
                (rd.to_path_buf(), 0, Some(0o700)),
                (rd.join("current"), 0, Some(0o600)),
                (rd.join("relay.log"), 0, Some(0o600)),
                (rd.join("ctl"), relay_uid, Some(0o700)),
                (root.clone(), 0, Some(0o711)),
                (root.join(PROJECT_D), relay_uid, Some(0o755)),
            ];
            for (path, uid, mode) in expect {
                let (u, m, link) = meta(&path)?;
                if u != uid || link || mode.is_some_and(|want| want != m) {
                    return Err(format!(
                        "{}: owner {u} mode {m:o} symlink {link}; want owner {uid} mode {mode:?}",
                        path.display()
                    ));
                }
            }
        }
        eprintln!("== the relay runs unprivileged, as uid {relay_uid}, owning only its own ==");
        // 0c. The relay crashes. Its ports stay held (the node holds its listening sockets): no
        //     other process can bind them meanwhile. A symlink the relay planted in its control
        //     directory (to a socket of root's) is never followed by the root node rediscovering
        //     relays. The next push starts a new relay on the very same sockets.
        let before = push().await;
        let held_addr = before
            .listening
            .iter()
            .filter_map(|l| l.split_once('|').map(|(_, a)| a.to_string()))
            .find(|a| !a.starts_with('/') && a.parse::<std::net::SocketAddr>().is_ok())
            .and_then(|a| a.parse::<std::net::SocketAddr>().ok())
            .ok_or_else(|| format!("no tcp listener: {:?}", before.listening))?;
        let bait_dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let bait_path = bait_dir.path().join("root-only.sock");
        let bait = std::os::unix::net::UnixListener::bind(&bait_path).map_err(|e| e.to_string())?;
        bait.set_nonblocking(true).map_err(|e| e.to_string())?;
        std::os::unix::fs::symlink(&bait_path, relay_dir.path().join("ctl/relay-planted.sock"))
            .map_err(|e| e.to_string())?;
        let killed = std::process::Command::new("kill")
            .args(["-9", &before.pid.to_string()])
            .status()
            .map_err(|e| e.to_string())?;
        if !killed.success() {
            return Err("kill the relay".into());
        }
        for _ in 0..50 {
            if !alive(before.pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        if std::net::TcpListener::bind(held_addr).is_ok() {
            return Err(format!("{held_addr} was free while the relay was down"));
        }
        // A client connecting in the gap is queued on the held socket — and the next relay
        // accepts it (it listens on that very socket; this host is no guest, so it is refused —
        // closed — rather than left hanging).
        let mut queued = std::net::TcpStream::connect_timeout(&held_addr, Duration::from_secs(2))
            .map_err(|e| format!("connect to {held_addr} in the gap: {e}"))?;
        let mut after = None;
        for _ in 0..10 {
            let g = generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            let policy = builder.build(g).await.map_err(|e| e.to_string())?;
            let supervisor = supervisor_cell
                .borrow()
                .clone()
                .expect("the node's supervisor");
            let pushed = supervisor.push(&policy).await;
            if let Ok(answer) = pushed {
                boatramp_node::db_relay::note_push(&policy, Some(&answer), &availability);
                after = Some(answer);
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let after = after.ok_or("no relay after the crash")?;
        if after.pid == before.pid || !after.unbound.is_empty() || after.error.is_some() {
            return Err(format!(
                "the relay after the crash: pid {} unbound {:?} error {:?}",
                after.pid, after.unbound, after.error
            ));
        }
        {
            use std::io::Read;
            queued
                .set_read_timeout(Some(Duration::from_secs(10)))
                .map_err(|e| e.to_string())?;
            let mut buf = [0u8; 64];
            match queued.read(&mut buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err("a client queued in the gap was never accepted".into());
                }
                _ => {}
            }
        }
        if bait.accept().is_ok() {
            return Err("the root node followed a symlink planted in the control directory".into());
        }
        let _ = std::fs::remove_file(relay_dir.path().join("ctl/relay-planted.sock"));
        if psql_in(&a, &a_mig, "SELECT 1").is_err() {
            return Err("tenant A lost its database after the relay restart".into());
        }
        eprintln!("== the ports stayed held across a relay crash; no planted link followed ==");
        // 1b. The unix-socket tenant wrote over its socket; its socket directory is read-only in
        //     its container and absent from a tcp tenant's; the host reads D's row through D's
        //     socket (the relay counts a connection on it as D's).
        let d = cid(PROJECT_D, CLIENT);
        let d_dir = boatramp_core::compute::db_socket_root(&data_dir).join(PROJECT_D);
        let mut unix_ok = false;
        for _ in 0..60 {
            reconcile().await;
            push().await;
            if let (Ok(pid), Some(mig)) = (pid_of(&d), env_of(&d, "MIGRATION_URL"))
                && std::fs::read_to_string(format!("/proc/{pid}/root/tmp/mount")).is_ok()
            {
                let host_url = mig.replace(
                    "host=%2Frun%2Fboatramp%2Fdb",
                    &format!("host={}", d_dir.display()),
                );
                let out = std::process::Command::new("psql")
                    .args([
                        host_url.as_str(),
                        "-qtAc",
                        "SELECT who || ':' || v FROM probe",
                    ])
                    .output()
                    .map_err(|e| e.to_string())?;
                if String::from_utf8_lossy(&out.stdout).trim() == "rlnd:unix-write" {
                    unix_ok = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !unix_ok {
            let answer = push().await;
            eprintln!("relay: {:?} {:?}", answer.listening, answer.audit);
            eprintln!(
                "D: {:?} pid={:?} url={:?}",
                deploy
                    .list_replica_states(ProjectRef::new(PROJECT_D), CLIENT)
                    .await
                    .map(|v| v
                        .iter()
                        .map(|s| (s.phase, s.readiness.clone(), s.healthy))
                        .collect::<Vec<_>>()),
                pid_of(&d),
                env_of(&d, "DATABASE_URL")
            );
            if let Ok(pid) = pid_of(&d) {
                let ls = std::process::Command::new("ls")
                    .args(["-lan", &format!("/proc/{pid}/root/run/boatramp/db")])
                    .output();
                eprintln!(
                    "D sees: {:?}",
                    ls.map(|o| String::from_utf8_lossy(&o.stdout).to_string()
                        + &String::from_utf8_lossy(&o.stderr))
                );
            }
            if let Ok(entries) = std::fs::read_dir(data_dir.join("compute").join("logs")) {
                for e in entries.flatten() {
                    if e.file_name().to_string_lossy().contains(PROJECT_D) {
                        let log = std::fs::read_to_string(e.path()).unwrap_or_default();
                        let tail: Vec<&str> = log.lines().rev().take(15).collect();
                        eprintln!(
                            "D log {}:\n{}",
                            e.path().display(),
                            tail.into_iter().rev().collect::<Vec<_>>().join("\n")
                        );
                    }
                }
            }
            return Err("the unix-socket tenant never wrote its database".into());
        }
        let pid_d = pid_of(&d)?;
        let pid_a = pid_of(&a)?;
        let mount =
            std::fs::read_to_string(format!("/proc/{pid_d}/root/tmp/mount")).unwrap_or_default();
        if mount.trim() != "ro" || d_dir.join("planted").exists() {
            return Err(format!(
                "the unix tenant's socket directory was writable ({mount:?})"
            ));
        }
        if Path::new(&format!("/proc/{pid_a}/root/run/boatramp/db")).exists() {
            return Err("a tcp tenant's container has a socket directory".into());
        }
        eprintln!("== a unix-socket tenant writes its own database over its read-only socket ==");
        // 2. A foreign login (A's credential, B's database) and a non-tenant are refused at the
        //    relay.
        let b_db = b_mig
            .rsplit_once('/')
            .and_then(|(_, t)| t.split('?').next())
            .ok_or("B's database")?
            .to_string();
        if psql_in(&a, &with_database(&a_rt, &b_db), "SELECT 1").is_ok() {
            return Err("A logged in to B's database".into());
        }
        if psql_in(&c, &a_rt, "SELECT 1").is_ok() {
            return Err("a project without a tenancy got through the relay".into());
        }
        let answer = push().await;
        if refused(&answer, PROJECT_A, "foreign-login") == 0
            || refused(&answer, PROJECT_C, "not-a-tenant") == 0
        {
            return Err(format!("refusals not metered: {:?}", answer.stats));
        }
        eprintln!("== foreign logins and non-tenants are refused at the relay ==");
        // 3. The server cannot open a connection to a consumer.
        let ip_a = deploy
            .list_replica_states(ProjectRef::new(PROJECT_A), CLIENT)
            .await
            .map_err(|e| e.to_string())?
            .first()
            .map(|s| s.endpoint.host.clone())
            .ok_or("A's address")?;
        if tcp(&pg, &ip_a, 8080) {
            return Err("the shared server opened a connection to a consumer".into());
        }
        // 4. A wiped table: nothing new is admitted until a tick re-applies it.
        for (family, table) in [("bridge", "boatramp_iso"), ("inet", "boatramp_iso_host")] {
            let _ = std::process::Command::new("nft")
                .args(["delete", "table", family, table])
                .status();
        }
        push().await;
        if psql_in(&a, &a_rt, "SELECT 1").is_ok() {
            return Err(
                "the relay admitted a connection while the isolation tables were wiped".into(),
            );
        }
        let answer = push().await;
        if refused(&answer, "?", "isolation-not-in-force") == 0 {
            return Err(format!(
                "the wipe refusal was not metered: {:?}",
                answer.stats
            ));
        }
        reconcile().await;
        push().await;
        psql_in(&a, &a_rt, "SELECT 1")
            .map_err(|e| format!("not admitted again after the re-apply: {e}"))?;
        eprintln!("== a wiped table stops admissions until it is re-applied ==");
        // 5. Revocation: B's open session is reset within a tick of losing its tenancy.
        let pid = pid_of(&b)?.to_string();
        long_session = Some(
            std::process::Command::new("nsenter")
                .args([
                    "-t",
                    &pid,
                    "-n",
                    "--",
                    "psql",
                    &b_rt,
                    "-qtAc",
                    "SELECT pg_sleep(600)",
                ])
                .env("PGHOSTADDR", GATEWAY.to_string())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map_err(|e| e.to_string())?,
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
        if long_session
            .as_mut()
            .is_some_and(|ch| ch.try_wait().ok().flatten().is_some())
        {
            return Err("B's long session ended on its own".into());
        }
        for key in kv
            .list_prefix(&format!("managed-sql-cred/{PROJECT_B}/{SERVER}/"))
            .await
            .map_err(|e| e.to_string())?
        {
            kv.delete(&key).await.map_err(|e| e.to_string())?;
        }
        push().await;
        let mut ended = false;
        for _ in 0..20 {
            if long_session
                .as_mut()
                .is_some_and(|ch| ch.try_wait().ok().flatten().is_some())
            {
                ended = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if !ended {
            return Err("B's open session survived the loss of its tenancy".into());
        }
        if psql_in(&b, &b_rt, "SELECT 1").is_ok() {
            return Err("B got a new session after losing its tenancy".into());
        }
        psql_in(&a, &a_rt, "SELECT 1")
            .map_err(|e| format!("A lost reach when B was revoked: {e}"))?;
        eprintln!("== a removed tenancy loses its open session within a tick ==");
        // 6. Zero foreign rows (A still reads only its own).
        let rows = psql_in(&a, &a_mig, "SELECT who FROM probe ORDER BY who")?;
        if rows != PROJECT_A {
            return Err(format!("A's tenant rows: {rows:?}"));
        }
        // No consumer ever ran with an unrendered DSN (it would have been relaunched for it).
        let rotated = rotated.lock().unwrap().clone();
        if !rotated.is_empty() {
            return Err(format!(
                "replicas relaunched for a changed env: {rotated:?}"
            ));
        }
        // 7. A handover (a node requiring a newer relay version) drains the old relay; past its
        //    drain deadline (zero here) the node ends it, open session and all — pinned by pidfd
        //    and confirmed over its control socket first. A keeps its reach through the new one.
        let old = push().await;
        let a_pid = pid_of(&a)?.to_string();
        let mut a_long = std::process::Command::new("nsenter")
            .args([
                "-t",
                &a_pid,
                "-n",
                "--",
                "psql",
                &a_rt,
                "-qtAc",
                "SELECT pg_sleep(600)",
            ])
            .env("PGHOSTADDR", GATEWAY.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| e.to_string())?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        if a_long.try_wait().ok().flatten().is_some() {
            return Err("A's long session ended on its own".into());
        }
        // A node restarted on a newer version: the old process (and the listening sockets it
        // held) is gone; the new one requires the newer relay.
        drop(supervisor_cell.borrow_mut().take());
        let next = RelaySupervisor::new(relay_dir.path().to_path_buf(), bin.clone())
            .with_socket_root(boatramp_core::compute::db_socket_root(&data_dir))
            .with_version("drain-deadline-next")
            .with_drain_deadline(Duration::ZERO);
        let mut ended = false;
        let mut new_pid = None;
        for _ in 0..20 {
            let g = generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            let policy = builder.build(g).await.map_err(|e| e.to_string())?;
            if let Ok(answer) = next.push(&policy).await {
                new_pid = Some(answer.pid);
            }
            // Gone entirely: ended and reaped by the node (no zombie left behind).
            if !std::path::Path::new(&format!("/proc/{}", old.pid)).exists()
                && a_long.try_wait().ok().flatten().is_some()
            {
                ended = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if !ended || new_pid.is_none_or(|p| p == old.pid) {
            return Err(format!(
                "the drained relay {} was not ended past its deadline (new relay {new_pid:?})",
                old.pid
            ));
        }
        psql_in(&a, &a_rt, "SELECT 1")
            .map_err(|e| format!("A lost reach after the handover: {e}"))?;
        eprintln!("== a relay past its drain deadline is ended; the new one serves ==");
        Ok(())
    }
    .await;

    if let Some(mut ch) = long_session {
        let _ = ch.kill();
    }
    for (p, w) in [
        (DEFAULT_PROJECT, SERVER),
        (PROJECT_A, CLIENT),
        (PROJECT_B, CLIENT),
        (PROJECT_C, CLIENT),
        (PROJECT_D, CLIENT),
    ] {
        if let Ok(states) = deploy.list_replica_states(ProjectRef::new(p), w).await {
            for s in states {
                let _ = backend.stop(&s.handle).await;
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(relay_dir.path()) {
        for path in entries.flatten().map(|e| e.path()) {
            if path.extension().is_some_and(|e| e == "sock")
                && let Ok(s) = boatramp_db_relay::control::request(
                    &path,
                    &boatramp_db_relay::control::Request::Status,
                )
                .await
            {
                let _ = std::process::Command::new("kill")
                    .arg(s.pid.to_string())
                    .status();
            }
        }
    }
    for (family, table) in [("bridge", "boatramp_iso"), ("inet", "boatramp_iso_host")] {
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", family, table])
            .status();
    }
    let _ = std::fs::remove_dir_all(&data_dir);
    outcome.expect("native guests reach the shared database only through the relay");
    println!(
        "DB RELAY NATIVE OK: tenants write through the relay on the gateway; foreign logins and \
         non-tenants are refused and metered; the server never initiates; a wiped table stops \
         admissions until re-applied; a removed tenancy loses its session within a tick; zero \
         foreign rows"
    );
}
