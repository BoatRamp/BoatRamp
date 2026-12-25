//! **The host-side database relay on docker** — the live gate. A shared managed Postgres (under
//! `default`, on its own network) serves tenants in two projects ONLY through the relay
//! (`boatramp __db-relay`, supervised by the node code under test):
//!
//! - each project's container writes its own tenant database through its injected relay DSN;
//! - the server has exactly one network address (its own network) and cannot open a connection to
//!   a consumer — also after `nft flush ruleset`, once a tick re-applied the guard;
//! - a login to another tenant's database is refused at the relay (metered);
//! - a project with no tenancy is refused at the relay (metered);
//! - the shared server's name never reaches an upstream DNS resolver (a recording fake upstream
//!   sees a control name, never the shared name);
//! - a node restart adopts the running relay and a newer relay takes over, both without breaking
//!   an open session;
//! - removing a project's tenancy resets its open session within a tick;
//! - every tenant database holds exactly its own rows.
//!
//! Run INSIDE a disposable docker host (it flushes that host's nftables ruleset): docker-in-docker
//! or the docker VM check, as root, with `nft`, `BOATRAMP_TEST_DOCKER=1` and `BOATRAMP_BIN` (the
//! `boatramp` binary the relay runs from).

#![cfg(all(target_os = "linux", feature = "sql-postgres"))]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use boatramp_core::compute::{
    AlwaysActive, BackendKind, BackendPolicy, BackendRegistry, BindingKind, ComputeBackend,
    ComputeBinding, ComputeSpec, ComputeWorkload, Node, PlacementConstraints, RootSource,
    reconcile_once,
};
use boatramp_core::deploy::DeployStore;
use boatramp_core::envelope::{EnvelopeError, KeyEnvelope};
use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_core::project::ProjectRef;
use boatramp_core::sql::{SqlBackend, SqlValue};
use boatramp_docker::DockerBackend;
use boatramp_node::config::{
    ExternalDatabaseConfig, ManagedDbPrivilege, TenantIsolation, TenantScope,
};
use boatramp_node::db_relay::{PolicyBuilder, RelaySettings, RelaySupervisor};
use boatramp_node::managed_db_dsn::{ManagedDbDsnResolver, RelayDsn};
use boatramp_node::managed_sql::{
    DeployEndpointResolver, ManagedDbEnv, ManagedSqlCredentials, auto_register_managed_db_workloads,
};
use boatramp_storage::ExternalSqlKind;
use boatramp_storage::sql_compute::ComputeResolvedSqlBackend;
use boatramp_storage::tenant_provision::{sanitize_ident, tenant_db_name};

const SERVER: &str = "pg";
const BINDING: &str = "app";
const DATABASE: &str = "appdb";
const SUPERUSER: &str = "app";
const PROJECT_A: &str = "rlya";
const PROJECT_B: &str = "rlyb";
const PROJECT_C: &str = "rlyc";
/// A tenant reaching the server over its project's Unix socket (`transport: unix`).
const PROJECT_D: &str = "rlyd";
const CLIENT: &str = "client";
const DOMAIN: &str = "boatramp.internal";
const PORTS: std::ops::RangeInclusive<u16> = 15432..=15440;

/// A reversible test envelope (NOT encryption).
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

fn shared_binding() -> ExternalDatabaseConfig {
    ExternalDatabaseConfig {
        kind: "postgres".into(),
        compute: Some(SERVER.into()),
        database: Some(DATABASE.into()),
        user: Some(SUPERUSER.into()),
        tenant: TenantIsolation::Shared,
        tenant_scope: TenantScope::Project,
        connect_timeout_secs: Some(10),
        ..Default::default()
    }
}

/// The client: everything it knows comes from the injected env (the relay DSN). Outcomes go into a
/// table in its OWN tenant database, read back by the test as the superuser.
const CLIENT_SCRIPT: &str = r#"
set -u
perl -MIO::Socket::INET -e '$s = IO::Socket::INET->new(LocalPort => 7000, Listen => 8, ReuseAddr => 1) or exit 1; while ($c = $s->accept) { push @held, $c }' &
own() { psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qtAc "$1"; }
ddl() { psql "$MIGRATION_URL" -v ON_ERROR_STOP=1 -qtAc "$1"; }
rec() { own "INSERT INTO outcome VALUES ('$1', '$2') ON CONFLICT (k) DO UPDATE SET v = excluded.v"; }
until ddl "CREATE TABLE IF NOT EXISTS probe(who text, v text)"; do sleep 2; done
ddl "CREATE TABLE IF NOT EXISTS outcome(k text PRIMARY KEY, v text)"
ddl "CREATE TABLE IF NOT EXISTS peer(k text PRIMARY KEY, v text)"
until own "INSERT INTO probe VALUES ('$ME', 'own-write')"; do sleep 2; done
rec dsn_host_ip "$(getent ahostsv4 "$PGHOST" | awk '{print $1}' | head -n1)"
rec my_ip "$(hostname -i | awk '{print $1}')"
# A long session through the relay: its end (and how) is recorded for the restart/revoke checks.
( psql "$DATABASE_URL" -qtAc 'SELECT pg_sleep(1800)' >/dev/null 2>&1; echo "exit=$?" > /tmp/long.out ) &
rec ready yes
until [ "$(own "SELECT v FROM peer WHERE k = 'go'")" = "yes" ]; do sleep 2; done
PEER_DB=$(own "SELECT v FROM peer WHERE k = 'db'")
PEER_IP=$(own "SELECT v FROM peer WHERE k = 'ip'")
if psql -d "$PEER_DB" -qtAc 'SELECT 1' >/dev/null 2>&1; then rec own_cred_peer_db connected; else rec own_cred_peer_db refused; fi
timeout 8 bash -c "exec 3<>/dev/tcp/$PEER_IP/7000" 2>/dev/null; rec peer_container_tcp "rc=$?"
rec done yes
sleep infinity
"#;

fn client_spec(me: &str) -> ComputeSpec {
    let mut env = BTreeMap::new();
    env.insert("DATABASE_URL".into(), "{{sql.dsn}}".into());
    env.insert("MIGRATION_URL".into(), "{{sql.migration_dsn}}".into());
    env.insert("PGHOST".into(), "{{sql.host}}".into());
    env.insert("PGPORT".into(), "{{sql.port}}".into());
    env.insert("PGUSER".into(), "{{sql.user}}".into());
    env.insert("PGPASSWORD".into(), "{{sql.password}}".into());
    env.insert("PGDATABASE".into(), "{{sql.database}}".into());
    env.insert("ME".into(), me.into());
    env.insert("PGCONNECT_TIMEOUT".into(), "10".into());
    ComputeSpec::builder(RootSource::Image("postgres:16".into()), 1, 256, 7000)
        .entrypoint(vec!["bash".into(), "-c".into(), CLIENT_SCRIPT.into()])
        .env(env)
        .bindings(vec![
            ComputeBinding::new(BindingKind::Sql).with_name(BINDING),
        ])
        .build()
}

/// A workload of project C with no binding (no tenancy): it may only knock on the relay.
/// A `transport: unix` client: its DSNs name the project's socket, mounted read-only.
fn unix_client_spec() -> ComputeSpec {
    let mut env = BTreeMap::new();
    env.insert("DATABASE_URL".into(), "{{sql.dsn}}".into());
    env.insert("MIGRATION_URL".into(), "{{sql.migration_dsn}}".into());
    let script = r#"
until psql "$MIGRATION_URL" -v ON_ERROR_STOP=1 -qc "CREATE TABLE IF NOT EXISTS probe(who text, v text)"; do sleep 2; done
until psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -qc "INSERT INTO probe VALUES ('rlyd', 'unix-write')"; do sleep 2; done
if touch /run/boatramp/db/planted 2>/dev/null; then echo rw > /tmp/mount; else echo ro > /tmp/mount; fi
sleep infinity
"#;
    ComputeSpec::builder(RootSource::Image("postgres:16".into()), 1, 128, 0)
        .entrypoint(vec!["bash".into(), "-c".into(), script.into()])
        .env(env)
        .bindings(vec![
            ComputeBinding::new(BindingKind::Sql)
                .with_name(BINDING)
                .with_transport(Some(boatramp_core::compute::SqlTransport::Unix)),
        ])
        .build()
}

fn stranger_spec() -> ComputeSpec {
    ComputeSpec::builder(RootSource::Image("postgres:16".into()), 1, 128, 0)
        .entrypoint(vec!["sleep".into(), "infinity".into()])
        .build()
}

async fn register(deploy: &DeployStore, project: &str, spec: &ComputeSpec) {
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

async fn create_projects(deploy: &DeployStore, names: &[&str]) {
    for name in names {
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
            .unwrap_or_else(|e| panic!("create project {name}: {e}"));
    }
}

/// A superuser connection to `database` on the shared server (through its published endpoint,
/// the same resolver the node's own provisioning uses).
fn superuser(deploy: &DeployStore, password: &str, database: &str) -> ComputeResolvedSqlBackend {
    ComputeResolvedSqlBackend::new(
        Arc::new(DeployEndpointResolver::new_ungated(
            deploy.clone(),
            boatramp_core::project::DEFAULT_PROJECT,
        )),
        SERVER,
        ExternalSqlKind::Postgres,
        database.to_string(),
        SUPERUSER,
        password.to_string(),
        Some(1),
        false,
        Some(Duration::from_secs(5)),
    )
}

fn texts(rows: Vec<Vec<SqlValue>>) -> Vec<Vec<String>> {
    rows.into_iter()
        .map(|r| {
            r.into_iter()
                .map(|v| match v {
                    SqlValue::Text(t) => t,
                    SqlValue::Null => String::new(),
                    other => format!("{other:?}"),
                })
                .collect()
        })
        .collect()
}

async fn query(db: &ComputeResolvedSqlBackend, sql: &str) -> Result<Vec<Vec<String>>, String> {
    db.run_query(sql)
        .await
        .map(|r| texts(r.rows))
        .map_err(|e| e.to_string())
}

fn sh(cmd: impl Into<String>) -> Vec<String> {
    vec!["sh".to_string(), "-c".to_string(), cmd.into()]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "flushes the docker host's nftables ruleset; run in a disposable docker host with BOATRAMP_TEST_DOCKER=1 and BOATRAMP_BIN"]
async fn a_shared_database_is_reached_only_through_the_relay() {
    if std::env::var_os("BOATRAMP_TEST_DOCKER").is_none() {
        eprintln!("db_relay_docker_live: set BOATRAMP_TEST_DOCKER=1 to run");
        return;
    }
    let bin =
        PathBuf::from(std::env::var("BOATRAMP_BIN").expect("BOATRAMP_BIN: the boatramp binary"));
    let (upstream_ip, upstream_queries) = start_fake_upstream();
    let data_dir = tempfile::tempdir().expect("data dir");
    let docker = Arc::new(
        DockerBackend::connect()
            .expect("connect to the docker daemon")
            .with_network_guard_required(true)
            .with_data_dir(data_dir.path())
            .with_internal_dns_domain(DOMAIN)
            .with_dns_servers(vec![upstream_ip.clone()]),
    );
    let mut backends = BackendRegistry::new();
    backends.insert("docker".into(), docker.clone() as Arc<dyn ComputeBackend>);
    let support = docker.source_support();
    let node = Node {
        id: 1,
        region: None,
        labels: BTreeMap::new(),
        free_vcpus: 16,
        free_mem_mib: 16384,
        backends: vec![
            BackendKind::new("docker", docker.capabilities().isolation)
                .with_persistent_volumes(docker.capabilities().persistent_volumes)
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
    let creds = ManagedSqlCredentials::new(kv.clone(), envelope.clone());
    create_projects(&deploy, &[PROJECT_A, PROJECT_B, PROJECT_C, PROJECT_D]).await;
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
        domain: DOMAIN.into(),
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
            domain: DOMAIN.into(),
            max_sessions_per_tenant: 64,
            lease: Duration::from_secs(20),
            socket_root: Some(boatramp_core::compute::db_socket_root(data_dir.path())),
        },
    };
    let relay_dir = tempfile::tempdir().expect("relay dir");
    let supervisor = std::sync::Mutex::new(Arc::new(
        RelaySupervisor::new(relay_dir.path().to_path_buf(), bin.clone())
            .with_socket_root(boatramp_core::compute::db_socket_root(data_dir.path())),
    ));
    let generation = std::sync::atomic::AtomicU64::new(0);
    let push = || async {
        let g = generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let policy = builder.build(g).await.expect("build the relay policy");
        let sup = supervisor.lock().unwrap().clone();
        let answer = sup.push(&policy).await.expect("push the relay policy");
        boatramp_node::db_relay::note_push(&policy, Some(&answer), &availability);
        answer
    };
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
    // One node tick: reconcile, then the relay policy.
    let tick = || async {
        reconcile().await;
        push().await
    };
    let stats = |answer: &boatramp_db_relay::control::Response, project: &str| {
        answer
            .stats
            .iter()
            .filter(|s| s.project == project)
            .cloned()
            .collect::<Vec<_>>()
    };
    let refused =
        |answer: &boatramp_db_relay::control::Response, project: &str, reason: &str| -> u64 {
            stats(answer, project)
                .iter()
                .filter_map(|s| s.refused.get(reason))
                .sum()
        };
    let shared_queries = || -> Vec<String> {
        upstream_queries
            .lock()
            .unwrap()
            .iter()
            .filter(|n| n.contains(".shared."))
            .cloned()
            .collect()
    };
    let handle_of = |project: &'static str| {
        let deploy = deploy.clone();
        async move {
            deploy
                .list_replica_states(ProjectRef::new(project), CLIENT)
                .await
                .ok()
                .and_then(|s| s.first().map(|s| s.handle.clone()))
        }
    };

    let outcome: Result<(), String> = async {
        // 1. The shared server comes up.
        let su_pw = creds
            .superuser_password(SERVER)
            .await
            .map_err(|e| format!("superuser credential: {e}"))?;
        let mut up = false;
        for _ in 0..90 {
            tick().await;
            if query(&superuser(&deploy, &su_pw, DATABASE), "SELECT 1").await.is_ok() {
                up = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !up {
            return Err("the shared server never answered".into());
        }
        // 2. Clients in A and B (bound), a stranger in C (not bound).
        register(&deploy, PROJECT_A, &client_spec(PROJECT_A)).await;
        register(&deploy, PROJECT_B, &client_spec(PROJECT_B)).await;
        register(&deploy, PROJECT_C, &stranger_spec()).await;
        register(&deploy, PROJECT_D, &unix_client_spec()).await;
        let tenant_db = |p: &str| tenant_db_name(DATABASE, &sanitize_ident(p));
        let ready = |p: &'static str| {
            let deploy = deploy.clone();
            let su_pw = su_pw.clone();
            async move {
                query(
                    &superuser(&deploy, &su_pw, &tenant_db(p)),
                    "SELECT v FROM outcome WHERE k = 'ready'",
                )
                .await
                .is_ok_and(|r| r.first().and_then(|c| c.first()).is_some_and(|v| v == "yes"))
            }
        };
        let mut both = false;
        for _ in 0..90 {
            tick().await;
            if ready(PROJECT_A).await && ready(PROJECT_B).await {
                both = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !both {
            let answer = push().await;
            eprintln!(
                "relay: error={:?} listening={:?} stats={:?} audit={:?}",
                answer.error, answer.listening, answer.stats, answer.audit
            );
            if let Ok(policy) = builder.build(9999).await {
                eprintln!("policy servers: {:?}", policy.servers);
            }
            eprintln!(
                "cred keys: {:?}",
                kv.list_prefix("managed-sql-cred/").await.unwrap_or_default()
            );
            let dsn_env = std::process::Command::new("docker")
                .args(["exec", &format!("boatramp-{PROJECT_A}-{CLIENT}-0"), "sh", "-c", "echo $PGDATABASE $PGUSER $PGHOST $PGPORT"])
                .output();
            if let Ok(o) = dsn_env {
                eprintln!("A env: {}", String::from_utf8_lossy(&o.stdout));
            }
            for p in [PROJECT_A, PROJECT_B] {
                let logs = std::process::Command::new("docker")
                    .args(["logs", "--tail", "30", &format!("boatramp-{p}-{CLIENT}-0")])
                    .output();
                if let Ok(o) = logs {
                    eprintln!(
                        "{p} logs:\n{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                }
            }
            if let Ok(log) = std::fs::read_to_string(relay_dir.path().join("relay.log")) {
                eprintln!("relay.log:\n{log}");
            }
            return Err("a client never wrote its own tenant database through the relay".into());
        }
        eprintln!("== both clients wrote through the relay ==");
        let a = handle_of(PROJECT_A).await.ok_or("no client in A")?;
        let b = handle_of(PROJECT_B).await.ok_or("no client in B")?;
        let c = handle_of(PROJECT_C).await.ok_or("no stranger in C")?;
        // The DSN names the relay: `<alias>.shared.<domain>:<relay port>`, resolving to the host.
        let env = docker
            .exec(&a, &sh("printf '%s|%s' \"$PGHOST\" \"$PGPORT\""), None)
            .await
            .map_err(|e| e.to_string())?;
        let env = String::from_utf8_lossy(&env.stdout).to_string();
        let (host, port) = env.split_once('|').ok_or("PGHOST|PGPORT")?;
        let port: u16 = port.parse().map_err(|_| format!("relay port {port:?}"))?;
        if !host.ends_with(&format!(".shared.{DOMAIN}")) || !PORTS.contains(&port) {
            return Err(format!("the DSN does not name the relay: {host}:{port}"));
        }
        // 3. The server has exactly one address (its own network).
        let server = deploy
            .list_replica_states(ProjectRef::DEFAULT, SERVER)
            .await
            .map_err(|e| e.to_string())?;
        let server = server.first().ok_or("no server replica")?.handle.clone();
        let addrs = docker
            .exec(&server, &sh("hostname -I"), None)
            .await
            .map_err(|e| e.to_string())?;
        let addrs: Vec<String> = String::from_utf8_lossy(&addrs.stdout)
            .split_whitespace()
            .map(str::to_string)
            .collect();
        if addrs.len() != 1 {
            return Err(format!("the shared server has {} addresses: {addrs:?}", addrs.len()));
        }
        // 4. Cross-tenant: each client tries the other tenant's database with its own login.
        let fa = query(
            &superuser(&deploy, &su_pw, &tenant_db(PROJECT_A)),
            "SELECT v FROM outcome WHERE k = 'my_ip'",
        )
        .await?;
        let fb = query(
            &superuser(&deploy, &su_pw, &tenant_db(PROJECT_B)),
            "SELECT v FROM outcome WHERE k = 'my_ip'",
        )
        .await?;
        let ip_a = fa.first().and_then(|r| r.first()).cloned().unwrap_or_default();
        let ip_b = fb.first().and_then(|r| r.first()).cloned().unwrap_or_default();
        for (me, peer, peer_ip) in [(PROJECT_A, PROJECT_B, &ip_b), (PROJECT_B, PROJECT_A, &ip_a)] {
            let own = superuser(&deploy, &su_pw, &tenant_db(me));
            for (k, v) in [("db", tenant_db(peer)), ("ip", peer_ip.clone()), ("go", "yes".into())] {
                own.run_script(&format!(
                    "INSERT INTO peer VALUES ('{k}', '{v}') ON CONFLICT (k) DO UPDATE SET v = excluded.v"
                ))
                .await
                .map_err(|e| e.to_string())?;
            }
        }
        let mut done = false;
        for _ in 0..60 {
            tick().await;
            let mut all = true;
            for p in [PROJECT_A, PROJECT_B] {
                all &= query(
                    &superuser(&deploy, &su_pw, &tenant_db(p)),
                    "SELECT v FROM outcome WHERE k = 'done'",
                )
                .await
                .is_ok_and(|r| !r.is_empty());
            }
            if all {
                done = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !done {
            for p in [PROJECT_A, PROJECT_B] {
                eprintln!(
                    "{p} outcome: {:?}",
                    query(&superuser(&deploy, &su_pw, &tenant_db(p)), "SELECT k, v FROM outcome").await
                );
                eprintln!(
                    "{p} peer: {:?}",
                    query(&superuser(&deploy, &su_pw, &tenant_db(p)), "SELECT k, v FROM peer").await
                );
                if let Ok(o) = std::process::Command::new("docker")
                    .args(["logs", "--tail", "15", &format!("boatramp-{p}-{CLIENT}-0")])
                    .output()
                {
                    eprintln!(
                        "{p} logs:\n{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                }
            }
            let answer = tick().await;
            eprintln!("relay stats: {:?}\naudit: {:?}", answer.stats, answer.audit);
            return Err("the probe round never finished".into());
        }
        for p in [PROJECT_A, PROJECT_B] {
            let rows = query(
                &superuser(&deploy, &su_pw, &tenant_db(p)),
                "SELECT k, v FROM outcome WHERE k IN ('own_cred_peer_db', 'peer_container_tcp')",
            )
            .await?;
            let m: BTreeMap<String, String> =
                rows.into_iter().map(|r| (r[0].clone(), r[1].clone())).collect();
            if m.get("own_cred_peer_db").map(String::as_str) != Some("refused")
                || m.get("peer_container_tcp").map(String::as_str) != Some("rc=124")
            {
                return Err(format!("{p}: probe outcomes {m:?}"));
            }
        }
        let answer = tick().await;
        if refused(&answer, PROJECT_A, "foreign-login") == 0 || refused(&answer, PROJECT_B, "foreign-login") == 0 {
            return Err(format!("the relay did not meter the foreign logins: {:?}", answer.stats));
        }
        eprintln!("== foreign logins refused at the relay ==");
        // 5. A project without a tenancy is refused at the relay (metered).
        let gw = docker
            .exec(&c, &sh("getent ahostsv4 host.docker.internal | awk '{print $1}' | head -n1"), None)
            .await
            .map_err(|e| e.to_string())?;
        let gw = String::from_utf8_lossy(&gw.stdout).trim().to_string();
        let knock = docker
            .exec(
                &c,
                &sh(format!(
                    "PGCONNECT_TIMEOUT=5 psql 'postgres://x:y@{gw}:{port}/{}' -c 'select 1'",
                    tenant_db(PROJECT_A)
                )),
                None,
            )
            .await
            .map_err(|e| e.to_string())?;
        let answer = push().await;
        if knock.exit_code == 0 || refused(&answer, PROJECT_C, "not-a-tenant") == 0 {
            return Err(format!(
                "a project without a tenancy was not refused at the relay (exit {}, {:?})",
                knock.exit_code, answer.stats
            ));
        }
        eprintln!("== a non-tenant is refused at the relay ==");
        // 5b. A project export/import one-shot (boatramp's own client) reaches the shared server
        //     directly, by joining the server's own network for its run.
        {
            use boatramp_core::compute::ComputeBackend as _;
            let net = docker
                .replica_network(&server)
                .await
                .ok_or("the shared server reports no network to join")?;
            if !net.starts_with("boatramp-srv-") {
                return Err(format!("the shared server runs on {net:?}, not its own network"));
            }
            let ip = docker
                .replica_direct_host(&server)
                .await
                .ok_or("no direct address for the shared server")?;
            let mut out = futures::io::Cursor::new(Vec::new());
            let code = docker
                .run_ephemeral(
                    "postgres:16",
                    &[
                        "pg_isready".to_string(),
                        "-h".to_string(),
                        ip.clone(),
                        "-p".to_string(),
                        "5432".to_string(),
                        "-t".to_string(),
                        "10".to_string(),
                    ],
                    &[(boatramp_docker::EPHEMERAL_NETWORK_ENV.to_string(), net.clone())],
                    None,
                    &mut out,
                )
                .await
                .map_err(|e| format!("one-shot: {e}"))?;
            if code != 0 {
                return Err(format!(
                    "an export one-shot on {net} did not reach the shared server at {ip}: exit {code}, {}",
                    String::from_utf8_lossy(out.get_ref())
                ));
            }
        }
        // The one-shot sits on the server's network ALONE (one address, no default bridge), and a
        // failed one leaves no member behind on that network.
        {
            use boatramp_core::compute::ComputeBackend as _;
            let net = docker.replica_network(&server).await.unwrap_or_default();
            let mut out = futures::io::Cursor::new(Vec::new());
            docker
                .run_ephemeral(
                    "postgres:16",
                    &["hostname".to_string(), "-I".to_string()],
                    &[(boatramp_docker::EPHEMERAL_NETWORK_ENV.to_string(), net.clone())],
                    None,
                    &mut out,
                )
                .await
                .map_err(|e| format!("one-shot: {e}"))?;
            let addrs = String::from_utf8_lossy(out.get_ref()).split_whitespace().count();
            if addrs != 1 {
                return Err(format!(
                    "the one-shot has {addrs} addresses (expected only the server network's): {}",
                    String::from_utf8_lossy(out.get_ref())
                ));
            }
            let mut out = futures::io::Cursor::new(Vec::new());
            let code = docker
                .run_ephemeral(
                    "postgres:16",
                    &["false".to_string()],
                    &[(boatramp_docker::EPHEMERAL_NETWORK_ENV.to_string(), net.clone())],
                    None,
                    &mut out,
                )
                .await
                .map_err(|e| format!("one-shot: {e}"))?;
            if code == 0 {
                return Err("the failing one-shot exited 0".into());
            }
            let mut members = Vec::new();
            for _ in 0..20 {
                let o = std::process::Command::new("docker")
                    .args(["network", "inspect", &net, "--format", "{{range .Containers}}{{.Name}} {{end}}"])
                    .output()
                    .map_err(|e| e.to_string())?;
                members = String::from_utf8_lossy(&o.stdout)
                    .split_whitespace()
                    .map(str::to_string)
                    .collect();
                if members.iter().all(|m| !m.starts_with("boatramp-ephemeral-")) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            if members.len() != 1 || members.iter().any(|m| m.starts_with("boatramp-ephemeral-")) {
                return Err(format!("the server network keeps other members after one-shots: {members:?}"));
            }
        }
        eprintln!("== an export one-shot reaches the shared server on its own network ==");
        // 6. The shared name never reached the upstream resolver (a control name did).
        let control = "control-probe.boatramp-gate.example";
        let _ = docker
            .exec(&a, &["getent".to_string(), "hosts".to_string(), control.to_string()], None)
            .await;
        let mut seen = false;
        for _ in 0..10 {
            if upstream_queries.lock().unwrap().iter().any(|n| n == control) {
                seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if !seen {
            return Err("control: an external name never reached the recording upstream".into());
        }
        for h in [&a, &b] {
            let _ = docker
                .exec(h, &["getent".to_string(), "hosts".to_string(), host.to_string()], None)
                .await;
        }
        if !shared_queries().is_empty() {
            return Err(format!("the shared name was looked up upstream: {:?}", shared_queries()));
        }
        eprintln!("== the shared name never left the host ==");
        // 7. A node restart adopts the running relay; a newer relay takes over; A's open session
        //    survives both.
        let long_alive = |h: boatramp_core::compute::InstanceHandle| {
            let docker = docker.clone();
            async move {
                docker
                    .exec(&h, &sh("test ! -e /tmp/long.out"), None)
                    .await
                    .is_ok_and(|o| o.exit_code == 0)
            }
        };
        if !long_alive(a.clone()).await {
            let out = docker.exec(&a, &sh("cat /tmp/long.out"), None).await.map(|o| String::from_utf8_lossy(&o.stdout).to_string());
            let answer = push().await;
            eprintln!("long.out: {out:?}; relay stats: {:?}; audit: {:?}", answer.stats, answer.audit);
            let states = deploy.list_replica_states(ProjectRef::DEFAULT, SERVER).await;
            eprintln!("server then: {:?}\nserver now: {states:?}", server.backend_ref);
            if let Ok(o) = std::process::Command::new("docker").args(["ps", "-a", "--format", "{{.Names}} {{.Status}} {{.CreatedAt}}"]).output() {
                eprintln!("containers:\n{}", String::from_utf8_lossy(&o.stdout));
            }
            return Err("A's long session ended before the restart".into());
        }
        let before = push().await.pid;
        *supervisor.lock().unwrap() = Arc::new(
            RelaySupervisor::new(relay_dir.path().to_path_buf(), bin.clone())
                .with_socket_root(boatramp_core::compute::db_socket_root(data_dir.path())),
        );
        let after = push().await.pid;
        if before != after {
            return Err(format!("a restarted node did not adopt the running relay ({before} -> {after})"));
        }
        *supervisor.lock().unwrap() = Arc::new(
            RelaySupervisor::new(relay_dir.path().to_path_buf(), bin.clone())
                .with_version("next")
                .with_socket_root(boatramp_core::compute::db_socket_root(data_dir.path())),
        );
        let newer = push().await;
        if newer.pid == before {
            return Err("a newer relay did not take over".into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        if !long_alive(a.clone()).await {
            return Err("A's open session did not survive the node restart / relay handover".into());
        }
        let fresh = docker
            .exec(&a, &sh("psql \"$DATABASE_URL\" -qtAc 'SELECT 1'"), None)
            .await
            .map_err(|e| e.to_string())?;
        if fresh.exit_code != 0 {
            return Err("a new connection through the newer relay failed".into());
        }
        eprintln!("== sessions survive a node restart and a relay handover ==");
        // 8. Revocation: B's tenancy goes; its open session (on the draining relay) is reset
        //    within a tick, A's is not.
        for key in kv
            .list_prefix(&format!("managed-sql-cred/{PROJECT_B}/{SERVER}/"))
            .await
            .map_err(|e| e.to_string())?
        {
            kv.delete(&key).await.map_err(|e| e.to_string())?;
        }
        push().await;
        let mut reset = false;
        for _ in 0..10 {
            if !long_alive(b.clone()).await {
                reset = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if !reset {
            return Err("B's open session survived the loss of its tenancy".into());
        }
        if !long_alive(a.clone()).await {
            return Err("A's session was cut when B's tenancy went".into());
        }
        eprintln!("== a removed tenancy loses its open session within a tick ==");
        // 8b. The unix-socket tenant wrote its own database over its socket; the socket directory
        //     is read-only in its container and absent from a tcp tenant's.
        let mut unix_ok = false;
        for _ in 0..60 {
            tick().await;
            if query(&superuser(&deploy, &su_pw, &tenant_db(PROJECT_D)), "SELECT who, v FROM probe")
                .await
                .is_ok_and(|r| r == vec![vec!["rlyd".to_string(), "unix-write".to_string()]])
            {
                unix_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !unix_ok {
            let answer = push().await;
            eprintln!("relay sockets: {:?}; stats: {:?}; audit: {:?}", answer.listening, answer.stats, answer.audit);
            if let Some(d) = handle_of(PROJECT_D).await
                && let Ok(o) = std::process::Command::new("docker")
                    .args(["logs", "--tail", "20", d.backend_ref.split('@').next().unwrap_or_default()])
                    .output()
            {
                eprintln!(
                    "rlyd logs:\n{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                );
            }
            return Err("the unix-socket tenant never wrote its database".into());
        }
        let d = handle_of(PROJECT_D).await.ok_or("no unix client in D")?;
        let mount = docker
            .exec(&d, &sh("cat /tmp/mount; printenv DATABASE_URL"), None)
            .await
            .map_err(|e| e.to_string())?;
        let mount = String::from_utf8_lossy(&mount.stdout).to_string();
        if !mount.starts_with("ro") || !mount.contains("host=%2Frun%2Fboatramp%2Fdb") {
            return Err(format!("unix tenant: mount/DSN {mount:?}"));
        }
        let peek = docker
            .exec(&a, &sh("test -e /run/boatramp/db && echo present || echo absent"), None)
            .await
            .map_err(|e| e.to_string())?;
        if String::from_utf8_lossy(&peek.stdout).trim() != "absent" {
            return Err("a tcp tenant's container has a socket directory".into());
        }
        let socket_dir = boatramp_core::compute::db_socket_root(data_dir.path());
        if !socket_dir.join(PROJECT_D).exists() || socket_dir.join(PROJECT_D).join("planted").exists() {
            return Err("the unix tenant's socket directory is missing or was written to".into());
        }
        eprintln!("== a unix-socket tenant writes its own database over its read-only socket ==");
        // 9. Zero foreign rows.
        for p in [PROJECT_A, PROJECT_B] {
            let rows = query(
                &superuser(&deploy, &su_pw, &tenant_db(p)),
                "SELECT who, v FROM probe ORDER BY who",
            )
            .await?;
            if rows != vec![vec![p.to_string(), "own-write".to_string()]] {
                return Err(format!("{p}: tenant rows {rows:?}"));
            }
        }
        // 10. The server cannot open a connection to a consumer — also after a ruleset flush, once
        //     a tick has re-applied the guard. LAST: the flush also removes docker's own NAT rules.
        let initiates = || {
            let docker = docker.clone();
            let server = server.clone();
            let ip = ip_a.clone();
            async move {
                docker
                    .exec(&server, &sh(format!("timeout 5 bash -c 'exec 3<>/dev/tcp/{ip}/7000'")), None)
                    .await
                    .is_ok_and(|o| o.exit_code == 0)
            }
        };
        if initiates().await {
            return Err("the shared server opened a connection to a consumer".into());
        }
        let flushed = std::process::Command::new("nft")
            .args(["flush", "ruleset"])
            .status()
            .is_ok_and(|s| s.success());
        if !flushed {
            return Err("nft flush ruleset failed (root + nft needed)".into());
        }
        tick().await;
        if initiates().await {
            return Err("after a ruleset flush and one tick the server reaches a consumer".into());
        }
        eprintln!("== the server never initiates, also after a flush ==");
        // 11. After the flush (docker's own NAT is gone until dockerd restarts), the shared server
        //     still relaunches — it publishes nothing, the relay reaches it at its own address —
        //     and tenants reach it through the relay again.
        let started = |deploy: &DeployStore| {
            let deploy = deploy.clone();
            async move {
                deploy
                    .list_replica_states(ProjectRef::DEFAULT, SERVER)
                    .await
                    .ok()
                    .and_then(|s| s.first().and_then(|s| s.started_at))
            }
        };
        let first_start = started(&deploy).await;
        docker.stop(&server).await.map_err(|e| format!("stop the server: {e}"))?;
        let mut back = false;
        for _ in 0..60 {
            tick().await;
            let relaunched = started(&deploy).await.is_some_and(|t| Some(t) != first_start);
            if relaunched
                && docker
                    .exec(&a, &sh("psql \"$DATABASE_URL\" -qtAc 'SELECT 1'"), None)
                    .await
                    .is_ok_and(|o| o.exit_code == 0)
            {
                back = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if !back {
            let probe = docker
                .exec(&a, &sh("psql \"$DATABASE_URL\" -qtAc 'SELECT 1' 2>&1"), None)
                .await
                .map(|o| (o.exit_code, String::from_utf8_lossy(&o.stdout).to_string()));
            let answer = push().await;
            let states = deploy.list_replica_states(ProjectRef::DEFAULT, SERVER).await;
            eprintln!("probe: {probe:?}\nrelay: {:?} {:?}\nserver: {states:?}", answer.stats, answer.error);
            if let Ok(o) = std::process::Command::new("docker").args(["ps", "-a", "--format", "{{.Names}} {{.Status}} {{.Networks}}"]).output() {
                eprintln!("containers:\n{}", String::from_utf8_lossy(&o.stdout));
            }
            return Err(
                "after a ruleset flush the shared server did not relaunch or was not reachable \
                 through the relay"
                    .into(),
            );
        }
        eprintln!("== after a flush the server relaunches and the relay reaches it ==");
        Ok(())
    }
    .await;

    for p in [
        boatramp_core::project::DEFAULT_PROJECT,
        PROJECT_A,
        PROJECT_B,
        PROJECT_C,
    ] {
        for w in [SERVER, CLIENT] {
            if let Ok(states) = deploy.list_replica_states(ProjectRef::new(p), w).await {
                for s in states {
                    let _ = docker.stop(&s.handle).await;
                }
            }
        }
    }
    // Stop every relay this run started.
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
    outcome.expect("the shared database is reached only through the relay");
    println!(
        "DB RELAY DOCKER OK: tenants write through the relay; the server has one address and never \
         initiates (also after a flush); foreign logins and non-tenants are refused and metered; the \
         shared name never leaves the host; sessions survive a node restart and a relay handover; a \
         removed tenancy loses its session within a tick; zero foreign rows"
    );
}

/// A recording fake upstream DNS resolver on the docker host's `docker0` address: every query
/// name is recorded and answered NXDOMAIN. Returns the address and the recorded names.
fn start_fake_upstream() -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    let out = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "docker0"])
        .output()
        .expect("ip addr show docker0");
    let text = String::from_utf8_lossy(&out.stdout);
    let ip = text
        .split_whitespace()
        .skip_while(|w| *w != "inet")
        .nth(1)
        .and_then(|cidr| cidr.split('/').next())
        .expect("docker0 has an IPv4 address")
        .to_string();
    let socket = std::net::UdpSocket::bind((ip.as_str(), 53)).expect("bind the fake upstream");
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = seen.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            let q = &buf[..n];
            if n < 12 {
                continue;
            }
            // The question name (labels from offset 12).
            let mut labels = Vec::new();
            let mut i = 12;
            while i < n && q[i] != 0 {
                let len = q[i] as usize;
                if i + 1 + len > n {
                    break;
                }
                labels.push(String::from_utf8_lossy(&q[i + 1..i + 1 + len]).to_ascii_lowercase());
                i += 1 + len;
            }
            let qtype = q
                .get(i + 1..i + 3)
                .map_or(0, |t| u16::from_be_bytes([t[0], t[1]]));
            eprintln!(
                "fake upstream: query {} type {qtype} from {from}",
                labels.join(".")
            );
            record.lock().unwrap().push(labels.join("."));
            let end = (i + 5).min(n); // the name's root byte + QTYPE + QCLASS
            let mut reply = q[..end].to_vec();
            reply[2] = 0x81; // QR + RD
            reply[3] = 0x83; // RA + NXDOMAIN
            reply[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
            let _ = socket.send_to(&reply, from);
        }
    });
    (ip, seen)
}
