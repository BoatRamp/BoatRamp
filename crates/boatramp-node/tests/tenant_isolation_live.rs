//! **The load-bearing cross-tenant-isolation gate** for the per-tenant managed
//! database feature (PLAN-per-tenant-db) — Linux + root + a bridge, **ignored by
//! default**. It is the live proof that the module's #1 invariant actually holds on
//! a real Postgres:
//!
//! > **Tenant A's database credential must never be able to reach tenant B's
//! > database.**
//!
//! The pure name-derivation + DDL is unit-tested in `boatramp-storage`, and the
//! resolver's credential-key isolation is unit-tested in `boatramp-node`; but neither
//! proves that Postgres actually *denies the connection*. That is what this test does:
//! it stands up ONE shared Postgres via the native container backend (exactly the
//! co-located managed-DB workload the container capability gate exercises), wires the
//! control-plane state so the endpoint resolves, provisions two tenants (`acme` and
//! `globex`) through `boatramp_node::tenant_sql::provision_tenant`, and then asserts,
//! live:
//!
//! - `acme`'s role → `acme`'s database: connect + a trivial query **succeeds**.
//! - `acme`'s role → **`globex`'s** database: the connection is **REFUSED** by
//!   Postgres (the `REVOKE CONNECT … FROM PUBLIC` + per-role `GRANT CONNECT`). This is
//!   the core assertion — cross-tenant access must FAIL closed.
//!
//! It lives in `boatramp-node` (not `boatramp-container`) because it needs
//! `boatramp-node`'s `tenant_sql` + `managed_sql` alongside the container backend
//! (`boatramp-node` depends on `boatramp-container`).
//!
//! Prereqs on the host (see `boatramp-container`'s `container_live` module header): a
//! bridge with the gateway IP, e.g.
//! ```sh
//! sudo ip link add br-boatramp type bridge 2>/dev/null || true
//! sudo ip addr add 10.0.0.1/24 dev br-boatramp 2>/dev/null || true
//! sudo ip link set br-boatramp up
//! ```
//! Run (as root, since the backend does veth/cgroup/unshare; needs `psql` on PATH):
//! ```sh
//! sudo -E BOATRAMP_BIN=target/debug/boatramp \
//!   cargo test -p boatramp-node --features sql-postgres \
//!   --test tenant_isolation_live -- --ignored --test-threads=1 --nocapture
//! ```
//! The single test thread matters: the shared bridge (`br-boatramp`) can host only
//! one launch at a time. Skips (passes) when `BOATRAMP_BIN` is absent — never fails on
//! a dev box.

#![cfg(target_os = "linux")]
// The whole feature (and thus every symbol below) exists only under a sql engine.
#![cfg(feature = "sql-postgres")]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use boatramp_container::ContainerBackend;
use boatramp_core::compute::{
    Artifact, ComputeBackend, ComputeWorkload, LaunchRequest, ManagedDbEngine, ObservedInstance,
    PlacementConstraints, PrivilegeDirective, ReplicaPhase, managed_db_spec,
};
use boatramp_core::deploy::DeployStore;
use boatramp_core::envelope::{EnvelopeError, KeyEnvelope};
use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_core::project::{DEFAULT_PROJECT, ProjectRef};
use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};
use boatramp_node::config::{ExternalDatabaseConfig, TenantIsolation, TenantScope};
use boatramp_node::managed_sql::ManagedSqlCredentials;
use boatramp_node::tenant_sql::{TenantNames, provision_tenant, tenant_key};
use boatramp_storage::tenant_provision::{
    sanitize_ident, tenant_db_name, tenant_owner_role_name, tenant_role_name,
};
use bytes::Bytes;
use futures::StreamExt;

#[path = "support/offline_images.rs"]
mod offline_images;

/// The shared Postgres server's compute-workload name (the binding's `compute`). One
/// server; two tenants get two databases + two login roles inside it.
const COMPUTE: &str = "pg";
/// The binding's configured database name (the per-tenant base; `appdb_<ident>`).
const DATABASE: &str = "appdb";
/// The binding's configured **superuser** on the shared server (the server-init user +
/// the account that runs provisioning DDL). Never handed to a tenant's data plane.
const SUPERUSER: &str = "postgres";

/// A `Storage` that serves one on-disk blob for every key (unused on the Image path —
/// the pgvector pull is over HTTP — but `ContainerBackend::new` still wants a store).
struct FileBlob(Vec<u8>);

#[async_trait]
impl Storage for FileBlob {
    async fn get(&self, _key: &str) -> Result<GetObject, StorageError> {
        let bytes = Bytes::from(self.0.clone());
        let size = self.0.len() as u64;
        let body: ByteStream = futures::stream::once(async move { Ok(bytes) }).boxed();
        Ok(GetObject {
            meta: ObjectMeta {
                key: String::new(),
                size: Some(size),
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

/// A reversible test "envelope" (NOT encryption) — the same test double the
/// `managed_sql` / `tenant_sql` unit tests use. It proves the sealed credential
/// round-trips; the node uses a real KMS/local envelope in production, but the sealing
/// contract is identical, so this exercises the exact `ManagedSqlCredentials` path.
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

/// The `Shared` / `Project`-grain binding under test: one shared `pg` server, a
/// per-tenant database (`appdb_<ident>`) + login role per project tenant.
fn shared_project_binding() -> ExternalDatabaseConfig {
    ExternalDatabaseConfig {
        kind: "postgres".into(),
        compute: Some(COMPUTE.into()),
        database: Some(DATABASE.into()),
        user: Some(SUPERUSER.into()),
        tenant: TenantIsolation::Shared,
        tenant_scope: TenantScope::Project,
        // A short connect timeout so the negative test's refused connection fails fast.
        connect_timeout_secs: Some(10),
        ..Default::default()
    }
}

/// Poll `psql -tAc "select 1"` over TCP against `conn`, returning `true` once it
/// answers `1`. ~30 s budget for a first-boot `initdb`.
fn wait_for_pg(conn: &str) -> (bool, String) {
    let mut last = String::new();
    for _ in 0..60 {
        if let Ok(out) = std::process::Command::new("psql")
            .args([conn, "-tAc", "select 1"])
            .output()
        {
            last = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if out.status.success() && last.trim() == "1" {
                return (true, last);
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    (false, last)
}

/// Run `psql -tAc <sql>` against `conn`, returning `(ok, combined_output)`.
fn psql(conn: &str, sql: &str) -> (bool, String) {
    match std::process::Command::new("psql")
        .args([conn, "-tAc", sql])
        .output()
    {
        Ok(out) => {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            (out.status.success(), combined)
        }
        Err(e) => (false, e.to_string()),
    }
}

/// LIVE cross-tenant isolation on a real shared Postgres. See the module header.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Linux + root + a bridge + psql (privileged live seam); pulls pgvector"]
async fn tenant_isolation_shared_postgres_denies_cross_tenant() {
    let Some(bin) = std::env::var_os("BOATRAMP_BIN") else {
        eprintln!(
            "tenant_isolation_live: set BOATRAMP_BIN (and have `psql` on PATH, root, and \
             a br-boatramp bridge) to run"
        );
        return;
    };
    let bridge = std::env::var("CONTAINER_BRIDGE").unwrap_or_else(|_| "br-boatramp".into());
    let subnet = std::env::var("CONTAINER_SUBNET").unwrap_or_else(|_| "10.0.0.0/24".into());

    // --- Control-plane state (KV + Storage → DeployStore) + the sealed-credential store.
    let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
    let storage: Arc<dyn Storage> = Arc::new(FileBlob(Vec::new()));
    let deploy = DeployStore::new(storage, kv.clone());
    let envelope: Arc<dyn KeyEnvelope> = Arc::new(RevEnvelope);
    let creds = ManagedSqlCredentials::new(kv.clone(), envelope.clone());

    // The superuser credential is sealed under the SAME key the server-init env injector
    // + the Shared provisioning path read: `(DEFAULT_PROJECT, COMPUTE)`. Materialise it
    // now, and initialize the container with EXACTLY this password (mirroring how the
    // reconcile injects `POSTGRES_*` from the sealed credential — `managed_db_server_env`
    // / `ManagedDbEnv`). So provisioning-as-superuser later authenticates.
    let superuser_pw = creds
        .mint(DEFAULT_PROJECT, COMPUTE, true)
        .await
        .expect("seal superuser credential");

    // --- Launch ONE shared Postgres via the native container backend. Built through the
    // SHARED `managed_db_spec` synthesizer (never a divergent hand-rolled copy) + the
    // rootless privilege directive + the managed server-init env from the sealed
    // credential — exactly what the node's reconcile does at launch.
    let data_dir = std::env::temp_dir().join(format!("boatramp-tenant-iso-{}", std::process::id()));
    let backend = ContainerBackend::new(
        Arc::new(FileBlob(Vec::new())),
        data_dir.clone(),
        bridge,
        &subnet,
        PathBuf::from(bin),
    )
    .expect("backend");
    // The hermetic CI VM has no registry: pre-stage the images it unpacked offline (a no-op
    // with network, where the gate pulls as before).
    offline_images::prestage(&data_dir, backend.userns_base());

    let mut spec = managed_db_spec(
        ManagedDbEngine::Postgres,
        Some("pgvector/pgvector:pg16"),
        512,
        false,
    );
    PrivilegeDirective::Rootless { uid: 999, gid: 999 }.apply(&mut spec);
    // The server-init credential env (`POSTGRES_*`) from the sealed superuser password —
    // exactly `managed_db_server_env(Postgres, DATABASE, SUPERUSER, superuser_pw)`.
    spec.env
        .insert("POSTGRES_USER".to_string(), SUPERUSER.to_string());
    spec.env
        .insert("POSTGRES_PASSWORD".to_string(), superuser_pw.clone());
    spec.env
        .insert("POSTGRES_DB".to_string(), DATABASE.to_string());

    let artifact = backend
        .materialize(DEFAULT_PROJECT, COMPUTE, &spec, None)
        .await
        .expect("materialize (pull) pgvector image");
    assert!(matches!(artifact, Artifact::Rootfs { .. }));

    // Register the workload's desired state + persist a healthy Running replica pointing
    // at the launched container's endpoint, so `DeployEndpointResolver` (and thus the
    // provisioning + resolver `ComputeResolvedSqlBackend`s) resolve `pg` to host:port.
    let spec_id = deploy
        .put_compute_spec(&spec)
        .await
        .expect("store compute spec");
    deploy
        .set_compute_workload(
            ProjectRef::DEFAULT,
            &ComputeWorkload {
                version: 1,
                name: COMPUTE.to_string(),
                active: spec_id,
                replicas: 1,
                placement: PlacementConstraints::default(),
                priority: Default::default(),
            },
        )
        .await
        .expect("register compute workload");

    let req = LaunchRequest::new("default".into(), COMPUTE.to_string(), 0, spec, artifact)
        .with_redaction(Default::default())
        .with_priority_class(None);
    let inst = backend
        .launch(&req)
        .await
        .expect("launch pgvector container");
    let handle = inst.handle.clone();
    let host = inst.endpoint.host.clone();
    let port = inst.endpoint.port;
    eprintln!("== shared pgvector launched == endpoint={host}:{port}");

    // Publish the replica state the endpoint resolver reads: a healthy, Running replica
    // pointing at the launched container's endpoint, so `DeployEndpointResolver` resolves
    // `pg` → host:port (the same `ObservedInstance` the reconcile's `launch_one` builds).
    let observed = ObservedInstance {
        handle: inst.handle.clone(),
        node: 0,
        backend: backend.id().to_string(),
        endpoint: inst.endpoint.clone(),
        region: None,
        healthy: true,
        started_at: None,
        phase: ReplicaPhase::Running,
        readiness: boatramp_core::compute::Readiness::Provisioned,
        data_dir: None,
        snapshot: None,
        active_spec: None,
        binding_key_fp: None,
    };
    deploy
        .set_replica_state(ProjectRef::DEFAULT, &observed)
        .await
        .expect("publish replica state");

    // Run the actual assertions inside a closure that returns a Result, so the container +
    // temp dir are torn down (async, no nested-runtime panic) on BOTH the success and the
    // failure path — a leaked rootless container would hold the single test bridge. The
    // outcome is unwrapped AFTER cleanup, so a failed assertion still stops before the
    // success marker (the gate greps for the marker, not for `test result: ok`).
    let outcome = run_assertions(&deploy, &kv, &envelope, &creds, &superuser_pw, &host, port).await;

    let _ = backend.stop(&handle).await;
    let _ = std::fs::remove_dir_all(&data_dir);

    outcome.expect("tenant isolation assertions");

    // The single success marker the capability gate greps for. Printed ONLY after every
    // assertion held (a silent skip returns before this line; a failed assertion returns an
    // Err above and `expect` panics before here).
    println!("TENANT ISOLATION OK: acme reaches acme, acme denied globex");
    println!("ADOPTION GUARD OK: a re-created project is refused the previous owner's database");
}

/// The isolation assertions, factored out so the caller can tear the container down on
/// either outcome. Returns `Err(reason)` on the first failed invariant (fail closed),
/// `Ok(())` when every assertion held.
#[allow(clippy::too_many_arguments)]
async fn run_assertions(
    deploy: &DeployStore,
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
    creds: &ManagedSqlCredentials,
    superuser_pw: &str,
    host: &str,
    port: u16,
) -> Result<(), String> {
    // --- Wait for the server to be up as the superuser (first-boot initdb + our creds).
    let super_conn = format!("postgresql://{SUPERUSER}:{superuser_pw}@{host}:{port}/{DATABASE}");
    let (up, last) = wait_for_pg(&super_conn);
    if !up {
        return Err(format!(
            "shared Postgres should answer `select 1` as the superuser (last: {last:?})"
        ));
    }

    // --- Provision two tenants through the SHIPPED provisioning path. `site` is unused
    // under Project scope; pass a stable placeholder. Idempotent + fails closed.
    let binding = shared_project_binding();
    // Managed databases are only provisioned for a CREATED project: record each tenant first.
    for name in ["acme", "globex", "ghost"] {
        create_project(deploy, name).await?;
    }
    provision_tenant(deploy, kv, envelope, &binding, "acme", "-")
        .await
        .map_err(|e| format!("provision tenant acme: {e}"))?;
    provision_tenant(deploy, kv, envelope, &binding, "globex", "-")
        .await
        .map_err(|e| format!("provision tenant globex: {e}"))?;

    // --- Derive each tenant's live names + fetch its per-tenant login credential the
    // SAME way the resolver does, so we connect with the exact role/db/password the
    // data plane would hand a request. (No divergent hand-rolled names.)
    let acme = tenant_names_for(&binding, "acme");
    let globex = tenant_names_for(&binding, "globex");
    let acme_pw = tenant_password(creds, COMPUTE, "acme").await;
    // (globex's own password is not needed — the negative test uses ACME's role.)

    // Distinct tenants must have distinct db + role (belt-and-suspenders vs the unit
    // tests; a collision here would make the live assertions meaningless).
    if acme.database == globex.database || acme.role == globex.role {
        return Err(format!(
            "cross-tenant name collision: acme=({},{}) globex=({},{})",
            acme.database, acme.role, globex.database, globex.role
        ));
    }

    // === Assertion 1 (POSITIVE): acme's role reaches acme's database + can query. ===
    let acme_to_acme = format!(
        "postgresql://{}:{}@{}:{}/{}",
        acme.role, acme_pw, host, port, acme.database
    );
    let (ok, out) = psql(&acme_to_acme, "select 1");
    if !ok || out.trim() != "1" {
        return Err(format!(
            "acme's role must reach acme's database and query (got ok={ok}, out={out:?})"
        ));
    }
    eprintln!("positive: acme role -> acme db  OK");

    // === Assertion 2 (NEGATIVE, the core invariant): acme's role -> GLOBEX's db is
    // REFUSED. We connect with ACME's role + ACME's password to GLOBEX's database name
    // explicitly (a direct URL — the resolver never hands this pairing out, so we build
    // it by hand). Postgres denies CONNECT (REVOKE CONNECT FROM PUBLIC + per-role grant),
    // so `psql` must FAIL and the error must be a permission/connect denial. ===
    let acme_to_globex = format!(
        "postgresql://{}:{}@{}:{}/{}",
        acme.role, acme_pw, host, port, globex.database
    );
    let (cross_ok, cross_out) = psql(&acme_to_globex, "select 1");
    if cross_ok {
        return Err(format!(
            "CROSS-TENANT BREACH: acme's role connected to globex's database! (out={cross_out:?})"
        ));
    }
    // Fail closed for the RIGHT reason: a permission denial on the database, not a
    // transient network error. Postgres reports `permission denied for database "<db>"`
    // (SQLSTATE 42501) for a role lacking CONNECT.
    let lc = cross_out.to_ascii_lowercase();
    if !(lc.contains("permission denied") || lc.contains("not permitted") || lc.contains("42501")) {
        return Err(format!(
            "acme->globex must be refused with a permission denial (Postgres denies CONNECT), \
             got: {cross_out:?}"
        ));
    }
    eprintln!(
        "negative: acme role -> globex db  DENIED ({})",
        cross_out.trim()
    );

    // === Assertion 3 (OPTIONAL): the superuser reaches BOTH tenants' databases, proving
    // provisioning actually created them (so the negative result above is a real denial,
    // not a missing database). ===
    for (who, db) in [("acme", &acme.database), ("globex", &globex.database)] {
        let super_to_db = format!("postgresql://{SUPERUSER}:{superuser_pw}@{host}:{port}/{db}");
        let (ok, out) = psql(&super_to_db, "select 1");
        if !ok || out.trim() != "1" {
            return Err(format!(
                "superuser must reach {who}'s provisioned database {db:?} (got ok={ok}, out={out:?})"
            ));
        }
    }
    eprintln!("superuser reaches both provisioned databases  OK");

    // === Assertion 4 (ADOPTION GUARD, cross-tenant): a project `ghost` is provisioned, then
    // "deleted" WITHOUT a completed deprovision — its sealed credentials are gone (the project's
    // KV was purged) but its database + roles remain on the server. A NEW project of the same
    // name must be REFUSED, not handed the old tenant's database (provisioning would re-password
    // the old roles to the new tenant's credentials). ===
    provision_tenant(deploy, kv, envelope, &binding, "ghost", "-")
        .await
        .map_err(|e| format!("provision tenant ghost: {e}"))?;
    let ghost = tenant_names_for(&binding, "ghost");
    let ghost_old_pw = tenant_password(creds, COMPUTE, "ghost").await;
    let ident = sanitize_ident("ghost");
    for workload in [
        format!("{COMPUTE}/{ident}"),
        format!("{COMPUTE}/{ident}/owner"),
    ] {
        let _ = creds.delete("ghost", &workload).await;
    }
    let refused = provision_tenant(deploy, kv, envelope, &binding, "ghost", "-").await;
    match refused {
        Err(e) if e.contains("refusing to provision") => {}
        other => {
            return Err(format!(
                "a re-created project must NOT adopt the previous owner's database: {other:?}"
            ));
        }
    }
    // The old role was NOT re-passworded: its ORIGINAL password still connects.
    let old_conn = format!(
        "postgresql://{}:{}@{}:{}/{}",
        ghost.role, ghost_old_pw, host, port, ghost.database
    );
    let (ok, out) = psql(&old_conn, "select 1");
    if !ok || out.trim() != "1" {
        return Err(format!(
            "the refused provision must not have touched the old roles (got ok={ok}, out={out:?})"
        ));
    }
    eprintln!("adoption guard: re-created `ghost` refused; old roles untouched  OK");

    // === Assertion 5 (round 3, HIGH-1): the three bypasses of a credential-presence guard. ===
    incarnation_sequences(deploy, kv, envelope, creds, superuser_pw, host, port).await?;
    Ok(())
}

/// Create project `name` through the store (a fresh random incarnation), returning it.
async fn create_project(deploy: &DeployStore, name: &str) -> Result<String, String> {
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
        .map_err(|e| format!("create project {name}: {e}"))?;
    deploy
        .project_incarnation(name)
        .await
        .map_err(|e| e.to_string())
}

/// Re-create `name` the way a 0.77 node (no leftover check, no incarnation tracking) would during
/// a rolling upgrade: write ONLY the project record (`projectver/<hash>`) and its pointer
/// (`projectmeta/<name>`) — a 0.77 node writes NO `projectinc/` key. The provisioning guard must
/// hold even then. Returns the record's content hash.
async fn force_recreate(kv: &Arc<dyn KvStore>, name: &str) -> Result<String, String> {
    let record = boatramp_core::project::Project {
        version: 1,
        name: name.to_string(),
        created_at: 2,
        meta: Default::default(),
        config: Default::default(),
        secrets_ref: None,
    };
    let hash = record.id();
    for (k, v) in [
        (
            boatramp_core::project::spec_key(&hash),
            serde_json::to_vec(&record).unwrap(),
        ),
        (
            boatramp_core::project::pointer_key(name),
            hash.clone().into_bytes(),
        ),
    ] {
        kv.put(&k, v).await.map_err(|e| e.to_string())?;
    }
    Ok(hash)
}

/// What a sibling container's `{{sql.dsn}}` gets for project `project`'s binding `app`: the
/// rendered `DATABASE_URL`, or `None` when the binding was refused (provisioning failed closed).
async fn container_dsn(
    deploy: &DeployStore,
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
    binding: &ExternalDatabaseConfig,
    project: &str,
) -> Option<String> {
    use boatramp_core::compute::{BindingKind, ComputeBinding, ComputeBindingResolver};
    let resolver = boatramp_node::managed_db_dsn::ManagedDbDsnResolver::wrap(
        None,
        std::collections::BTreeMap::from([("app".to_string(), binding.clone())]),
        deploy.clone(),
        kv.clone(),
        envelope.clone(),
        None,
    );
    let env =
        std::collections::BTreeMap::from([("DATABASE_URL".to_string(), "{{sql.dsn}}".to_string())]);
    resolver
        .resolve_with_env(
            project,
            "web",
            0,
            &[ComputeBinding::new(BindingKind::Sql).with_name("app")],
            &env,
        )
        .await
        .into_iter()
        .find(|(k, v)| k == "DATABASE_URL" && v.starts_with("postgres"))
        .map(|(_, v)| v)
}

/// Whether `db` exists on the server (as the superuser).
fn db_exists(superuser_pw: &str, host: &str, port: u16, db: &str) -> Result<bool, String> {
    let conn = format!("postgresql://{SUPERUSER}:{superuser_pw}@{host}:{port}/{DATABASE}");
    let (ok, out) = psql(
        &conn,
        &format!("SELECT count(*) FROM pg_database WHERE datname = '{db}'"),
    );
    if !ok {
        return Err(format!("pg_database probe failed: {out}"));
    }
    Ok(out.trim() == "1")
}

/// The three ways round 2's guard (skip the adoption probe when a credential EXISTS) was bypassed,
/// each now refused because ownership is the credential's MARKER bound to the project's
/// INCARNATION, never the credential's presence.
#[allow(clippy::too_many_arguments)]
async fn incarnation_sequences(
    deploy: &DeployStore,
    kv: &Arc<dyn KvStore>,
    envelope: &Arc<dyn KeyEnvelope>,
    creds: &ManagedSqlCredentials,
    superuser_pw: &str,
    host: &str,
    port: u16,
) -> Result<(), String> {
    use boatramp_core::sql::{ManagedDbLeftovers as _, TenantDeprovisioner as _};
    let binding = shared_project_binding();

    // ---- (A) the DEFAULT soft delete, then the same name re-created. -------------------------
    let first = create_project(deploy, "phoenix").await?;
    provision_tenant(deploy, kv, envelope, &binding, "phoenix", "-")
        .await
        .map_err(|e| format!("provision phoenix: {e}"))?;
    let phoenix = tenant_names_for(&binding, "phoenix");
    let old_pw = tenant_password(creds, COMPUTE, "phoenix").await;
    let deprovisioner = boatramp_node::tenant_sql::NodeTenantDeprovisioner::new(
        deploy.clone(),
        kv.clone(),
        envelope.clone(),
        std::collections::BTreeMap::from([("app".to_string(), binding.clone())]),
        boatramp_node::tenant_sql::DEFAULT_DEPROVISION_GRACE_SECS,
        Default::default(),
    );
    // A plain project delete: the incarnation is read first, the record goes, the deprovisioner
    // soft-deletes (rename aside + NOLOGIN) bound to it, and the live credential state is purged.
    deploy
        .delete_project("phoenix")
        .await
        .map_err(|e| format!("delete phoenix: {e}"))?;
    deprovisioner.deprovision_project("phoenix", &first).await;
    deploy
        .purge_managed_sql_live_state("phoenix")
        .await
        .map_err(|e| e.to_string())?;
    let leftovers = deploy
        .managed_sql_leftovers("phoenix")
        .await
        .map_err(|e| e.to_string())?;
    let Some(tomb_key) = leftovers
        .iter()
        .find(|k| k.starts_with(&format!("managed-sql-orphan/phoenix/{first}/")))
        .cloned()
    else {
        return Err(format!(
            "the soft delete must leave a record bound to the deleted incarnation: {leftovers:?}"
        ));
    };
    let aside = tomb_key.rsplit('/').next().unwrap_or_default().to_string();
    if !db_exists(superuser_pw, host, port, &aside)? {
        return Err(format!(
            "the soft-deleted database {aside} must still exist (grace window)"
        ));
    }
    // Re-creating the name is refused while the leftover exists.
    match create_project(deploy, "phoenix").await {
        Err(e) if e.contains("cannot be created yet") => {}
        other => {
            return Err(format!(
                "re-creating `phoenix` over a soft-deleted database must be refused: {other:?}"
            ));
        }
    }
    // Even re-created behind the check's back (an older node mid-upgrade), the new incarnation's
    // binding is refused: a `{{sql.dsn}}` container gets NO DSN, and nothing reaches the aside.
    force_recreate(kv, "phoenix").await?;
    if let Some(dsn) = container_dsn(deploy, kv, envelope, &binding, "phoenix").await {
        return Err(format!(
            "a re-created `phoenix` must not get a DSN over the earlier project's roles: {dsn}"
        ));
    }
    match provision_tenant(deploy, kv, envelope, &binding, "phoenix", "-").await {
        Err(e) if e.contains("refusing to provision") => {}
        other => return Err(format!("re-created phoenix must be refused: {other:?}")),
    }
    let to_aside = format!(
        "postgresql://{}:{}@{}:{}/{}",
        phoenix.role, old_pw, host, port, aside
    );
    let (reached, out) = psql(&to_aside, "select 1");
    if reached {
        return Err(format!(
            "the soft-deleted database must stay unreachable: {out}"
        ));
    }
    // Recovery is bound to the incarnation that deleted it: the new project can never take it.
    let leftover_ops = boatramp_node::tenant_sql::NodeManagedDbLeftovers::new(
        deploy.clone(),
        kv.clone(),
        envelope.clone(),
        None,
    );
    match leftover_ops.recover(&tomb_key).await {
        Err(e) if e.contains("can never take it over") => {}
        other => {
            return Err(format!(
                "recovery by a later incarnation must be refused: {other:?}"
            ));
        }
    }
    // The operator reaps it; the aside is gone.
    leftover_ops
        .reap(&tomb_key)
        .await
        .map_err(|e| format!("reap {tomb_key}: {e}"))?;
    if db_exists(superuser_pw, host, port, &aside)? {
        return Err(format!("the reaped aside {aside} must be dropped"));
    }
    eprintln!("(A) soft delete + re-create: refused, aside unreachable, unrecoverable, reaped  OK");

    // ---- (B) + (C): a hard leftover (database + LOGIN roles, credential purged) under a name
    // that is then re-created; a DSN resolve must never mint, and a planted credential (with or
    // without the earlier incarnation's marker) is never adopted. ------------------------------
    let _ = create_project(deploy, "plant").await?;
    provision_tenant(deploy, kv, envelope, &binding, "plant", "-")
        .await
        .map_err(|e| format!("provision plant: {e}"))?;
    let plant = tenant_names_for(&binding, "plant");
    let ident = sanitize_ident("plant");
    let cred_key = format!("managed-sql-cred/plant/{COMPUTE}/{ident}");
    let marker_key = format!("managed-sql-owned/plant/{COMPUTE}/{ident}");
    let old_blob = kv.get(&cred_key).await.map_err(|e| e.to_string())?.unwrap();
    let old_marker = kv
        .get(&marker_key)
        .await
        .map_err(|e| e.to_string())?
        .unwrap();
    let plant_old_pw = tenant_password(creds, COMPUTE, "plant").await;
    // The project goes with its teardown NOT completed (no deprovisioner — the 0.77 failure
    // shape): the purge drops the credentials, the database + roles stay on the server.
    deploy
        .purge_project("plant")
        .await
        .map_err(|e| e.to_string())?;
    let _ = create_project(deploy, "plant").await?;
    let still_old = || {
        let conn = format!(
            "postgresql://{}:{}@{}:{}/{}",
            plant.role, plant_old_pw, host, port, plant.database
        );
        psql(&conn, "select 1")
    };

    // (B) mint-via-DSN: the DSN path provisions (guarded) before it reads, so it refuses — and
    // mints NOTHING.
    if let Some(dsn) = container_dsn(deploy, kv, envelope, &binding, "plant").await {
        return Err(format!("a re-created `plant` must get no DSN: {dsn}"));
    }
    if kv
        .get(&cred_key)
        .await
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Err("the DSN path minted a credential without provisioning".to_string());
    }
    eprintln!("(B) DSN resolve on a leftover name: refused, nothing minted  OK");

    // (C) an import-planted credential: the bundle vet drops it …
    let mut slice = vec![boatramp_core::kv::KvDumpEntry {
        key: cred_key.clone(),
        value: old_blob.clone(),
        version: 1,
    }];
    let vetted = boatramp_core::project_export::vet_imported_kv(
        &mut slice,
        boatramp_core::project::ProjectRef::new("plant"),
    )
    .map_err(|e| e.to_string())?;
    if !slice.is_empty() || vetted.stripped != vec![cred_key.clone()] {
        return Err(format!(
            "an imported credential must be dropped: {vetted:?}"
        ));
    }
    // … and even written straight into the store (with, then without, the earlier incarnation's
    // marker) it is never adopted.
    for with_marker in [true, false] {
        kv.put(&cred_key, old_blob.clone())
            .await
            .map_err(|e| e.to_string())?;
        if with_marker {
            kv.put(&marker_key, old_marker.clone())
                .await
                .map_err(|e| e.to_string())?;
        } else {
            kv.delete(&marker_key).await.map_err(|e| e.to_string())?;
        }
        match provision_tenant(deploy, kv, envelope, &binding, "plant", "-").await {
            Err(e) if e.contains("refusing to provision") => {}
            other => {
                return Err(format!(
                    "a planted credential (marker: {with_marker}) must be refused: {other:?}"
                ));
            }
        }
        if let Some(dsn) = container_dsn(deploy, kv, envelope, &binding, "plant").await {
            return Err(format!("a planted credential must not yield a DSN: {dsn}"));
        }
        let (ok, out) = still_old();
        if !ok || out.trim() != "1" {
            return Err(format!(
                "the earlier project's roles must be untouched (not re-passworded): {out:?}"
            ));
        }
    }
    eprintln!("(C) planted credential (with/without marker): dropped on import, refused live  OK");

    // ---- (D) a 0.77-writer delete + re-create ⇒ STALE. A 0.77 node deletes only the record
    // pointer + history (it knows nothing of `projectinc/`, credentials or markers), and a
    // different owner then re-creates the name on a 0.77 node (a different record). The
    // incarnation left behind is bound to the EARLIER record, so it must read STALE and refuse
    // every managed-database path — never hand the new owner the earlier project's database. ----
    let _ = create_project(deploy, "lazarus").await?;
    provision_tenant(deploy, kv, envelope, &binding, "lazarus", "-")
        .await
        .map_err(|e| format!("provision lazarus: {e}"))?;
    let lazarus = tenant_names_for(&binding, "lazarus");
    let lazarus_old_pw = tenant_password(creds, COMPUTE, "lazarus").await;
    // The 0.77 DELETE: only the pointer + history go; `projectinc/`, creds and markers stay.
    for k in [
        boatramp_core::project::pointer_key("lazarus"),
        boatramp_core::project::history_key("lazarus"),
    ] {
        kv.delete(&k).await.map_err(|e| e.to_string())?;
    }
    // The 0.77 re-create by a different owner (a different record ⇒ a different hash).
    force_recreate(kv, "lazarus").await?;
    let inc = deploy
        .project_incarnation("lazarus")
        .await
        .map_err(|e| e.to_string())?;
    if inc != boatramp_core::project::STALE_INCARNATION {
        return Err(format!(
            "a name re-created by a 0.77 node must read a STALE incarnation, got {inc:?}"
        ));
    }
    if let Some(dsn) = container_dsn(deploy, kv, envelope, &binding, "lazarus").await {
        return Err(format!(
            "a stale-incarnation `lazarus` must get no DSN over the earlier project's roles: {dsn}"
        ));
    }
    match provision_tenant(deploy, kv, envelope, &binding, "lazarus", "-").await {
        Err(e) if e.contains("STALE") => {}
        other => {
            return Err(format!(
                "provisioning a stale-incarnation `lazarus` must be refused as STALE: {other:?}"
            ));
        }
    }
    let lazarus_still_old = || {
        let conn = format!(
            "postgresql://{}:{}@{}:{}/{}",
            lazarus.role, lazarus_old_pw, host, port, lazarus.database
        );
        psql(&conn, "select 1")
    };
    let (ok, out) = lazarus_still_old();
    if !ok || out.trim() != "1" {
        return Err(format!(
            "the stale refusal must leave the earlier project's roles untouched: {out:?}"
        ));
    }
    let stale_key = boatramp_core::project::incarnation_key("lazarus");
    let listed = leftover_ops.list().await?;
    if !listed
        .iter()
        .any(|l| l.key == stale_key && l.kind == "stale-incarnation")
    {
        return Err(format!(
            "`db leftovers ls` must list {stale_key} as a stale-incarnation: {listed:?}"
        ));
    }
    leftover_ops
        .reap(&stale_key)
        .await
        .map_err(|e| format!("reap {stale_key}: {e}"))?;
    let fresh = deploy
        .project_incarnation("lazarus")
        .await
        .map_err(|e| e.to_string())?;
    if fresh.len() != 32
        || !fresh.chars().all(|c| c.is_ascii_hexdigit())
        || fresh == boatramp_core::project::STALE_INCARNATION
    {
        return Err(format!(
            "resolving the stale incarnation must bind a fresh 32-hex id, got {fresh:?}"
        ));
    }
    // Resolved WITHOUT adoption: the earlier project's database + roles still exist, so the
    // (now fresh) incarnation is still refused them.
    match provision_tenant(deploy, kv, envelope, &binding, "lazarus", "-").await {
        Err(e) if e.contains("refusing to provision") => {}
        other => {
            return Err(format!(
                "after resolving, `lazarus` must still be refused the earlier roles: {other:?}"
            ));
        }
    }
    let (ok, out) = lazarus_still_old();
    if !ok || out.trim() != "1" {
        return Err(format!(
            "resolving the stale incarnation must not touch the earlier roles: {out:?}"
        ));
    }
    eprintln!(
        "(D) 0.77-writer delete + re-create: STALE, refused, listed, reaped, not adopted  OK"
    );
    println!(
        "STALE INCARNATION OK: a name re-created by a 0.77 node is refused and resolved without adoption"
    );
    println!(
        "INCARNATION GUARD OK: soft-delete re-create, DSN mint and planted credential all refused"
    );
    Ok(())
}

/// Derive a tenant's live `TenantNames` for `binding` the same way `tenant_sql` does
/// (its internal `tenant_names` is private, so reproduce it from the public
/// `tenant_key` + the `boatramp-storage` derivation used inside it — for this test's
/// `Shared`/`Project` binding).
fn tenant_names_for(binding: &ExternalDatabaseConfig, project: &str) -> TenantNames {
    let compute = binding.compute.as_deref().unwrap();
    let database = binding.database.as_deref().unwrap();
    let (raw, is_default) = tenant_key(binding.tenant_scope, project, "-");
    assert!(!is_default, "test tenants must be derived, not the default");
    let ident = sanitize_ident(&raw);
    TenantNames {
        database: tenant_db_name(database, &ident),
        role: tenant_role_name(compute, &ident),
        owner_role: tenant_owner_role_name(compute, &ident),
        workload: compute.to_string(),
    }
}

/// Fetch a `Shared`-mode tenant's per-tenant login password under the SAME credential
/// key the resolver + provisioner use: `password(<project>, "<compute>/<ident>")`.
async fn tenant_password(creds: &ManagedSqlCredentials, compute: &str, project: &str) -> String {
    let ident = sanitize_ident(project);
    creds
        .mint(project, &format!("{compute}/{ident}"), true)
        .await
        .expect("resolve per-tenant credential")
}
