//! **Orphaned replicas on the native container backend** — the live gate (Linux + root + a bridge
//! + nftables; ignored by default).
//!
//! Drives the SHIPPED path — `reconcile_once` with the native `ContainerBackend` — and checks the
//! kernel's own view (the container's cgroup):
//!
//! 1. `compute rm`: the next pass kills the container (its cgroup is gone) and forgets its record.
//! 2. A container this node launched whose records were purged (the pre-0.81 force delete) is
//!    killed by the backstop sweep once past the grace period — not before — and its owner marker
//!    goes with it.
//! 3. A cgroup under `boatramp/` WITHOUT this node's owner marker (an older release's, or not a
//!    replica at all) is never touched by the sweep.
//!
//! Skips (passes) when `BOATRAMP_BIN` is absent. Run as root with a `br-boatramp` bridge
//! (10.0.0.1/24) and `nft`:
//! ```sh
//! sudo -E BOATRAMP_BIN=target/debug/boatramp cargo test -p boatramp-node \
//!   --features sql-postgres --test orphan_replicas_native_live -- --ignored \
//!   --test-threads=1 --nocapture
//! ```

#![cfg(target_os = "linux")]
#![cfg(feature = "sql-postgres")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use boatramp_container::{AntiSpoof, ContainerBackend};
use boatramp_core::compute::{
    AlwaysActive, BackendKind, BackendPolicy, BackendRegistry, ComputeBackend, ComputeSpec,
    ComputeWorkload, Node, PlacementConstraints, RootSource, UNCLAIMED_INSTANCE_GRACE_SECS,
    reconcile_once, sweep_unclaimed_instances_at,
};
use boatramp_core::deploy::DeployStore;
use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_core::project::ProjectRef;
use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};
use bytes::Bytes;
use futures::StreamExt;

#[path = "support/offline_images.rs"]
mod offline_images;

const IMAGE: &str = "pgvector/pgvector:pg16";
const GATEWAY: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 0, 1);
const LISTENER: &str = "use IO::Socket::INET; my $s = IO::Socket::INET->new(LocalPort => 8080, \
     Listen => 16, ReuseAddr => 1) or die \"listen: $!\"; my @held; while (my $c = $s->accept) { push @held, $c }";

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

fn spec() -> ComputeSpec {
    ComputeSpec::builder(RootSource::Image(IMAGE.into()), 1, 128, 8080)
        .entrypoint(vec!["perl".into(), "-e".into(), LISTENER.into()])
        .build()
}

async fn register(deploy: &DeployStore, project: &str, workload: &str) {
    let id = deploy.put_compute_spec(&spec()).await.expect("store spec");
    deploy
        .set_compute_workload(
            ProjectRef::new(project),
            &ComputeWorkload {
                version: 1,
                name: workload.into(),
                active: id,
                replicas: 1,
                placement: PlacementConstraints::default(),
                priority: Default::default(),
            },
        )
        .await
        .expect("register workload");
}

/// Whether the container cgroup `id` holds a live process.
fn alive(id: &str) -> bool {
    std::fs::read_to_string(
        Path::new("/sys/fs/cgroup/boatramp")
            .join(id)
            .join("cgroup.procs"),
    )
    .is_ok_and(|p| !p.trim().is_empty())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn purge_records(deploy: &DeployStore, project: &str, workload: &str) {
    deploy
        .delete_compute_workload(ProjectRef::new(project), workload)
        .await
        .unwrap();
    for s in deploy
        .list_project_replica_states(ProjectRef::new(project))
        .await
        .unwrap()
    {
        deploy
            .delete_replica_state(
                ProjectRef::new(project),
                &s.handle.workload,
                s.handle.replica,
            )
            .await
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Linux + root + a bridge + nftables (privileged live seam)"]
async fn deleted_and_unclaimed_native_replicas_are_retired() {
    let Some(bin) = std::env::var_os("BOATRAMP_BIN") else {
        eprintln!("orphan_replicas_native_live: set BOATRAMP_BIN (root, br-boatramp, nft) to run");
        return;
    };
    let bin = PathBuf::from(bin);
    let bridge = std::env::var("CONTAINER_BRIDGE").unwrap_or_else(|_| "br-boatramp".into());
    let subnet = std::env::var("CONTAINER_SUBNET").unwrap_or_else(|_| "10.0.0.0/24".into());
    let data_dir =
        std::env::temp_dir().join(format!("boatramp-native-orphan-{}", std::process::id()));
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
                .with_host_services(&bridge, BTreeSet::new()),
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
        kv,
    );
    let reconcile = || async {
        let r = reconcile_once(
            &deploy,
            &backends,
            std::slice::from_ref(&node),
            &BackendPolicy::default(),
            &AlwaysActive,
            None,
            None,
            None,
            None,
            boatramp_core::compute::BinPackTuning::default(),
            None,
            None,
        )
        .await
        .expect("reconcile pass");
        if !r.errors.is_empty() {
            eprintln!("reconcile: {:?}", r.errors);
        }
        r
    };

    // ── 1. compute rm kills the container and forgets its record ──
    register(&deploy, "orpha", "web").await;
    reconcile().await;
    assert!(alive("orpha-web-0"), "launched");
    deploy
        .delete_compute_workload(ProjectRef::new("orpha"), "web")
        .await
        .unwrap();
    let r = reconcile().await;
    assert_eq!(r.stopped, 1, "{r:?}");
    assert!(
        !alive("orpha-web-0"),
        "compute rm left the container running"
    );
    assert!(
        deploy
            .list_project_replica_states(ProjectRef::new("orpha"))
            .await
            .unwrap()
            .is_empty()
    );
    eprintln!("== compute rm: container killed, record forgotten");

    // ── 2. records purged: the backstop sweep kills our own, past the grace period only ──
    register(&deploy, "orpha", "web").await;
    reconcile().await;
    assert!(alive("orpha-web-0"));
    purge_records(&deploy, "orpha", "web").await;
    let r = sweep_unclaimed_instances_at(&deploy, &backends, now())
        .await
        .unwrap();
    assert_eq!(r.stopped, 0, "{r:?}");
    assert!(alive("orpha-web-0"), "swept within the grace period");
    let later = now() + UNCLAIMED_INSTANCE_GRACE_SECS + 5;
    let r = sweep_unclaimed_instances_at(&deploy, &backends, later)
        .await
        .unwrap();
    assert_eq!(r.stopped, 1, "{r:?}");
    assert!(
        !alive("orpha-web-0"),
        "an unclaimed own container survived the sweep"
    );
    assert!(
        !data_dir.join("compute/owners/orpha-web-0").exists(),
        "its owner marker outlived it"
    );
    eprintln!("== unclaimed own container: swept past the grace period only");

    // ── 3. a cgroup without our owner marker is never touched ──
    let foreign = Path::new("/sys/fs/cgroup/boatramp/orphb-api-0");
    std::fs::create_dir_all(foreign).expect("plant a foreign cgroup");
    let mut child = std::process::Command::new("sleep")
        .arg("600")
        .spawn()
        .expect("spawn");
    std::fs::write(foreign.join("cgroup.procs"), child.id().to_string()).expect("join cgroup");
    assert!(alive("orphb-api-0"));
    let r = sweep_unclaimed_instances_at(&deploy, &backends, later)
        .await
        .unwrap();
    assert_eq!(r.stopped, 0, "{r:?}");
    assert!(alive("orphb-api-0"), "an unmarked cgroup was swept");
    let _ = child.kill();
    let _ = child.wait();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let _ = std::fs::remove_dir(foreign);
    eprintln!("== unmarked cgroup: never touched");

    let _ = std::fs::remove_dir_all(&data_dir);
    eprintln!("== orphan_replicas_native_live: ALL ASSERTIONS HELD");
}
