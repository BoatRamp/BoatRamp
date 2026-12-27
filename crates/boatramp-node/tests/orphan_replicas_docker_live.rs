//! **Orphaned replicas on the docker backend** — the live gate (a real Docker daemon; ignored by
//! default).
//!
//! Every release before 0.81 left a deleted workload's containers running: the reconcile only
//! converged declared workloads, and `project rm --force` then purged the replica records, so
//! nothing was left that named the container. This drives the SHIPPED path — `reconcile_once` with
//! the docker `ComputeBackend` — and the daemon's own view (`docker ps`):
//!
//! 1. `compute rm` (the workload record deleted): the next pass stops its container, forgets its
//!    record, and the project's network goes with its last container.
//! 2. A same-name re-created project gets a FRESH network (a new network id), not the old one.
//! 3. A container this node launched whose records were purged (the pre-0.81 force delete) is
//!    removed by the backstop sweep once past the grace period — and NOT before it.
//! 4. An UNLABELLED container named exactly as 0.79 named a replica, on that project's network
//!    (a 0.79-created replica after an upgrade): reported, NOT removed, by default; removed with
//!    `compute.reap_unclaimed_legacy`. Decoys (a non-canonical ordinal; the right name on the
//!    wrong network; a foreign name) are never touched, with or without the opt-in.
//! 5. The relay recognises an unlabelled 0.79 replica as its project's guest while the reconcile's
//!    view says it runs here, and not otherwise.
//!
//! Skips (passes) when `BOATRAMP_TEST_DOCKER` is unset. Run in a disposable docker host (it
//! creates and removes containers and networks named `boatramp-*`):
//! ```sh
//! BOATRAMP_TEST_DOCKER=1 cargo test -p boatramp-node --features sql-postgres --test orphan_replicas_docker_live -- \
//!   --ignored --test-threads=1 --nocapture
//! ```

#![cfg(all(target_os = "linux", feature = "sql-postgres"))]

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;

use boatramp_core::compute::{
    AlwaysActive, BackendKind, BackendPolicy, BackendRegistry, ComputeBackend, ComputeSpec,
    ComputeWorkload, IsolationView, Node, PlacementConstraints, RootSource,
    UNCLAIMED_INSTANCE_GRACE_SECS, UNCLAIMED_INSTANCES_SOURCE, reconcile_once,
    sweep_unclaimed_instances_at,
};
use boatramp_core::deploy::DeployStore;
use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_core::project::ProjectRef;
use boatramp_docker::DockerBackend;

const IMAGE: &str = "postgres:16";

fn docker(args: &[&str]) -> (bool, String) {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("run docker");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
    )
}

fn exists(name: &str) -> bool {
    docker(&["container", "inspect", name]).0
}

fn network_id(name: &str) -> Option<String> {
    let (ok, id) = docker(&["network", "inspect", "-f", "{{.Id}}", name]);
    ok.then_some(id)
}

/// An unlabelled container as an older release (or anyone) would have created it.
fn plant(name: &str, network: &str) {
    let (ok, out) = docker(&[
        "run",
        "-d",
        "--name",
        name,
        "--network",
        network,
        IMAGE,
        "sleep",
        "infinity",
    ]);
    assert!(ok, "plant {name}: {out}");
}

fn spec() -> ComputeSpec {
    ComputeSpec::builder(RootSource::Image(IMAGE.into()), 1, 128, 0)
        .entrypoint(vec!["sleep".into(), "infinity".into()])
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

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn reported() -> Vec<String> {
    boatramp_core::health_alert::held_records::snapshot()
        .get(UNCLAIMED_INSTANCES_SOURCE)
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "creates and removes docker containers/networks; run in a disposable docker host with BOATRAMP_TEST_DOCKER=1"]
async fn deleted_and_unclaimed_replicas_are_retired() {
    if std::env::var_os("BOATRAMP_TEST_DOCKER").is_none() {
        eprintln!("orphan_replicas_docker_live: set BOATRAMP_TEST_DOCKER=1 to run");
        return;
    }
    let data_dir = tempfile::tempdir().expect("data dir");
    let backend = |legacy: bool| {
        Arc::new(
            DockerBackend::connect()
                .expect("connect to the docker daemon")
                .with_data_dir(data_dir.path())
                .with_reap_unclaimed_legacy(legacy),
        )
    };
    let docker_be = backend(false);
    let mut backends = BackendRegistry::new();
    backends.insert(
        "docker".into(),
        docker_be.clone() as Arc<dyn ComputeBackend>,
    );
    let support = docker_be.source_support();
    let node = Node {
        id: 1,
        region: None,
        labels: BTreeMap::new(),
        free_vcpus: 16,
        free_mem_mib: 16384,
        backends: vec![
            BackendKind::new("docker", docker_be.capabilities().isolation)
                .with_persistent_volumes(docker_be.capabilities().persistent_volumes)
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
    let reconcile = |backends: BackendRegistry| {
        let deploy = deploy.clone();
        let node = node.clone();
        async move {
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
        }
    };

    // ── 1. compute rm stops the container; the project network goes with it ──
    register(&deploy, "acme", "web").await;
    reconcile(backends.clone()).await;
    assert!(exists("boatramp-acme-web-0"), "launched");
    let first_net = network_id("boatramp-net-acme").expect("the project network exists");
    deploy
        .delete_compute_workload(ProjectRef::new("acme"), "web")
        .await
        .expect("compute rm");
    let r = reconcile(backends.clone()).await;
    assert_eq!(r.stopped, 1, "{r:?}");
    assert!(
        !exists("boatramp-acme-web-0"),
        "compute rm left the container running"
    );
    assert!(
        deploy
            .list_project_replica_states(ProjectRef::new("acme"))
            .await
            .unwrap()
            .is_empty(),
        "the replica record is forgotten"
    );
    assert_eq!(
        network_id("boatramp-net-acme"),
        None,
        "the project network goes with its last container"
    );
    eprintln!("== compute rm: container + record + network removed");

    // ── 2. a same-name re-create gets a fresh network ──
    register(&deploy, "acme", "web").await;
    reconcile(backends.clone()).await;
    assert!(exists("boatramp-acme-web-0"));
    let second_net = network_id("boatramp-net-acme").expect("re-created network");
    assert_ne!(
        first_net, second_net,
        "the re-created project reused the old network"
    );
    eprintln!("== re-created project: fresh network");

    // ── 3. records purged (the pre-0.81 force delete): the backstop sweep removes ours ──
    deploy
        .delete_compute_workload(ProjectRef::new("acme"), "web")
        .await
        .unwrap();
    for s in deploy
        .list_project_replica_states(ProjectRef::new("acme"))
        .await
        .unwrap()
    {
        deploy
            .delete_replica_state(
                ProjectRef::new("acme"),
                &s.handle.workload,
                s.handle.replica,
            )
            .await
            .unwrap();
    }
    // Within the grace period: left alone (its launch may not be recorded yet).
    let r = sweep_unclaimed_instances_at(&deploy, &backends, now())
        .await
        .unwrap();
    assert_eq!(r.stopped, 0, "{r:?}");
    assert!(
        exists("boatramp-acme-web-0"),
        "swept within the grace period"
    );
    let r = sweep_unclaimed_instances_at(
        &deploy,
        &backends,
        now() + UNCLAIMED_INSTANCE_GRACE_SECS + 5,
    )
    .await
    .unwrap();
    assert_eq!(r.stopped, 1, "{r:?}");
    assert!(
        !exists("boatramp-acme-web-0"),
        "an unclaimed own container survived the sweep"
    );
    assert_eq!(network_id("boatramp-net-acme"), None);
    eprintln!("== unclaimed own container: swept past the grace period only");

    // ── 3b. two installations on one daemon, with the SAME data-directory path: neither takes
    //        the other's containers for its own ──
    register(&deploy, "acme", "web").await;
    reconcile(backends.clone()).await;
    assert!(exists("boatramp-acme-web-0"));
    // Installation B: the same path (its own disk, so its own owner id) and its own records
    // (none of them claim A's replica).
    let id_file = data_dir.path().join("compute/docker-owner-id");
    // (Its owner id lives on its own disk; at this path here it is A's — set it aside.)
    let id_a = std::fs::read_to_string(&id_file).ok();
    let _ = std::fs::remove_file(&id_file);
    let other_store = tempfile::tempdir().expect("tempdir");
    let deploy_b = DeployStore::new(
        Arc::new(boatramp_storage::FsStorage::new(
            other_store.path().to_path_buf(),
        )),
        Arc::new(MemoryKv::new()),
    );
    let mut backends_b = BackendRegistry::new();
    backends_b.insert("docker".into(), backend(false) as Arc<dyn ComputeBackend>);
    let t = now();
    for at in [t, t + UNCLAIMED_INSTANCE_GRACE_SECS + 5] {
        let r = sweep_unclaimed_instances_at(&deploy_b, &backends_b, at)
            .await
            .unwrap();
        assert_eq!(r.stopped, 0, "B swept A's replica: {r:?}");
    }
    assert!(
        exists("boatramp-acme-web-0"),
        "installation B removed A's replica"
    );
    // ...it lists it, for information only (never the warning), so a leak on a shared daemon is
    // visible without paging anyone.
    assert!(
        !reported().iter().any(|k| k.contains("acme/web/0")),
        "B raised the warning for A's replica: {:?}",
        reported()
    );
    let foreign = boatramp_core::compute::isolation_metrics::foreign_instances();
    assert!(
        foreign
            .get("docker")
            .is_some_and(|f| f.iter().any(|i| i == "acme/web/0")),
        "B did not list A's replica as another installation's: {foreign:?}"
    );
    assert!(
        boatramp_core::compute::isolation_metrics::render_prometheus()
            .contains("boatramp_compute_foreign_instances{backend=\"docker\"} 1"),
    );
    // Even with the opt-in, another installation's container is never B's to remove.
    let mut b_opted = BackendRegistry::new();
    b_opted.insert("docker".into(), backend(true) as Arc<dyn ComputeBackend>);
    let r =
        sweep_unclaimed_instances_at(&deploy_b, &b_opted, t + UNCLAIMED_INSTANCE_GRACE_SECS + 5)
            .await
            .unwrap();
    assert_eq!(r.stopped, 0, "B (opted in) swept A's replica: {r:?}");
    assert!(exists("boatramp-acme-web-0"));
    let id_b = std::fs::read_to_string(&id_file).ok();
    assert!(
        id_a.is_some() && id_b.is_some(),
        "the owner ids are persisted"
    );
    assert_ne!(id_a, id_b, "two installations got one owner id");
    std::fs::write(&id_file, id_a.unwrap()).unwrap();
    deploy
        .delete_compute_workload(ProjectRef::new("acme"), "web")
        .await
        .unwrap();
    reconcile(backends.clone()).await;
    assert!(!exists("boatramp-acme-web-0"));
    eprintln!("== two installations sharing a path and a daemon: neither sweeps the other");

    // ── 4. an unlabelled 0.79-style replica: reported by default, removed on opt-in ──
    // The project network as 0.79 created it (labelled), and one boatramp did not create.
    let (ok, out) = docker(&[
        "network",
        "create",
        "--label",
        "boatramp.managed=true",
        "--label",
        "boatramp.project=legacy",
        "boatramp-net-legacy",
    ]);
    assert!(ok, "{out}");
    let (ok, out) = docker(&["network", "create", "boatramp-net-imposter"]);
    assert!(ok, "{out}");
    plant("boatramp-imposter-api-0", "boatramp-net-imposter");
    plant("boatramp-legacy-api-0", "boatramp-net-legacy");
    // Decoys, none of them boatramp's exact naming on the parsed project's network.
    plant("boatramp-legacy-api-00", "boatramp-net-legacy");
    plant("boatramp-legacy-api-1", "bridge");
    plant("boatramp-legacy-api", "boatramp-net-legacy");
    plant("legacy-api-0", "boatramp-net-legacy");
    let lookalikes = [
        "boatramp-imposter-api-0",
        "boatramp-legacy-api-00",
        "boatramp-legacy-api-1",
        "boatramp-legacy-api",
        "legacy-api-0",
    ];
    // This node sees them first now; only past the grace on its OWN clock do they count.
    let r = sweep_unclaimed_instances_at(&deploy, &backends, now())
        .await
        .unwrap();
    assert_eq!(r.stopped, 0, "{r:?}");
    assert!(
        reported().is_empty(),
        "reported on first sight: {:?}",
        reported()
    );
    let later = now() + UNCLAIMED_INSTANCE_GRACE_SECS + 5;
    let r = sweep_unclaimed_instances_at(&deploy, &backends, later)
        .await
        .unwrap();
    assert_eq!(r.stopped, 0, "{r:?}");
    assert!(
        exists("boatramp-legacy-api-0"),
        "an unlabelled container was removed by default"
    );
    let rep = reported();
    assert!(
        rep.iter().any(|k| k.contains("legacy/api/0")),
        "the unlabelled replica is reported: {rep:?}"
    );
    assert_eq!(rep.len(), 1, "only the exact match is reported: {rep:?}");

    // 5. While the reconcile's view says it runs here, the relay recognises it as a guest of
    //    its project; otherwise not.
    assert!(
        !docker_be
            .relay_guests()
            .await
            .iter()
            .any(|g| g.workload == "api"),
        "an unclaimed unlabelled container is no guest"
    );
    let mut view = IsolationView::default();
    view.members = vec![("legacy".into(), "api".into(), 0)];
    docker_be.sync_isolation(&view).await.ok();
    let guests = docker_be.relay_guests().await;
    assert!(
        guests
            .iter()
            .any(|g| g.project == "legacy" && g.workload == "api" && g.replica == 0),
        "a recorded 0.79 replica is a relay guest: {guests:?}"
    );
    assert!(
        !guests.iter().any(|g| g.workload != "api" || g.replica != 0),
        "a decoy became a guest: {guests:?}"
    );
    docker_be
        .sync_isolation(&IsolationView::default())
        .await
        .ok();
    eprintln!("== relay: an unlabelled 0.79 replica is a guest only while recorded");

    let mut opted_in = BackendRegistry::new();
    opted_in.insert("docker".into(), backend(true) as Arc<dyn ComputeBackend>);
    let r = sweep_unclaimed_instances_at(&deploy, &opted_in, later)
        .await
        .unwrap();
    assert_eq!(r.stopped, 1, "{r:?}");
    assert!(
        !exists("boatramp-legacy-api-0"),
        "the opt-in did not remove it"
    );
    for l in lookalikes {
        assert!(exists(l), "a decoy {l} was removed");
    }
    assert!(reported().is_empty(), "nothing left to report");
    eprintln!("== unlabelled replica: reported by default, removed on opt-in; decoys kept");

    for l in lookalikes {
        docker(&["rm", "-f", "-v", l]);
    }
    docker(&[
        "network",
        "rm",
        "boatramp-net-legacy",
        "boatramp-net-imposter",
    ]);
    eprintln!("== orphan_replicas_docker_live: ALL ASSERTIONS HELD");
}
