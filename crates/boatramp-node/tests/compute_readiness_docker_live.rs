//! Item 5 (v0.79.0) LIVE gate: compute HTTP readiness through the REAL gateway, on the docker
//! backend.
//!
//! A container binds its port only `BIND_DELAY_SECS` after it starts (busybox `httpd` behind a
//! `sleep`), and its spec declares `readiness: (http: "/healthz")`. Requests fired at the site's
//! gateway from the moment the replica is launched must be HELD until the probe passes — never
//! answered `502` — and served only once the app answers. Then the probe is made to fail (the
//! `/healthz` file removed inside the container): the replica leaves the pool; restoring it brings
//! the replica back.
//!
//! The whole serving path is the production one: the shipped reconcile loop
//! (`spawn_compute_reconcile`, with its readiness probing + fast readiness watch), the docker
//! backend (whose `health` now also requires the port to accept), and the gateway's
//! empty-pool hold, driven through the public router.
//!
//! Env-gated (needs a reachable Docker daemon that can pull `alpine:3.20`): skips (passes) when
//! `BOATRAMP_TEST_DOCKER` is unset.
//!
//! ```text
//! BOATRAMP_TEST_DOCKER=1 cargo test -p boatramp-node --test compute_readiness_docker_live \
//!   -- --ignored --nocapture
//! ```
#![cfg(unix)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use boatramp_core::compute::{
    BackendKind, BackendPolicy, BackendRegistry, BinPackTuning, ComputeBackend, ComputeSpec,
    ComputeWorkload, EphemeralMount, InstanceHandle, Node, ReadinessProbe, RootSource,
};
use boatramp_core::config::{DomainConfig, SiteConfig};
use boatramp_core::deploy::{DeployStore, Manifest};
use boatramp_core::gateway::{GatewayConfig, GatewayRoute, Upstream};
use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_core::project::ProjectRef;
use boatramp_docker::DockerBackend;
use http_body_util::BodyExt;
use tower::ServiceExt;

/// The site + compute state this gate uses lives in the KV; no blob is ever read or written.
struct NoBlobs;

#[async_trait::async_trait]
impl boatramp_core::Storage for NoBlobs {
    async fn get(
        &self,
        key: &str,
    ) -> Result<boatramp_core::GetObject, boatramp_core::StorageError> {
        Err(boatramp_core::StorageError::NotFound(key.to_string()))
    }
    async fn get_range(
        &self,
        key: &str,
        _: u64,
        _: Option<u64>,
    ) -> Result<boatramp_core::GetObject, boatramp_core::StorageError> {
        Err(boatramp_core::StorageError::NotFound(key.to_string()))
    }
    async fn put(
        &self,
        _: &str,
        _: boatramp_core::ByteStream,
        _: boatramp_core::PutMeta,
    ) -> Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
        Err(boatramp_core::StorageError::unsupported("put"))
    }
    async fn head(
        &self,
        key: &str,
    ) -> Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
        Err(boatramp_core::StorageError::NotFound(key.to_string()))
    }
    async fn delete(&self, _: &str) -> Result<(), boatramp_core::StorageError> {
        Ok(())
    }
    async fn list(
        &self,
        _: &str,
    ) -> Result<Vec<boatramp_core::ObjectMeta>, boatramp_core::StorageError> {
        Ok(Vec::new())
    }
}

/// One gate variant: its workload/site names and whether the spec declares a readiness probe.
#[derive(Clone, Copy)]
struct Variant {
    workload: &'static str,
    site: &'static str,
    host: &'static str,
    probe: bool,
}

/// The workload declares `readiness: (http: "/healthz")`.
const WITH_PROBE: Variant = Variant {
    workload: "readyw",
    site: "ready",
    host: "ready.local",
    probe: true,
};
/// No probe declared: the docker backend's own health (the port must accept) gates routing.
const PORT_ONLY: Variant = Variant {
    workload: "portw",
    site: "port",
    host: "port.local",
    probe: false,
};
/// How long after it starts the container binds its port.
const BIND_DELAY_SECS: u64 = 8;

/// With a readiness probe: requests are held until it passes, and a failing probe drops the
/// replica from the pool (restored when it passes again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a reachable Docker daemon (pulls alpine:3.20, launches a container). Set BOATRAMP_TEST_DOCKER=1 and run with --ignored"]
async fn readiness_holds_requests_until_ready_and_drops_a_failing_replica() {
    run_gate(WITH_PROBE).await;
}

/// With NO probe declared: the docker backend's health requires the port to accept (it reported
/// run-state only, so a container was routed to before its app bound — the observed ~50 s `502`
/// window at every restart), so requests are still held until the app listens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a reachable Docker daemon (pulls alpine:3.20, launches a container). Set BOATRAMP_TEST_DOCKER=1 and run with --ignored"]
async fn docker_health_alone_holds_requests_until_the_port_accepts() {
    run_gate(PORT_ONLY).await;
}

async fn run_gate(v: Variant) {
    if std::env::var_os("BOATRAMP_TEST_DOCKER").is_none() {
        eprintln!(
            "compute_readiness_docker_live: set BOATRAMP_TEST_DOCKER=1 (needs a reachable Docker \
             daemon) to run; skipping (never fails on a dev box)"
        );
        return;
    }
    // Guest-log files go under the backend's data dir: a temp dir, never the working tree.
    let data_dir = tempfile::tempdir().expect("temp data dir");
    let backend: Arc<dyn ComputeBackend> = Arc::new(
        DockerBackend::connect()
            .expect("connect to the docker daemon")
            .with_data_dir(data_dir.path()),
    );
    let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(Arc::new(NoBlobs), kv);

    let outcome = drive(v, &deploy, &backend).await;

    // Always tear the container down (a leaked container on a shared daemon outlives the test).
    for state in deploy
        .list_replica_states(ProjectRef::DEFAULT, v.workload)
        .await
        .unwrap_or_default()
    {
        let _ = backend.stop(&state.handle).await;
    }
    outcome.expect("compute readiness live assertions");
    if v.probe {
        println!(
            "COMPUTE READINESS LIVE OK: a container binding its port {BIND_DELAY_SECS}s late got \
             every gateway request HELD until its readiness probe passed (zero 502s), and left the \
             pool while the probe failed"
        );
    } else {
        println!(
            "COMPUTE PORT READINESS LIVE OK: with no probe declared, the docker backend held every \
             gateway request until the app's port accepted (zero 502s)"
        );
    }
}

async fn drive(
    v: Variant,
    deploy: &DeployStore,
    backend: &Arc<dyn ComputeBackend>,
) -> Result<(), String> {
    // The workload: a tiny HTTP responder on :8090 (alpine busybox `nc -lk -e`; it ships `nc` but
    // not `httpd`) that starts only after a delay. `/healthz` answers 200 while `/www/healthz`
    // exists and 503 otherwise; every other path answers the app's body. The handler is passed in
    // an env var and written to `/www`, a per-workload tmpfs (the hardened root is read-only).
    let handler = "read -r method path rest; case \"$path\" in \
         /healthz) if [ -f /www/healthz ]; then \
           printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 3\\r\\nConnection: close\\r\\n\\r\\nok\\n'; \
         else \
           printf 'HTTP/1.1 503 Service Unavailable\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n'; \
         fi;; \
         *) printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 12\\r\\nConnection: close\\r\\n\\r\\nhello-ready\\n';; \
         esac";
    let script = format!(
        "sleep {BIND_DELAY_SECS}; printf '%s\\n' \"$HANDLER\" > /www/handler.sh; \
         echo ok > /www/healthz; exec nc -lk -p 8090 -e sh /www/handler.sh"
    );
    let mut builder = ComputeSpec::builder(RootSource::Image("alpine:3.20".into()), 1, 128, 8090)
        .entrypoint(vec!["sh".into(), "-c".into(), script])
        .env(BTreeMap::from([(
            "HANDLER".to_string(),
            handler.to_string(),
        )]))
        .ephemeral_mounts(vec![EphemeralMount::new("/www", 8)])
        .startup_grace_secs(120);
    if v.probe {
        builder = builder.readiness(
            ReadinessProbe::http("/healthz")
                .interval_secs(1)
                .timeout_secs(1),
        );
    }
    let spec = builder.build();
    spec.validate_readiness()?;
    let hash = deploy
        .put_compute_spec(&spec)
        .await
        .map_err(|e| e.to_string())?;
    deploy
        .set_compute_workload(
            ProjectRef::DEFAULT,
            &ComputeWorkload {
                version: 1,
                name: v.workload.into(),
                active: hash,
                replicas: 1,
                placement: Default::default(),
                priority: Default::default(),
            },
        )
        .await
        .map_err(|e| e.to_string())?;

    // A site whose gateway forwards everything to the compute workload.
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            v.site,
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some(v.host.into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    upstreams: std::iter::once((
                        "app".to_string(),
                        Upstream {
                            compute: Some(v.workload.into()),
                            ..Default::default()
                        },
                    ))
                    .collect(),
                    routes: vec![GatewayRoute {
                        matches: "/**".into(),
                        upstream: "app".into(),
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    let id = deploy
        .put_manifest(&Manifest::default())
        .await
        .map_err(|e| e.to_string())?;
    deploy
        .activate(ProjectRef::DEFAULT, v.site, &id)
        .await
        .map_err(|e| e.to_string())?;

    // The production reconcile loop (readiness probing + the fast readiness watch) on one node
    // offering the docker backend.
    let caps = backend.capabilities();
    let support = backend.source_support();
    let node = Node {
        id: 1,
        region: None,
        labels: BTreeMap::new(),
        free_vcpus: 8,
        free_mem_mib: 8192,
        backends: vec![
            BackendKind::new("docker", caps.isolation)
                .with_persistent_volumes(caps.persistent_volumes)
                .with_scale_to_zero(caps.scale_to_zero)
                .with_accepted_sources(support.accepted_sources)
                .with_private_registry_credential(support.private_registry_credential)
                .with_primary_source(support.primary_source),
        ],
    };
    let mut backends: BackendRegistry = BTreeMap::new();
    backends.insert("docker".into(), backend.clone());
    let reconcile = boatramp_server::spawn_compute_reconcile(
        deploy.clone(),
        backends,
        vec![node],
        BackendPolicy::default(),
        Arc::new(|| true),
        Duration::from_secs(5),
        Duration::from_secs(3600),
        None,
        None,
        None,
        None,
        BinPackTuning::default(),
    );

    // The gateway, through the public router (permissive posture: the replica is on loopback).
    let router = boatramp_server::router_with(
        deploy.clone(),
        boatramp_server::Auth::disabled(),
        boatramp_server::HandlerRuntime::disabled(),
        boatramp_server::ServerOptions {
            posture: boatramp_core::security::SecurityProfile::Dev.preset(),
            ..Default::default()
        },
    );

    let result = assertions(v, deploy, backend, &router).await;
    reconcile.abort();
    result
}

async fn assertions(
    v: Variant,
    deploy: &DeployStore,
    backend: &Arc<dyn ComputeBackend>,
    router: &axum::Router,
) -> Result<(), String> {
    // 1. Wait for the replica to be launched (the image pull may take a while).
    let mut handle: Option<InstanceHandle> = None;
    let launch_deadline = Instant::now() + Duration::from_secs(300);
    while Instant::now() < launch_deadline {
        if let Some(state) = deploy
            .list_replica_states(ProjectRef::DEFAULT, v.workload)
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .next()
        {
            eprintln!(
                "replica launched: phase={:?} readiness={:?} healthy={} endpoint={}",
                state.phase,
                state.readiness,
                state.healthy,
                state.endpoint.url()
            );
            if matches!(
                state.readiness,
                boatramp_core::compute::Readiness::LaunchFailed { .. }
            ) {
                return Err(format!("the launch failed: {:?}", state.readiness));
            }
            if state.healthy {
                return Err(
                    "the replica was ready before its app could have bound its port".into(),
                );
            }
            handle = Some(state.handle);
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let handle = handle.ok_or("the replica was never launched")?;
    let launched = Instant::now();

    // 2. Drive requests back-to-back for 15 s, starting now (while the app is still asleep): every
    //    one must end `200` with the app's body — the first is HELD across the whole not-ready
    //    window, never answered `502` — and none may be served before the app binds its port. (One
    //    client: the toy `nc` server takes one connection at a time with a tiny listen backlog, so a
    //    burst of parallel requests would be refused by the server itself, not the platform.)
    let mut first_served: Option<Instant> = None;
    let mut held = 0usize;
    let mut served = 0usize;
    while launched.elapsed() < Duration::from_secs(15) {
        let started = Instant::now();
        let response = router.clone().oneshot(get_root(v.host)).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&body).into_owned();
        let done = Instant::now();
        if status != StatusCode::OK {
            return Err(format!(
                "a request got {status} (body {body:?}) {:?} after launch — it must be held until \
                 the replica is ready, never failed",
                done.duration_since(launched)
            ));
        }
        if !body.contains("hello-ready") {
            return Err(format!("a request was not served by the app: {body:?}"));
        }
        if done.duration_since(started) > Duration::from_secs(1) {
            held += 1;
        }
        served += 1;
        first_served.get_or_insert(done);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let first_served = first_served.ok_or("no request completed")?;
    if first_served.duration_since(launched) < Duration::from_secs(BIND_DELAY_SECS - 2) {
        return Err(format!(
            "a request was served {:?} after launch, before the app could have bound its port",
            first_served.duration_since(launched)
        ));
    }
    if held == 0 {
        return Err("no request was held — the not-ready window was never exercised".into());
    }
    if served < 5 {
        return Err(format!("only {served} requests were served"));
    }

    if !v.probe {
        return Ok(());
    }
    // 3. Make the probe fail: the replica must leave the pool (`healthy: false`).
    exec(backend, &handle, "rm -f /www/healthz").await?;
    wait_healthy(v, deploy, false, Duration::from_secs(30)).await?;
    // 4. Restore it: the replica comes back.
    exec(backend, &handle, "echo ok > /www/healthz").await?;
    wait_healthy(v, deploy, true, Duration::from_secs(30)).await?;
    let response = router.clone().oneshot(get_root(v.host)).await.unwrap();
    if response.status() != StatusCode::OK {
        return Err(format!(
            "the restored replica is not served: {}",
            response.status()
        ));
    }
    Ok(())
}

/// `GET /` for the site, as the serve loop hands it to the router (with the peer address).
fn get_root(host: &str) -> Request<Body> {
    let mut request = Request::builder()
        .uri("/")
        .header(header::HOST, host)
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            40000,
        ))));
    request
}

async fn exec(
    backend: &Arc<dyn ComputeBackend>,
    handle: &InstanceHandle,
    script: &str,
) -> Result<(), String> {
    let out = backend
        .exec(handle, &["sh".into(), "-c".into(), script.into()], None)
        .await
        .map_err(|e| format!("exec {script:?}: {e}"))?;
    if out.exit_code != 0 {
        return Err(format!("exec {script:?} exited {}", out.exit_code));
    }
    Ok(())
}

async fn wait_healthy(
    v: Variant,
    deploy: &DeployStore,
    want: bool,
    within: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        let healthy = deploy
            .list_replica_states(ProjectRef::DEFAULT, v.workload)
            .await
            .map_err(|e| e.to_string())?
            .first()
            .is_some_and(|s| s.healthy);
        if healthy == want {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(format!(
        "the replica never became healthy={want} within {within:?}"
    ))
}
