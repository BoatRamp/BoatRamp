//! **Live gate: the durable RUN capability driven by an SDK guest** (PLAN-first-party-ergonomic-sdk
//! P3, the `run` acceptance; PLAN-run-streaming P1).
//!
//! A REAL engine (run posture ON) + the REAL `router()` + a REAL durable messaging backend serve the
//! compiled `run-emitter` guest (`examples/handlers/run-emitter`, written on `boatramp_sdk::run`) as
//! a site route handler granted `run`. Through HTTP it proves, end to end:
//!
//! - **emit + attach**: `POST /runs` creates a run and emits three `progress` events and a `result`;
//!   `GET /runs/:id` attaches and reads them back in `seq` order, ending after the terminal event;
//! - **lossless resume**: `GET /runs/:id?after=2` returns exactly the events after `seq` 2;
//! - **cancel is a typed stop signal**: a held run (`POST /runs?hold`) is cancelled; its status is
//!   `cancelled`, and a further emit returns the SDK's stop signal (`RunError::Cancelled`), never an
//!   error the emitter would retry;
//! - **fencing**: a fabricated run id is `404` (the host composes the key from the caller's scope);
//! - **posture OFF**: the same guest on an engine with the run posture off is refused (`500` from
//!   `access-denied`), so the gate cannot pass on a host that never served the capability.
//!
//! The JS twin (`examples/handlers/run-emitter-js`) runs the SAME gate in CI's `live gate
//! (js-sdk-data-plane)` (it needs the built component, `BOATRAMP_JS_SDK_FIXTURES`). Prints
//! `RUN SDK LIVE OK [<label>]`.

#![cfg(feature = "run-streaming")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use boatramp_core::config::{DeployConfig, HandlerConfig, HandlersSiteConfig, SiteConfig};
use boatramp_core::deploy::{DeployStore, FileEntry, Manifest, sha256_hex};
use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_core::messaging::{LogMessaging, Messaging};
use boatramp_core::project::ProjectRef;
use boatramp_core::{ByteStream, Storage};
use boatramp_server::{Auth, HandlerRuntime, router};
use boatramp_storage::FsStorage;
use futures::StreamExt;
use tower::ServiceExt;

#[path = "../../boatramp-handlers/tests/common/js_fixture.rs"]
mod js_fixture;

const RUN_EMITTER: &[u8] =
    include_bytes!("../../boatramp-handlers/tests/fixtures/run-emitter.wasm");
const SITE: &str = "runs";

async fn live_app(component: &[u8], label: &str, posture: bool) -> axum::Router {
    let dir = std::env::temp_dir().join(format!(
        "br-run-sdk-live-{label}-{posture}-{}",
        std::process::id()
    ));
    let storage: Arc<dyn Storage> = Arc::new(FsStorage::new(dir));
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let hash = sha256_hex(component);
    let owned = bytes::Bytes::copy_from_slice(component);
    let stream: ByteStream = futures::stream::once(async move { Ok(owned) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "handlers/runs.wasm".to_string(),
        FileEntry {
            hash,
            size: component.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let handler = |route: &str| HandlerConfig {
        verify_caller: None,
        no_secrets: false,
        secrets: Vec::new(),
        tenancy: None,
        token_claims: None,
        route: route.to_string(),
        methods: Vec::new(),
        component: "handlers/runs.wasm".to_string(),
        imports: vec!["run".to_string()],
        streaming: false,
        limits: None,
        env: BTreeMap::new(),
        invoke_targets: Vec::new(),
        stats_topics: Vec::new(),
        tenant_secret_names: Vec::new(),
        upload_containers: Vec::new(),
        blobstore_containers: Vec::new(),
        egress_allowlist: Vec::new(),
        dynamic_egress_hosts: Vec::new(),
        dns_publish_zones: Vec::new(),
        dynamic_dns_zones: Vec::new(),
        dns_publish_ns_targets: Vec::new(),
    };
    let config = DeployConfig {
        handlers: vec![handler("/runs"), handler("/runs/**")],
        ..Default::default()
    };
    let manifest = Manifest {
        files,
        config,
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, SITE, &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            SITE,
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .allow_imports(vec!["run".to_string()])
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let mq_kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
    let messaging: Arc<dyn Messaging> = Arc::new(LogMessaging::new(storage.clone(), mq_kv));
    let engine = boatramp_handlers::HandlerEngine::new(boatramp_handlers::Limits::default(), 16)
        .unwrap()
        .with_run_streaming(posture);
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, Some(messaging));
    router(deploy, Auth::disabled(), runtime)
}

async fn call(app: &axum::Router, method: &str, path: &str) -> (StatusCode, String) {
    let mut req = Request::builder()
        .method(method)
        .uri(format!("/_sites/{SITE}{path}"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn run_gate(component: &[u8], label: &str) {
    let app = live_app(component, label, true).await;

    // Emit + attach: three progress events and the terminal result, in seq order.
    let (status, id) = call(&app, "POST", "/runs").await;
    assert_eq!(status, StatusCode::OK, "{id}");
    let id = id.trim().to_string();
    assert!(!id.is_empty());
    let (status, events) = call(&app, "GET", &format!("/runs/{id}")).await;
    assert_eq!(status, StatusCode::OK, "{events}");
    let lines: Vec<&str> = events.lines().collect();
    assert_eq!(lines.len(), 4, "{events}");
    for (i, step) in (1..=3).enumerate() {
        assert!(
            lines[i].ends_with(&format!("progress {{\"step\":{step}}}")),
            "{events}"
        );
    }
    assert!(lines[3].ends_with("result {\"done\":true}"), "{events}");
    let seqs: Vec<u64> = lines
        .iter()
        .map(|l| l.split(' ').next().unwrap().parse().unwrap())
        .collect();
    assert!(
        seqs.windows(2).all(|w| w[0] < w[1]),
        "monotonic seq: {seqs:?}"
    );

    // Lossless resume after a seq.
    let (_, resumed) = call(&app, "GET", &format!("/runs/{id}?after={}", seqs[1])).await;
    assert_eq!(resumed.lines().collect::<Vec<_>>(), lines[2..].to_vec());

    // The concluded run refuses a further emit with the typed stop signal.
    let (_, late) = call(&app, "POST", &format!("/runs/{id}/emit")).await;
    assert!(late.starts_with("stop:"), "{late}");
    let (_, st) = call(&app, "GET", &format!("/runs/{id}/status")).await;
    assert_eq!(st, "ended");

    // Cancel a held run: status cancelled, and an emit is the stop signal.
    let (_, held) = call(&app, "POST", "/runs?hold").await;
    let held = held.trim().to_string();
    let (_, st) = call(&app, "GET", &format!("/runs/{held}/status")).await;
    assert_eq!(st, "active");
    let (status, _) = call(&app, "POST", &format!("/runs/{held}/cancel")).await;
    assert_eq!(status, StatusCode::OK);
    let (_, st) = call(&app, "GET", &format!("/runs/{held}/status")).await;
    assert_eq!(st, "cancelled");
    let (_, late) = call(&app, "POST", &format!("/runs/{held}/emit")).await;
    assert!(late.starts_with("stop:"), "{late}");
    let (_, events) = call(&app, "GET", &format!("/runs/{held}")).await;
    assert!(
        events
            .lines()
            .last()
            .is_some_and(|l| l.contains(" cancelled ")),
        "{events}"
    );

    // A fabricated id is not found.
    let (status, _) = call(&app, "GET", "/runs/r-fabricated-0000/status").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Posture OFF: the same guest is refused.
    let off = live_app(component, label, false).await;
    let (status, _) = call(&off, "POST", "/runs").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    println!(
        "RUN SDK LIVE OK [{label}]: emit + attach in seq order, lossless resume, typed stop signal \
         on a concluded and a cancelled run, fabricated id 404, posture-off refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_sdk_emit_attach_resume_cancel() {
    run_gate(RUN_EMITTER, "rust-sdk").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs the JS SDK components built (BOATRAMP_JS_SDK_FIXTURES)"]
async fn run_sdk_emit_attach_resume_cancel_js_sdk() {
    let component = js_fixture::js_sdk_fixture("run-emitter-js");
    run_gate(&component, "js-sdk").await;
}
