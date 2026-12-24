//! Live gates: **handler-declared triggers, deploy-granted** (owner decision 2026-12-21).
//!
//! The `triggers-sdk` guest (and its TypeScript twin `triggers-js`) declares a cron, a queue, a
//! blob and a webhook trigger on its one `POST /` handler, which admits only host-fired requests
//! (`authorize = "trigger"`) and counts each delivery in `kv` under `hits-<kind>` — the kind being
//! the host's SEALED provenance marker. Through the real router + engine + scheduler:
//!
//! - **per kind** (`cron`, `queue`, `blob`, `webhook`): a deploy that grants the triggers
//!   registers them, and each fires the component with its own provenance;
//! - **lifecycle**: a deploy that does not grant every declared trigger is refused (naming the
//!   exact grants) and registers nothing; an operator cannot write a `decl-` trigger; an `invoke`
//!   call is refused by `authorize = "trigger"`; deploying a version that declares nothing
//!   unregisters the deploy-managed triggers; a rollback re-applies the target version's set
//!   (refused when the current config does not grant it); removing the function unregisters all.
//!
//! The Rust guest is a committed fixture (`just build-fixtures`); the JS twin is built at run time
//! into `BOATRAMP_JS_SDK_FIXTURES` (CI's `live gate (js-sdk-data-plane)`), so its gates are
//! `#[ignore]`d in-tree. Waits are generous and event-driven: a contended runner is slower, never red.

#![cfg(feature = "handlers")]

#[path = "../../boatramp-handlers/tests/common/js_fixture.rs"]
mod js_fixture;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use boatramp_core::deploy::{DeployStore, sha256_hex};
use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_core::messaging::{LogMessaging, Messaging};
use boatramp_core::project::ProjectRef;
use boatramp_core::{ByteStream, PutMeta, Storage};
use boatramp_handlers::{HandlerEngine, Limits};
use boatramp_server::{Auth, HandlerRuntime, router};
use futures::StreamExt;
use tower::ServiceExt;

const TRIGGERS_SDK: &[u8] =
    include_bytes!("../../boatramp-handlers/tests/fixtures/triggers-sdk.wasm");
/// A raw ABI component (no SDK handler lines, declares nothing): the "fewer declarations"
/// version the lifecycle gate deploys over the triggers version.
const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

/// The webhook's verifying secret: the project secret store (`boatramp:<name>`) — what the guests
/// declare, and the form a multi-tenant node admits.
const SECRET_REF: &str = "boatramp:triggers-webhook";
const SECRET_NAME: &str = "triggers-webhook";
/// The replay window the guests declare (`tolerance_secs = 300`).
const TOLERANCE: u64 = 300;
/// A host env var holding a value — what a raw component's host-env webhook would read.
const SECRET_ENV: &str = "BR_TRIGGERS_WEBHOOK_SECRET";
const SECRET: &[u8] = b"declared-trigger-gate-secret";
const NAME: &str = "trig";
/// Generous on purpose: a cold component compile (the ~15 MB JS twin's first delivery; each JS test
/// took 100-235 s on a heavily loaded shared runner in CI run 51531287202) + the scheduler's tick +
/// an FS watcher warm-up. Polled, so a fast host still finishes in seconds.
const WAIT: Duration = Duration::from_secs(600);

/// A pass-through key envelope (the secret store's at-rest sealing is not under test here).
struct Clear;
#[async_trait::async_trait]
impl boatramp_core::envelope::KeyEnvelope for Clear {
    async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
        Ok(p.to_vec())
    }
    async fn unwrap(&self, c: &[u8]) -> Result<Vec<u8>, boatramp_core::envelope::EnvelopeError> {
        Ok(c.to_vec())
    }
}

struct Harness {
    app: axum::Router,
    kv: Arc<MemoryKv>,
    storage: Arc<dyn Storage>,
    messaging: Arc<dyn Messaging>,
    deploy: DeployStore,
    root: std::path::PathBuf,
    // Held so the scheduler keeps running for the harness lifetime.
    _scheduler: Box<dyn std::any::Any>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

async fn harness(tag: &str) -> Harness {
    harness_with(tag, true).await
}

/// `allow_env_secret_refs`: the single-tenant posture (a host-env webhook secret ref admitted);
/// `false` is the multi-tenant posture. Either way the guests' webhook secret lives in the
/// project's secret store (`boatramp:triggers-webhook`, set here).
async fn harness_with(tag: &str, allow_env_secret_refs: bool) -> Harness {
    // A filesystem store so blob `watch` is supported (MemStorage is not watchable).
    let root = std::env::temp_dir().join(format!("boatramp-decltrig-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let storage: Arc<dyn Storage> = Arc::new(boatramp_storage::FsStorage::new(&root));
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let messaging: Arc<dyn Messaging> = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(
        engine,
        kv.clone(),
        storage.clone(),
        None,
        Some(messaging.clone()),
    );
    runtime.set_allow_env_secret_refs(allow_env_secret_refs);
    // The operator's environment holds a value too: a multi-tenant node must never read it.
    runtime.set_env_source(Arc::new(
        boatramp_core::env::MapEnv::new().with(SECRET_ENV, "operator-secret"),
    ));
    let secrets = boatramp_core::secret_store::SecretStore::new(kv.clone(), Arc::new(Clear));
    secrets
        .set(ProjectRef::DEFAULT, SECRET_NAME, SECRET)
        .await
        .unwrap();
    runtime.set_secret_store(Arc::new(secrets));
    let scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);
    Harness {
        app,
        kv,
        storage,
        messaging,
        deploy,
        root,
        _scheduler: Box::new(scheduler),
    }
}

/// The config granting every trigger the guests declare (and the `kv` they count in).
fn full_config() -> serde_json::Value {
    serde_json::json!({
        "imports": ["wasi:keyvalue"],
        "trigger_grants": { "cron": ["* * * * *"], "queue": ["jobs"], "blob": ["uploads/*"] },
        "webhook": { "secret_env": SECRET_REF, "timestamp_tolerance_secs": TOLERANCE },
    })
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn upload(h: &Harness, component: &[u8]) -> String {
    let hash = sha256_hex(component);
    let bytes = component.to_vec();
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
    h.deploy.put_blob(&hash, stream).await.unwrap();
    hash
}

async fn deploy_fn(h: &Harness, hash: &str, config: serde_json::Value) -> (StatusCode, String) {
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/functions/{NAME}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({
                "component": hash, "config": config, "lifecycle": "independent",
            }))
            .unwrap(),
        ))
        .unwrap();
    send(&h.app, req).await
}

async fn trigger_ids(h: &Harness) -> Vec<String> {
    let req = Request::builder()
        .uri(format!("/api/functions/{NAME}/triggers"))
        .body(Body::empty())
        .unwrap();
    let (status, body) = send(&h.app, req).await;
    if status == StatusCode::NOT_FOUND {
        return Vec::new();
    }
    assert_eq!(status, StatusCode::OK, "{body}");
    let list: Vec<serde_json::Value> = serde_json::from_str(&body).unwrap();
    list.iter()
        .map(|t| t["id"].as_str().unwrap().to_string())
        .collect()
}

fn decl(ids: &[String]) -> Vec<String> {
    let mut d: Vec<String> = ids
        .iter()
        .filter(|i| i.starts_with("decl-"))
        .map(|i| i.split('-').nth(1).unwrap().to_string())
        .collect();
    d.sort();
    d
}

async fn hits(h: &Harness, kind: &str) -> u64 {
    h.kv.get(&format!("hkv/default/fn/{NAME}/hits-{kind}"))
        .await
        .unwrap()
        .and_then(|v| String::from_utf8_lossy(&v).trim().parse().ok())
        .unwrap_or(0)
}

/// Poll until `kind` was delivered at least once, running `poke` each round (a blob write, …).
async fn await_hit<F, Fut>(h: &Harness, kind: &str, mut poke: F)
where
    F: FnMut(u32) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let deadline = Instant::now() + WAIT;
    let mut i = 0;
    while Instant::now() < deadline {
        poke(i).await;
        i += 1;
        if hits(h, kind).await >= 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    panic!("the declared {kind} trigger never delivered (within {WAIT:?})");
}

/// Deploy `component` with every grant and assert the three stored declared triggers.
async fn deploy_granted(h: &Harness, component: &[u8]) {
    let hash = upload(h, component).await;
    let (status, body) = deploy_fn(h, &hash, full_config()).await;
    assert_eq!(status, StatusCode::OK, "granted deploy: {body}");
    assert_eq!(decl(&trigger_ids(h).await), ["blob", "cron", "queue"]);
}

fn hmac_hex(key: &[u8], msg: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).unwrap();
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}

/// The signature of a replay-protected webhook: HMAC over `"<ts>.<body>"`.
fn signed_at(ts: u64, body: &[u8]) -> String {
    let mut msg = format!("{ts}.").into_bytes();
    msg.extend_from_slice(body);
    hmac_hex(SECRET, &msg)
}

/// `POST /_webhooks/<NAME>` with an optional signature and timestamp header.
fn webhook_post(body: &[u8], sig: Option<&str>, ts: Option<u64>) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(format!("/_webhooks/{NAME}"));
    if let Some(s) = sig {
        b = b.header("x-boatramp-signature", s);
    }
    if let Some(ts) = ts {
        b = b.header("x-boatramp-timestamp", ts.to_string());
    }
    let mut req = b.body(Body::from(body.to_vec())).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40300))));
    req
}

/// The webhook leg shared by the single- and multi-tenant gates: the guests' declared webhook
/// verifies with the PROJECT secret, signed-timestamp mode (`"<ts>.<body>"`, `x-boatramp-timestamp`
/// within the window) delivers exactly once, and a forged, body-only, stale or untimestamped
/// request is a `401` that never reaches the guest.
async fn webhook_deliveries(h: &Harness) {
    let body = br#"{"event":"paid"}"#;
    let now = boatramp_core::time::now_unix();
    for (what, sig, ts) in [
        ("a forged signature", "00dead".to_string(), Some(now)),
        ("a body-only signature", hmac_hex(SECRET, body), Some(now)),
        (
            "a stale timestamp",
            signed_at(now - 3600, body),
            Some(now - 3600),
        ),
        ("no timestamp", signed_at(now, body), None),
        (
            "the operator's env value",
            {
                let mut m = format!("{now}.").into_bytes();
                m.extend_from_slice(body);
                hmac_hex(b"operator-secret", &m)
            },
            Some(now),
        ),
    ] {
        let (status, text) = send(&h.app, webhook_post(body, Some(&sig), ts)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{what}: {text}");
    }
    assert_eq!(
        hits(h, "webhook").await,
        0,
        "no refused request reached the guest"
    );
    let (status, text) = send(
        &h.app,
        webhook_post(body, Some(&signed_at(now, body)), Some(now)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.starts_with("webhook "), "{text}");
    assert_eq!(hits(h, "webhook").await, 1);
}

async fn cron_gate(component: &[u8], label: &str) {
    let h = harness(&format!("cron-{label}")).await;
    deploy_granted(&h, component).await;
    await_hit(&h, "cron", |_| async {}).await;
    assert_eq!(
        hits(&h, "none").await,
        0,
        "every delivery carried provenance"
    );
    println!("DECLARED TRIGGER LIVE OK [cron][{label}]");
}

async fn queue_gate(component: &[u8], label: &str) {
    let h = harness(&format!("queue-{label}")).await;
    deploy_granted(&h, component).await;
    // The function's own work queue (`default/fn/<name>/<topic>`).
    h.messaging
        .publish(&format!("default/fn/{NAME}/jobs"), b"job-1")
        .await
        .unwrap();
    await_hit(&h, "queue", |_| async {}).await;
    println!("DECLARED TRIGGER LIVE OK [queue][{label}]");
}

async fn blob_gate(component: &[u8], label: &str) {
    let h = harness(&format!("blob-{label}")).await;
    deploy_granted(&h, component).await;
    // A distinct key per round, so every write is a fresh create (FSEvents warm-up tolerant).
    let storage = h.storage.clone();
    await_hit(&h, "blob", move |i| {
        let storage = storage.clone();
        async move {
            let body: ByteStream =
                futures::stream::once(async { Ok(bytes::Bytes::from_static(b"{}")) }).boxed();
            storage
                .put(
                    &format!("hblob/default/fn/{NAME}/uploads/report-{i}.json"),
                    body,
                    PutMeta::default(),
                )
                .await
                .unwrap();
        }
    })
    .await;
    println!("DECLARED TRIGGER LIVE OK [blob][{label}]");
}

async fn webhook_gate(component: &[u8], label: &str) {
    let h = harness(&format!("webhook-{label}")).await;
    deploy_granted(&h, component).await;
    webhook_deliveries(&h).await;
    println!("DECLARED TRIGGER LIVE OK [webhook][{label}]");
}

/// The multi-tenant posture (`allow_env_secret_refs = false`):
/// - the guests' `boatramp:`-backed declared webhook deploys, and delivers in signed-timestamp mode;
/// - the declared replay window is enforced at deploy: a looser or absent
///   `timestamp_tolerance_secs` refuses the deploy (422);
/// - a RAW component (no declarations) whose webhook names a host env var is refused at deploy
///   (400) by the same one admission — the operator's environment is never reachable.
async fn multi_tenant_webhook_gate(component: &[u8], label: &str) {
    let h = harness_with(&format!("mt-webhook-{label}"), false).await;
    let hash = upload(&h, component).await;
    for (what, tolerance) in [
        ("a looser window", serde_json::json!(600)),
        ("no window", serde_json::Value::Null),
    ] {
        let mut cfg = full_config();
        cfg["webhook"]["timestamp_tolerance_secs"] = tolerance;
        let (status, body) = deploy_fn(&h, &hash, cfg).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{what}: {body}");
        assert!(
            body.contains("--webhook-timestamp-tolerance-secs 300"),
            "{what}: {body}"
        );
    }
    let (status, body) = deploy_fn(&h, &hash, full_config()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    webhook_deliveries(&h).await;
    // A raw component with a host-env webhook: refused at deploy, nothing stored.
    let raw = upload(&h, HTTP_200).await;
    for host_env in [SECRET_ENV.to_string(), format!("env:{SECRET_ENV}")] {
        let req = Request::builder()
            .method("PUT")
            .uri("/api/functions/rawhook")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "component": raw, "lifecycle": "independent",
                    "config": { "webhook": { "secret_env": host_env } },
                }))
                .unwrap(),
            ))
            .unwrap();
        let (status, body) = send(&h.app, req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{host_env}: {body}");
        assert!(body.contains("multi-tenant posture"), "{body}");
    }
    assert!(
        h.deploy
            .get_function(ProjectRef::DEFAULT, "rawhook")
            .await
            .unwrap()
            .is_none(),
        "a refused deploy stores nothing"
    );
    println!("DECLARED TRIGGER LIVE OK [webhook-multi-tenant][{label}]");
}

async fn lifecycle_gate(component: &[u8], label: &str) {
    let h = harness(&format!("life-{label}")).await;
    let hash = upload(&h, component).await;

    // 1) Nothing granted: refused, naming every grant; nothing registered, no function.
    let (status, body) =
        deploy_fn(&h, &hash, serde_json::json!({"imports": ["wasi:keyvalue"]})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    for hint in [
        "--grant-trigger 'cron:* * * * *'",
        "--grant-trigger queue:jobs",
        "--grant-trigger blob:uploads/",
        "--webhook-secret-env boatramp:triggers-webhook --webhook-timestamp-tolerance-secs 300",
    ] {
        assert!(body.contains(hint), "{hint} missing from: {body}");
    }
    assert!(trigger_ids(&h).await.is_empty());
    // A grant for another target is not a grant for this one.
    let mut partial = full_config();
    partial["trigger_grants"]["queue"] = serde_json::json!(["other"]);
    let (status, body) = deploy_fn(&h, &hash, partial).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        body.contains("queue jobs is declared but not granted"),
        "{body}"
    );

    // A cron grant is an EXACT schedule (`*` is cron syntax, never a wildcard): neither another
    // schedule nor a lone `*` grants the declared `* * * * *`.
    for other in ["*/5 * * * *", "*"] {
        let mut cfg = full_config();
        cfg["trigger_grants"]["cron"] = serde_json::json!([other]);
        let (status, body) = deploy_fn(&h, &hash, cfg).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{other}: {body}");
        assert!(
            body.contains("cron * * * * * is declared but not granted"),
            "{body}"
        );
    }
    // 2) Everything granted: registered.
    let (status, body) = deploy_fn(&h, &hash, full_config()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let triggers_version = serde_json::from_str::<serde_json::Value>(&body).unwrap()["active"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(decl(&trigger_ids(&h).await), ["blob", "cron", "queue"]);
    // A redeploy of the same set is a no-op (ids are deterministic).
    let before = trigger_ids(&h).await;
    assert_eq!(deploy_fn(&h, &hash, full_config()).await.0, StatusCode::OK);
    assert_eq!(trigger_ids(&h).await, before);

    // 3) An operator cannot write or delete a deploy-managed trigger.
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/functions/{NAME}/triggers/decl-cron-forged"))
        .header("content-type", "application/json")
        .body(Body::from(r#"{"type":"cron","schedule":"* * * * *"}"#))
        .unwrap();
    assert_eq!(send(&h.app, req).await.0, StatusCode::BAD_REQUEST);
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/functions/{NAME}/triggers/{}", before[0]))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&h.app, req).await.0, StatusCode::BAD_REQUEST);

    // 4) `authorize = "trigger"`: an invoke call (no host provenance; a forged header is sealed
    //    away) is refused before the handler body runs.
    let mut invoke = Request::builder()
        .method("POST")
        .uri(format!("/api/functions/{NAME}/invoke"))
        .header("x-boatramp-trigger", "cron")
        .body(Body::empty())
        .unwrap();
    invoke
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40301))));
    let (status, body) = send(&h.app, invoke).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    // (A body run without host provenance would count `hits-none`; the granted cron may
    // legitimately have fired meanwhile, so only `none` is asserted.)
    assert_eq!(
        hits(&h, "none").await,
        0,
        "the body never ran for the invoke call"
    );

    // 5) A version that declares nothing: its deploy unregisters the deploy-managed triggers.
    let raw = upload(&h, HTTP_200).await;
    let (status, body) = deploy_fn(&h, &raw, full_config()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        decl(&trigger_ids(&h).await).is_empty(),
        "removal unregisters"
    );

    // 6) Rollback re-applies the target version's declarations (granted by the current config)…
    let rollback = |to: &str| {
        Request::builder()
            .method("POST")
            .uri(format!("/api/functions/{NAME}/rollback"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({ "to": to }).to_string()))
            .unwrap()
    };
    let (status, body) = send(&h.app, rollback(&triggers_version)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(decl(&trigger_ids(&h).await), ["blob", "cron", "queue"]);
    // …and back to the version without them.
    let (status, body) = send(&h.app, rollback(&raw)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(decl(&trigger_ids(&h).await).is_empty());
    // A config that no longer grants them refuses the rollback (never a stale grant).
    let (status, body) =
        deploy_fn(&h, &raw, serde_json::json!({"imports": ["wasi:keyvalue"]})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = send(&h.app, rollback(&triggers_version)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(decl(&trigger_ids(&h).await).is_empty());

    // 7) Drift self-heals: the scheduler's resync re-registers a deploy-managed trigger removed
    //    behind its back, and removes one written behind its back.
    deploy_granted(&h, component).await;
    let ids = trigger_ids(&h).await;
    let victim = ids
        .iter()
        .find(|i| i.starts_with("decl-queue-"))
        .unwrap()
        .clone();
    h.deploy
        .delete_trigger(ProjectRef::DEFAULT, NAME, &victim)
        .await
        .unwrap();
    let stray = boatramp_core::function::FunctionTrigger {
        id: "decl-cron-stray".into(),
        kind: boatramp_core::function::TriggerKind::Cron {
            schedule: "0 0 1 1 *".into(),
            overlap: Default::default(),
        },
        last_fired_minute: None,
    };
    h.deploy
        .put_trigger(ProjectRef::DEFAULT, NAME, &stray)
        .await
        .unwrap();
    let deadline = Instant::now() + WAIT;
    loop {
        let now = trigger_ids(&h).await;
        if now.contains(&victim) && !now.iter().any(|i| i == "decl-cron-stray") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the resync never healed the drift: {now:?}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // 8) Removing the function unregisters everything.
    deploy_granted(&h, component).await;
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/functions/{NAME}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&h.app, req).await.0, StatusCode::NO_CONTENT);
    assert!(trigger_ids(&h).await.is_empty());
    println!("DECLARED TRIGGER LIVE OK [lifecycle][{label}]");
}

macro_rules! gates {
    ($($gate:ident => $rust:ident, $js:ident;)*) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $rust() {
            $gate(TRIGGERS_SDK, "rust-sdk").await;
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "needs the JS SDK components built (BOATRAMP_JS_SDK_FIXTURES)"]
        async fn $js() {
            let component = js_fixture::js_sdk_fixture("triggers-js");
            $gate(&component, "js-sdk").await;
        }
    )*};
}

gates! {
    cron_gate => declared_cron_trigger_fires_rust_sdk, declared_cron_trigger_fires_js_sdk;
    queue_gate => declared_queue_trigger_fires_rust_sdk, declared_queue_trigger_fires_js_sdk;
    blob_gate => declared_blob_trigger_fires_rust_sdk, declared_blob_trigger_fires_js_sdk;
    webhook_gate => declared_webhook_trigger_fires_rust_sdk, declared_webhook_trigger_fires_js_sdk;
    multi_tenant_webhook_gate => declared_webhook_multi_tenant_rust_sdk, declared_webhook_multi_tenant_js_sdk;
    lifecycle_gate => declared_triggers_are_deploy_granted_rust_sdk, declared_triggers_are_deploy_granted_js_sdk;
}
