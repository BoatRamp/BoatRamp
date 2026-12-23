//! Acceptance gates for the handler SDK (PLAN-first-party-ergonomic-sdk P1), through the real
//! `router()` with the real engine and the SDK-built fixture components
//! (`crates/boatramp-handlers/tests/fixtures/{orders,sql-counter}.wasm`, built and stamped by
//! `boatramp function build` — `just build-fixtures`).
//!
//! - **Refused deploy (D3).** `orders` uses a correlated roll-up, so its *derived* `requires` names
//!   `orm-subquery`; `sql-counter` uses no optional feature, so it requires nothing. On a host built
//!   WITHOUT the `orm-subquery` cargo feature the real admission paths — a site route's activation
//!   pre-check and a top-level `PUT /api/functions/{name}` — refuse `orders` (naming the token) and
//!   accept `sql-counter`; on a host WITH it both are accepted. The no-`orm-subquery` build is the
//!   CI job `sdk-requires-admission` (`--features handlers`, nothing else).
//! - **The `orders` example end to end**: multi-route dispatch, `verify_caller` + `caller =
//!   required` + `authorize = "role(staff)"` (401/403 before the handler body), the typed table
//!   (insert / select with a roll-up / update), and a streamed (SSE) route — on SQLite.
//!
//! The host-generic halves of the `requires` admission (rollback / alias re-checks, site alias,
//! the bounded manifest read) live in `tests/requires_admission.rs` — ONE suite; this file keeps
//! what the SDK adds: requires DERIVED by `function build`, served through the real lanes.

#![cfg(feature = "handlers")]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use boatramp_core::ByteStream;
use boatramp_core::config::{DeployConfig, HandlerConfig, HandlersSiteConfig, SiteConfig};
use boatramp_core::deploy::{DeployStore, FileEntry, Manifest, sha256_hex};
use boatramp_core::kv::MemoryKv;
use boatramp_core::project::ProjectRef;
use boatramp_handlers::{HandlerEngine, Limits};
use boatramp_server::{Auth, HandlerRuntime, router};
use boatramp_storage::FsStorage;
use futures::StreamExt;
use tower::ServiceExt;

const ORDERS: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/orders.wasm");
const SQL_COUNTER: &[u8] =
    include_bytes!("../../boatramp-handlers/tests/fixtures/sql-counter.wasm");

struct Host {
    app: axum::Router,
    deploy: DeployStore,
    // Read only by the `orders` end-to-end gate (orm-subquery + oidc builds).
    #[cfg_attr(not(all(feature = "orm-subquery", feature = "oidc")), allow(dead_code))]
    sql: Arc<dyn boatramp_core::sql::SqlBackends>,
    dir: std::path::PathBuf,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn host(tag: &str, env: Option<(&str, String)>) -> Host {
    let dir = std::env::temp_dir().join(format!("br-sdk-accept-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let storage = Arc::new(FsStorage::new(dir.join("blobs")));
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let sql: Arc<dyn boatramp_core::sql::SqlBackends> =
        Arc::new(boatramp_storage::LibsqlSqlBackends::local(dir.join("sql")));
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, Some(sql.clone()), None);
    if let Some((name, value)) = env {
        runtime.set_env_source(Arc::new(
            boatramp_core::env::MapEnv::new().with(name, value),
        ));
    }
    let app = router(deploy.clone(), Auth::disabled(), runtime);
    Host {
        app,
        deploy,
        sql,
        dir,
    }
}

async fn put_blob(deploy: &DeployStore, bytes: &'static [u8]) -> String {
    let hash = sha256_hex(bytes);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(bytes)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    hash
}

fn handler(json: serde_json::Value) -> HandlerConfig {
    serde_json::from_value(json).expect("a HandlerConfig")
}

/// Store a deployment of `component` serving `handlers` on `site` (not yet activated) and the
/// site's handler config; returns the deployment id.
async fn stage_site(
    deploy: &DeployStore,
    site: &str,
    component: &'static [u8],
    handlers: Vec<HandlerConfig>,
    tenancy: boatramp_core::tenancy::Tenancy,
) -> String {
    let hash = put_blob(deploy, component).await;
    let mut files = BTreeMap::new();
    files.insert(
        "app.wasm".to_string(),
        FileEntry {
            hash,
            size: component.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers,
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            site,
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .allow_imports(vec!["sql".to_string()])
                        .tenancy(Some(tenancy))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    id
}

fn request(method: &str, uri: &str, body: Body) -> Request<Body> {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    req
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// The fixtures carry the derived (stamped) `requires` the admission reads.
#[test]
fn the_fixtures_carry_their_derived_requires() {
    assert_eq!(
        boatramp_server::component_requires(ORDERS),
        ["orm-own-pref", "orm-subquery", "streaming"]
    );
    assert!(boatramp_server::component_requires(SQL_COUNTER).is_empty());
}

/// A top-level function deploy is admitted iff the host implements everything the component's
/// derived `requires` names.
#[tokio::test]
async fn function_deploy_admission_follows_the_derived_requires() {
    let h = host("fn", None);
    for (name, bytes) in [("orders", ORDERS), ("counter", SQL_COUNTER)] {
        let hash = put_blob(&h.deploy, bytes).await;
        let body = serde_json::json!({
            "component": hash,
            "config": {},
            "lifecycle": "independent",
        });
        let (status, text) = send(
            &h.app,
            request(
                "PUT",
                &format!("/api/functions/{name}"),
                Body::from(body.to_string()),
            ),
        )
        .await;
        let refused = name == "orders" && !cfg!(feature = "orm-subquery");
        if refused {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{name}: {text}");
            assert!(text.contains("orm-subquery"), "{name}: {text}");
            assert!(
                h.deploy
                    .get_function(ProjectRef::DEFAULT, name)
                    .await
                    .unwrap()
                    .is_none(),
                "a refused function is never stored"
            );
        } else {
            assert_eq!(status, StatusCode::OK, "{name}: {text}");
        }
    }
    println!(
        "SDK REQUIRES ADMISSION (function lane, orm-subquery={}) OK",
        cfg!(feature = "orm-subquery")
    );
}

/// A site route's activation is admitted iff the host implements everything the routed
/// component's derived `requires` names.
#[tokio::test]
async fn route_activation_admission_follows_the_derived_requires() {
    let h = host("route", None);
    for (site, bytes) in [("orders", ORDERS), ("counter", SQL_COUNTER)] {
        let id = stage_site(
            &h.deploy,
            site,
            bytes,
            vec![handler(serde_json::json!({
                "route": "/**",
                "component": "app.wasm",
                "imports": ["sql"],
            }))],
            boatramp_core::tenancy::Tenancy::Disabled,
        )
        .await;
        let (status, text) = send(
            &h.app,
            request(
                "POST",
                &format!("/api/sites/{site}/deployments/{id}/activate"),
                Body::empty(),
            ),
        )
        .await;
        let refused = site == "orders" && !cfg!(feature = "orm-subquery");
        if refused {
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{site}: {text}");
            assert!(text.contains("orm-subquery"), "{site}: {text}");
            assert_eq!(
                h.deploy
                    .current_id(ProjectRef::DEFAULT, site)
                    .await
                    .unwrap(),
                None,
                "a refused deployment never activates"
            );
        } else {
            assert_eq!(status, StatusCode::NO_CONTENT, "{site}: {text}");
        }
    }
    println!(
        "SDK REQUIRES ADMISSION (route lane, orm-subquery={}) OK",
        cfg!(feature = "orm-subquery")
    );
}

/// Handler-declared triggers are registered only by a top-level FUNCTION deploy (deploy-granted):
/// a site route's activation refuses a component that declares any, rather than silently
/// ignoring them (its triggers are the site config).
#[tokio::test]
async fn a_site_route_refuses_a_component_that_declares_triggers() {
    const TRIGGERS_SDK: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/triggers-sdk.wasm");
    let h = host("site-triggers", None);
    let id = stage_site(
        &h.deploy,
        "events",
        TRIGGERS_SDK,
        vec![handler(serde_json::json!({
            "route": "/**",
            "component": "app.wasm",
            "imports": ["sql"],
        }))],
        boatramp_core::tenancy::Tenancy::Disabled,
    )
    .await;
    let (status, text) = send(
        &h.app,
        request(
            "POST",
            &format!("/api/sites/events/deployments/{id}/activate"),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert!(text.contains("declares triggers"), "{text}");
    assert!(text.contains("boatramp function"), "{text}");
    assert_eq!(
        h.deploy
            .current_id(ProjectRef::DEFAULT, "events")
            .await
            .unwrap(),
        None,
        "a refused deployment never activates"
    );
    println!("SDK DECLARED TRIGGERS (site lane refused) OK");
}

/// The `orders` SDK example served end to end.
#[cfg(all(feature = "orm-subquery", feature = "oidc"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sdk_orders_example_serves_end_to_end() {
    use base64::Engine;
    use ed25519_dalek::Signer;

    const ISS: &str = "https://idp.test";
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let jwks = serde_json::json!({ "keys": [ {
        "kty": "OKP", "crv": "Ed25519", "kid": "app",
        "x": b64(key.verifying_key().as_bytes()),
    } ] })
    .to_string();
    let token = |sub: &str, role: &str| {
        let header = b64(br#"{"alg":"EdDSA","typ":"JWT","kid":"app"}"#);
        let payload = b64(serde_json::json!({
            "iss": ISS, "exp": 4_102_444_800_i64, "sub": sub, "role": role, "tid": sub,
        })
        .to_string()
        .as_bytes());
        let input = format!("{header}.{payload}");
        format!("{input}.{}", b64(&key.sign(input.as_bytes()).to_bytes()))
    };

    let h = host("orders", Some(("ORDERS_JWKS", jwks)));
    let verify = serde_json::json!({ "issuer": ISS, "jwks_env": "ORDERS_JWKS" });
    let route = |route: &str, methods: &[&str], verify_caller: bool, streaming: bool| {
        let mut v = serde_json::json!({
            "route": route,
            "methods": methods,
            "component": "app.wasm",
            "imports": ["sql"],
            "streaming": streaming,
        });
        if verify_caller {
            v["verify_caller"] = verify.clone();
        }
        handler(v)
    };
    let id = stage_site(
        &h.deploy,
        "shop",
        ORDERS,
        vec![
            route("/orders", &["GET"], false, false),
            route("/orders", &["POST"], true, false),
            route("/orders/*", &["GET"], false, false),
            route("/orders/*/lines", &["POST"], false, false),
            route("/orders/*/pay", &["POST"], true, false),
            route("/orders/*/events", &["GET"], false, true),
        ],
        boatramp_core::tenancy::Tenancy::Disabled,
    )
    .await;
    let (status, text) = send(
        &h.app,
        request(
            "POST",
            &format!("/api/sites/shop/deployments/{id}/activate"),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "activate: {text}");

    let call = |method: &str, path: &str, bearer: Option<String>, body: &str| {
        let mut req = request(
            method,
            &format!("/_sites/shop{path}"),
            Body::from(body.to_owned()),
        );
        if let Some(t) = bearer {
            req.headers_mut().insert(
                header::AUTHORIZATION,
                format!("Bearer {t}").parse().unwrap(),
            );
        }
        send(&h.app, req)
    };
    let alice = token("alice", "customer");
    let staff = token("sam", "staff");

    // `caller = required` on a verify_caller route: no bearer is refused by the host (401) before
    // the guest runs; a verified caller creates an order it owns.
    let (s, _) = call("POST", "/orders", None, r#"{"total": 12.5}"#).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, body) = call("POST", "/orders", Some(alice.clone()), r#"{"total": 12.5}"#).await;
    assert_eq!(s, StatusCode::CREATED, "{body}");
    let order: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(order["customer"], "alice");
    assert_eq!(order["status"], "open");
    let id = order["id"].as_i64().unwrap();
    // A malformed body is the handler's 400, not a 500.
    let (s, _) = call("POST", "/orders", Some(alice.clone()), "not json").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Multi-route dispatch inside the one component.
    let (s, _) = call(
        "POST",
        &format!("/orders/{id}/lines"),
        None,
        r#"{"sku": "A-1"}"#,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(
        "POST",
        &format!("/orders/{id}/lines"),
        None,
        r#"{"sku": "B-2"}"#,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, body) = call("GET", &format!("/orders/{id}"), None, "").await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["id"],
        id
    );
    let (s, _) = call("GET", "/orders/9999", None, "").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // The typed select with the correlated roll-up (`orm-subquery`).
    let (s, body) = call("GET", "/orders", None, "").await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let list: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(list[0]["lines"], 2, "{body}");

    // `authorize = "role(staff)"`: a verified non-staff caller is 403 before the handler body (the
    // order stays open); staff pays it.
    let (s, _) = call("POST", &format!("/orders/{id}/pay"), Some(alice), "").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, body) = call("GET", &format!("/orders/{id}"), None, "").await;
    assert!(body.contains(r#""status":"open""#), "{body}");
    let (s, body) = call("POST", &format!("/orders/{id}/pay"), Some(staff), "").await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (_, body) = call("GET", "/orders?status=paid", None, "").await;
    assert!(body.contains(r#""status":"paid""#), "{body}");

    // The streamed route: server-sent events written by the handler.
    let (s, body) = call("GET", &format!("/orders/{id}/events"), None, "").await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        "event: status\ndata: paid\n\nevent: line\ndata: A-1\n\nevent: line\ndata: B-2\n\n\
         event: end\ndata: \n\n"
    );
    // `own_first` (orm-own-pref): a base-vs-override read on a site with in-site tenancy — the host
    // resolves the caller's own tenant from the verified token (`tid`) and ranks its rows first;
    // another tenant's override never appears.
    let tenancy: boatramp_core::tenancy::Tenancy = serde_json::from_value(serde_json::json!({
        "mode": "scoped",
        "column": "tenant_id",
        "sources": [{"kind": "token", "claim": "tid"}],
        "read": "own_or_null",
        "write": "own",
    }))
    .unwrap();
    let mut settings = route("/settings", &["GET"], false, false);
    settings.token_claims = Some(serde_json::from_value(verify.clone()).unwrap());
    let id = stage_site(&h.deploy, "cfg", ORDERS, vec![settings], tenancy).await;
    let (status, text) = send(
        &h.app,
        request(
            "POST",
            &format!("/api/sites/cfg/deployments/{id}/activate"),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "activate cfg: {text}");
    {
        // Seed the site's database out of band: shared base rows (NULL tenant) and two tenants'
        // overrides of `theme`.
        let db = h.sql.database("default", "cfg", "").await.unwrap();
        let mut tx = db.begin().await.unwrap();
        tx.execute(
            "CREATE TABLE settings (tenant_id TEXT, key TEXT NOT NULL, value TEXT NOT NULL)",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "INSERT INTO settings (tenant_id, key, value) VALUES \
             (NULL, 'theme', 'light'), (NULL, 'lang', 'en'), \
             ('alice', 'theme', 'dark'), ('zed', 'theme', 'neon'), ('zed', 'lang', 'fr')",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let get_settings = |bearer: Option<String>| {
        let mut req = request("GET", "/_sites/cfg/settings", Body::empty());
        if let Some(t) = bearer {
            req.headers_mut().insert(
                header::AUTHORIZATION,
                format!("Bearer {t}").parse().unwrap(),
            );
        }
        send(&h.app, req)
    };
    let (s, body) = get_settings(Some(token("alice", "customer"))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!([
            {"key": "lang", "value": "en"},
            {"key": "theme", "value": "dark"},
        ]),
        "alice's own override wins, the base fills the rest, zed's rows never appear"
    );
    let (s, body) = get_settings(Some(token("bob", "customer"))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).unwrap(),
        serde_json::json!([
            {"key": "lang", "value": "en"},
            {"key": "theme", "value": "light"},
        ]),
        "a tenant with no overrides reads the base"
    );
    println!("SDK ORDERS E2E OK");
}
