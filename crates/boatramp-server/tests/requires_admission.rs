//! The deploy-time `requires` admission, through the real `router()` with the real engine: a
//! component's `boatramp:function-manifest` `requires` names capability features; every path that
//! makes a component reachable — a site route's activation, a top-level `PUT /api/functions/{name}`,
//! a function rollback / alias and a site alias — refuses `422` (naming the unmet tokens) when this
//! host build lacks one, and nothing changes. The manifest is read by a streaming, bounded scan
//! (never buffering the blob). Components are minimal wasm binaries carrying only a manifest
//! (`stamped`), or the plain `http-200` fixture (no manifest, so nothing to refuse).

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

/// A plain component with no function-manifest: nothing to refuse.
const PLAIN: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

struct Host {
    app: axum::Router,
    deploy: DeployStore,
    dir: std::path::PathBuf,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn host(tag: &str) -> Host {
    let dir = std::env::temp_dir().join(format!("br-requires-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let storage = Arc::new(FsStorage::new(dir.join("blobs")));
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);
    Host { app, deploy, dir }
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

/// A real component (the `http-200` fixture) that ALSO carries a manifest needing `orm-subquery` —
/// refused exactly on a host built without it, and served (it compiles) on one with it. The
/// manifest custom section is appended at the top level of the component binary.
fn needs_subquery() -> &'static [u8] {
    let section = stamped(b"{\"name\":\"x\",\"requires\":[\"orm-subquery\"]}\n");
    let mut wasm = PLAIN.to_vec();
    wasm.extend_from_slice(&section[8..]); // drop the core-module preamble, keep the section
    Box::leak(wasm.into_boxed_slice())
}

/// The admission reads exactly the manifest's `requires`.
#[test]
fn the_fixtures_carry_their_requires() {
    assert_eq!(
        boatramp_server::component_requires(needs_subquery()),
        ["orm-subquery"]
    );
    assert!(boatramp_server::component_requires(PLAIN).is_empty());
}

/// A top-level function deploy is admitted iff the host implements everything the component's
/// `requires` names.
#[tokio::test]
async fn function_deploy_admission_follows_requires() {
    let h = host("fn");
    for (name, bytes) in [("needs", needs_subquery()), ("plain", PLAIN)] {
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
        let refused = name == "needs" && !cfg!(feature = "orm-subquery");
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
        "REQUIRES ADMISSION (function lane, orm-subquery={}) OK",
        cfg!(feature = "orm-subquery")
    );
}

/// A site route's activation is admitted iff the host implements everything the routed
/// component's `requires` names.
#[tokio::test]
async fn route_activation_admission_follows_requires() {
    let h = host("route");
    for (site, bytes) in [("needs", needs_subquery()), ("plain", PLAIN)] {
        let id = stage_site(
            &h.deploy,
            site,
            bytes,
            vec![handler(serde_json::json!({
                "route": "/**",
                "component": "app.wasm",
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
        let refused = site == "needs" && !cfg!(feature = "orm-subquery");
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
        "REQUIRES ADMISSION (route lane, orm-subquery={}) OK",
        cfg!(feature = "orm-subquery")
    );
}

/// A minimal wasm binary (a core module) whose `boatramp:function-manifest` is `manifest` — all
/// the `requires` admission reads (it runs before any compile).
fn stamped(manifest: &[u8]) -> &'static [u8] {
    fn leb(mut v: usize, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }
    const NAME: &[u8] = b"boatramp:function-manifest";
    let mut body = Vec::new();
    leb(NAME.len(), &mut body);
    body.extend_from_slice(NAME);
    body.extend_from_slice(manifest);
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    wasm.push(0);
    leb(body.len(), &mut wasm);
    wasm.extend(body);
    Box::leak(wasm.into_boxed_slice())
}

/// A capability token no host build implements.
const UNMET: &str = "no-such-capability-for-this-test";

/// Rollback and alias re-run the deploy's `requires` admission on the version they make reachable:
/// a version admitted by a host build that HAD a capability (simulated by storing it directly) is
/// refused here by one that lacks it — and nothing changes.
#[tokio::test]
async fn function_rollback_and_alias_recheck_requires() {
    use boatramp_core::function::{Function, FunctionConfig, Lifecycle, Owner};
    let h = host("fn-rollback");
    let ok = put_blob(&h.deploy, PLAIN).await;
    let needs = put_blob(
        &h.deploy,
        stamped(format!("{{\"name\":\"x\",\"requires\":[\"{UNMET}\"]}}\n").as_bytes()),
    )
    .await;
    // Deployed by some other host build: `needs` first, then `ok` (active).
    let mut f = Function::new(
        "svc",
        Owner::Project("default".to_string()),
        needs.clone(),
        FunctionConfig::default(),
        Lifecycle::Independent,
        1,
    );
    f.upsert_version(ok.clone(), Lifecycle::Independent, 2);
    h.deploy
        .put_function(ProjectRef::DEFAULT, &f)
        .await
        .unwrap();

    let (status, text) = send(
        &h.app,
        request(
            "POST",
            "/api/functions/svc/rollback",
            Body::from(serde_json::json!({ "to": needs }).to_string()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "rollback: {text}");
    assert!(text.contains(UNMET), "rollback names the token: {text}");
    let (status, text) = send(
        &h.app,
        request(
            "PUT",
            "/api/functions/svc/aliases/canary",
            Body::from(serde_json::json!({ "version": needs }).to_string()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "alias: {text}");
    assert!(text.contains(UNMET), "alias names the token: {text}");
    let stored = h
        .deploy
        .get_function(ProjectRef::DEFAULT, "svc")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.active, ok,
        "a refused rollback leaves the active version"
    );
    assert!(stored.aliases.is_empty(), "a refused alias is never set");

    // A version this host can run is still rolled back to / aliased.
    let (status, text) = send(
        &h.app,
        request(
            "PUT",
            "/api/functions/svc/aliases/stable",
            Body::from(serde_json::json!({ "version": ok }).to_string()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let (status, text) = send(
        &h.app,
        request(
            "POST",
            "/api/functions/svc/rollback",
            Body::from(serde_json::json!({ "to": ok }).to_string()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    println!("REQUIRES ADMISSION (rollback + alias) OK");
}

/// A site alias serves its deploy's handlers, so it gets activation's `requires` admission.
#[tokio::test]
async fn site_alias_rechecks_requires() {
    let h = host("site-alias");
    let route = || {
        vec![handler(serde_json::json!({
            "route": "/**",
            "component": "app.wasm",
        }))]
    };
    let needs = stamped(format!("{{\"requires\":[\"{UNMET}\"]}}\n").as_bytes());
    let id = stage_site(
        &h.deploy,
        "s",
        needs,
        route(),
        boatramp_core::tenancy::Tenancy::Disabled,
    )
    .await;
    let (status, text) = send(
        &h.app,
        request(
            "PUT",
            "/api/sites/s/aliases/preview",
            Body::from(serde_json::json!({ "id": id }).to_string()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert!(text.contains(UNMET), "{text}");
    // A deploy this site never ran may be another project's (manifests are global): the refusal
    // names the unmet tokens but none of its routes.
    assert!(!text.contains("route"), "no route labels leak: {text}");
    assert_eq!(
        h.deploy
            .get_alias(ProjectRef::DEFAULT, "s", "preview")
            .await
            .unwrap(),
        None
    );
    // Once the site has run that deploy (its history), the refusal is the detailed one.
    h.deploy
        .activate(ProjectRef::DEFAULT, "s", &id)
        .await
        .unwrap();
    let (status, text) = send(
        &h.app,
        request(
            "PUT",
            "/api/sites/s/aliases/preview",
            Body::from(serde_json::json!({ "id": id }).to_string()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert!(
        text.contains("route \"/**\"") && text.contains(UNMET),
        "{text}"
    );
    let ok = stage_site(
        &h.deploy,
        "s",
        PLAIN,
        route(),
        boatramp_core::tenancy::Tenancy::Disabled,
    )
    .await;
    let (status, text) = send(
        &h.app,
        request(
            "PUT",
            "/api/sites/s/aliases/preview",
            Body::from(serde_json::json!({ "id": ok }).to_string()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{text}");
    println!("REQUIRES ADMISSION (site alias) OK");
}

/// The deploy admission never buffers a component to read its `requires`: it streams the blob
/// and keeps only the manifest, capped — a component whose manifest exceeds the cap is refused
/// with a clear error instead of being read into memory.
#[tokio::test]
async fn an_oversized_manifest_is_refused_not_buffered() {
    let h = host("fn-big");
    let big = put_blob(&h.deploy, stamped(&vec![b' '; (1 << 20) + 1])).await;
    let (status, text) = send(
        &h.app,
        request(
            "PUT",
            "/api/functions/big",
            Body::from(
                serde_json::json!({ "component": big, "config": {}, "lifecycle": "independent" })
                    .to_string(),
            ),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{text}");
    assert!(text.contains("boatramp:function-manifest"), "{text}");
    assert!(
        h.deploy
            .get_function(ProjectRef::DEFAULT, "big")
            .await
            .unwrap()
            .is_none()
    );
    println!("REQUIRES ADMISSION (bounded manifest read) OK");
}
