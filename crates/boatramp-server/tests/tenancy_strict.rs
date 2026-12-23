//! v0.78.0: tenancy config refuses unknown keys, end to end through the real `router()`.
//!
//! An OLDER host that silently dropped a tenancy key it does not know (e.g. a
//! `TenantSource::Token.namespace` written by a newer CLI) would bind a WEAKER tenancy than the one
//! declared — tenants from different identity providers could share keys. So:
//!
//! - an upload naming an unknown tenancy key (a deployment's handler route, the site config, the
//!   project tenancy schema) is refused `422` and nothing is stored;
//! - a STORED value this build cannot decode (written by a newer version before a rollback) fails
//!   closed: the site is not served and the admin read errors — never a fallback to a default or
//!   weaker tenancy.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use boatramp_core::ByteStream;
use boatramp_core::deploy::{DeployStore, FileEntry, Manifest, sha256_hex};
use boatramp_core::kv::{KvStore, MemoryKv};
use boatramp_core::project::ProjectRef;
use boatramp_server::{Auth, HandlerRuntime, router};
use boatramp_storage::FsStorage;
use futures::StreamExt;
use serde_json::{Value, json};
use tower::ServiceExt;

struct Host {
    app: axum::Router,
    deploy: DeployStore,
    kv: Arc<MemoryKv>,
    dir: std::path::PathBuf,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn host(tag: &str) -> Host {
    let dir = std::env::temp_dir().join(format!("br-tenancy-strict-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let storage = Arc::new(FsStorage::new(dir.join("blobs")));
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    #[cfg(feature = "handlers")]
    let runtime = HandlerRuntime::new(
        boatramp_handlers::HandlerEngine::new(boatramp_handlers::Limits::default(), 16).unwrap(),
        kv.clone(),
        storage,
        None,
        None,
    );
    #[cfg(not(feature = "handlers"))]
    let runtime = HandlerRuntime::disabled();
    let app = router(deploy.clone(), Auth::disabled(), runtime);
    Host {
        app,
        deploy,
        kv,
        dir,
    }
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<&Value>,
) -> (StatusCode, String) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// A scoped handler-route tenancy carrying every source shape — the base the uploads mutate.
fn scoped_tenancy() -> Value {
    json!({
        "mode": "scoped", "column": "tenant_id",
        "sources": [
            {"kind": "token", "claim": "tid", "namespace": "idp-a"},
            {"kind": "signed_context"}
        ],
        "read": "own", "write": "own"
    })
}

fn deployment(tenancy: &Value) -> Value {
    json!({
        "files": {},
        "config": { "handlers": [ {
            "route": "/api/*", "component": "app.wasm", "tenancy": tenancy
        } ] }
    })
}

async fn manifests_stored(kv: &MemoryKv) -> usize {
    kv.list_prefix("manifests/").await.unwrap().len()
}

#[tokio::test]
async fn a_deployment_with_an_unknown_tenancy_key_is_refused_and_not_stored() {
    let h = host("deploy");
    let mut cases: Vec<(Value, &str)> = Vec::new();
    let mut t = scoped_tenancy();
    t["sources"][0]["namespacex"] = json!("idp-b"); // inside TenantSource::Token
    cases.push((t, "namespacex"));
    let mut t = scoped_tenancy();
    t["sources"][1]["namespace"] = json!("x"); // beside a UNIT source's tag
    cases.push((t, "namespace"));
    let mut t = scoped_tenancy();
    t["exceed_site_ceilng"] = json!(true); // on the Scoped body
    cases.push((t, "exceed_site_ceilng"));
    cases.push((json!({"mode": "disabled", "column": "tenant_id"}), "column"));
    for (tenancy, key) in &cases {
        let (st, body) = send(
            &h.app,
            "POST",
            "/api/sites/s/deployments",
            Some(&deployment(tenancy)),
        )
        .await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {body}");
        assert!(
            body.contains(key),
            "{key}: the refusal names the key: {body}"
        );
        assert_eq!(manifests_stored(&h.kv).await, 0, "{key}: nothing stored");
    }
    // The same deployment with only known keys is accepted (the control).
    let (st, body) = send(
        &h.app,
        "POST",
        "/api/sites/s/deployments",
        Some(&deployment(&scoped_tenancy())),
    )
    .await;
    assert!(st.is_success(), "known keys accepted: {st} {body}");
    assert_eq!(manifests_stored(&h.kv).await, 1);
    println!("TENANCY STRICT (deployment upload) OK");
}

#[tokio::test]
async fn a_site_config_or_schema_with_an_unknown_tenancy_key_is_refused() {
    let h = host("siteconfig");
    let site_cfg = |tenancy: Value| json!({ "handlers": { "enabled": true, "tenancy": tenancy } });
    let mut t = scoped_tenancy();
    t["sources"][0]["extrct"] = json!({"syntax": "regex", "pattern": "x"});
    let (st, body) = send(&h.app, "PUT", "/api/sites/s/config", Some(&site_cfg(t))).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("extrct"), "{body}");
    assert!(
        h.deploy
            .get_site_config(ProjectRef::DEFAULT, "s")
            .await
            .unwrap()
            .is_none(),
        "nothing stored"
    );
    let (st, body) = send(
        &h.app,
        "PUT",
        "/api/sites/s/config",
        Some(&site_cfg(scoped_tenancy())),
    )
    .await;
    assert!(st.is_success(), "known keys accepted: {st} {body}");

    // The project tenancy schema (`PUT /api/tenancy`): an unknown key in a table scope, a unit
    // table scope, and a public-subset term.
    let schema = json!({
        "default_tenant_key": "tenant_id",
        "tables": { "a": {"kind": "tenant"}, "b": {"kind": "tenant_keyed", "key": "org_id"} },
        "public_subsets": { "b": { "predicate": { "terms": [
            {"kind": "cmp", "column": "visibility", "op": "eq", "value": {"text": "public"}}
        ] }, "world_public": true } }
    });
    let mut bad: Vec<(Value, &str)> = Vec::new();
    let mut v = schema.clone();
    v["tables"]["b"]["keyy"] = json!("x");
    bad.push((v, "keyy"));
    let mut v = schema.clone();
    v["tables"]["a"]["key"] = json!("x");
    bad.push((v, "key"));
    let mut v = schema.clone();
    v["public_subsets"]["b"]["predicate"]["terms"][0]["columnx"] = json!("x");
    bad.push((v, "columnx"));
    for (doc, key) in &bad {
        let (st, body) = send(&h.app, "PUT", "/api/tenancy", Some(doc)).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {body}");
        assert!(body.contains(key), "{key}: {body}");
        assert!(
            h.deploy
                .get_project_tenancy(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .is_none(),
            "{key}: nothing stored"
        );
    }
    let (st, body) = send(&h.app, "PUT", "/api/tenancy", Some(&schema)).await;
    assert!(st.is_success(), "known keys accepted: {st} {body}");
    println!("TENANCY STRICT (site config + schema upload) OK");
}

/// A stored value this build cannot decode — here a site config whose tenancy carries a key from a
/// newer version (written before a rollback) — FAILS CLOSED: the site is not served (5xx, never a
/// fallback to no/weaker tenancy) and the admin read errors; the same for a stored schema.
#[tokio::test]
async fn an_undecodable_stored_tenancy_fails_closed() {
    let h = host("stored");
    // A served site: one static file, activated, with a valid site config.
    let page: &'static [u8] = b"hello";
    let hash = sha256_hex(page);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(page)) }).boxed();
    h.deploy.put_blob(&hash, stream).await.unwrap();
    let mut files = std::collections::BTreeMap::new();
    files.insert(
        "index.html".to_string(),
        FileEntry {
            hash,
            size: page.len() as u64,
            content_type: Some("text/html".into()),
            variants: Default::default(),
        },
    );
    let id = h
        .deploy
        .put_manifest(&Manifest {
            files,
            ..Default::default()
        })
        .await
        .unwrap();
    h.deploy
        .activate(ProjectRef::DEFAULT, "s", &id)
        .await
        .unwrap();
    let (st, body) = send(
        &h.app,
        "PUT",
        "/api/sites/s/config",
        Some(&json!({ "handlers": { "enabled": true, "tenancy": scoped_tenancy() } })),
    )
    .await;
    assert!(st.is_success(), "{st} {body}");
    let (st, body) = send(&h.app, "GET", "/_sites/s/index.html", None).await;
    assert_eq!(st, StatusCode::OK, "served before: {body}");

    // A newer version writes the site config (a new content-addressed body + the pointer flip),
    // then the operator rolls back to this build.
    let pointer = String::from_utf8(
        h.kv.get("project/default/site/s")
            .await
            .unwrap()
            .expect("site pointer"),
    )
    .unwrap();
    let mut stored: Value = serde_json::from_slice(
        &h.kv
            .get(&format!("siteconfig/{pointer}"))
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    stored["handlers"]["tenancy"]["sources"][0]["namespacex"] = json!("idp-b");
    let body = serde_json::to_vec(&stored).unwrap();
    let newer = sha256_hex(&body);
    h.kv.put(&format!("siteconfig/{newer}"), body)
        .await
        .unwrap();
    h.kv.put("project/default/site/s", newer.into_bytes())
        .await
        .unwrap();

    let (st, body) = send(&h.app, "GET", "/_sites/s/index.html", None).await;
    assert!(
        st.is_server_error(),
        "not served on an undecodable site config: {st} {body}"
    );
    assert!(!body.contains("hello"), "{body}");
    let (st, body) = send(&h.app, "GET", "/api/sites/s/config", None).await;
    assert!(st.is_server_error(), "the admin read errors: {st} {body}");
    // The function view reports each route's EFFECTIVE tenancy (route, else the site fallback): it
    // errors rather than silently reporting without the site-level tenancy.
    let (st, body) = send(&h.app, "GET", "/api/functions?site=s", None).await;
    assert!(
        st.is_server_error(),
        "the function view errors: {st} {body}"
    );

    // A stored schema this build cannot decode is an ERROR (the handler bind path maps it to
    // deny-all), never `None` (which would mean legacy single-column scoping).
    h.kv.put(
        "project/default/config/tenancy",
        serde_json::to_vec(&json!({
            "default_tenant_key": "tenant_id",
            "tables": { "a": {"kind": "tenant", "future_key": 1} }
        }))
        .unwrap(),
    )
    .await
    .unwrap();
    let err = boatramp_core::deploy::load_project_tenancy(h.kv.as_ref(), ProjectRef::DEFAULT)
        .await
        .expect_err("an undecodable stored schema is an error, not absent");
    assert!(err.to_string().contains("future_key"), "{err}");
    println!("TENANCY STRICT (stored state fails closed) OK");
}
