//! HTTP conformance suite for the serving pipeline + control-plane auth +
//! visitor access control. Drives the real `router()` over an in-memory
//! `Storage` + `KvStore` via `tower::oneshot`, so it exercises routing,
//! conditional/range/compression negotiation, header rules, virtualhosts,
//! token auth, and access control end to end.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use boatramp_core::access::{AccessConfig, BasicAuth, IpRules};
use boatramp_core::authz::GrantedRole;
use boatramp_core::config::{
    DeployConfig, DomainConfig, HeaderRule, Hsts, Redirect, SecurityConfig, SiteConfig,
};
use boatramp_core::cose::{self, Claims, LocalSigner, Signer, TokenAlg};
use boatramp_core::deploy::{DeployStore, FileEntry, Manifest, Variant, sha256_hex};
use boatramp_core::domain_verify::{DomainProbe, DomainVerification, VerifyError};
use boatramp_core::gateway::{GatewayConfig, GatewayRoute, HeaderOps, PassiveHealth, Upstream};
use boatramp_core::kv::MemoryKv;
use boatramp_core::project::ProjectRef;
use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, Storage, StorageError};
use boatramp_server::{Auth, HandlerRuntime, ServerLimits, ServerOptions, router, router_with};
use futures::StreamExt;
use tower::ServiceExt;

// ---- in-memory Storage -----------------------------------------------------

#[derive(Default)]
struct MemStorage {
    objects: Mutex<HashMap<String, Vec<u8>>>,
}

#[async_trait::async_trait]
impl Storage for MemStorage {
    async fn get(&self, key: &str) -> Result<GetObject, StorageError> {
        let bytes = self
            .objects
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
        Ok(stream_object(key, bytes))
    }

    async fn get_range(
        &self,
        key: &str,
        offset: u64,
        len: Option<u64>,
    ) -> Result<GetObject, StorageError> {
        let bytes = self
            .objects
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
        let start = (offset as usize).min(bytes.len());
        let end = match len {
            Some(n) => (start + n as usize).min(bytes.len()),
            None => bytes.len(),
        };
        Ok(stream_object(key, bytes[start..end].to_vec()))
    }

    async fn put(
        &self,
        key: &str,
        mut body: ByteStream,
        _meta: PutMeta,
    ) -> Result<ObjectMeta, StorageError> {
        let mut buf = Vec::new();
        while let Some(chunk) = body.next().await {
            buf.extend_from_slice(&chunk?);
        }
        let size = buf.len() as u64;
        self.objects.lock().unwrap().insert(key.to_string(), buf);
        Ok(ObjectMeta {
            key: key.to_string(),
            size: Some(size),
            ..Default::default()
        })
    }

    async fn head(&self, key: &str) -> Result<ObjectMeta, StorageError> {
        let map = self.objects.lock().unwrap();
        let bytes = map
            .get(key)
            .ok_or_else(|| StorageError::NotFound(key.to_string()))?;
        Ok(ObjectMeta {
            key: key.to_string(),
            size: Some(bytes.len() as u64),
            ..Default::default()
        })
    }

    async fn delete(&self, key: &str) -> Result<(), StorageError> {
        self.objects.lock().unwrap().remove(key);
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>, StorageError> {
        Ok(self
            .objects
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| ObjectMeta {
                key: k.clone(),
                size: Some(v.len() as u64),
                ..Default::default()
            })
            .collect())
    }
}

fn stream_object(key: &str, bytes: Vec<u8>) -> GetObject {
    let size = bytes.len() as u64;
    let body: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
    GetObject {
        meta: ObjectMeta {
            key: key.to_string(),
            size: Some(size),
            ..Default::default()
        },
        body,
    }
}

// ---- seeding ---------------------------------------------------------------

const BIG: &[u8] = &[b'x'; 100];
const JS_IDENTITY: &[u8] = b"console.log('hello world from boatramp');";
const JS_BR: &[u8] = b"<<fake-brotli-bytes>>";

fn file(bytes: &[u8], content_type: Option<&str>) -> (String, FileEntry) {
    let hash = sha256_hex(bytes);
    (
        hash.clone(),
        FileEntry {
            hash,
            size: bytes.len() as u64,
            content_type: content_type.map(String::from),
            variants: BTreeMap::new(),
        },
    )
}

async fn seed() -> DeployStore {
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));

    let put = |bytes: &'static [u8]| {
        let deploy = deploy.clone();
        async move {
            let hash = sha256_hex(bytes);
            let stream: ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
            deploy.put_blob(&hash, stream).await.unwrap();
            hash
        }
    };

    let (index_hash, index_entry) = file(b"<h1>home</h1>", Some("text/html"));
    let (about_hash, about_entry) = file(b"<h1>about</h1>", Some("text/html"));
    let (nf_hash, nf_entry) = file(b"<h1>nope</h1>", Some("text/html"));
    let (big_hash, big_entry) = file(BIG, Some("text/plain"));
    let (_js_hash, mut js_entry) = file(JS_IDENTITY, Some("text/javascript"));
    js_entry.variants.insert(
        "br".to_string(),
        Variant {
            hash: sha256_hex(JS_BR),
            size: JS_BR.len() as u64,
        },
    );

    put(b"<h1>home</h1>").await;
    put(b"<h1>about</h1>").await;
    put(b"<h1>nope</h1>").await;
    put(BIG).await;
    put(JS_IDENTITY).await;
    put(JS_BR).await;

    let mut files = BTreeMap::new();
    files.insert("index.html".to_string(), index_entry);
    files.insert("about.html".to_string(), about_entry);
    files.insert("404.html".to_string(), nf_entry);
    files.insert("big.txt".to_string(), big_entry);
    files.insert("app.js".to_string(), js_entry);

    let config = DeployConfig {
        clean_urls: true,
        error_documents: BTreeMap::from([(404, "/404.html".to_string())]),
        redirects: vec![Redirect {
            from: "/old".to_string(),
            to: "/new".to_string(),
            status: 301,
            when: None,
        }],
        headers: vec![HeaderRule {
            matches: "**.js".to_string(),
            set: BTreeMap::from([("Cache-Control".to_string(), "immutable".to_string())]),
            unset: vec![],
        }],
        ..DeployConfig::default()
    };

    let manifest = Manifest {
        files,
        config,
        ..Default::default()
    };
    // sanity: the hashes we recorded match the blobs we stored.
    assert_eq!(index_hash, sha256_hex(b"<h1>home</h1>"));
    assert_eq!(about_hash, sha256_hex(b"<h1>about</h1>"));
    assert_eq!(nf_hash, sha256_hex(b"<h1>nope</h1>"));
    assert_eq!(big_hash, sha256_hex(BIG));

    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "test", &id)
        .await
        .unwrap();
    deploy
}

// ---- request helpers -------------------------------------------------------

async fn send(
    deploy: &DeployStore,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    send_as(deploy, Auth::disabled(), req, [127, 0, 0, 1]).await
}

async fn send_as(
    deploy: &DeployStore,
    auth: Auth,
    mut req: Request<Body>,
    ip: [u8; 4],
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let addr = SocketAddr::from((ip, 40000));
    req.extensions_mut().insert(ConnectInfo(addr));
    let response = router(deploy.clone(), auth, HandlerRuntime::disabled())
        .oneshot(req)
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, headers, body)
}

/// Like [`send`], but with a `single-tenant` posture that **permits** site-declared
/// private/loopback and unix-socket gateway upstreams. The gateway tests proxy to
/// local dev upstreams, which the strict `multi-tenant` default refuses;
/// those refusals have their own negative tests.
async fn send_gw(
    deploy: &DeployStore,
    mut req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let options = ServerOptions {
        posture: boatramp_core::security::SecurityProfile::SingleTenant.preset(),
        ..Default::default()
    };
    let response = router_with(
        deploy.clone(),
        Auth::disabled(),
        HandlerRuntime::disabled(),
        options,
    )
    .oneshot(req)
    .await
    .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, headers, body)
}

/// A token [`Auth`] over a fresh keypair plus a token minted from it carrying
/// `roles`. The default RBAC policy applies (the `MemoryKv` has no
/// `authz/policy`); no TTL, so the mint timestamp is irrelevant.
async fn token_auth(roles: &[GrantedRole]) -> (Auth, String) {
    let signer = LocalSigner::generate(TokenAlg::Es256);
    let claims = Claims {
        roles: roles.to_vec(),
        kind: cose::KIND_ROLE.to_string(),
        ttl_secs: None,
        now_unix: 0,
        project_incarnations: Default::default(),
    };
    let token = cose::mint(&claims, &signer).await.expect("mint token");
    let auth = Auth::with_key(signer.public_key(), Arc::new(MemoryKv::new()));
    (auth, token)
}

/// [`token_auth`] over `deploy`'s store, with the token's project-scoped grants bound to the
/// projects' current incarnations (as `token create` mints them) — so a grant on an existing project
/// authorizes, and one on a project that does not exist binds to nothing.
async fn token_auth_bound(deploy: &DeployStore, roles: &[GrantedRole]) -> (Auth, String) {
    let signer = LocalSigner::generate(TokenAlg::Es256);
    let (project_incarnations, _) = deploy.role_incarnation_bindings(roles).await.unwrap();
    let claims = Claims {
        roles: roles.to_vec(),
        kind: cose::KIND_ROLE.to_string(),
        ttl_secs: None,
        now_unix: 0,
        project_incarnations,
    };
    let token = cose::mint(&claims, &signer).await.expect("mint token");
    let auth = Auth::with_key(signer.public_key(), deploy.kv().clone());
    (auth, token)
}

/// Set `Authorization: Bearer <token>` on a request.
fn with_bearer(mut req: Request<Body>, token: &str) -> Request<Body> {
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    req
}

/// Attach a `ConnectInfo` extension (the router's middleware expects one) for
/// tests that drive `router_with(...).oneshot(...)` directly.
#[cfg(feature = "oidc")]
fn with_conn(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    req
}

/// A request with a JSON body (for the control-plane PUT/POST endpoints).
fn json_request(method: &str, uri: &str, body: &serde_json::Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

fn post(uri: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

// ---- tests -----------------------------------------------------------------

#[tokio::test]
async fn index_clean_urls_and_security_header() {
    let deploy = seed().await;
    let (status, headers, body) = send(&deploy, get("/_sites/test/")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>home</h1>");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

    // clean URL: /about -> about.html
    let (status, _, body) = send(&deploy, get("/_sites/test/about")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>about</h1>");
}

#[tokio::test]
async fn by_name_route_serves_site() {
    // Sites are reachable by name at `/_sites/<name>/…` (admin/testing).
    let deploy = seed().await;
    let (status, _, body) = send(&deploy, get("/_sites/test/")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>home</h1>");

    let (status, _, body) = send(&deploy, get("/_sites/test/about")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>about</h1>");

    // The old `/sites/<name>/` prefix is gone (no legacy alias).
    let (status, _, _) = send(&deploy, get("/sites/test/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn redirect_and_custom_404() {
    let deploy = seed().await;
    let (status, headers, _) = send(&deploy, get("/_sites/test/old")).await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers[header::LOCATION], "/new");

    let (status, _, body) = send(&deploy, get("/_sites/test/does-not-exist")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, b"<h1>nope</h1>"); // custom error document
}

/// Seed a second site, "based", whose deploy is mounted at a `base_path` sub-path
/// (`/myapp`) — for the opt-in sub-path-mount serving tests. Same shape as [`seed`];
/// a distinct site name so one `DeployStore` carries both the default and based sites.
async fn seed_based(deploy: &DeployStore) {
    let put = |bytes: &'static [u8]| {
        let deploy = deploy.clone();
        async move {
            let hash = sha256_hex(bytes);
            let stream: ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
            deploy.put_blob(&hash, stream).await.unwrap();
            hash
        }
    };
    let (_h, index_entry) = file(b"<h1>mounted-home</h1>", Some("text/html"));
    let (_h, about_entry) = file(b"<h1>mounted-about</h1>", Some("text/html"));
    let (_h, nf_entry) = file(b"<h1>mounted-404</h1>", Some("text/html"));
    put(b"<h1>mounted-home</h1>").await;
    put(b"<h1>mounted-about</h1>").await;
    put(b"<h1>mounted-404</h1>").await;

    let mut files = BTreeMap::new();
    files.insert("index.html".to_string(), index_entry);
    files.insert("about.html".to_string(), about_entry);
    files.insert("404.html".to_string(), nf_entry);

    let config = DeployConfig {
        base_path: "/myapp".to_string(),
        clean_urls: true,
        error_documents: BTreeMap::from([(404, "/404.html".to_string())]),
        redirects: vec![Redirect {
            from: "/old".to_string(),
            to: "/new".to_string(),
            status: 301,
            when: None,
        }],
        ..DeployConfig::default()
    };
    let manifest = Manifest {
        files,
        config,
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "based", &id)
        .await
        .unwrap();
}

#[tokio::test]
async fn base_path_mount_strips_and_serves_at_the_mount() {
    let deploy = seed().await;
    seed_based(&deploy).await;

    // Under the mount, the base is stripped so the app's root index serves — proving
    // the app sees a root-relative path, not the external `/myapp/...`.
    let (status, _, body) = send(&deploy, get("/_sites/based/myapp/")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>mounted-home</h1>");
    // The bare mount (no trailing slash) also reaches the app root.
    let (status, _, body) = send(&deploy, get("/_sites/based/myapp")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>mounted-home</h1>");
    // A clean URL resolves against the STRIPPED path: /myapp/about -> app `/about` -> about.html.
    let (status, _, body) = send(&deploy, get("/_sites/based/myapp/about")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>mounted-about</h1>");
}

#[tokio::test]
async fn base_path_mount_re_adds_base_to_server_redirects() {
    let deploy = seed().await;
    seed_based(&deploy).await;
    // A declared redirect matches the STRIPPED path (`/old`) — proving the strip — and
    // its `Location` is re-rooted behind the mount (`/myapp/new`) — proving the re-add,
    // so an app-internal link resolves correctly behind the mount.
    let (status, headers, _) = send(&deploy, get("/_sites/based/myapp/old")).await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers[header::LOCATION], "/myapp/new");
}

#[tokio::test]
async fn base_path_mount_rejects_prefix_confusion_and_traversal() {
    let deploy = seed().await;
    seed_based(&deploy).await;

    // Nothing is served at the mount root or outside the mount (fail-closed).
    let (status, _, _) = send(&deploy, get("/_sites/based/")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A prefix-only sibling must NOT be served as if it were `/` under the mount.
    let (status, _, _) = send(&deploy, get("/_sites/based/myappX")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(&deploy, get("/_sites/based/myapp-evil/foo")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A `..`-traversal that climbs OUT of the mount collapses first, then 404s — it can
    // never reach a path outside the mount…
    let (status, _, _) = send(&deploy, get("/_sites/based/myapp/../secret")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // …while a `..` that stays WITHIN the mount still resolves (so the 404 above is the
    // mount boundary being enforced, not dot-segments being blanket-rejected).
    let (status, _, body) = send(&deploy, get("/_sites/based/myapp/sub/../about")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>mounted-about</h1>");
}

#[tokio::test]
async fn base_path_mount_serves_custom_404_under_the_mount() {
    let deploy = seed().await;
    seed_based(&deploy).await;
    // A miss *under* the mount serves the app's own (app-relative) custom 404 document.
    let (status, _, body) = send(&deploy, get("/_sites/based/myapp/no-such-page")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, b"<h1>mounted-404</h1>");
}

#[tokio::test]
async fn base_path_default_serving_is_byte_for_byte_unchanged() {
    // With no base_path configured, serving is identical to before: the redirect
    // `Location` is NOT prefixed, and a path is served verbatim (identity strip).
    let deploy = seed().await;
    let (status, headers, _) = send(&deploy, get("/_sites/test/old")).await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers[header::LOCATION], "/new"); // not re-rooted
    let (status, _, body) = send(&deploy, get("/_sites/test/about")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>about</h1>");
}

/// Cross-tier routing-integrity (Security review MEDIUM): a tenant `base_path` must not shift the
/// frame the OPERATOR gateway tier is judged in. The operator owns `/ops/**` in the root URL space;
/// the tenant mounts its app at `base_path: "/ops"` with its OWN content at the app root (`/x`).
/// External `/ops/x` must reach the OPERATOR upstream (its route is judged on the FULL external path),
/// never the tenant's content — which a stripped-frame (`/x`) evaluation would wrongly serve. This is
/// exactly the shadow the fix closes: without it, the operator route `/ops/**` is matched against the
/// stripped `/x`, misses, and the tenant's `/x` captures `/ops/x`.
#[tokio::test]
async fn base_path_mount_cannot_shadow_an_operator_gateway_route() {
    let port = spawn_mock_upstream().await;
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));

    // Tenant deploy: mounted at /ops, serving a static file at the APP root `/x`.
    let put = |bytes: &'static [u8]| {
        let deploy = deploy.clone();
        async move {
            let hash = sha256_hex(bytes);
            let stream: ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
            deploy.put_blob(&hash, stream).await.unwrap();
            hash
        }
    };
    let (_h, x_entry) = file(b"TENANT-X", Some("text/plain"));
    put(b"TENANT-X").await;
    let mut files = BTreeMap::new();
    files.insert("x.html".to_string(), x_entry);
    let config = DeployConfig {
        base_path: "/ops".to_string(),
        clean_urls: true,
        ..DeployConfig::default()
    };
    let manifest = Manifest {
        files,
        config,
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "xt", &id)
        .await
        .unwrap();

    // Operator (site) gateway: owns `/ops/**` in the ROOT URL space.
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "xt",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("xt.local".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    reserved_paths: vec!["/ops/**".into()],
                    upstreams: BTreeMap::from([(
                        "ops".to_string(),
                        Upstream {
                            target: format!("http://127.0.0.1:{port}"),
                            ..Default::default()
                        },
                    )]),
                    routes: vec![GatewayRoute {
                        matches: "/ops/**".into(),
                        upstream: "ops".into(),
                    }],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // External /ops/x → the OPERATOR upstream, which forwarded the FULL external path (`/ops/x`) —
    // proving the operator tier was judged in the full frame. Without the fix, the tenant static
    // `TENANT-X` (the app's `/x`, via the stripped frame) would serve instead.
    let mut req = get("/ops/x");
    req.headers_mut()
        .insert(header::HOST, "xt.local".parse().unwrap());
    let (status, headers, body) = send_gw(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["x-upstream"], "mock",
        "the OPERATOR upstream must serve it, not the tenant's content"
    );
    assert_eq!(
        String::from_utf8_lossy(&body),
        "UP:/ops/x",
        "the operator tier forwarded the full external path"
    );
}

/// A site with an operator (site-config) gateway and NO active deployment serves through its
/// gateway — `/` included — as an empty deployment; a site with neither is still a 404.
#[tokio::test]
async fn a_gateway_only_site_serves_without_a_deployment() {
    let port = spawn_mock_upstream().await;
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "gwonly",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("gwonly.local".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    upstreams: BTreeMap::from([(
                        "app".to_string(),
                        Upstream {
                            target: format!("http://127.0.0.1:{port}"),
                            ..Default::default()
                        },
                    )]),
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
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "bare",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("bare.local".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    for path in ["/", "/api/x"] {
        let mut req = get(path);
        req.headers_mut()
            .insert(header::HOST, "gwonly.local".parse().unwrap());
        let (status, headers, body) = send_gw(&deploy, req).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(headers["x-upstream"], "mock", "{path}");
        assert_eq!(String::from_utf8_lossy(&body), format!("UP:{path}"));
    }
    let mut req = get("/");
    req.headers_mut()
        .insert(header::HOST, "bare.local".parse().unwrap());
    let (status, _, _) = send_gw(&deploy, req).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "no deployment, no gateway: 404"
    );
}

#[tokio::test]
async fn conditional_304() {
    let deploy = seed().await;
    let (_, headers, _) = send(&deploy, get("/_sites/test/")).await;
    let etag = headers[header::ETAG].to_str().unwrap().to_string();

    let mut req = get("/_sites/test/");
    req.headers_mut()
        .insert(header::IF_NONE_MATCH, etag.parse().unwrap());
    let (status, _, body) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert!(body.is_empty());
}

#[tokio::test]
async fn range_206_and_416() {
    let deploy = seed().await;
    let mut req = get("/_sites/test/big.txt");
    req.headers_mut()
        .insert(header::RANGE, "bytes=0-9".parse().unwrap());
    let (status, headers, body) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(body.len(), 10);
    assert_eq!(headers[header::CONTENT_RANGE], "bytes 0-9/100");

    let mut req = get("/_sites/test/big.txt");
    req.headers_mut()
        .insert(header::RANGE, "bytes=500-600".parse().unwrap());
    let (status, _, _) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
}

#[tokio::test]
async fn multi_range_206_multipart_byteranges() {
    let deploy = seed().await; // big.txt is 100 bytes
    let mut req = get("/_sites/test/big.txt");
    req.headers_mut()
        .insert(header::RANGE, "bytes=0-9,20-29,90-".parse().unwrap());
    let (status, headers, body) = send(&deploy, req).await;

    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    let ct = headers[header::CONTENT_TYPE].to_str().unwrap().to_string();
    assert!(
        ct.starts_with("multipart/byteranges; boundary="),
        "got {ct}"
    );
    // Content-Length is computed up front and matches the streamed body.
    let declared: usize = headers[header::CONTENT_LENGTH]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(declared, body.len());

    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("Content-Range: bytes 0-9/100"));
    assert!(text.contains("Content-Range: bytes 20-29/100"));
    assert!(text.contains("Content-Range: bytes 90-99/100"));
    let boundary = ct.rsplit("boundary=").next().unwrap();
    assert!(
        text.contains(&format!("--{boundary}--")),
        "closing boundary"
    );
}

/// Spawn a local mock HTTP upstream that echoes its path and the `Host` it saw.
/// Returns the bound port (loopback — a "private" address the gateway permits
/// only because it is a declared upstream).
async fn spawn_mock_upstream() -> u16 {
    let app = axum::Router::new().fallback(|req: Request<Body>| async move {
        let path = req.uri().path().to_string();
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("-")
            .to_string();
        let mut resp = axum::response::Response::new(Body::from(format!("UP:{path}")));
        resp.headers_mut()
            .insert("x-upstream", "mock".parse().unwrap());
        resp.headers_mut()
            .insert("x-saw-host", host.parse().unwrap());
        resp
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    port
}

/// Gateway: a declared upstream forwards a matching route to a private
/// (loopback) backend, applying strip-prefix, host-header override, and a
/// response header rewrite.
#[tokio::test]
async fn gateway_proxies_to_declared_upstream() {
    let port = spawn_mock_upstream().await;
    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("gw.local".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    reserved_paths: Vec::new(),
                    upstreams: BTreeMap::from([(
                        "backend".to_string(),
                        Upstream {
                            target: format!("http://127.0.0.1:{port}"),
                            host_header: Some("internal.example".into()),
                            strip_prefix: Some("/app".into()),
                            header_down: HeaderOps {
                                set: BTreeMap::from([(
                                    "x-via".to_string(),
                                    "boatramp".to_string(),
                                )]),
                                remove: Vec::new(),
                            },
                            ..Default::default()
                        },
                    )]),
                    routes: vec![GatewayRoute {
                        matches: "/app/**".into(),
                        upstream: "backend".into(),
                    }],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Host-routed `/app/foo` → upstream `/foo` (strip-prefix), with the host
    // override and the injected response header.
    let mut req = get("/app/foo");
    req.headers_mut()
        .insert(header::HOST, "gw.local".parse().unwrap());
    let (status, headers, body) = send_gw(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-upstream"], "mock");
    assert_eq!(String::from_utf8_lossy(&body), "UP:/foo");
    assert_eq!(headers["x-saw-host"], "internal.example");
    assert_eq!(headers["x-via"], "boatramp");

    // A path outside the gateway routes falls through to normal serving (404
    // here — no such file): the gateway doesn't capture everything.
    let mut req = get("/not-proxied");
    req.headers_mut()
        .insert(header::HOST, "gw.local".parse().unwrap());
    let (status, headers, _) = send(&deploy, req).await;
    assert!(!headers.contains_key("x-upstream"));
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A mock upstream that **virtual-host-routes**: it returns `200` only when the
/// `Host` it receives equals `expected`, and `404` otherwise — modelling a backend
/// (tokenfield's loopback origin) that fronts many domains and routes strictly by
/// `Host`. Every response still echoes `x-saw-host` so a test sees what was forwarded.
async fn spawn_vhost_upstream(expected: &'static str) -> u16 {
    let app = axum::Router::new().fallback(move |req: Request<Body>| async move {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("-")
            .to_string();
        let status = if host == expected {
            StatusCode::OK
        } else {
            StatusCode::NOT_FOUND
        };
        let mut resp = axum::response::Response::new(Body::from(format!("VH:{host}")));
        *resp.status_mut() = status;
        resp.headers_mut()
            .insert("x-saw-host", host.parse().unwrap());
        resp
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    port
}

/// Build a gateway site `api-dev` (domain `api-dev.tokenfield.ai`, route `/**` → `rev`) whose single
/// upstream targets `port`, with the given `host_header` / `preserve_host`. Mirrors tokenfield's
/// exact topology.
async fn seed_hostroute_site(
    deploy: &DeployStore,
    port: u16,
    host_header: Option<&str>,
    preserve_host: bool,
) {
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("api-dev.tokenfield.ai".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    reserved_paths: Vec::new(),
                    upstreams: BTreeMap::from([(
                        "rev".to_string(),
                        Upstream {
                            target: format!("http://127.0.0.1:{port}"),
                            host_header: host_header.map(str::to_string),
                            preserve_host,
                            ..Default::default()
                        },
                    )]),
                    routes: vec![GatewayRoute {
                        matches: "/**".into(),
                        upstream: "rev".into(),
                    }],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
}

/// Reproduce-first + fix (tokenfield host-routing): a backend that vhost-routes by the real request
/// domain. The DEFAULT (`Host` rewritten to the upstream authority) sends `127.0.0.1:<port>` → the
/// backend 404s (the symptom: a 404 relayed from a backend that never recognised the Host). The fix
/// — `preserve_host` — forwards the client's real `Host` (`api-dev.tokenfield.ai`) → `200`. A fixed
/// `host_header` set to that same vhost also forwards it (the pre-existing override, confirmed to
/// forward its value). Mutation proof: reverting the `PreserveClient` arm in `proxy_upstream` makes
/// the preserve case forward the authority again → it 404s → this test fails.
#[tokio::test]
async fn gateway_preserve_host_lets_a_vhost_backend_route_by_real_domain() {
    let port = spawn_vhost_upstream("api-dev.tokenfield.ai").await;

    // DEFAULT: Host rewritten to the upstream authority → the vhost backend 404s (the gap).
    let deploy = seed().await;
    seed_hostroute_site(&deploy, port, None, false).await;
    let mut req = get("/anything");
    req.headers_mut()
        .insert(header::HOST, "api-dev.tokenfield.ai".parse().unwrap());
    let (status, headers, _) = send_gw(&deploy, req).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "default rewrites Host to the upstream authority, which a vhost backend 404s"
    );
    assert_eq!(headers["x-saw-host"], format!("127.0.0.1:{port}"));

    // FIX — preserve_host: the client's real Host is forwarded → the vhost backend serves it.
    let deploy = seed().await;
    seed_hostroute_site(&deploy, port, None, true).await;
    let mut req = get("/anything");
    req.headers_mut()
        .insert(header::HOST, "api-dev.tokenfield.ai".parse().unwrap());
    let (status, headers, body) = send_gw(&deploy, req).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "preserve_host must forward the client's real Host so the vhost backend routes it"
    );
    assert_eq!(headers["x-saw-host"], "api-dev.tokenfield.ai");
    assert_eq!(String::from_utf8_lossy(&body), "VH:api-dev.tokenfield.ai");

    // A FIXED host_header set to the backend's known vhost also forwards that value (the override
    // already worked; this locks it so a regression in the Host-forward rework is caught).
    let deploy = seed().await;
    seed_hostroute_site(&deploy, port, Some("api-dev.tokenfield.ai"), false).await;
    let mut req = get("/anything");
    req.headers_mut()
        .insert(header::HOST, "api-dev.tokenfield.ai".parse().unwrap());
    let (status, headers, _) = send_gw(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-saw-host"], "api-dev.tokenfield.ai");
}

/// SECURITY (foci #1): the inbound site/route match is keyed on the client's `Host` → verified
/// domain, NEVER on the upstream's `host_header`. Set `host_header` to a value (`evil.example`) that
/// is NOT the site's domain: a request whose real Host is the site domain still matches + forwards
/// (with `Host: evil.example` sent to the backend), while a request whose Host is the `host_header`
/// value does NOT resolve to this site at all. So no crafted `Host`/`host_header` can steer routing.
#[tokio::test]
async fn gateway_inbound_match_ignores_host_header_value() {
    let port = spawn_mock_upstream().await; // echoes x-saw-host, always 200
    let deploy = seed().await;
    seed_hostroute_site(&deploy, port, Some("evil.example"), false).await;

    // Real client Host = the verified domain → matches the site, forwards with the override.
    let mut req = get("/anything");
    req.headers_mut()
        .insert(header::HOST, "api-dev.tokenfield.ai".parse().unwrap());
    let (status, headers, _) = send_gw(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["x-saw-host"], "evil.example",
        "host_header is forwarded only as the upstream Host"
    );

    // Client Host = the host_header VALUE (`evil.example`), which is not a domain of this site →
    // it must NOT resolve to the site's gateway (no upstream hit). It falls through to normal
    // serving for the default/unmatched host (a 404 with no upstream header).
    let mut req = get("/anything");
    req.headers_mut()
        .insert(header::HOST, "evil.example".parse().unwrap());
    let (_, headers, _) = send_gw(&deploy, req).await;
    assert!(
        !headers.contains_key("x-upstream"),
        "a request whose Host equals the host_header value must NOT reach the site's upstream — \
         the inbound match keys on the verified domain, not host_header"
    );
}

/// Under the strict `multi-tenant` default, a site-declared upstream
/// resolving to a private/loopback address is refused. Site config is
/// `site-write`; only the operator posture can permit private upstreams.
#[tokio::test]
async fn gateway_refuses_site_private_upstream_under_multi_tenant() {
    let port = spawn_mock_upstream().await; // listens on 127.0.0.1 (non-global)
    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("gw.local".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    reserved_paths: Vec::new(),
                    upstreams: BTreeMap::from([(
                        "backend".to_string(),
                        Upstream {
                            target: format!("http://127.0.0.1:{port}"),
                            ..Default::default()
                        },
                    )]),
                    routes: vec![GatewayRoute {
                        matches: "/app/**".into(),
                        upstream: "backend".into(),
                    }],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let mut req = get("/app/foo");
    req.headers_mut()
        .insert(header::HOST, "gw.local".parse().unwrap());
    // `send` uses the default multi-tenant posture → the loopback upstream is
    // refused before any connection (so the live mock is never reached).
    let (status, _, _) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// Under the strict `multi-tenant` default, a site-declared `unix:`
/// socket upstream is refused (it could reach local admin sockets such as the
/// Docker/containerd/SSH-agent socket); it needs operator opt-in via the posture.
#[tokio::test]
async fn gateway_refuses_site_unix_upstream_under_multi_tenant() {
    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("unix.local".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    reserved_paths: Vec::new(),
                    upstreams: BTreeMap::from([(
                        "backend".to_string(),
                        Upstream {
                            target: "unix:/tmp/boatramp-should-not-connect.sock".to_string(),
                            ..Default::default()
                        },
                    )]),
                    routes: vec![GatewayRoute {
                        matches: "/svc/**".into(),
                        upstream: "backend".into(),
                    }],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let mut req = get("/svc/hello");
    req.headers_mut()
        .insert(header::HOST, "unix.local".parse().unwrap());
    // Refused before connecting — the socket path is never touched.
    let (status, _, _) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// A mock upstream that tags every response with `x-backend: <port>`, so a test
/// can tell which pool member served it.
async fn spawn_tagged_upstream() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = axum::Router::new().fallback(move |_req: Request<Body>| async move {
        let mut resp = axum::response::Response::new(Body::from("ok"));
        resp.headers_mut()
            .insert("x-backend", port.to_string().parse().unwrap());
        resp
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    port
}

/// A TCP port nothing is listening on (bind then drop), for failover tests.
async fn free_port() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// Gateway: a backend **pool** is load-balanced round-robin across healthy
/// members, and a body-less request fails over to another backend when one is
/// dead (the dead member is then ejected by passive health).
#[tokio::test]
async fn gateway_load_balances_and_fails_over_a_pool() {
    let a = spawn_tagged_upstream().await;
    let b = spawn_tagged_upstream().await;
    let dead = free_port().await;
    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("pool.local".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    reserved_paths: Vec::new(),
                    upstreams: BTreeMap::from([
                        (
                            "lbpool".to_string(),
                            Upstream {
                                targets: vec![
                                    format!("http://127.0.0.1:{a}"),
                                    format!("http://127.0.0.1:{b}"),
                                ],
                                ..Default::default()
                            },
                        ),
                        (
                            "failover".to_string(),
                            Upstream {
                                targets: vec![
                                    format!("http://127.0.0.1:{dead}"),
                                    format!("http://127.0.0.1:{a}"),
                                ],
                                max_retries: 1,
                                passive_health: Some(PassiveHealth {
                                    max_fails: 1,
                                    fail_timeout_ms: 60_000,
                                }),
                                ..Default::default()
                            },
                        ),
                    ]),
                    routes: vec![
                        GatewayRoute {
                            matches: "/lb/**".into(),
                            upstream: "lbpool".into(),
                        },
                        GatewayRoute {
                            matches: "/fail/**".into(),
                            upstream: "failover".into(),
                        },
                    ],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Round-robin spreads requests across both healthy backends.
    let mut seen = std::collections::HashSet::new();
    for _ in 0..6 {
        let mut req = get("/lb/x");
        req.headers_mut()
            .insert(header::HOST, "pool.local".parse().unwrap());
        let (status, headers, _) = send_gw(&deploy, req).await;
        assert_eq!(status, StatusCode::OK);
        seen.insert(headers["x-backend"].to_str().unwrap().to_string());
    }
    assert_eq!(seen.len(), 2, "both backends served: {seen:?}");

    // Failover: a body-less GET retries past the dead backend to the live one.
    for _ in 0..3 {
        let mut req = get("/fail/y");
        req.headers_mut()
            .insert(header::HOST, "pool.local".parse().unwrap());
        let (status, headers, _) = send_gw(&deploy, req).await;
        assert_eq!(status, StatusCode::OK, "failover keeps the request alive");
        assert_eq!(headers["x-backend"], a.to_string());
    }
}

/// Spawn a mock HTTP/1 upstream on a unix-domain socket; echoes its path.
async fn spawn_unix_mock(path: std::path::PathBuf) {
    let _ = std::fs::remove_file(&path);
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().to_string();
                        let resp = hyper::Response::builder()
                            .header("x-upstream", "unixmock")
                            .body(http_body_util::Full::<bytes::Bytes>::new(
                                bytes::Bytes::from(format!("UNIX:{path}")),
                            ))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
}

/// Gateway: a `unix:/path` upstream forwards over a unix-domain socket.
#[tokio::test]
async fn gateway_proxies_to_unix_socket_upstream() {
    let sock = std::env::temp_dir().join(format!("br-gw-{}.sock", std::process::id()));
    spawn_unix_mock(sock.clone()).await;
    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("unix.local".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    reserved_paths: Vec::new(),
                    upstreams: BTreeMap::from([(
                        "sock".to_string(),
                        Upstream {
                            target: format!("unix:{}", sock.display()),
                            strip_prefix: Some("/svc".into()),
                            ..Default::default()
                        },
                    )]),
                    routes: vec![GatewayRoute {
                        matches: "/svc/**".into(),
                        upstream: "sock".into(),
                    }],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let mut req = get("/svc/hello");
    req.headers_mut()
        .insert(header::HOST, "unix.local".parse().unwrap());
    let (status, headers, body) = send_gw(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-upstream"], "unixmock");
    assert_eq!(String::from_utf8_lossy(&body), "UNIX:/hello"); // strip_prefix applied
    let _ = std::fs::remove_file(&sock);
}

/// A raw TCP "WebSocket-ish" upstream: reads the request headers, replies `101
/// Switching Protocols`, then echoes every byte (enough to exercise the bridge
/// without real WS framing).
async fn spawn_ws_echo_upstream() -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                // Read request headers up to the blank line.
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                            Connection: Upgrade\r\nSec-WebSocket-Accept: test\r\n\r\n";
                if stream.write_all(resp.as_bytes()).await.is_err() {
                    return;
                }
                // Echo loop over the upgraded connection.
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if stream.write_all(&tmp[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// Gateway: a WebSocket upgrade is forwarded to the upstream and, on `101`,
/// the two connections are bridged both ways. Served over a real listener
/// (upgrades need a live connection, not `oneshot`). The inbound upgrade is taken
/// from boatramp-http's `on_upgrade`, fulfilled by the unified `serve_connection`.
#[tokio::test]
async fn gateway_bridges_websocket_upgrade() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream_port = spawn_ws_echo_upstream().await;
    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("ws.local".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    reserved_paths: Vec::new(),
                    upstreams: BTreeMap::from([(
                        "ws".to_string(),
                        Upstream {
                            target: format!("http://127.0.0.1:{upstream_port}"),
                            ..Default::default()
                        },
                    )]),
                    routes: vec![GatewayRoute {
                        matches: "/ws/**".into(),
                        upstream: "ws".into(),
                    }],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Serve boatramp over a real TCP listener through the unified serve stack
    // (`serve_connection` owns HTTP upgrades). Single-tenant posture so the loopback
    // ws upstream is permitted.
    let gw_options = ServerOptions {
        posture: boatramp_core::security::SecurityProfile::SingleTenant.preset(),
        ..Default::default()
    };
    let app = router_with(
        deploy,
        Auth::disabled(),
        HandlerRuntime::disabled(),
        gw_options,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            tokio::spawn(boatramp_server::serve_router_conn(tcp, peer, app.clone()));
        }
    });

    // Raw upgrade handshake through boatramp.
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let handshake = "GET /ws/echo HTTP/1.1\r\nHost: ws.local\r\nConnection: Upgrade\r\n\
                     Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                     Sec-WebSocket-Version: 13\r\n\r\n";
    client.write_all(handshake.as_bytes()).await.unwrap();

    let mut head = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = client.read(&mut tmp).await.unwrap();
        assert_ne!(n, 0, "connection closed before 101");
        head.extend_from_slice(&tmp[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(
        String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"),
        "expected 101, got: {}",
        String::from_utf8_lossy(&head)
    );

    // The bridge is live: bytes round-trip through boatramp to the echo upstream.
    client.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    client.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"ping");
}

#[tokio::test]
async fn compression_negotiation_and_header_rules() {
    let deploy = seed().await;
    // No Accept-Encoding -> identity, with the header-rule cache-control.
    let (status, headers, body) = send(&deploy, get("/_sites/test/app.js")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, JS_IDENTITY);
    assert_eq!(headers[header::CACHE_CONTROL], "immutable");
    assert_eq!(headers[header::VARY], "accept-encoding");

    // Accept-Encoding: br -> serve the br variant blob.
    let mut req = get("/_sites/test/app.js");
    req.headers_mut()
        .insert(header::ACCEPT_ENCODING, "br".parse().unwrap());
    let (status, headers, body) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_ENCODING], "br");
    assert_eq!(body, JS_BR);
}

#[tokio::test]
async fn non_get_to_static_is_405() {
    let deploy = seed().await;
    let (status, headers, _) = send(&deploy, post("/_sites/test/")).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(headers[header::ALLOW], "GET, HEAD");
}

#[tokio::test]
async fn virtualhost_routing() {
    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("test.local".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let mut req = get("/");
    req.headers_mut()
        .insert(header::HOST, "test.local".parse().unwrap());
    let (status, _, body) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>home</h1>");
}

#[tokio::test]
async fn transport_redirects_and_hsts() {
    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("test.local".into()),
                    aliases: vec!["www.test.local".into()],
                    canonical_redirect: true,
                    ..Default::default()
                },
                security: SecurityConfig {
                    https_redirect: true,
                    hsts: Some(Hsts::default()),
                    csp: Some("default-src 'self'".into()),
                    frame_options: Some("DENY".into()),
                },
                // The test peer (127.0.0.1) is a trusted proxy, so its
                // `X-Forwarded-Proto` is honored.
                access: AccessConfig {
                    trusted_proxies: vec!["127.0.0.1".into()],
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // An exact alias over http → one 301 to the canonical host on HTTPS.
    let mut req = get("/page?q=1");
    req.headers_mut()
        .insert(header::HOST, "www.test.local".parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-proto", "http".parse().unwrap());
    let (status, headers, _) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers[header::LOCATION], "https://test.local/page?q=1");

    // The canonical host over http → HTTPS upgrade only.
    let mut req = get("/");
    req.headers_mut()
        .insert(header::HOST, "test.local".parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-proto", "http".parse().unwrap());
    let (status, headers, _) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers[header::LOCATION], "https://test.local/");

    // The canonical host over https → served, with HSTS.
    let mut req = get("/");
    req.headers_mut()
        .insert(header::HOST, "test.local".parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-proto", "https".parse().unwrap());
    let (status, headers, body) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>home</h1>");
    assert_eq!(
        headers["strict-transport-security"],
        "max-age=31536000; includeSubDomains"
    );
    // Opt-in CSP + X-Frame-Options, plus the blanket Referrer-Policy default.
    assert_eq!(
        headers[header::CONTENT_SECURITY_POLICY],
        "default-src 'self'"
    );
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(
        headers[header::REFERRER_POLICY],
        "strict-origin-when-cross-origin"
    );
}

/// A direct (untrusted) client cannot forge `X-Forwarded-Proto:
/// https` to skip the HTTPS redirect — the header is honored only from a
/// configured trusted proxy. Here there are none, so the forged header is
/// ignored and the (plain-HTTP) listener scheme drives the redirect.
#[tokio::test]
async fn forwarded_proto_ignored_from_untrusted_peer() {
    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("test.local".into()),
                    ..Default::default()
                },
                security: SecurityConfig {
                    https_redirect: true,
                    ..Default::default()
                },
                // No trusted_proxies → the peer's X-Forwarded-Proto is not honored.
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let mut req = get("/");
    req.headers_mut()
        .insert(header::HOST, "test.local".parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-proto", "https".parse().unwrap());
    // `send` uses peer 127.0.0.1, which is not a trusted proxy here.
    let (status, headers, _) = send(&deploy, req).await;
    assert_eq!(
        status,
        StatusCode::MOVED_PERMANENTLY,
        "a forged X-Forwarded-Proto must not skip the HTTPS redirect"
    );
    assert_eq!(headers[header::LOCATION], "https://test.local/");
}

#[tokio::test]
async fn control_plane_requires_token() {
    let deploy = seed().await;
    let (auth, token) = token_auth(&[GrantedRole::global("admin")]).await;

    // No token -> 401.
    let (status, _, _) = send_as(
        &deploy,
        auth.clone(),
        get("/api/sites/test/current"),
        [127, 0, 0, 1],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Valid admin token -> 200.
    let req = with_bearer(get("/api/sites/test/current"), &token);
    let (status, _, _) = send_as(&deploy, auth, req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::OK);

    // Public serving is never token-gated.
    let (status, _, _) = send(&deploy, get("/_sites/test/")).await;
    assert_eq!(status, StatusCode::OK);
}

/// A delegatable admin token attenuated **offline** to read-only is narrowed at
/// the HTTP layer: it may read but not write, even though its root roles are admin
/// (the caveat subtracts from the RBAC decision).
#[tokio::test]
async fn delegated_credential_is_narrowed_at_the_http_layer() {
    let deploy = seed().await;
    let root = LocalSigner::generate(TokenAlg::Es256);
    let holder = LocalSigner::generate(TokenAlg::Es256);
    let claims = Claims {
        roles: vec![GrantedRole::global("admin")],
        kind: cose::KIND_ROLE.to_string(),
        ttl_secs: None,
        now_unix: 0,
        project_incarnations: Default::default(),
    };
    let root_token = cose::mint_delegatable(&claims, &holder.public_key(), &root)
        .await
        .unwrap();
    let read_only = cose::attenuate(
        &root_token,
        &holder,
        &cose::Caveats::restrict(None, true, None),
        None,
        0,
    )
    .await
    .unwrap();
    let auth = Auth::with_key(root.public_key(), Arc::new(MemoryKv::new()));

    // The delegated credential may READ (admin root, read action allowed).
    let req = with_bearer(get("/api/sites/test/current"), &read_only);
    let (status, _, _) = send_as(&deploy, auth.clone(), req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::OK);

    // …but the read_only caveat blocks a write, despite the admin root roles.
    let put = Request::builder()
        .method("PUT")
        .uri("/api/sites/test/config")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let put = with_bearer(put, &read_only);
    let (status, _, _) = send_as(&deploy, auth, put, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// Granular RBAC at the HTTP layer: a `viewer:test` token may read the site
/// but not write its config or touch another site.
#[tokio::test]
async fn control_plane_enforces_granular_rights() {
    let deploy = seed().await;
    let (auth, token) = token_auth(&[GrantedRole::scoped("viewer", "test")]).await;

    // viewer can read its site's current deployment.
    let req = with_bearer(get("/api/sites/test/current"), &token);
    let (status, _, _) = send_as(&deploy, auth.clone(), req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::OK);

    // …but cannot write the site config (needs site:write).
    let put = Request::builder()
        .method("PUT")
        .uri("/api/sites/test/config")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let put = with_bearer(put, &token);
    let (status, _, _) = send_as(&deploy, auth.clone(), put, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // …and cannot read a different site.
    let req = with_bearer(get("/api/sites/other/current"), &token);
    let (status, _, _) = send_as(&deploy, auth, req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// `whoami` reports the caller's own roles (any valid token), and 401s without
/// one.
#[tokio::test]
async fn auth_whoami_reports_roles() {
    let deploy = seed().await;
    let (auth, token) = token_auth(&[GrantedRole::scoped("publisher", "blog")]).await;

    let req = with_bearer(get("/api/auth/whoami"), &token);
    let (status, _, body) = send_as(&deploy, auth.clone(), req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::OK);
    let who: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(who["auth_enabled"], serde_json::json!(true));
    assert_eq!(
        who["roles"],
        serde_json::json!([{"name": "publisher", "target": "blog"}])
    );

    // No token → 401.
    let (status, _, _) = send_as(&deploy, auth, get("/api/auth/whoami"), [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// `whoami` validates the token's TTL/revocation/caveats — not just
/// its signature — so an expired (or revoked) token discloses no roles.
#[tokio::test]
async fn whoami_rejects_expired_token() {
    let deploy = seed().await;
    // Build the auth + an expired token from the *same* keypair (so the
    // signature is valid; only the TTL fails).
    let signer = LocalSigner::generate(TokenAlg::Es256);
    let auth = Auth::with_key(signer.public_key(), Arc::new(MemoryKv::new()));
    // TTL of 1s, issued at the epoch → long expired by now.
    let expired = cose::mint(
        &Claims {
            roles: vec![GrantedRole::global("admin")],
            kind: cose::KIND_ROLE.to_string(),
            ttl_secs: Some(1),
            now_unix: 0,
            project_incarnations: Default::default(),
        },
        &signer,
    )
    .await
    .expect("mint");

    let req = with_bearer(get("/api/auth/whoami"), &expired);
    let (status, _, _) = send_as(&deploy, auth, req, [127, 0, 0, 1]).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "an expired token must not disclose its roles via whoami"
    );
}

/// The RBAC policy endpoint (`/api/authz/policy`): admin get/put with
/// validation, and admin-only access.
#[tokio::test]
async fn authz_policy_endpoint() {
    let deploy = seed().await;
    let (admin_auth, admin) = token_auth(&[GrantedRole::global("admin")]).await;

    // GET returns the built-in default (the `admin` role is present).
    let req = with_bearer(get("/api/authz/policy"), &admin);
    let (status, _, body) = send_as(&deploy, admin_auth.clone(), req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::OK);
    let policy: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(policy["roles"]["admin"].is_array());

    // PUT a valid custom policy → 204; GET reflects it (default replaced).
    let custom = serde_json::json!({
        "version": 1,
        "roles": { "editor": [ {"resource": "site", "action": "write", "scope": "role_target"} ] }
    });
    let put = json_request("PUT", "/api/authz/policy", &custom);
    let (status, _, _) = send_as(
        &deploy,
        admin_auth.clone(),
        with_bearer(put, &admin),
        [127, 0, 0, 1],
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let req = with_bearer(get("/api/authz/policy"), &admin);
    let (status, _, body) = send_as(&deploy, admin_auth.clone(), req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::OK);
    let policy: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(policy["roles"]["editor"].is_array());
    assert!(policy["roles"]["admin"].is_null(), "default was replaced");

    // PUT an invalid policy (unsafe role name) → 400, nothing stored.
    let bad = serde_json::json!({ "version": 1, "roles": { "ev\"il": [] } });
    let put = json_request("PUT", "/api/authz/policy", &bad);
    let (status, _, _) = send_as(
        &deploy,
        admin_auth,
        with_bearer(put, &admin),
        [127, 0, 0, 1],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A site-scoped viewer can't touch the policy (needs system·admin).
    let (viewer_auth, viewer) = token_auth(&[GrantedRole::scoped("viewer", "test")]).await;
    let req = with_bearer(get("/api/authz/policy"), &viewer);
    let (status, _, _) = send_as(&deploy, viewer_auth, req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// The compute control-plane API (`/api/compute`): admin CRUD over workloads,
/// admin-scoped.
#[tokio::test]
async fn compute_api_crud() {
    let deploy = seed().await;
    let (auth, admin) = token_auth(&[GrantedRole::global("admin")]).await;

    // PUT a workload (spec content-addressed server-side).
    let body = serde_json::json!({
        "spec": {
            "version": 1,
            "root": { "rootfs": "a".repeat(64) },
            "kernel": "b".repeat(64),
            "vcpus": 1,
            "mem_mib": 256,
            "port": 8080
        },
        "replicas": 2
    });
    let put = with_bearer(json_request("PUT", "/api/compute/api", &body), &admin);
    let (status, _, rbody) = send_as(&deploy, auth.clone(), put, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::CREATED);
    let created: serde_json::Value = serde_json::from_slice(&rbody).unwrap();
    assert_eq!(created["spec"].as_str().unwrap().len(), 64);

    // GET it back.
    let req = with_bearer(get("/api/compute/api"), &admin);
    let (status, _, body) = send_as(&deploy, auth.clone(), req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::OK);
    let workload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(workload["name"], "api");
    assert_eq!(workload["replicas"], 2);

    // List shows it.
    let req = with_bearer(get("/api/compute"), &admin);
    let (status, _, body) = send_as(&deploy, auth.clone(), req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::OK);
    let list: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Delete it.
    let del = Request::builder()
        .method("DELETE")
        .uri("/api/compute/api")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send_as(
        &deploy,
        auth.clone(),
        with_bearer(del, &admin),
        [127, 0, 0, 1],
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // A viewer can't manage compute (admin-scoped).
    let (vauth, vtok) = token_auth(&[GrantedRole::scoped("viewer", "test")]).await;
    let req = with_bearer(get("/api/compute"), &vtok);
    let (status, _, _) = send_as(&deploy, vauth, req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

/// A kernel is required only for the micro-VM (`RootSource::Rootfs`) source. An OCI
/// image (docker/cloudflare) or a tar rootfs (native container) needs none, so a
/// kernel-less `--image` workload must be accepted; a kernel-less micro-VM workload
/// with no configured default kernel must still be refused.
#[tokio::test]
async fn put_compute_kernel_only_required_for_microvm() {
    let deploy = seed().await;
    let (auth, admin) = token_auth(&[GrantedRole::global("admin")]).await;

    // An image source with no kernel is accepted (previously 400'd on the kernel gate).
    let img = serde_json::json!({
        "spec": { "root": { "image": "alpine:3.20" }, "vcpus": 1, "mem_mib": 64, "port": 0 },
        "replicas": 1
    });
    let put = with_bearer(json_request("PUT", "/api/compute/img", &img), &admin);
    let (status, _, body) = send_as(&deploy, auth.clone(), put, [127, 0, 0, 1]).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "image workload without a kernel must be accepted: {}",
        String::from_utf8_lossy(&body)
    );

    // A micro-VM (rootfs) source with no kernel and no configured default is refused.
    let vm = serde_json::json!({
        "spec": { "root": { "rootfs": "a".repeat(64) }, "vcpus": 1, "mem_mib": 64, "port": 0 },
        "replicas": 1
    });
    let put = with_bearer(json_request("PUT", "/api/compute/vm", &vm), &admin);
    let (status, _, _) = send_as(&deploy, auth, put, [127, 0, 0, 1]).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "micro-VM workload without a kernel or default must be refused"
    );
}

/// Bindings that would inject the same env var are refused (`400`, naming them): four named
/// `blob:<container>` binds without their own `url_env` all wrote `BOATRAMP_BLOB_URL` +
/// `…_AUTH_TOKEN`, and only the first reached the container (the rest 403'd). Distinct `url_env`s
/// are accepted; a bare `blob` beside a named one collides too.
#[tokio::test]
async fn put_compute_refuses_bindings_that_inject_the_same_env_var() {
    let deploy = seed().await;
    let (auth, admin) = token_auth(&[GrantedRole::global("admin")]).await;
    let spec = |bindings: serde_json::Value| {
        serde_json::json!({
            "spec": {
                "root": { "image": "alpine:3.20" }, "vcpus": 1, "mem_mib": 64, "port": 0,
                "bindings": bindings
            },
            "replicas": 1
        })
    };
    let put = |name: &str, body: serde_json::Value| {
        with_bearer(
            json_request("PUT", &format!("/api/compute/{name}"), &body),
            &admin,
        )
    };
    let four = spec(serde_json::json!([
        {"kind": "blob", "name": "a"}, {"kind": "blob", "name": "b"},
        {"kind": "blob", "name": "c"}, {"kind": "blob", "name": "d"}
    ]));
    let (status, _, body) = send_as(&deploy, auth.clone(), put("four", four), [127, 0, 0, 1]).await;
    let body = String::from_utf8_lossy(&body);
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.contains("blob:a") && body.contains("BOATRAMP_BLOB_URL"),
        "{body}"
    );

    let distinct = spec(serde_json::json!([
        {"kind": "blob", "name": "a", "url_env": "BLOB_A_URL"},
        {"kind": "blob", "name": "b", "url_env": "BLOB_B_URL"},
        {"kind": "blob", "name": "c", "url_env": "BLOB_C_URL"},
        {"kind": "blob", "name": "d", "url_env": "BLOB_D_URL"}
    ]));
    let (status, _, body) = send_as(
        &deploy,
        auth.clone(),
        put("distinct", distinct),
        [127, 0, 0, 1],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );

    let mixed = spec(serde_json::json!([{"kind": "blob"}, {"kind": "blob", "name": "a"}]));
    let (status, _, _) = send_as(&deploy, auth, put("mixed", mixed), [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn access_control_basic_auth_and_ip() {
    let deploy = seed().await;

    // Basic auth required.
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                access: AccessConfig {
                    basic_auth: Some(BasicAuth {
                        realm: "Members".into(),
                        users: BTreeMap::from([(
                            "u".to_string(),
                            boatramp_core::access::hash_password("p"),
                        )]),
                    }),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let (status, headers, _) = send(&deploy, get("/_sites/test/")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
        headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("Members")
    );

    // With credentials -> 200.
    let creds = base64_encode("u:p");
    let mut req = get("/_sites/test/");
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Basic {creds}").parse().unwrap(),
    );
    let (status, _, body) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>home</h1>");

    // IP deny: block the test client (127.0.0.1).
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                access: AccessConfig {
                    ip: IpRules {
                        deny: vec!["127.0.0.1".into()],
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (status, _, _) = send_as(
        &deploy,
        Auth::disabled(),
        get("/_sites/test/"),
        [127, 0, 0, 1],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

fn base64_encode(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

// ---- WebAssembly handler dispatch ------------------------------------------

/// End-to-end: a deploy declaring a `wasi:http` + `wasi:keyvalue` handler is
/// served through the real `router()`. The component (the `kv-counter` fixture)
/// increments a per-site counter and returns it; routing → dispatch → engine →
/// kv binding all run, and the counter persists across requests under the
/// site's `hkv/{site}/` prefix.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn handler_route_dispatches_through_engine() {
    handler_route_gate(include_bytes!(
        "../../boatramp-handlers/tests/fixtures/kv-counter.wasm"
    ))
    .await;
}

/// The SAME gate against the JavaScript build of the guest (`examples/handlers/kv-counter-js` on
/// `@boatramp/sdk`, built by `boatramp function build`): PLAN-first-party-ergonomic-sdk P2 JS
/// acceptance. `#[ignore]`d (it needs the ~12 MB component built first — see
/// `boatramp-handlers/tests/common/js_fixture.rs`); CI's `live gate (js-sdk-data-plane)` runs it
/// with `--include-ignored` and greps the marker.
#[cfg(feature = "handlers")]
#[tokio::test]
#[ignore = "needs the JS SDK components built (BOATRAMP_JS_SDK_FIXTURES)"]
async fn js_sdk_kv_counter_route_dispatches_through_engine() {
    let component = js_fixture::js_sdk_fixture("kv-counter-js");
    handler_route_gate(&component).await;
    println!("JS SDK KV-COUNTER ROUTE GATE OK");
}

#[cfg(feature = "handlers")]
#[path = "../../boatramp-handlers/tests/common/js_fixture.rs"]
mod js_fixture;

/// Routing → dispatch → engine → kv binding for `component` (a `hits=N` counter guest).
#[cfg(feature = "handlers")]
async fn handler_route_gate(component: &[u8]) {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // Store the component as a content-addressed blob.
    let hash = sha256_hex(component);
    let owned = bytes::Bytes::copy_from_slice(component);
    let stream: ByteStream = futures::stream::once(async move { Ok(owned) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    // A deployment whose `/count` route is served by the component.
    let mut files = BTreeMap::new();
    files.insert(
        "handlers/counter.wasm".to_string(),
        FileEntry {
            hash: hash.clone(),
            size: component.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let config = DeployConfig {
        handlers: vec![HandlerConfig {
            verify_caller: None,
            no_secrets: false,
            secrets: Vec::new(),
            tenancy: None,
            token_claims: None,
            route: "/count".to_string(),
            methods: Vec::new(),
            component: "handlers/counter.wasm".to_string(),
            imports: vec!["wasi:keyvalue".to_string()],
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
        }],
        ..Default::default()
    };
    let manifest = Manifest {
        files,
        config,
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();

    // Site grants the keyvalue capability.
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .egress_allow(BTreeMap::new())
                        .enabled(true)
                        .allow_imports(vec!["wasi:keyvalue".to_string()])
                        .max_memory_mb(None)
                        .max_timeout_ms(None)
                        .max_concurrency(None)
                        .max_fuel(None)
                        .secrets(BTreeMap::new())
                        .background_aliases(Vec::new())
                        .max_stream_connections(None)
                        .max_log_rate(None)
                        .disable_log_capture(false)
                        .cache(None)
                        .graphql(None)
                        .cookie_auth(None)
                        .tenancy(None)
                        .allow_ceiling_exceptions(false)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    // Two requests: the counter persists across invocations.
    for expected in ["hits=1\n", "hits=2\n"] {
        let mut req = Request::builder()
            .method("GET")
            .uri("/_sites/blog/count")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        let response = app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(&body[..], expected.as_bytes());
    }

    // The counter landed under the site's handler-kv prefix (v0.31.0 Finding 8: the default
    // project is now the two-segment `default/blog` scope).
    use boatramp_core::kv::KvStore;
    assert_eq!(
        kv.get("hkv/default/blog/hits").await.unwrap(),
        Some(b"2".to_vec())
    );
}

/// A `KvStore` that sleeps `delay` before each `get`/`put`, modeling slow host-mediated I/O (a remote
/// blob/KV op) WITHOUT a network — so a serve diagnostic can see whether a guest's host-import `.await`
/// yields its worker thread (N slow ops overlap ⇒ ~one delay) or holds it (serialize to ceil(N/workers)
/// waves). Delegates to an inner `MemoryKv`.
#[cfg(feature = "handlers")]
struct LatencyKv {
    inner: boatramp_core::kv::MemoryKv,
    delay: std::time::Duration,
}

#[cfg(feature = "handlers")]
#[async_trait::async_trait]
impl boatramp_core::kv::KvStore for LatencyKv {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, boatramp_core::kv::KvError> {
        tokio::time::sleep(self.delay).await;
        self.inner.get(key).await
    }
    async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), boatramp_core::kv::KvError> {
        tokio::time::sleep(self.delay).await;
        self.inner.put(key, value).await
    }
    async fn delete(&self, key: &str) -> Result<(), boatramp_core::kv::KvError> {
        self.inner.delete(key).await
    }
    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, boatramp_core::kv::KvError> {
        self.inner.list_prefix(prefix).await
    }
}

/// DIAGNOSTIC (`--ignored`): serve `kv-counter` (host `get`+`put` per request) through the REAL
/// dispatch at increasing concurrency on a **2-worker** runtime, with a `LatencyKv` injecting 200 ms
/// per op. Isolates the one untested path: does a guest's host-import `.await` (the blob/KV I/O) YIELD
/// its worker thread so N slow requests overlap (~400 ms total regardless of N), or HOLD it so they
/// serialize to ceil(N/2) waves (~N/2 × 400 ms)? The `/img` blob read is the same host-await shape.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "diagnostic: prints timings"]
async fn perf_host_await_overlap_repro() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::time::Instant;

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let cp_kv = Arc::new(MemoryKv::new());
    let data_kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(LatencyKv {
        inner: MemoryKv::new(),
        delay: std::time::Duration::from_millis(200),
    });
    let deploy = DeployStore::new(storage.clone(), cp_kv.clone());
    let hash = sha256_hex(KV_COUNTER);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "c.wasm".to_string(),
        FileEntry {
            hash: hash.clone(),
            size: KV_COUNTER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let config = DeployConfig {
        handlers: vec![HandlerConfig {
            verify_caller: None,
            no_secrets: false,
            secrets: Vec::new(),
            tenancy: None,
            token_claims: None,
            route: "/count".to_string(),
            methods: Vec::new(),
            component: "c.wasm".to_string(),
            imports: vec!["wasi:keyvalue".to_string()],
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
        }],
        ..Default::default()
    };
    let manifest = Manifest {
        files,
        config,
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .allow_imports(vec!["wasi:keyvalue".to_string()])
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, data_kv, storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    let fire = |app: axum::Router| async move {
        let mut req = Request::builder()
            .method("GET")
            .uri("/_sites/blog/count")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        let t = Instant::now();
        let resp = app.oneshot(req).await.unwrap();
        let st = resp
            .headers()
            .get("server-timing")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        (t.elapsed().as_secs_f64() * 1000.0, st)
    };
    let dur = |st: &Option<String>, name: &str| -> f64 {
        st.as_deref()
            .and_then(|s| {
                s.split(',').find_map(|p| {
                    p.trim()
                        .strip_prefix(&format!("{name};dur="))
                        .and_then(|v| v.parse::<f64>().ok())
                })
            })
            .unwrap_or(f64::NAN)
    };
    let _ = fire(app.clone()).await; // warm

    println!("\n==== perf_host_await_overlap_repro (kv-counter, 200ms/op, worker_threads=2) ====");
    println!("(overlap ⇒ total ~= one request; serialize ⇒ total ~= ceil(N/2) × one request)");
    for n in [1usize, 2, 8, 24, 48] {
        let start = Instant::now();
        let handles: Vec<_> = (0..n).map(|_| tokio::spawn(fire(app.clone()))).collect();
        let results = futures::future::join_all(handles).await;
        let wall = start.elapsed().as_secs_f64() * 1000.0;
        let mut serves: Vec<f64> = results
            .iter()
            .map(|r| dur(&r.as_ref().unwrap().1, "serve"))
            .collect();
        serves.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let p = |q: f64| serves[((serves.len() as f64 - 1.0) * q) as usize];
        println!(
            "N={n:>2}  wall={wall:8.1}ms  serve[p50={:8.1} p99={:8.1} max={:8.1}] ms",
            p(0.5),
            p(0.99),
            p(1.0),
        );
    }
    println!("==== end ====\n");
}

/// A `KvStore` that records the MAX number of host KV ops running concurrently. Each op bumps an
/// in-flight counter (recording the running max), sleeps briefly so overlap is observable, then
/// decrements. A guest's host-KV op runs INSIDE the serve region (after the serve-admission permit is
/// acquired), so "max concurrent KV ops" is a faithful proxy for "max concurrent serves of this
/// component" — which the Ask-B admission gate caps.
#[cfg(feature = "handlers")]
struct ConcurrencyProbeKv {
    inner: boatramp_core::kv::MemoryKv,
    inflight: Arc<std::sync::atomic::AtomicUsize>,
    max_seen: Arc<std::sync::atomic::AtomicUsize>,
    delay: std::time::Duration,
    /// Only track concurrency (and apply `delay`) for keys containing this substring; `None` tracks
    /// every op. The `/img` gate test leaves it `None` (the guest `wasi:keyvalue` op it watches is the
    /// only interesting op). The gateway gate test sets it to the per-invoke tenancy key so the probe
    /// observes ONLY the post-admission-gate subgraph fanout, not the pre-gate per-request deployment/
    /// config resolution the dispatch does for every request (which would read N-way concurrent
    /// regardless of the gate and mask its effect).
    count_filter: Option<&'static str>,
}

#[cfg(feature = "handlers")]
impl ConcurrencyProbeKv {
    fn tracks(&self, key: &str) -> bool {
        self.count_filter.is_none_or(|f| key.contains(f))
    }
    async fn enter(&self, key: &str) {
        use std::sync::atomic::Ordering::SeqCst;
        if self.tracks(key) {
            let n = self.inflight.fetch_add(1, SeqCst) + 1;
            self.max_seen.fetch_max(n, SeqCst);
            tokio::time::sleep(self.delay).await;
        }
    }
    fn exit(&self, key: &str) {
        if self.tracks(key) {
            self.inflight
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

#[cfg(feature = "handlers")]
#[async_trait::async_trait]
impl boatramp_core::kv::KvStore for ConcurrencyProbeKv {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, boatramp_core::kv::KvError> {
        self.enter(key).await;
        let r = self.inner.get(key).await;
        self.exit(key);
        r
    }
    async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), boatramp_core::kv::KvError> {
        self.enter(key).await;
        let r = self.inner.put(key, value).await;
        self.exit(key);
        r
    }
    async fn delete(&self, key: &str) -> Result<(), boatramp_core::kv::KvError> {
        self.inner.delete(key).await
    }
    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, boatramp_core::kv::KvError> {
        self.inner.list_prefix(prefix).await
    }
}

/// CI PERF GATE (image-serve-latency Ask B): the per-component serve-admission gate must BOUND how many
/// requests to one component run the serve region concurrently. This is the fix for the measured
/// `bindgap` scheduling park — a gallery firing N requests at one component must admit at most
/// `serve_concurrency` into the expensive region and queue the rest, instead of putting N dispatch
/// tasks on the workers at once.
///
/// Deterministic (no timing assertion): a `ConcurrencyProbeKv` records the max concurrent host-KV ops,
/// which equals the max concurrent serves (the KV op runs after the admission permit is held). We fire
/// N=8 concurrent requests at ONE component and assert:
///   - with the gate at cap=2, max concurrent serves ≤ 2 (the gate bounds it);
///   - with the gate DISABLED (cap=0), max concurrent serves > 2 (reaches well above — proving the gate
///     is what bounds it, not some other limit, and that disabling it restores legacy unbounded serve).
/// The marker `SERVE-ADMISSION-GATE OK` is grepped by capability.yml so a regression that silently
/// stops bounding concurrency fails CI loudly.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serve_admission_gate_bounds_concurrency() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");
    const N: usize = 8;

    // Returns the max concurrent serves observed when firing N requests at one component with the
    // runtime's serve-admission cap set to `cap` (0 = gate disabled).
    async fn max_concurrent_serves(cap: usize) -> usize {
        let storage = Arc::new(MemStorage::default());
        let cp_kv = Arc::new(MemoryKv::new());
        let max_seen = Arc::new(AtomicUsize::new(0));
        let data_kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(ConcurrencyProbeKv {
            inner: MemoryKv::new(),
            inflight: Arc::new(AtomicUsize::new(0)),
            max_seen: max_seen.clone(),
            delay: std::time::Duration::from_millis(40),
            count_filter: None,
        });
        let deploy = DeployStore::new(storage.clone(), cp_kv.clone());
        let hash = sha256_hex(KV_COUNTER);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let mut files = BTreeMap::new();
        files.insert(
            "c.wasm".to_string(),
            FileEntry {
                hash: hash.clone(),
                size: KV_COUNTER.len() as u64,
                content_type: None,
                variants: BTreeMap::new(),
            },
        );
        let manifest = Manifest {
            files,
            config: DeployConfig {
                handlers: vec![HandlerConfig {
                    verify_caller: None,
                    no_secrets: false,
                    secrets: Vec::new(),
                    tenancy: None,
                    token_claims: None,
                    route: "/count".to_string(),
                    methods: Vec::new(),
                    component: "c.wasm".to_string(),
                    imports: vec!["wasi:keyvalue".to_string()],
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
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "blog",
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .allow_imports(vec!["wasi:keyvalue".to_string()])
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let runtime = HandlerRuntime::new(engine, data_kv, storage, None, None);
        runtime.set_serve_concurrency(cap);
        let app = router(deploy, Auth::disabled(), runtime);

        // Warm the compile cache once so the burst is all-warm (and the probe isn't skewed by a cold
        // compile). Then fire N concurrent requests at the ONE component.
        let fire = |app: axum::Router| async move {
            let mut req = Request::builder()
                .method("GET")
                .uri("/_sites/blog/count")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        };
        fire(app.clone()).await;
        max_seen.store(0, SeqCst); // ignore the warm-up request
        let handles: Vec<_> = (0..N).map(|_| tokio::spawn(fire(app.clone()))).collect();
        for h in handles {
            h.await.unwrap();
        }
        max_seen.load(SeqCst)
    }

    let gated = max_concurrent_serves(2).await;
    let unbounded = max_concurrent_serves(0).await;

    assert!(
        gated <= 2,
        "serve-admission gate (cap=2) must bound concurrent serves to ≤ 2, saw {gated}"
    );
    assert!(
        unbounded > 2,
        "with the gate disabled (cap=0), {N} concurrent requests must reach > 2 concurrent serves \
         (proving the gate — not some other limit — is what bounds it); saw {unbounded}"
    );
    println!(
        "SERVE-ADMISSION-GATE OK (cap=2 → max {gated} concurrent serves; disabled → max {unbounded} of {N})"
    );
}

/// LOCAL serve-latency-floor diagnostic (image-serve-latency Ask B-3) — reproduce the `/img`
/// `bindgap` floor on THIS machine, no external dependency, no network. Drives the REAL serve path
/// (`router` → `build_bindings`) and reads the `Server-Timing` phase breakdown off the response,
/// while varying the two independent variables:
///
///   1. the project **tenancy-schema size** (`load_project_tenancy` deserializes + builds this per
///      serve) over an INSTANT in-memory KV — so if `bindgap` grows with the table count the floor is
///      the schema DECODE (CPU, re-done every serve); if it stays flat the floor is the KV GET I/O
///      (and the production 43 ms is a slow backend, not the decode);
///   2. a per-`config/tenancy`-get DELAY + concurrency on a 2-worker runtime — to reproduce the
///      ~15× burst amplification (scheduling park on that one `await`).
///
/// This is the harness that settles get-vs-decode without touching a production node. Not a CI gate —
/// run it manually:
///   cargo test -p boatramp-server --features handlers latency_floor_repro -- --ignored --nocapture
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "diagnostic; run with --ignored --nocapture"]
async fn latency_floor_repro() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_core::envelope::{EnvelopeError, KeyEnvelope};
    use boatramp_core::secret_store::SecretStore;
    use boatramp_core::tenancy::{TableScope, TenancySchema};
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::sync::atomic::AtomicUsize;

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    // A trivial reversible envelope (NOT encryption) for the harness — the per-serve secret resolution
    // calls `unwrap` on each fetched value, so this exercises the real round-trip cheaply.
    struct HarnessEnvelope;
    #[async_trait::async_trait]
    impl KeyEnvelope for HarnessEnvelope {
        async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(p.to_vec())
        }
        async fn unwrap(&self, c: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(c.to_vec())
        }
    }

    // A project tenancy schema with `n` plain tenant-scoped tables — the thing a per-serve
    // `load_project_tenancy` deserializes and builds.
    fn schema_of(n: usize) -> Vec<u8> {
        let mut tables = BTreeMap::new();
        for i in 0..n {
            tables.insert(format!("table_{i:05}"), TableScope::Tenant);
        }
        let schema = TenancySchema {
            default_tenant_key: "tenant_id".to_string(),
            session_key: None,
            tables,
            target_eligible_fields: Default::default(),
            public_subsets: Default::default(),
            handles: Default::default(),
        };
        serde_json::to_vec(&schema).unwrap()
    }

    // Pull one `name;dur=<ms>` phase out of a Server-Timing header value.
    fn phase(st: &str, name: &str) -> f64 {
        st.split(',')
            .find_map(|p| {
                let p = p.trim();
                p.strip_prefix(name)?.strip_prefix(";dur=")?.parse().ok()
            })
            .unwrap_or(-1.0)
    }

    // Build a fresh serve path (data-KV = instant MemoryKv, or a `delay_ms`-per-`config/tenancy`-get
    // wrapper), deploy an `/img` handler with `Tenancy::Own` over a schema of `n_tables`, warm it,
    // then fire `concurrency` requests and return the last request's (bindingbuild, bindgap, serve) ms.
    async fn run(
        n_tables: usize,
        n_secrets: usize,
        secret_delay_ms: u64,
        concurrency: usize,
    ) -> (f64, f64, f64, String) {
        let storage = Arc::new(MemStorage::default());
        // Control-plane / data KV: instant (the tenancy-schema read we already showed lands in
        // `resolve`, not `bindgap`).
        let data_kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(MemoryKv::new());
        data_kv
            .put("project/default/config/tenancy", schema_of(n_tables))
            .await
            .unwrap();

        // Secret store on its OWN kv, with a per-op delay simulating the slow /data SlateDB get.
        // `resolve_env` does one `store.get()` PER secret, serially, in the untimed `bindgap` region.
        let secret_kv: Arc<dyn boatramp_core::kv::KvStore> = if secret_delay_ms == 0 {
            Arc::new(MemoryKv::new())
        } else {
            Arc::new(ConcurrencyProbeKv {
                inner: MemoryKv::new(),
                inflight: Arc::new(AtomicUsize::new(0)),
                max_seen: Arc::new(AtomicUsize::new(0)),
                delay: std::time::Duration::from_millis(secret_delay_ms),
                count_filter: None,
            })
        };
        let secret_store = SecretStore::new(secret_kv, Arc::new(HarnessEnvelope));
        let mut site_secrets = BTreeMap::new();
        for i in 0..n_secrets {
            secret_store
                .set(ProjectRef::DEFAULT, &format!("sec{i:03}"), b"value")
                .await
                .unwrap();
            site_secrets.insert(format!("SEC_{i:03}"), format!("boatramp:sec{i:03}"));
        }

        let deploy = DeployStore::new(storage.clone(), data_kv.clone());
        let hash = sha256_hex(HTTP_200);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let mut files = BTreeMap::new();
        files.insert(
            "c.wasm".to_string(),
            FileEntry {
                hash: hash.clone(),
                size: HTTP_200.len() as u64,
                content_type: None,
                variants: BTreeMap::new(),
            },
        );
        let manifest = Manifest {
            files,
            config: DeployConfig {
                handlers: vec![HandlerConfig {
                    verify_caller: None,
                    no_secrets: false,
                    secrets: Vec::new(),
                    // Schema load at build_bindings is UNCONDITIONAL (runs every serve regardless of
                    // the handler's tenancy); `None` keeps the anonymous serve a clean 200 while still
                    // paying the per-serve `load_project_tenancy` get+decode we're measuring.
                    tenancy: None,
                    token_claims: None,
                    route: "/img".to_string(),
                    methods: Vec::new(),
                    component: "c.wasm".to_string(),
                    imports: Vec::new(),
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
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "blog",
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .secrets(site_secrets)
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let runtime = HandlerRuntime::new(engine, data_kv, storage, None, None);
        runtime.set_secret_store(Arc::new(secret_store));
        // The Server-Timing header is default-OFF (v0.28.0); this diagnostic reads the phase
        // breakdown off it, so enable it here (exercises the runtime toggle too).
        runtime.set_server_timing(true);
        let app = router(deploy, Auth::disabled(), runtime);

        // A UNIQUE query per request defeats the edge response cache (which would otherwise
        // short-circuit the whole build_bindings path on the 2nd identical GET), so every serve
        // actually re-runs `load_project_tenancy` — the thing under test.
        let fire = |app: axum::Router, nonce: u64| async move {
            let mut req = Request::builder()
                .method("GET")
                .uri(format!("/_sites/blog/img?n={nonce}"))
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let st = resp
                .headers()
                .get("server-timing")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            (status, st)
        };

        // Warm the compile cache (distinct nonce), then measure fresh (cache-busted) serves.
        let (warm_status, warm_st) = fire(app.clone(), 0).await;
        assert_eq!(
            warm_status,
            StatusCode::OK,
            "serve did not reach 200 (so no Server-Timing); st={warm_st:?}"
        );
        let last = if concurrency <= 1 {
            fire(app.clone(), 1).await.1
        } else {
            let handles: Vec<_> = (0..concurrency)
                .map(|i| tokio::spawn(fire(app.clone(), 1000 + i as u64)))
                .collect();
            let mut st = String::new();
            for h in handles {
                st = h.await.unwrap().1;
            }
            st
        };
        let _ = phase; // (kept for future targeted asserts)
        (
            phase(&last, "resolve"),
            phase(&last, "bindings"),
            phase(&last, "bindgap"),
            last,
        )
    }

    println!(
        "\n=== (1) TENANCY-SCHEMA decode lands in `resolve` (NOT bindgap) — instant KV, single ==="
    );
    for n in [0usize, 100, 1000, 20000] {
        let (resolve, bindings, bindgap, _raw) = run(n, 0, 0, 1).await;
        println!(
            "    tables={n:>6}   resolve={resolve:>7.2}  bindings={bindings:>7.2}  bindgap={bindgap:>7.2}"
        );
    }

    println!(
        "\n=== (2) SECRET resolution — its own `secretget` phase; 8ms/get, single call, vary count ==="
    );
    println!(
        "    (AFTER the parallelize fix: secretget ≈ ONE 8ms get regardless of N; serial would be N×8ms)"
    );
    for s in [0usize, 1, 5, 10, 20] {
        let (_resolve, _bindings, _bindgap, raw) = run(0, s, 8, 1).await;
        let secretget = phase(&raw, "secretget");
        println!("    secrets={s:>3}   secretget={secretget:>7.2}");
        if s == 10 {
            println!("      raw: {raw}");
        }
    }

    println!("\n=== (3) BURST — 10 secrets @ 8ms/get, single vs burst (2 workers) ===");
    for c in [1usize, 8, 24] {
        let (_resolve, _bindings, _bindgap, raw) = run(0, 10, 8, c).await;
        let secretget = phase(&raw, "secretget");
        println!("    concurrency={c:>3}   secretget={secretget:>7.2}");
    }
    println!();
}

/// CI GATE for the v0.28.0 serve-latency-floor fix (image-serve-latency Ask B-3), which
/// `latency_floor_repro` proved locally. Two invariants, each with a grepped marker:
///   1. **Per-serve secret resolution is CONCURRENT** — `resolve_env` fetches every `boatramp:`
///      secret at once, so `bindgap` does NOT scale with the secret count. The old serial loop made
///      8 secrets at a 25 ms get cost ~200 ms; concurrent is ~1 get (~25 ms). A regression back to
///      serial `.await`-in-a-loop fails here loudly.
///   2. **The `Server-Timing` response header is DEFAULT-OFF** — absent unless `set_server_timing`
///      enables it (the breakdown stays in the log; exposing it on the wire is opt-in).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_resolution_floor_gate() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_core::envelope::{EnvelopeError, KeyEnvelope};
    use boatramp_core::secret_store::SecretStore;
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::sync::atomic::AtomicUsize;

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    struct Env;
    #[async_trait::async_trait]
    impl KeyEnvelope for Env {
        async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(p.to_vec())
        }
        async fn unwrap(&self, c: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(c.to_vec())
        }
    }

    // One warm serve of an `/img` handler whose SITE declares `n_secrets` `boatramp:` secrets, each
    // `store.get` delayed `delay_ms`. Returns (bindgap_ms, server_timing_header_present).
    async fn measure(
        n_secrets: usize,
        delay_ms: u64,
        server_timing: bool,
        no_secrets: bool,
    ) -> (f64, bool) {
        let storage = Arc::new(MemStorage::default());
        let data_kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(MemoryKv::new());
        let secret_kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(ConcurrencyProbeKv {
            inner: MemoryKv::new(),
            inflight: Arc::new(AtomicUsize::new(0)),
            max_seen: Arc::new(AtomicUsize::new(0)),
            delay: std::time::Duration::from_millis(delay_ms),
            count_filter: None,
        });
        let secret_store = SecretStore::new(secret_kv, Arc::new(Env));
        let mut site_secrets = BTreeMap::new();
        for i in 0..n_secrets {
            secret_store
                .set(ProjectRef::DEFAULT, &format!("sec{i:03}"), b"value")
                .await
                .unwrap();
            site_secrets.insert(format!("SEC_{i:03}"), format!("boatramp:sec{i:03}"));
        }
        let deploy = DeployStore::new(storage.clone(), data_kv.clone());
        let hash = sha256_hex(HTTP_200);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
        let mut files = BTreeMap::new();
        files.insert(
            "c.wasm".to_string(),
            FileEntry {
                hash: hash.clone(),
                size: HTTP_200.len() as u64,
                content_type: None,
                variants: BTreeMap::new(),
            },
        );
        let manifest = Manifest {
            files,
            config: DeployConfig {
                handlers: vec![HandlerConfig {
                    verify_caller: None,
                    no_secrets,
                    secrets: Vec::new(),
                    tenancy: None,
                    token_claims: None,
                    route: "/img".to_string(),
                    methods: Vec::new(),
                    component: "c.wasm".to_string(),
                    imports: Vec::new(),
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
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "blog", &id)
            .await
            .unwrap();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "blog",
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .secrets(site_secrets)
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let runtime = HandlerRuntime::new(engine, data_kv, storage, None, None);
        runtime.set_secret_store(Arc::new(secret_store));
        runtime.set_server_timing(server_timing);
        let app = router(deploy, Auth::disabled(), runtime);
        let fire = |app: axum::Router, nonce: u64| async move {
            let mut req = Request::builder()
                .method("GET")
                .uri(format!("/_sites/blog/img?n={nonce}"))
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.headers()
                .get("server-timing")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let _ = fire(app.clone(), 0).await; // warm the compile cache
        let st = fire(app.clone(), 1).await; // measured (cache-busted via a fresh nonce)
        let present = st.is_some();
        // The secret-resolution region is its own `secretget` phase (Ask B-3).
        let secretget = st
            .as_deref()
            .map(|s| {
                s.split(',')
                    .find_map(|p| {
                        p.trim()
                            .strip_prefix("secretget")?
                            .strip_prefix(";dur=")?
                            .parse::<f64>()
                            .ok()
                    })
                    .unwrap_or(-1.0)
            })
            .unwrap_or(-1.0);
        (secretget, present)
    }

    // (1) CONCURRENT secret resolution: 8 secrets @ 25 ms/get. Serial would be ~200 ms; concurrent
    // is ~1 get. Generous bound (< 90 ms) so it can't flake, but far below the ~200 ms serial cost.
    let (secretget, present) = measure(8, 25, true, false).await;
    assert!(present, "server_timing(true) must emit the header");
    assert!(
        secretget > 15.0,
        "sanity: the 8 secret gets must actually run (≈ one 25 ms get); saw {secretget}"
    );
    assert!(
        secretget < 90.0,
        "secret resolution must be CONCURRENT — 8 SERIAL 25 ms gets would be ~200 ms; saw {secretget} \
         (a regression to the per-secret `.await`-in-a-loop)"
    );
    // (2) `no_secrets` opt-out (Ask B-3 B): the SAME 8-secret site, but the handler sets
    // `no_secrets: true` → it resolves NONE, so `secretget` is ~0 (not even one get). Proves a blob
    // route touches the secret store zero times per serve.
    let (secretget_none, _) = measure(8, 25, true, true).await;
    assert!(
        secretget_none < 5.0,
        "a `no_secrets` handler must resolve ZERO site secrets (≈0ms), not pay even one get; saw {secretget_none}"
    );
    // (3) Server-Timing header DEFAULT-OFF.
    let (_off, present_off) = measure(0, 0, false, false).await;
    assert!(
        !present_off,
        "the Server-Timing response header must be DEFAULT-OFF (absent unless set_server_timing(true))"
    );
    println!(
        "SECRET-RESOLUTION PARALLEL OK (8×25ms secrets → secretget {secretget:.1}ms, not ~200ms serial); \
         NO-SECRETS SCOPE OK (no_secrets → {secretget_none:.1}ms); SERVER-TIMING DEFAULT-OFF OK"
    );
}

/// Browser cookie session auth through the real `router()` → dispatch: a cookie-authenticated
/// request is CSRF-checked against the configured origins *before* the handler runs, and a
/// same-origin one passes through. (The cookie value becomes a standard `Authorization: Bearer`
/// header — its verification + tenant scoping is byte-identical to a header bearer, covered by
/// the field-authz / data-connector tests; the `cookie_auth_outcome` unit tests cover the
/// precedence + extraction. This proves the gate fires in the pipeline, for a *plain* handler —
/// not only the GraphQL edge.)
#[cfg(feature = "handlers")]
#[tokio::test]
async fn cookie_auth_csrf_gate_fires_in_the_pipeline() {
    use boatramp_core::config::{CookieAuthConfig, HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let hash = sha256_hex(HTTP_200);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "h.wasm".to_string(),
        FileEntry {
            hash: hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let config = DeployConfig {
        handlers: vec![HandlerConfig {
            verify_caller: None,
            no_secrets: false,
            secrets: Vec::new(),
            tenancy: None,
            token_claims: None,
            route: "/api".to_string(),
            methods: Vec::new(),
            component: "h.wasm".to_string(),
            imports: Vec::new(),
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
        }],
        ..Default::default()
    };
    let manifest = Manifest {
        files,
        config,
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "app", &id)
        .await
        .unwrap();

    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "app",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .cookie_auth(Some(CookieAuthConfig {
                            cookie_name: "session".to_string(),
                            allowed_origins: vec!["https://app.example.com".to_string()],
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let request = |origin: Option<&str>| {
        let mut b = Request::builder()
            .method("GET")
            .uri("/_sites/app/api")
            .header("host", "api.example.com")
            .header("cookie", "session=apptoken");
        if let Some(o) = origin {
            b = b.header("origin", o);
        }
        let mut req = b.body(Body::empty()).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        req
    };

    // The API is served from `api.example.com`; the browser app lives on the allowlisted
    // `app.example.com` — an explicit *cross-origin* allowlist entry.

    // Cross-origin cookie request from an unlisted origin → rejected before the handler runs (CSRF).
    let resp = app
        .clone()
        .oneshot(request(Some("https://evil.example.net")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Allowlisted cross-origin cookie request → passes the gate and reaches the handler.
    let resp = app
        .clone()
        .oneshot(request(Some("https://app.example.com")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // No Origin (a same-origin top-level navigation, e.g. an email link) → allowed.
    let resp = app.clone().oneshot(request(None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // The footgun regression: reconfigure with an **empty** allowlist. A same-origin SPA
    // fetch — its `Origin` authority equals the request's own `Host` — must still reach the
    // handler; `allowed_origins: []` means "same-origin only", not "reject every browser fetch".
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "app",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .cookie_auth(Some(CookieAuthConfig {
                            cookie_name: "session".to_string(),
                            allowed_origins: Vec::new(),
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Same-origin (Origin == own Host) with an empty allowlist → allowed.
    let resp = app
        .clone()
        .oneshot(request(Some("https://api.example.com")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Cross-origin with an empty allowlist → still rejected (no blanket browser bypass).
    let resp = app
        .clone()
        .oneshot(request(Some("https://app.example.com")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

// ---- function invoke API (FA-3) --------------------------------------------

/// Deploy a top-level function straight into the store: upload `component` as a
/// content-addressed blob and store a `Function` whose single active version is
/// it. Returns the component hash (= the version id).
#[cfg(feature = "handlers")]
async fn deploy_test_function(
    deploy: &DeployStore,
    name: &str,
    component: &[u8],
    imports: Vec<String>,
) -> String {
    use boatramp_core::function::{Function, FunctionConfig, Lifecycle, Owner};
    let hash = sha256_hex(component);
    let bytes = component.to_vec();
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let config = FunctionConfig {
        imports,
        ..Default::default()
    };
    let f = Function::new(
        name,
        Owner::Project("default".into()),
        &hash,
        config,
        Lifecycle::Independent,
        0,
    );
    deploy.put_function(ProjectRef::DEFAULT, &f).await.unwrap();
    hash
}

/// Build a `POST /api/functions/<name>/invoke` request with an optional
/// `?mode=` and `Idempotency-Key`.
#[cfg(feature = "handlers")]
fn invoke_request(name: &str, mode: Option<&str>, idem: Option<&str>) -> Request<Body> {
    let uri = match mode {
        Some(m) => format!("/api/functions/{name}/invoke?mode={m}"),
        None => format!("/api/functions/{name}/invoke"),
    };
    let mut builder = Request::builder().method("POST").uri(uri);
    if let Some(key) = idem {
        builder = builder.header("idempotency-key", key);
    }
    let mut req = builder.body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40100))));
    req
}

/// Sync invoke runs the component inline and returns its response; a repeated
/// `Idempotency-Key` replays the first outcome instead of running again (proven
/// by the counter fixture advancing only once).
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_invoke_sync_and_idempotency() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "counter", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    // Two plain sync invokes run twice — the counter advances 1 → 2.
    for expected in ["hits=1\n", "hits=2\n"] {
        let resp = app
            .clone()
            .oneshot(invoke_request("counter", None, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(&body[..], expected.as_bytes());
    }

    // Same idempotency key twice → the second replays the first (still hits=3).
    let mut seen = Vec::new();
    for _ in 0..2 {
        let resp = app
            .clone()
            .oneshot(invoke_request("counter", None, Some("k-1")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        seen.push(String::from_utf8_lossy(&body).into_owned());
    }
    assert_eq!(seen, vec!["hits=3\n".to_string(), "hits=3\n".to_string()]);

    // A fresh key runs again — hits=4, so exactly one run happened per key.
    let resp = app
        .clone()
        .oneshot(invoke_request("counter", None, Some("k-2")))
        .await
        .unwrap();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], b"hits=4\n");

    // Invoking an unknown function is a 404.
    let resp = app
        .clone()
        .oneshot(invoke_request("ghost", None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// Async invoke returns `202` + an invocation id, the scheduler drains it, and a
/// poll reports `succeeded` with the captured result.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_invoke_async_drains_and_polls() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "counter", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    // Drain worker: the scheduler tick processes queued invocations.
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy, Auth::disabled(), runtime);

    // Enqueue → 202 + a queued record.
    let resp = app
        .clone()
        .oneshot(invoke_request("counter", Some("async"), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let queued: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(queued["status"], "queued");
    let id = queued["id"].as_str().unwrap().to_string();

    // Poll until the drain settles it (first scheduler tick fires immediately).
    let final_status = poll_invocation(&app, "counter", &id).await;
    assert_eq!(final_status["status"], "succeeded");
    assert_eq!(final_status["result"]["status"], 200);
    // The captured body is base64 of "hits=1\n".
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(final_status["result"]["body_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(&decoded[..], b"hits=1\n");
}

/// A durable invocation whose component can't run (a non-Wasm blob → a compile
/// failure = a delivery failure) is retried up to the cap, then dead-lettered
/// (`failed`, `attempts == MAX`).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn function_invoke_async_dead_letters_on_repeated_failure() {
    use boatramp_handlers::{HandlerEngine, Limits};

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    // A blob that is present but is not a valid Wasm component: every run
    // compile-fails → a 500 → a retryable delivery failure.
    deploy_test_function(&deploy, "broken", b"not a wasm component", Vec::new()).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy, Auth::disabled(), runtime);

    let resp = app
        .clone()
        .oneshot(invoke_request("broken", Some("async"), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let queued: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let id = queued["id"].as_str().unwrap().to_string();

    let final_status = poll_invocation(&app, "broken", &id).await;
    assert_eq!(final_status["status"], "failed");
    assert_eq!(final_status["attempts"], 5); // MAX_INVOKE_ATTEMPTS
}

/// Deploy a top-level function with a usage `quota` set (FA-4).
#[cfg(feature = "handlers")]
async fn deploy_quota_function(
    deploy: &DeployStore,
    name: &str,
    component: &[u8],
    quota: boatramp_core::function::FunctionQuota,
) -> String {
    use boatramp_core::function::{Function, FunctionConfig, Lifecycle, Owner};
    let hash = sha256_hex(component);
    let bytes = component.to_vec();
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let config = FunctionConfig {
        quota,
        ..Default::default()
    };
    let f = Function::new(
        name,
        Owner::Project("default".into()),
        &hash,
        config,
        Lifecycle::Independent,
        0,
    );
    deploy.put_function(ProjectRef::DEFAULT, &f).await.unwrap();
    hash
}

/// Fetch a function's usage aggregate via `GET /usage`.
#[cfg(feature = "handlers")]
async fn fetch_usage(app: &axum::Router, name: &str) -> serde_json::Value {
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/functions/{name}/usage"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// The rate-limit quota admits up to `max_invocations` per window, then fails
/// closed with `429`; metering counts only the admitted+run invocations.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_invoke_quota_returns_429_and_meters_admitted() {
    use boatramp_core::function::FunctionQuota;
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_quota_function(
        &deploy,
        "limited",
        HTTP_200,
        FunctionQuota {
            max_invocations: Some(2),
            window_secs: Some(3600),
            max_concurrent: None,
        },
    )
    .await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    // First two admitted, third rate-limited (fail-closed).
    for expect in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let resp = app
            .clone()
            .oneshot(invoke_request("limited", None, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), expect);
    }

    // Usage reflects only the two that ran.
    let usage = fetch_usage(&app, "limited").await;
    assert_eq!(usage["invocations"], 2);
    assert_eq!(usage["successes"], 2);
}

/// Metering accumulates per invocation and is tenant-isolated (one function's
/// usage never bleeds into another's).
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_invoke_meters_usage_per_function() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "alpha", HTTP_200, Vec::new()).await;
    deploy_test_function(&deploy, "beta", HTTP_200, Vec::new()).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    // Invoke alpha three times, beta once.
    for _ in 0..3 {
        let resp = app
            .clone()
            .oneshot(invoke_request("alpha", None, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    let resp = app
        .clone()
        .oneshot(invoke_request("beta", None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let alpha = fetch_usage(&app, "alpha").await;
    assert_eq!(alpha["invocations"], 3);
    assert_eq!(alpha["successes"], 3);
    let beta = fetch_usage(&app, "beta").await;
    assert_eq!(beta["invocations"], 1);
    // A never-invoked function reports a zeroed aggregate, not a 404.
    let ghost = fetch_usage(&app, "ghost").await;
    assert_eq!(ghost["invocations"], 0);
}

// ---- signed webhook ingress (FA-5) -----------------------------------------

/// Deploy a function that declares a `webhook` verified by `secret_env` (FA-5).
#[cfg(feature = "handlers")]
async fn deploy_webhook_function(
    deploy: &DeployStore,
    name: &str,
    component: &[u8],
    secret_env: &str,
    publish: Option<&str>,
) -> String {
    use boatramp_core::function::{Function, FunctionConfig, Lifecycle, Owner, WebhookConfig};
    let hash = sha256_hex(component);
    let bytes = component.to_vec();
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let config = FunctionConfig {
        webhook: Some(WebhookConfig {
            secret_env: secret_env.to_string(),
            algorithm: Default::default(),
            signature_header: None,
            max_body_bytes: None,
            publish: publish.map(str::to_string),
            timestamp_tolerance_secs: None,
            timestamp_header: None,
        }),
        ..Default::default()
    };
    let f = Function::new(
        name,
        Owner::Project("default".into()),
        &hash,
        config,
        Lifecycle::Independent,
        0,
    );
    deploy.put_function(ProjectRef::DEFAULT, &f).await.unwrap();
    hash
}

/// `HMAC-SHA256(body, secret)` as lowercase hex (mirrors the server's verifier).
#[cfg(feature = "handlers")]
fn hmac_sha256_hex(secret: &[u8], body: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(secret).unwrap();
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

/// A `POST /_webhooks/<name>` request with an optional signature header.
#[cfg(feature = "handlers")]
fn webhook_request(name: &str, body: &[u8], sig: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("/_webhooks/{name}"));
    if let Some(s) = sig {
        builder = builder.header("x-boatramp-signature", s);
    }
    let mut req = builder.body(Body::from(body.to_vec())).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40200))));
    req
}

/// The webhook endpoint verifies the HMAC signature before dispatch: a valid
/// signature (bare or `sha256=`-prefixed) invokes the function; a bad or missing
/// one is `401`; a function without a webhook config is `404`.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_webhook_verifies_signature_before_dispatch() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let secret_env = "BOATRAMP_TEST_WEBHOOK_SECRET";

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_webhook_function(&deploy, "hook", HTTP_200, secret_env, None).await;
    // A plain function (no webhook config) for the 404 case.
    deploy_test_function(&deploy, "plain", HTTP_200, Vec::new()).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    // The webhook secret is injected via a MapEnv rather than the process environment, under the
    // single-tenant posture (a host-env secret ref is honoured only when the posture allows it).
    runtime.set_allow_env_secret_refs(true);
    runtime.set_env_source(Arc::new(
        boatramp_core::env::MapEnv::new().with(secret_env, "s3cr3t-key"),
    ));
    let app = router(deploy, Auth::disabled(), runtime);

    let body = br#"{"event":"push"}"#;
    let sig = hmac_sha256_hex(b"s3cr3t-key", body);

    // Valid signature → the function runs (200).
    let resp = app
        .clone()
        .oneshot(webhook_request("hook", body, Some(&sig)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // The GitHub-style `sha256=` prefix is accepted.
    let resp = app
        .clone()
        .oneshot(webhook_request(
            "hook",
            body,
            Some(&format!("sha256={sig}")),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // A wrong signature is rejected before the guest runs.
    let resp = app
        .clone()
        .oneshot(webhook_request("hook", body, Some("00deadbeef")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // A signature over a *different* body is rejected (tamper).
    let good_for_other = hmac_sha256_hex(b"s3cr3t-key", b"other");
    let resp = app
        .clone()
        .oneshot(webhook_request("hook", body, Some(&good_for_other)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Missing signature header → 401.
    let resp = app
        .clone()
        .oneshot(webhook_request("hook", body, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // A function without a webhook config → 404 (even with a plausible signature).
    let resp = app
        .clone()
        .oneshot(webhook_request("plain", body, Some(&sig)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

/// A webhook's secret reference is a tenant-authored ref like any other: under the multi-tenant
/// posture a host-env ref (bare / `env:`) is refused — at deploy (`400`) and at delivery — and an
/// unset, refused or unreadable secret answers the SAME `401` as a bad signature (no existence
/// oracle over the operator's environment). The project-scoped `boatramp:` store is the
/// multi-tenant-safe way. With `timestamp_tolerance_secs` the signature covers
/// `"<timestamp>.<body>"` and a stale or missing timestamp is refused.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn webhook_secret_refs_follow_the_posture_and_never_leak_existence() {
    use boatramp_core::envelope::{EnvelopeError, KeyEnvelope};
    use boatramp_core::function::{Function, FunctionConfig, Lifecycle, Owner, WebhookConfig};
    use boatramp_core::secret_store::SecretStore;
    use boatramp_handlers::{HandlerEngine, Limits};
    struct Clear;
    #[async_trait::async_trait]
    impl KeyEnvelope for Clear {
        async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(p.to_vec())
        }
        async fn unwrap(&self, c: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(c.to_vec())
        }
    }
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_webhook_function(&deploy, "envhook", HTTP_200, "AWS_SECRET_ACCESS_KEY", None).await;
    deploy_webhook_function(&deploy, "unset", HTTP_200, "boatramp:missing", None).await;
    deploy_webhook_function(&deploy, "stored", HTTP_200, "boatramp:hook-key", None).await;
    // A replay-protected webhook (5-minute window) on the stored secret.
    let hash = sha256_hex(HTTP_200);
    let replay = Function::new(
        "replay",
        Owner::Project("default".into()),
        &hash,
        FunctionConfig {
            webhook: Some(WebhookConfig {
                secret_env: "boatramp:hook-key".into(),
                algorithm: Default::default(),
                signature_header: None,
                max_body_bytes: None,
                publish: None,
                timestamp_tolerance_secs: Some(300),
                timestamp_header: None,
            }),
            ..Default::default()
        },
        Lifecycle::Independent,
        0,
    );
    deploy
        .put_function(ProjectRef::DEFAULT, &replay)
        .await
        .unwrap();
    let secrets = SecretStore::new(kv.clone(), Arc::new(Clear));
    secrets
        .set(ProjectRef::DEFAULT, "hook-key", b"tenant-key")
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    // Multi-tenant posture: host-env refs NOT allowed. The operator's env holds a real value.
    runtime.set_allow_env_secret_refs(false);
    runtime.set_env_source(Arc::new(
        boatramp_core::env::MapEnv::new().with("AWS_SECRET_ACCESS_KEY", "operator-secret"),
    ));
    runtime.set_secret_store(Arc::new(secrets));
    let app = router(deploy.clone(), Auth::disabled(), runtime);
    let body = br#"{"event":"push"}"#;

    // The operator's env var is never used: even the RIGHT signature over it is refused, and the
    // answer is the same 401 a wrong signature or an unset secret gets.
    for (name, sig) in [
        ("envhook", hmac_sha256_hex(b"operator-secret", body)),
        ("envhook", "00".to_string()),
        ("unset", hmac_sha256_hex(b"anything", body)),
        ("stored", "00".to_string()),
    ] {
        let resp = app
            .clone()
            .oneshot(webhook_request(name, body, Some(&sig)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{name}");
        let text = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            &text[..],
            b"invalid webhook signature\n",
            "{name}: one body for all"
        );
    }
    // The project's own `boatramp:` secret works.
    let resp = app
        .clone()
        .oneshot(webhook_request(
            "stored",
            body,
            Some(&hmac_sha256_hex(b"tenant-key", body)),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Replay protection: `"<ts>.<body>"` inside the window passes; a body-only signature, a stale
    // timestamp, or none at all is refused.
    let now = boatramp_core::time::now_unix();
    let signed = |ts: u64| {
        let mut msg = format!("{ts}.").into_bytes();
        msg.extend_from_slice(body);
        hmac_sha256_hex(b"tenant-key", &msg)
    };
    let replay_req = |ts: Option<u64>, sig: String| {
        let mut req = webhook_request("replay", body, Some(&sig));
        if let Some(ts) = ts {
            req.headers_mut()
                .insert("x-boatramp-timestamp", ts.to_string().parse().unwrap());
        }
        req
    };
    let cases = [
        (Some(now), signed(now), StatusCode::OK),
        (
            Some(now - 3600),
            signed(now - 3600),
            StatusCode::UNAUTHORIZED,
        ),
        (
            Some(now),
            hmac_sha256_hex(b"tenant-key", body),
            StatusCode::UNAUTHORIZED,
        ),
        (None, signed(now), StatusCode::UNAUTHORIZED),
    ];
    for (ts, sig, want) in cases {
        let resp = app.clone().oneshot(replay_req(ts, sig)).await.unwrap();
        assert_eq!(resp.status(), want, "ts {ts:?}");
    }
}

/// An EMPTY webhook secret is never an HMAC key (the review's L1): an HMAC over an empty key is
/// computable by anyone, so delivery answers the uniform `401` for it — even for exactly that
/// signature — and a deploy whose secret already resolves to empty is refused (`400`). And a
/// host-env webhook stored while the node ran the single-tenant posture stops delivering once the
/// node runs the multi-tenant posture (the review's L2): delivery re-applies the posture.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn an_empty_or_no_longer_permitted_webhook_secret_never_verifies() {
    use boatramp_handlers::{HandlerEngine, Limits};
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    // Stored (bypassing the deploy check) — what an older host, or a value emptied after deploy,
    // leaves behind.
    deploy_webhook_function(&deploy, "emptyhook", HTTP_200, "EMPTY_HOOK_SECRET", None).await;
    deploy_webhook_function(&deploy, "envhook", HTTP_200, "HOOK_SECRET", None).await;
    let env = || {
        Arc::new(
            boatramp_core::env::MapEnv::new()
                .with("EMPTY_HOOK_SECRET", "")
                .with("HOOK_SECRET", "operator-secret"),
        )
    };
    let body = br#"{"event":"push"}"#;

    // Single-tenant posture.
    let runtime = HandlerRuntime::new(
        HandlerEngine::new(Limits::default(), 16).unwrap(),
        kv.clone(),
        storage.clone(),
        None,
        None,
    );
    runtime.set_allow_env_secret_refs(true);
    runtime.set_env_source(env());
    let app = router(deploy.clone(), Auth::disabled(), runtime);
    // The empty key: even the "correct" HMAC over it is refused, with the uniform body.
    let resp = app
        .clone()
        .oneshot(webhook_request(
            "emptyhook",
            body,
            Some(&hmac_sha256_hex(b"", body)),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let text = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&text[..], b"invalid webhook signature\n");
    // The permitted host-env secret delivers under this posture.
    let resp = app
        .clone()
        .oneshot(webhook_request(
            "envhook",
            body,
            Some(&hmac_sha256_hex(b"operator-secret", body)),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // Deploying a webhook whose secret resolves to empty is refused now.
    let hash = sha256_hex(HTTP_200);
    let req = Request::builder()
        .method("PUT")
        .uri("/api/functions/newhook")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({
                "component": hash, "lifecycle": "independent",
                "config": { "webhook": { "secret_env": "EMPTY_HOOK_SECRET" } },
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let text = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{}",
        String::from_utf8_lossy(&text)
    );
    assert!(String::from_utf8_lossy(&text).contains("is empty"));
    assert!(
        deploy
            .get_function(ProjectRef::DEFAULT, "newhook")
            .await
            .unwrap()
            .is_none()
    );

    // The node now runs the MULTI-tenant posture (same store, a restarted runtime): the stored
    // host-env webhook no longer delivers — the same uniform 401, even for the right signature.
    let runtime = HandlerRuntime::new(
        HandlerEngine::new(Limits::default(), 16).unwrap(),
        kv.clone(),
        storage,
        None,
        None,
    );
    runtime.set_allow_env_secret_refs(false);
    runtime.set_env_source(env());
    let app = router(deploy, Auth::disabled(), runtime);
    let resp = app
        .clone()
        .oneshot(webhook_request(
            "envhook",
            body,
            Some(&hmac_sha256_hex(b"operator-secret", body)),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let text = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&text[..], b"invalid webhook signature\n");
}

/// Deploy-time: a function webhook whose secret is a host-env ref is refused (`400`) under the
/// multi-tenant posture; a `boatramp:` ref is admitted.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn webhook_host_env_secret_ref_is_refused_at_deploy_under_multi_tenant() {
    use boatramp_handlers::{HandlerEngine, Limits};
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(HTTP_200);
    let bytes = HTTP_200.to_vec();
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    runtime.set_allow_env_secret_refs(false);
    let (auth, admin) = token_auth(&[GrantedRole::global("admin")]).await;
    let app = router(deploy, auth, runtime);
    for (secret_env, want) in [
        ("AWS_SECRET_ACCESS_KEY", StatusCode::BAD_REQUEST),
        ("env:AWS_SECRET_ACCESS_KEY", StatusCode::BAD_REQUEST),
        ("boatramp:hook-key", StatusCode::OK),
    ] {
        let body = serde_json::json!({
            "component": hash,
            "config": { "webhook": { "secret_env": secret_env } },
            "lifecycle": "independent",
        });
        let mut req = with_bearer(json_request("PUT", "/api/functions/hook", &body), &admin);
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40201))));
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let text = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let ok_class = if want == StatusCode::OK {
            status.is_success()
        } else {
            status == want
        };
        assert!(
            ok_class,
            "{secret_env}: {status} {}",
            String::from_utf8_lossy(&text)
        );
    }
}

/// The fabric ingress: a webhook with a `publish` topic drops the **verified**
/// body onto the project bus (a consumer subscribes with `bus:<topic>`) and
/// returns 202 — no component runs. A spoofed post never reaches the bus.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn webhook_ingress_publishes_verified_event_to_the_bus() {
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
    let secret_env = "BOATRAMP_TEST_INGRESS_SECRET";

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    // A webhook that publishes onto the bus rather than invoking a component.
    deploy_webhook_function(
        &deploy,
        "ingest",
        HTTP_200,
        secret_env,
        Some("orders.created"),
    )
    .await;

    let messaging: Arc<dyn Messaging> = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, Some(messaging.clone()));
    // The webhook secret is injected via a MapEnv rather than the process environment, under the
    // single-tenant posture (a host-env secret ref is honoured only when the posture allows it).
    runtime.set_allow_env_secret_refs(true);
    runtime.set_env_source(Arc::new(
        boatramp_core::env::MapEnv::new().with(secret_env, "ingress-key"),
    ));
    let app = router(deploy, Auth::disabled(), runtime);

    let body = br#"{"id":"o-1"}"#;
    let sig = hmac_sha256_hex(b"ingress-key", body);

    // A verified webhook is Accepted (202) and the event lands on the project bus
    // (default project → `default/bus/…` since v0.31.0 Finding 8), with the exact body.
    let resp = app
        .clone()
        .oneshot(webhook_request("ingest", body, Some(&sig)))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let batch = messaging
        .claim(
            "default/bus/orders.created",
            std::time::Duration::from_secs(30),
            10,
            5,
        )
        .await
        .unwrap();
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].payload, body);

    // A spoofed (unsigned) post is rejected before publish — nothing new on the bus.
    let resp = app
        .clone()
        .oneshot(webhook_request("ingest", body, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

// ---- workflow orchestration (FA-6) -----------------------------------------

/// `PUT /api/workflows/<name>` with a step DAG (asserts 200 or returns the status).
#[cfg(feature = "handlers")]
async fn define_workflow(app: &axum::Router, name: &str, steps: serde_json::Value) -> StatusCode {
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/workflows/{name}"))
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "steps": steps })).unwrap(),
        ))
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

/// Start a run (`POST .../runs`) and return its id.
#[cfg(feature = "handlers")]
async fn start_run(app: &axum::Router, name: &str) -> String {
    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/api/workflows/{name}/runs"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40300))));
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let run: serde_json::Value = serde_json::from_slice(&body).unwrap();
    run["id"].as_str().unwrap().to_string()
}

/// Poll a run until terminal (`succeeded`/`failed`).
#[cfg(feature = "handlers")]
async fn poll_run(app: &axum::Router, name: &str, id: &str) -> serde_json::Value {
    for _ in 0..120 {
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/workflows/{name}/runs/{id}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let run: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if matches!(run["status"].as_str(), Some("succeeded") | Some("failed")) {
            return run;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("workflow run {id} never terminated");
}

/// A 3-step chain (a → b → c) runs every step in order and the run succeeds.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn workflow_chain_runs_to_completion() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "counter", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy, Auth::disabled(), runtime);

    let steps = serde_json::json!([
        { "id": "a", "function": "counter" },
        { "id": "b", "function": "counter", "depends_on": ["a"] },
        { "id": "c", "function": "counter", "depends_on": ["b"] },
    ]);
    assert_eq!(define_workflow(&app, "chain", steps).await, StatusCode::OK);
    let id = start_run(&app, "chain").await;

    let run = poll_run(&app, "chain", &id).await;
    assert_eq!(run["status"], "succeeded");
    for step in ["a", "b", "c"] {
        assert_eq!(run["steps"][step]["status"], "succeeded");
    }
}

/// A fan-out + fan-in DAG (root → {x,y,z} → join) runs the barrier join only once
/// all three parallel branches have completed, and the run succeeds.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn workflow_fan_out_and_join_completes() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "noop", HTTP_200, Vec::new()).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy, Auth::disabled(), runtime);

    let steps = serde_json::json!([
        { "id": "root", "function": "noop" },
        { "id": "x", "function": "noop", "depends_on": ["root"] },
        { "id": "y", "function": "noop", "depends_on": ["root"] },
        { "id": "z", "function": "noop", "depends_on": ["root"] },
        { "id": "join", "function": "noop", "depends_on": ["x", "y", "z"] },
    ]);
    assert_eq!(define_workflow(&app, "fan", steps).await, StatusCode::OK);
    let id = start_run(&app, "fan").await;

    let run = poll_run(&app, "fan", &id).await;
    assert_eq!(run["status"], "succeeded");
    for step in ["root", "x", "y", "z", "join"] {
        assert_eq!(run["steps"][step]["status"], "succeeded");
    }
}

/// A failing step fails the run and triggers reverse-order compensation of the
/// steps that already succeeded.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workflow_failing_step_triggers_compensation() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "ok", HTTP_200, Vec::new()).await;
    deploy_test_function(&deploy, "comp", HTTP_200, Vec::new()).await;
    // A non-Wasm blob → the step function compile-fails → a step failure.
    deploy_test_function(&deploy, "bad", b"not a wasm component", Vec::new()).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy, Auth::disabled(), runtime);

    // a (ok, compensate=comp) → b (bad). b fails → run fails, a compensated.
    let steps = serde_json::json!([
        { "id": "a", "function": "ok", "compensate": "comp" },
        { "id": "b", "function": "bad", "depends_on": ["a"] },
    ]);
    assert_eq!(define_workflow(&app, "saga", steps).await, StatusCode::OK);
    let id = start_run(&app, "saga").await;

    let run = poll_run(&app, "saga", &id).await;
    assert_eq!(run["status"], "failed");
    assert_eq!(run["steps"]["b"]["status"], "failed");
    assert_eq!(run["steps"]["a"]["status"], "compensated");
}

/// Saga rollback across **multiple** succeeded steps: `s1 → s2 → boom` where `s1` and `s2`
/// both succeed and `boom` fails. The run must fail, `boom` must be `failed`, and **both**
/// earlier steps must be `compensated`. The run's `completed_order` (which the executor rolls
/// back in reverse) must be exactly `[s1, s2]` — so compensation runs `s2` then `s1`, the
/// saga's reverse-completion-order contract. (The single-step compensation test above can't
/// observe ordering; this exercises the multi-step reverse rollback.)
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workflow_compensates_multiple_steps_in_reverse_completion_order() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "ok", HTTP_200, Vec::new()).await;
    deploy_test_function(&deploy, "comp", HTTP_200, Vec::new()).await;
    // A non-Wasm blob → the step function compile-fails → a step failure.
    deploy_test_function(&deploy, "bad", b"not a wasm component", Vec::new()).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy, Auth::disabled(), runtime);

    let steps = serde_json::json!([
        { "id": "s1", "function": "ok", "compensate": "comp" },
        { "id": "s2", "function": "ok", "compensate": "comp", "depends_on": ["s1"] },
        { "id": "boom", "function": "bad", "depends_on": ["s2"] },
    ]);
    assert_eq!(define_workflow(&app, "saga2", steps).await, StatusCode::OK);
    let id = start_run(&app, "saga2").await;

    let run = poll_run(&app, "saga2", &id).await;
    assert_eq!(run["status"], "failed");
    assert_eq!(run["steps"]["boom"]["status"], "failed");
    // Both succeeded steps rolled back.
    assert_eq!(run["steps"]["s1"]["status"], "compensated");
    assert_eq!(run["steps"]["s2"]["status"], "compensated");
    // The completion order — the executor compensates its reverse (s2 then s1).
    assert_eq!(
        run["completed_order"],
        serde_json::json!(["s1", "s2"]),
        "completion order drives reverse-order compensation; got {}",
        run["completed_order"]
    );
}

/// The define endpoint validates the DAG: a cycle is a `400`.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn workflow_define_rejects_a_cycle() {
    use boatramp_handlers::{HandlerEngine, Limits};

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    let steps = serde_json::json!([
        { "id": "a", "function": "f", "depends_on": ["b"] },
        { "id": "b", "function": "f", "depends_on": ["a"] },
    ]);
    assert_eq!(
        define_workflow(&app, "cyclic", steps).await,
        StatusCode::BAD_REQUEST
    );
}

// ---- function triggers: scheduled + queue dispatch -------------------------

/// `PUT /api/functions/<name>/triggers/<id>` with a `TriggerKind` body.
#[cfg(feature = "handlers")]
async fn put_trigger(
    app: &axum::Router,
    name: &str,
    id: &str,
    kind: serde_json::Value,
) -> StatusCode {
    let req = Request::builder()
        .method("PUT")
        .uri(format!("/api/functions/{name}/triggers/{id}"))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&kind).unwrap()))
        .unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

/// Poll a KV key until it exists, then return its value.
#[cfg(feature = "handlers")]
async fn poll_kv(kv: &Arc<MemoryKv>, key: &str) -> Vec<u8> {
    use boatramp_core::kv::KvStore;
    for _ in 0..120 {
        if let Some(v) = kv.get(key).await.unwrap() {
            return v;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("kv key {key} never appeared");
}

/// A `cron` trigger on a top-level function fires on the schedule and enqueues a
/// durable async invocation the drain then runs — the "scheduled invoke" path.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_cron_trigger_runs_a_scheduled_invocation() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "counter", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // A cron that fires every minute; also exercise trigger list.
    assert_eq!(
        put_trigger(
            &app,
            "counter",
            "tick",
            serde_json::json!({ "type": "cron", "schedule": "* * * * *" }),
        )
        .await,
        StatusCode::OK
    );
    let list_req = Request::builder()
        .method("GET")
        .uri("/api/functions/counter/triggers")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(list_req).await.unwrap();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let triggers: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(triggers.as_array().unwrap().len(), 1);

    // The scheduler fires the cron → the scheduled invocation runs → counter++.
    let hits = poll_kv(&kv, "hkv/default/fn/counter/hits").await;
    let n: u32 = String::from_utf8_lossy(&hits).trim().parse().unwrap();
    assert!(n >= 1, "counter did not advance: {n}");

    // A durable, succeeded invocation was recorded for the fire. The run settles
    // off the scheduler tick (spawned), so poll for the terminal transition
    // rather than assuming it lands the instant the counter is visible.
    let mut settled = false;
    for _ in 0..120 {
        let invs = deploy
            .list_invocations(ProjectRef::DEFAULT, "counter")
            .await
            .unwrap();
        if invs.iter().any(|i| {
            matches!(
                i.status,
                boatramp_core::function::InvocationStatus::Succeeded
            )
        }) {
            settled = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        settled,
        "no succeeded invocation was recorded for the cron fire"
    );

    // Delete removes it (idempotent).
    let del = Request::builder()
        .method("DELETE")
        .uri("/api/functions/counter/triggers/tick")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(del).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
}

/// A `queue` trigger claims messages from the function's namespaced topic and
/// invokes it per message — the event-bus consumer path.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_queue_trigger_dispatches_a_message() {
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "worker", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;

    let messaging: Arc<dyn Messaging> = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    // A job waiting on the function's namespaced topic before the scheduler runs. v0.31.0 Finding 8:
    // the default project's function topic is the two-segment `default/fn/worker/jobs`.
    messaging
        .publish("default/fn/worker/jobs", b"job-1")
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, Some(messaging.clone()));
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    assert_eq!(
        put_trigger(
            &app,
            "worker",
            "jobs",
            serde_json::json!({ "type": "queue", "topic": "jobs" }),
        )
        .await,
        StatusCode::OK
    );

    // The scheduler claims the message and invokes the function → counter++.
    let hits = poll_kv(&kv, "hkv/default/fn/worker/hits").await;
    let n: u32 = String::from_utf8_lossy(&hits).trim().parse().unwrap();
    assert!(n >= 1, "worker did not run: {n}");
}

/// A `bus:<topic>` queue trigger drains the shared, **project-scoped bus** — so a
/// worker consumes an event that a *different* component published (no
/// self-queue). Here the event is placed on the bus directly, standing in for
/// another function's `publish("bus:jobs")` (the publish→bus routing is unit
/// tested in the messaging binding), and a distinct `worker` function drains it.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn bus_queue_trigger_drains_the_shared_project_bus() {
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "worker", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;

    let messaging: Arc<dyn Messaging> = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    // An event on the shared project bus (default project → `default/bus/…` since v0.31.0
    // Finding 8), published by some *other* component — not the worker's own private queue.
    messaging
        .publish("default/bus/jobs", b"job-1")
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, Some(messaging.clone()));
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // The worker subscribes to the bus topic via a `bus:` queue trigger.
    assert_eq!(
        put_trigger(
            &app,
            "worker",
            "jobs",
            serde_json::json!({ "type": "queue", "topic": "bus:jobs" }),
        )
        .await,
        StatusCode::OK
    );

    // The scheduler claims the bus message and invokes the worker → counter++,
    // even though the worker never published it.
    let hits = poll_kv(&kv, "hkv/default/fn/worker/hits").await;
    let n: u32 = String::from_utf8_lossy(&hits).trim().parse().unwrap();
    assert!(n >= 1, "worker did not drain the bus: {n}");
}

/// The PROJECT-BUS operator surface (`/api/projects/<proj>/_boatramp/bus/…`, v0.4.24)
/// inspects + manages the SHARED project bus (`{project}/bus/{topic}`) — the operator
/// counterpart to the site surface, namespaced to the project (v0.31.0 Finding 8: default →
/// `default/bus/…`, named → `<proj>/bus/…`). This drives the endpoints through the real router
/// and asserts the critical property: each project's endpoint touches ONLY its own bus
/// namespace (cross-project isolation), the peek shape matches the site surface, and a
/// destructive DLQ POST returns the versioned response.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn project_bus_operator_surface_is_project_namespaced() {
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let messaging: Arc<dyn Messaging> = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    // Two DISTINCT project buses carry different payloads: the default project's bus is the
    // `default/bus/<topic>` keyspace (v0.31.0 Finding 8); a named project's is `<proj>/bus/<topic>`.
    messaging
        .publish("default/bus/jobs", b"default-job")
        .await
        .unwrap();
    messaging
        .publish("acme/bus/jobs", b"acme-job")
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, Some(messaging.clone()));
    let app = router(deploy, Auth::disabled(), runtime);

    // Peek the DEFAULT project's bus: sees only `bus/jobs` (its own namespace), never
    // acme's — even though both share the `jobs` scope-relative topic.
    let peek = |proj: &str| {
        let app = app.clone();
        let uri = format!("/api/projects/{proj}/_boatramp/bus/queue/peek?topic=jobs&limit=10");
        async move {
            let resp = app
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        }
    };

    use base64::Engine as _;
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);

    let default_view = peek("default").await;
    assert_eq!(
        default_view["version"], 1,
        "peek carries the DLQ_VIEW_VERSION"
    );
    let default_msgs = default_view["messages"].as_array().unwrap();
    assert_eq!(
        default_msgs.len(),
        1,
        "default bus has exactly its own message"
    );
    assert_eq!(default_msgs[0]["payload_b64"], b64("default-job"));

    // Peek the ACME project's bus: sees only `acme/bus/jobs`. This is the isolation
    // property — the `<proj>` path segment is the tenant boundary, so acme's endpoint
    // never returns the default project's message and vice versa.
    let acme_view = peek("acme").await;
    let acme_msgs = acme_view["messages"].as_array().unwrap();
    assert_eq!(acme_msgs.len(), 1, "acme bus has exactly its own message");
    assert_eq!(acme_msgs[0]["payload_b64"], b64("acme-job"));

    // A destructive DLQ POST on acme's bus returns the versioned affected-count response
    // (empty DLQ ⇒ 0), and — critically — targets acme's namespace only, so the default
    // bus's live message is untouched.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/projects/acme/_boatramp/bus/dlq")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"topic":"jobs","action":"purge"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let purged: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(purged["affected"], 0, "acme DLQ was empty");

    // The default bus's live message survived acme's purge (namespaces are disjoint).
    let still_there = messaging.peek("default/bus/jobs", 10).await.unwrap();
    assert_eq!(still_there.len(), 1);
    assert_eq!(still_there[0].payload, b"default-job");
}

/// A `blob` trigger fires the function when an object appears under the watched
/// prefix — notify-only, so it fires for *any* writer (here a direct storage
/// write). Requires a backend that natively watches (`FsStorage`).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn function_blob_trigger_fires_on_a_write() {
    use boatramp_core::{PutMeta, Storage};
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    // A real filesystem store so `watch` is supported (MemStorage isn't watchable).
    let root = std::env::temp_dir().join(format!("boatramp-blobtrig-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let storage: Arc<dyn Storage> = Arc::new(boatramp_storage::FsStorage::new(&root));
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "counter", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage.clone(), None, None);
    let _scheduler = runtime.spawn_scheduler(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    assert_eq!(
        put_trigger(
            &app,
            "counter",
            "onupload",
            serde_json::json!({ "type": "blob", "prefix": "uploads/" }),
        )
        .await,
        StatusCode::OK
    );

    // Write under the watched prefix until the trigger fires, up to a generous deadline.
    // Retrying makes the test robust to the FS watcher's spawn/warm-up timing: a watcher
    // only sees events after it starts, and on macOS FSEvents a freshly-created (now two-
    // segment, v0.31.0 Finding 8) watch dir can take seconds to begin delivering — much
    // longer under the parallel CPU load of the full suite (on Linux `inotify` arms
    // synchronously and fires in <1s; this ceiling only ever bites the macOS FSEvents
    // warm-up). Each iteration writes a DISTINCT key so every write is a guaranteed-fresh
    // `Create` (FSEvents can coalesce repeated writes to one path, but never two distinct
    // creates) — once the watch is up, the very next create fires the trigger and we break
    // early (the happy path returns in ~1-2s; the deadline is only reached on a real break).
    use boatramp_core::kv::KvStore;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
    let mut fired = false;
    let mut i = 0u32;
    while std::time::Instant::now() < deadline {
        let body: ByteStream =
            futures::stream::once(async { Ok(bytes::Bytes::from_static(b"{}")) }).boxed();
        storage
            .put(
                // v0.31.0 Finding 8: the default project's function watches the two-segment
                // `hblob/default/fn/counter/uploads/` prefix.
                &format!("hblob/default/fn/counter/uploads/report-{i}.json"),
                body,
                PutMeta::default(),
            )
            .await
            .unwrap();
        i += 1;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        if let Some(hits) = kv.get("hkv/default/fn/counter/hits").await.unwrap()
            && String::from_utf8_lossy(&hits)
                .trim()
                .parse::<u32>()
                .unwrap_or(0)
                >= 1
        {
            fired = true;
            break;
        }
    }
    assert!(fired, "blob trigger did not fire before the deadline");

    let _ = std::fs::remove_dir_all(&root);
}

/// A `blob` trigger is refused at activation on a backend that can't watch
/// (`MemStorage`) — fail-closed, never a silent no-op.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_blob_trigger_refused_on_unwatchable_backend() {
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "counter", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    // MemStorage doesn't support watch → a blob trigger is a 400. A cron trigger
    // on the same function still works.
    assert_eq!(
        put_trigger(
            &app,
            "counter",
            "onupload",
            serde_json::json!({ "type": "blob", "prefix": "uploads/" }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put_trigger(
            &app,
            "counter",
            "tick",
            serde_json::json!({ "type": "cron", "schedule": "* * * * *" }),
        )
        .await,
        StatusCode::OK
    );
}

/// A mock cloud [`WatchProvider`](boatramp_core::blob_provision::WatchProvider) for
/// the FA-5b2 wiring tests — records provisions/retractions instead of calling a
/// cloud SDK, standing in for the real S3→SQS provider.
#[cfg(feature = "handlers")]
#[derive(Default)]
struct MockWatchProvider {
    provisioned: std::sync::Mutex<Vec<String>>,
    retracted: std::sync::Mutex<Vec<String>>,
    /// Make `retract` fail (the cloud API is down).
    fail_retract: std::sync::atomic::AtomicBool,
}

#[cfg(feature = "handlers")]
#[async_trait::async_trait]
impl boatramp_core::blob_provision::WatchProvider for MockWatchProvider {
    fn name(&self) -> &str {
        "mock"
    }
    fn recipe(&self, prefix: &str) -> String {
        format!("create a queue + bucket notification for prefix {prefix:?}")
    }
    async fn provision(
        &self,
        prefix: &str,
    ) -> Result<
        Vec<boatramp_core::blob_notify::ManagedResource>,
        boatramp_core::blob_provision::ProvisionError,
    > {
        self.provisioned.lock().unwrap().push(prefix.to_string());
        Ok(vec![boatramp_core::blob_notify::ManagedResource::new(
            "mock-queue",
            format!("q-{prefix}"),
        )])
    }
    async fn verify(
        &self,
        _prefix: &str,
    ) -> Result<bool, boatramp_core::blob_provision::ProvisionError> {
        Ok(true)
    }
    async fn retract(
        &self,
        resources: &[boatramp_core::blob_notify::ManagedResource],
    ) -> Result<(), boatramp_core::blob_provision::ProvisionError> {
        if self.fail_retract.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(boatramp_core::blob_provision::ProvisionError::Backend(
                "retract failed".into(),
            ));
        }
        for r in resources {
            self.retracted.lock().unwrap().push(r.id.clone());
        }
        Ok(())
    }
}

/// FA-5b2 wiring: on a cloud backend, adding a `blob` trigger **provisions** the
/// native pipeline through the configured `WatchProvider` (recording the managed-
/// notification ledger), and removing it **retracts** the pipeline + drops the
/// ledger entry — the auto-DNS discipline, for object-store events.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_blob_trigger_provisions_and_retracts_via_cloud_provider() {
    use boatramp_core::Storage;
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    // A watch-capable backend (fs) so the activation gate passes; the mock
    // provider stands in for the cloud pipeline.
    let root = std::env::temp_dir().join(format!("boatramp-blobprov-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let storage: Arc<dyn Storage> = Arc::new(boatramp_storage::FsStorage::new(&root));
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "counter", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage.clone(), None, None);
    let provider = Arc::new(MockWatchProvider::default());
    runtime.set_watch_provider(provider.clone());
    runtime.set_provision_tier(boatramp_core::blob_notify::ProvisionTier::Provision);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // Add the blob trigger → the pipeline is provisioned for the full storage
    // prefix, and the managed-notification ledger records it.
    assert_eq!(
        put_trigger(
            &app,
            "counter",
            "onupload",
            serde_json::json!({ "type": "blob", "prefix": "uploads/" }),
        )
        .await,
        StatusCode::OK
    );
    assert_eq!(
        provider.provisioned.lock().unwrap().as_slice(),
        &["hblob/default/fn/counter/uploads/".to_string()]
    );
    let record = deploy
        .get_managed_notification(
            ProjectRef::DEFAULT,
            "counter",
            "hblob/default/fn/counter/uploads/",
        )
        .await
        .unwrap()
        .expect("ledger records the provisioned pipeline");
    assert_eq!(record.provider, "mock");

    // Remove the trigger → the pipeline is retracted and the ledger entry dropped.
    let del = Request::builder()
        .method("DELETE")
        .uri("/api/functions/counter/triggers/onupload")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(del).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(provider.retracted.lock().unwrap().len(), 1);
    assert!(
        deploy
            .get_managed_notification(
                ProjectRef::DEFAULT,
                "counter",
                "hblob/default/fn/counter/uploads/"
            )
            .await
            .unwrap()
            .is_none()
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// The review's L3: a trigger removal never orphans a provisioned blob pipeline. When retracting
/// it fails, the trigger DELETE and the `function rm` both fail and keep everything (record,
/// ledger entry, the function), so the removal can be retried; once the provider recovers, the
/// removal completes and retracts the pipeline.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn a_failed_blob_retract_orphans_nothing() {
    use boatramp_core::Storage;
    use boatramp_handlers::{HandlerEngine, Limits};
    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");
    let root = std::env::temp_dir().join(format!("boatramp-blobretract-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let storage: Arc<dyn Storage> = Arc::new(boatramp_storage::FsStorage::new(&root));
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "counter", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage.clone(), None, None);
    let provider = Arc::new(MockWatchProvider::default());
    runtime.set_watch_provider(provider.clone());
    runtime.set_provision_tier(boatramp_core::blob_notify::ProvisionTier::Provision);
    let app = router(deploy.clone(), Auth::disabled(), runtime);
    assert_eq!(
        put_trigger(
            &app,
            "counter",
            "onupload",
            serde_json::json!({ "type": "blob", "prefix": "uploads/" })
        )
        .await,
        StatusCode::OK
    );
    let ledger = || {
        deploy.get_managed_notification(
            ProjectRef::DEFAULT,
            "counter",
            "hblob/default/fn/counter/uploads/",
        )
    };
    let request = |method: &str, uri: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    };
    provider
        .fail_retract
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let resp = app
        .clone()
        .oneshot(request(
            "DELETE",
            "/api/functions/counter/triggers/onupload",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(
        deploy
            .get_trigger(ProjectRef::DEFAULT, "counter", "onupload")
            .await
            .unwrap()
            .is_some()
    );
    assert!(ledger().await.unwrap().is_some());
    let resp = app
        .clone()
        .oneshot(request("DELETE", "/api/functions/counter"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(
        deploy
            .get_function(ProjectRef::DEFAULT, "counter")
            .await
            .unwrap()
            .is_some(),
        "not removed"
    );
    assert!(ledger().await.unwrap().is_some());
    // The provider recovers: the removal completes and retracts.
    provider
        .fail_retract
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let resp = app
        .clone()
        .oneshot(request("DELETE", "/api/functions/counter"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(provider.retracted.lock().unwrap().len(), 1);
    assert!(ledger().await.unwrap().is_none());
    assert!(
        deploy
            .get_function(ProjectRef::DEFAULT, "counter")
            .await
            .unwrap()
            .is_none()
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The review's L2: the triggers a new version DROPS are unregistered BEFORE it activates, so a
/// failure there refuses the activation (the old version keeps serving with its triggers) — never
/// a new version running with a trigger it no longer declares.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn a_failed_prune_refuses_the_activation() {
    use boatramp_core::Storage;
    use boatramp_handlers::{HandlerEngine, Limits};
    const TRIGGERS_SDK: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/triggers-sdk.wasm");
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
    let root = std::env::temp_dir().join(format!("boatramp-prunefail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let storage: Arc<dyn Storage> = Arc::new(boatramp_storage::FsStorage::new(&root));
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage.clone(), None, None);
    runtime.set_allow_env_secret_refs(true);
    let provider = Arc::new(MockWatchProvider::default());
    runtime.set_watch_provider(provider.clone());
    runtime.set_provision_tier(boatramp_core::blob_notify::ProvisionTier::Provision);
    let app = router(deploy.clone(), Auth::disabled(), runtime);
    let upload = |bytes: &'static [u8]| {
        let deploy = deploy.clone();
        async move {
            let hash = sha256_hex(bytes);
            let stream: ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from_static(bytes)) }).boxed();
            deploy.put_blob(&hash, stream).await.unwrap();
            hash
        }
    };
    let config = serde_json::json!({
        "imports": ["wasi:keyvalue"],
        "trigger_grants": { "cron": ["* * * * *"], "queue": ["jobs"], "blob": ["uploads/*"] },
        "webhook": { "secret_env": "boatramp:triggers-webhook", "timestamp_tolerance_secs": 300 },
    });
    let put_fn = |hash: String| {
        let app = app.clone();
        let config = config.clone();
        async move {
            let req = Request::builder()
                .method("PUT")
                .uri("/api/functions/trig")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "component": hash, "config": config, "lifecycle": "independent",
                    }))
                    .unwrap(),
                ))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };
    let v1 = upload(TRIGGERS_SDK).await;
    let (status, body) = put_fn(v1.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let blob_ids = || async {
        deploy
            .list_triggers(ProjectRef::DEFAULT, "trig")
            .await
            .unwrap()
            .into_iter()
            .filter(|t| t.id.starts_with("decl-blob-"))
            .count()
    };
    assert_eq!(blob_ids().await, 1);
    // v2 declares nothing; unregistering v1's blob trigger fails (retract down) ⇒ v2 never activates.
    provider
        .fail_retract
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let v2 = upload(HTTP_200).await;
    let (status, body) = put_fn(v2.clone()).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("not activated"), "{body}");
    let f = deploy
        .get_function(ProjectRef::DEFAULT, "trig")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f.active, v1, "the previous version keeps serving");
    assert_eq!(
        blob_ids().await,
        1,
        "its blob trigger (and pipeline) intact"
    );
    // Recovered: v2 activates and the dropped trigger is gone (and retracted).
    provider
        .fail_retract
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, body) = put_fn(v2.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(blob_ids().await, 0);
    assert_eq!(provider.retracted.lock().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&root);
}

/// FA-5b2 tiers: `dry-run` returns the recipe and provisions nothing; `refuse`
/// fails closed. Both keep the "conceptually clear / no surprises" guarantee.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn function_blob_trigger_dry_run_returns_recipe_and_refuse_fails_closed() {
    use boatramp_core::Storage;
    use boatramp_core::blob_notify::ProvisionTier;
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    async fn app_with_tier(
        root: &std::path::Path,
        tier: ProvisionTier,
    ) -> (axum::Router, DeployStore, Arc<MockWatchProvider>) {
        let storage: Arc<dyn Storage> = Arc::new(boatramp_storage::FsStorage::new(root));
        let kv = Arc::new(MemoryKv::new());
        let deploy = DeployStore::new(storage.clone(), kv.clone());
        deploy_test_function(&deploy, "counter", KV_COUNTER, vec!["wasi:keyvalue".into()]).await;
        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
        let provider = Arc::new(MockWatchProvider::default());
        runtime.set_watch_provider(provider.clone());
        runtime.set_provision_tier(tier);
        (
            router(deploy.clone(), Auth::disabled(), runtime),
            deploy,
            provider,
        )
    }

    // dry-run → 400 carrying the recipe; nothing provisioned or ledgered.
    let root1 = std::env::temp_dir().join(format!("boatramp-blobdry-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root1);
    let (app, deploy, provider) = app_with_tier(&root1, ProvisionTier::DryRun).await;
    let req = Request::builder()
        .method("PUT")
        .uri("/api/functions/counter/triggers/onupload")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "type": "blob", "prefix": "uploads/" }))
                .unwrap(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert!(
        String::from_utf8_lossy(&body).contains("queue"),
        "dry-run should return the recipe"
    );
    assert!(provider.provisioned.lock().unwrap().is_empty());
    assert!(
        deploy
            .list_managed_notifications(ProjectRef::DEFAULT, "counter")
            .await
            .unwrap()
            .is_empty()
    );
    let _ = std::fs::remove_dir_all(&root1);

    // refuse → 400, fail-closed.
    let root2 = std::env::temp_dir().join(format!("boatramp-blobref-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root2);
    let (app, _deploy, provider) = app_with_tier(&root2, ProvisionTier::Refuse).await;
    assert_eq!(
        put_trigger(
            &app,
            "counter",
            "onupload",
            serde_json::json!({ "type": "blob", "prefix": "uploads/" }),
        )
        .await,
        StatusCode::BAD_REQUEST
    );
    assert!(provider.provisioned.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&root2);
}

/// Poll `GET /api/functions/<name>/invocations/<id>` until it reaches a terminal
/// state (`succeeded`/`failed`), up to a generous ceiling (the scheduler ticks
/// every 500 ms; a dead-letter needs five ticks).
#[cfg(feature = "handlers")]
async fn poll_invocation(app: &axum::Router, name: &str, id: &str) -> serde_json::Value {
    for _ in 0..120 {
        let req = Request::builder()
            .method("GET")
            .uri(format!("/api/functions/{name}/invocations/{id}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let record: serde_json::Value = serde_json::from_slice(&body).unwrap();
        if matches!(
            record["status"].as_str(),
            Some("succeeded") | Some("failed")
        ) {
            return record;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("invocation {id} never reached a terminal state");
}

/// Flipping the active deployment while traffic is in flight drops zero
/// requests (graceful drain). Handlers are instantiated per
/// request off a clone of the compiled component, so an activation just routes
/// *new* requests to the new deployment — in-flight invocations finish. We hold
/// 100 concurrent requests open while repeatedly flipping between two
/// deployments and assert every response is 200.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activation_during_traffic_drops_no_requests() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let hash = sha256_hex(KV_COUNTER);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "handlers/counter.wasm".to_string(),
        FileEntry {
            hash: hash.clone(),
            size: KV_COUNTER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let handler = HandlerConfig {
        verify_caller: None,
        no_secrets: false,
        secrets: Vec::new(),
        tenancy: None,
        token_claims: None,
        route: "/count".to_string(),
        methods: Vec::new(),
        component: "handlers/counter.wasm".to_string(),
        imports: vec!["wasi:keyvalue".to_string()],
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
    // Two distinct deployments serving the same handler. B adds a (non-matching)
    // redirect so its manifest hashes differently — a real `current` flip.
    let manifest_a = Manifest {
        files: files.clone(),
        config: DeployConfig {
            handlers: vec![handler.clone()],
            ..Default::default()
        },
        ..Default::default()
    };
    let manifest_b = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![handler],
            redirects: vec![Redirect {
                from: "/old".to_string(),
                to: "/new".to_string(),
                status: 301,
                when: None,
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id_a = deploy.put_manifest(&manifest_a).await.unwrap();
    let id_b = deploy.put_manifest(&manifest_b).await.unwrap();
    assert_ne!(id_a, id_b, "deployments must be distinct for a real flip");
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id_a)
        .await
        .unwrap();

    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .egress_allow(BTreeMap::new())
                        .enabled(true)
                        .allow_imports(vec!["wasi:keyvalue".to_string()])
                        .max_memory_mb(None)
                        .max_timeout_ms(None)
                        .max_concurrency(None)
                        .max_fuel(None)
                        .secrets(BTreeMap::new())
                        .background_aliases(Vec::new())
                        .max_stream_connections(None)
                        .max_log_rate(None)
                        .disable_log_capture(false)
                        .cache(None)
                        .graphql(None)
                        .cookie_auth(None)
                        .tenancy(None)
                        .allow_ceiling_exceptions(false)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Generous concurrency cap so responses reflect the dispatch path, not the
    // engine's backpressure (which would 503 rather than drop).
    let engine = HandlerEngine::new(
        Limits {
            max_concurrency: 512,
            ..Limits::default()
        },
        16,
    )
    .unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // Flip the active deployment back and forth while requests are in flight.
    let flipper = {
        let deploy = deploy.clone();
        let (id_a, id_b) = (id_a.clone(), id_b.clone());
        tokio::spawn(async move {
            for i in 0..40 {
                let id = if i % 2 == 0 { &id_b } else { &id_a };
                deploy
                    .activate(ProjectRef::DEFAULT, "blog", id)
                    .await
                    .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
    };

    let mut handles = Vec::new();
    for _ in 0..100 {
        let app = app.clone();
        handles.push(tokio::spawn(async move {
            let mut req = Request::builder()
                .method("GET")
                .uri("/_sites/blog/count")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            app.oneshot(req).await.unwrap().status()
        }));
    }

    flipper.await.unwrap();
    for handle in handles {
        assert_eq!(
            handle.await.unwrap(),
            StatusCode::OK,
            "a request was dropped during deployment activation"
        );
    }
}

/// A by-id preview reached via the site's own hostname runs its handlers, but
/// with **preview-scoped** bindings: the kv state lands under a preview prefix,
/// never the live site's. The deployment is never activated —
/// previews serve any deployment by id.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn preview_runs_handlers_scoped_off_live_state() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_core::kv::KvStore;
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let hash = sha256_hex(KV_COUNTER);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "handlers/counter.wasm".to_string(),
        FileEntry {
            hash: hash.clone(),
            size: KV_COUNTER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/count".to_string(),
                methods: Vec::new(),
                component: "handlers/counter.wasm".to_string(),
                imports: vec!["wasi:keyvalue".to_string()],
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    // Stored but never activated — a preview serves it by id.
    let id = deploy.put_manifest(&manifest).await.unwrap();

    // The site answers on blog.local and grants keyvalue to handlers.
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("blog.local".into()),
                    ..Default::default()
                },
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .egress_allow(BTreeMap::new())
                        .enabled(true)
                        .allow_imports(vec!["wasi:keyvalue".to_string()])
                        .max_memory_mb(None)
                        .max_timeout_ms(None)
                        .max_concurrency(None)
                        .max_fuel(None)
                        .secrets(BTreeMap::new())
                        .background_aliases(Vec::new())
                        .max_stream_connections(None)
                        .max_log_rate(None)
                        .disable_log_capture(false)
                        .cache(None)
                        .graphql(None)
                        .cookie_auth(None)
                        .tenancy(None)
                        .allow_ceiling_exceptions(false)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    // Two preview requests via the site hostname; the counter persists.
    for expected in ["hits=1\n", "hits=2\n"] {
        let mut req = Request::builder()
            .method("GET")
            .uri(format!("/_deploy/{id}/count"))
            .header(header::HOST, "blog.local")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        let response = app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(&body[..], expected.as_bytes());
    }

    // The counter landed under the *preview* prefix, leaving live state untouched. (v0.31.0
    // Finding 8: the default project's site scope is the two-segment `default/blog`.)
    assert_eq!(
        kv.get(&format!("hkv/default/blog/_preview/{id}/hits"))
            .await
            .unwrap(),
        Some(b"2".to_vec())
    );
    assert_eq!(
        kv.get("hkv/default/blog/hits").await.unwrap(),
        None,
        "preview must not write the live site's kv"
    );
}

/// The activation compile-gate refuses to flip a deployment whose component
/// fails to compile — the broken deploy never goes live.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn activation_refuses_broken_component() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // A component blob that is not valid wasm.
    let garbage: &[u8] = b"definitely not a wasm component";
    let hash = sha256_hex(garbage);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(garbage)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "handlers/bad.wasm".to_string(),
        FileEntry {
            hash,
            size: garbage.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/x".to_string(),
                methods: Vec::new(),
                component: "handlers/bad.wasm".to_string(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .egress_allow(BTreeMap::new())
                        .enabled(true)
                        .allow_imports(Vec::new())
                        .max_memory_mb(None)
                        .max_timeout_ms(None)
                        .max_concurrency(None)
                        .max_fuel(None)
                        .secrets(BTreeMap::new())
                        .background_aliases(Vec::new())
                        .max_stream_connections(None)
                        .max_log_rate(None)
                        .disable_log_capture(false)
                        .cache(None)
                        .graphql(None)
                        .cookie_auth(None)
                        .tenancy(None)
                        .allow_ceiling_exceptions(false)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/api/sites/blog/deployments/{id}/activate"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "body: {}",
        String::from_utf8_lossy(&body)
    );

    // Nothing flipped: the site has no current deployment.
    assert_eq!(
        deploy
            .current_id(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap(),
        None
    );
}

/// A `consumers` entry pointing at a component that is **not** a messaging
/// consumer (here a plain `wasi:http` handler) is refused at activation: the gate
/// validates the *consumer* world, so a misconfigured consumer fails loudly at
/// deploy instead of passing the gate and silently under-delivering at drain.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn activation_refuses_a_non_consumer_component() {
    use boatramp_core::config::{ConsumerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // A valid wasi:http handler — but NOT a wasi:messaging consumer.
    let hash = sha256_hex(HTTP_200);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "consumer.wasm".to_string(),
        FileEntry {
            hash,
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            consumers: vec![ConsumerConfig {
                max_concurrency: None,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                backoff_ms: None,
                retention_ms: None,
                stats_topics: Vec::new(),
                tenant_secret_names: Vec::new(),
                upload_containers: Vec::new(),
                blobstore_containers: Vec::new(),
                egress_allowlist: Vec::new(),
                dynamic_egress_hosts: Vec::new(),
                dns_publish_zones: Vec::new(),
                dynamic_dns_zones: Vec::new(),
                dns_publish_ns_targets: Vec::new(),
                topic: "orders/created".to_string(),
                component: "consumer.wasm".to_string(),
                imports: Vec::new(),
                group: String::new(),
                start: Default::default(),
                lease_ms: None,
                max_attempts: None,
                max_batch: None,
                max_ack_pending: None,
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .egress_allow(BTreeMap::new())
                        .enabled(true)
                        .allow_imports(Vec::new())
                        .max_memory_mb(None)
                        .max_timeout_ms(None)
                        .max_concurrency(None)
                        .max_fuel(None)
                        .secrets(BTreeMap::new())
                        .background_aliases(Vec::new())
                        .max_stream_connections(None)
                        .max_log_rate(None)
                        .disable_log_capture(false)
                        .cache(None)
                        .graphql(None)
                        .cookie_auth(None)
                        .tenancy(None)
                        .allow_ceiling_exceptions(false)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/api/sites/blog/deployments/{id}/activate"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(
        String::from_utf8_lossy(&body).contains("not a valid wasi:messaging consumer"),
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    // Nothing flipped: the broken consumer never went live.
    assert_eq!(
        deploy
            .current_id(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap(),
        None
    );
}

/// Activation is refused when a handler requests an import the site does not
/// allow (the resolution rule), even though the component itself compiles.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn activation_refuses_disallowed_import() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let hash = sha256_hex(KV_COUNTER);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "handlers/counter.wasm".to_string(),
        FileEntry {
            hash,
            size: KV_COUNTER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/count".to_string(),
                methods: Vec::new(),
                component: "handlers/counter.wasm".to_string(),
                imports: vec!["wasi:keyvalue".to_string()],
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    // Handlers enabled, but keyvalue NOT in the allow-list.
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .egress_allow(BTreeMap::new())
                        .enabled(true)
                        .allow_imports(Vec::new())
                        .max_memory_mb(None)
                        .max_timeout_ms(None)
                        .max_concurrency(None)
                        .max_fuel(None)
                        .secrets(BTreeMap::new())
                        .background_aliases(Vec::new())
                        .max_stream_connections(None)
                        .max_log_rate(None)
                        .disable_log_capture(false)
                        .cache(None)
                        .graphql(None)
                        .cookie_auth(None)
                        .tenancy(None)
                        .allow_ceiling_exceptions(false)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/api/sites/blog/deployments/{id}/activate"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        deploy
            .current_id(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap(),
        None
    );
}

/// A component larger than the posture's `max_component_bytes` is
/// refused at activation — checked against the manifest size before any read.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn activation_refuses_oversized_component() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let hash = sha256_hex(KV_COUNTER);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "handlers/counter.wasm".to_string(),
        FileEntry {
            hash,
            size: KV_COUNTER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/count".to_string(),
                methods: Vec::new(),
                component: "handlers/counter.wasm".to_string(),
                imports: vec!["wasi:keyvalue".to_string()],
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    // Handlers enabled with the import allowed, so the *size* gate is what fires.
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .egress_allow(BTreeMap::new())
                        .enabled(true)
                        .allow_imports(vec!["wasi:keyvalue".to_string()])
                        .max_memory_mb(None)
                        .max_timeout_ms(None)
                        .max_concurrency(None)
                        .max_fuel(None)
                        .secrets(BTreeMap::new())
                        .background_aliases(Vec::new())
                        .max_stream_connections(None)
                        .max_log_rate(None)
                        .disable_log_capture(false)
                        .cache(None)
                        .graphql(None)
                        .cookie_auth(None)
                        .tenancy(None)
                        .allow_ceiling_exceptions(false)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    runtime.set_max_component_bytes(16); // KV_COUNTER is far larger than 16 bytes
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("POST")
        .uri(format!("/api/sites/blog/deployments/{id}/activate"))
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        deploy
            .current_id(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap(),
        None
    );
}

/// A component serving requests with **sql** end to end through the
/// real `router()` — routing → dispatch → engine → sql binding → per-site libsql
/// database. Each request inserts a row in one transaction (committed by the
/// engine on success), so the running count grows.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn handler_route_with_sql_dispatches_through_engine() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const SQL_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/sql-counter.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let hash = sha256_hex(SQL_COUNTER);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(SQL_COUNTER)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "handlers/sql.wasm".to_string(),
        FileEntry {
            hash,
            size: SQL_COUNTER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/count".to_string(),
                methods: Vec::new(),
                component: "handlers/sql.wasm".to_string(),
                imports: vec!["sql".to_string()],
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .egress_allow(BTreeMap::new())
                        .enabled(true)
                        .allow_imports(vec!["sql".to_string()])
                        .max_memory_mb(None)
                        .max_timeout_ms(None)
                        .max_concurrency(None)
                        .max_fuel(None)
                        .secrets(BTreeMap::new())
                        .background_aliases(Vec::new())
                        .max_stream_connections(None)
                        .max_log_rate(None)
                        .disable_log_capture(false)
                        .cache(None)
                        .graphql(None)
                        .cookie_auth(None)
                        .tenancy(Some(boatramp_core::tenancy::Tenancy::Disabled))
                        .allow_ceiling_exceptions(false)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // Per-site embedded libsql databases under a temp dir (single-node mode).
    let sql_dir = std::env::temp_dir().join(format!("boatramp-conf-sql-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sql_dir);
    let sql: Arc<dyn boatramp_core::sql::SqlBackends> =
        Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // Activation pre-check passes (sql allowed + offered + component compiles).
    let mut activate = Request::builder()
        .method("POST")
        .uri(format!("/api/sites/blog/deployments/{id}/activate"))
        .body(Body::empty())
        .unwrap();
    activate
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    assert_eq!(
        app.clone().oneshot(activate).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );

    for expected in ["rows=1\n", "rows=2\n"] {
        let mut req = Request::builder()
            .method("GET")
            .uri("/_sites/blog/count")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        let response = app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "body: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(&body[..], expected.as_bytes());
    }

    let _ = std::fs::remove_dir_all(&sql_dir);
}

/// **Named SQL binding dispatch, from a real guest** (the A2 e2e). A handler granted the default
/// (`sql`) + a named database (`sql:product`) — but NOT `sql:privileged`, which the *site* exposes
/// — opens both, reads **distinct** data from each, and finds the un-granted name **denied**. This
/// exercises the whole config→dispatch→provider→guest chain plus least-privilege fail-closed: the
/// site is the ceiling, but a handler only receives the names it requested.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_opens_named_sql_databases_with_least_privilege() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const SQL_NAMED: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/sql-named.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(SQL_NAMED);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(SQL_NAMED)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "h.wasm".to_string(),
        FileEntry {
            hash,
            size: SQL_NAMED.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/sql".to_string(),
                methods: Vec::new(),
                component: "h.wasm".to_string(),
                // The handler requests the default + `product` — NOT `privileged`.
                imports: vec!["sql".to_string(), "sql:product".to_string()],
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .allow_imports(vec![
                            "sql".into(),
                            "sql:product".into(),
                            "sql:privileged".into(),
                        ])
                        .tenancy(Some(boatramp_core::tenancy::Tenancy::Disabled))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let sql_dir =
        std::env::temp_dir().join(format!("boatramp-conf-named-sql-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sql_dir);
    let sql: Arc<dyn boatramp_core::sql::SqlBackends> =
        Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // Activate: the component imports the single `sql` interface; the named grant satisfies it.
    let mut activate = Request::builder()
        .method("POST")
        .uri(format!("/api/sites/blog/deployments/{id}/activate"))
        .body(Body::empty())
        .unwrap();
    activate
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    assert_eq!(
        app.clone().oneshot(activate).await.unwrap().status(),
        StatusCode::NO_CONTENT
    );

    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/blog/sql")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    // Distinct data from the default + the named `product` database, and `privileged` denied.
    assert_eq!(
        &body[..],
        b"default=from-default product=from-product privileged_denied=true\n"
    );

    let _ = std::fs::remove_dir_all(&sql_dir);
}

/// A site's `maxTimeoutMs` cap is applied per invocation: a looping handler is
/// killed at the site cap, not the engine's (much larger) default — verified by
/// both the 504 and the fast turnaround.
// Multi-thread runtime: the guest busy-loops, so the engine's epoch-ticker task
// must run on another thread to advance the deadline (a current-thread runtime
// would starve the ticker and hang).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_site_timeout_cap_applies() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    // The http-200 fixture loops forever on `/loop`.
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(HTTP_200);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "h.wasm".to_string(),
        FileEntry {
            hash,
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/loop".to_string(),
                methods: Vec::new(),
                component: "h.wasm".to_string(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .egress_allow(BTreeMap::new())
                        .enabled(true)
                        .allow_imports(Vec::new())
                        .max_memory_mb(None)
                        .max_timeout_ms(Some(50))
                        .max_concurrency(None)
                        .max_fuel(None)
                        .secrets(BTreeMap::new())
                        .background_aliases(Vec::new())
                        .max_stream_connections(None)
                        .max_log_rate(None)
                        .disable_log_capture(false)
                        .cache(None)
                        .graphql(None)
                        .cookie_auth(None)
                        .tenancy(None)
                        .allow_ceiling_exceptions(false)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();

    // Engine default timeout is 10s; the site caps it to 50ms.
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    // Warm the one-time component compile first. The first request to reach a
    // guest pays the cold cranelift compile cost, which — under wasmtime 50 on a
    // CPU-constrained CI runner — can itself take several seconds, independent of
    // the timeout cap. The cap still fires on this warm-up (the guest busy-loops),
    // but we discard its timing and measure a SECOND, warm request so `elapsed`
    // reflects only the capped EXECUTION, which is the signal this test is about:
    // that the 50ms site cap, not the 10s engine default, bounds the run.
    let warmup = {
        let mut r = Request::builder()
            .method("GET")
            .uri("/_sites/blog/loop")
            .body(Body::empty())
            .unwrap();
        r.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        r
    };
    let warm_status = app.clone().oneshot(warmup).await.unwrap().status();
    assert_eq!(warm_status, StatusCode::GATEWAY_TIMEOUT);

    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/blog/loop")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let start = std::time::Instant::now();
    let response = app.oneshot(req).await.unwrap();
    let elapsed = start.elapsed();

    assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    // The cap (50ms), not the 10s default, fired. The compile is now warm, so this
    // window is just the capped execution plus scheduling jitter; 5s stays far
    // below the 10s default while tolerating a loaded runner.
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "timed out after {elapsed:?}; the per-site cap did not apply"
    );
}

// ---- SSE topic streams -----------------------------------------------------

/// End-to-end: a deploy declaring an SSE `stream` route is served through the
/// real `router()`. A GET opens a `text/event-stream`; messages published to the
/// (scope-namespaced) topic fan out as SSE events — UTF-8 verbatim, binary as a
/// base64 `.b64` event — each carrying the durable id as the SSE `id:`.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_route_fans_out_text_and_binary_events() {
    use boatramp_core::config::{HandlersSiteConfig, StreamConfig};
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::time::Duration;

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // A deployment whose `/events` route is an SSE stream over `orders/created`.
    let manifest = Manifest {
        files: BTreeMap::new(),
        config: DeployConfig {
            streams: vec![
                StreamConfig::builder("/events")
                    .topics(vec!["orders/created".to_string()])
                    .build(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/blog/events")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/event-stream"))
    );

    // The subscription is registered by the time the response head is returned,
    // so a publish now reaches this connection.
    let mut body = response.into_body().into_data_stream();

    // UTF-8 payload → verbatim under the topic's event name. #14: publish at the PROJECT-QUALIFIED
    // scope `default/blog/<topic>` — exactly where a deployed handler/function `wasi:messaging`
    // binding lands (`ProjectRef::qualified` prefixes `default`), which the stream now subscribes.
    log.publish("default/blog/orders/created", b"hello")
        .await
        .unwrap();
    let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("timed out waiting for text event")
        .expect("stream ended")
        .expect("body error");
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.contains("event: orders/created"), "got: {text:?}");
    assert!(text.contains("data: hello"), "got: {text:?}");
    assert!(text.contains("id: "), "event must carry an id: {text:?}");

    // Binary payload → base64 under a `{topic}.b64` event.
    log.publish("default/blog/orders/created", &[0xff, 0xfe, 0x00])
        .await
        .unwrap();
    let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("timed out waiting for binary event")
        .expect("stream ended")
        .expect("body error");
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.contains("event: orders/created.b64"), "got: {text:?}");
    assert!(
        text.contains(&base64_encode_bytes(&[0xff, 0xfe, 0x00])),
        "got: {text:?}"
    );
}

/// End-to-end: an **ephemeral** publish reaches a live SSE subscriber through the real `router()`
/// (counted as one), is framed WITHOUT an `id:` line (so the client's `Last-Event-ID` stays on the
/// last durable event), and adds nothing to the KV store — while a durable publish on the same
/// stream still carries its id.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_route_delivers_an_ephemeral_publish_without_an_id_or_a_record() {
    use boatramp_core::config::{HandlersSiteConfig, StreamConfig};
    use boatramp_core::kv::KvStore as _;
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::time::Duration;

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let manifest = Manifest {
        files: BTreeMap::new(),
        config: DeployConfig {
            streams: vec![
                StreamConfig::builder("/presence")
                    .topics(vec!["presence".to_string()])
                    .build(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/blog/presence")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();

    let before = kv.list_prefix("").await.unwrap();
    let handed = log
        .publish_ephemeral("default/blog/presence", b"alice is typing")
        .await
        .unwrap();
    assert_eq!(handed, 1, "the one live SSE subscriber");
    let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("timed out waiting for the ephemeral event")
        .expect("stream ended")
        .expect("body error");
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.contains("event: presence"), "got: {text:?}");
    assert!(text.contains("data: alice is typing"), "got: {text:?}");
    assert!(
        !text.contains("id:"),
        "an ephemeral event carries no id: {text:?}"
    );
    assert_eq!(
        kv.list_prefix("").await.unwrap(),
        before,
        "an ephemeral publish adds no KV record"
    );

    log.publish("default/blog/presence", b"joined")
        .await
        .unwrap();
    let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("timed out waiting for the durable event")
        .expect("stream ended")
        .expect("body error");
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.contains("data: joined"), "got: {text:?}");
    assert!(
        text.contains("id: "),
        "a durable event keeps its id: {text:?}"
    );
}

#[cfg(feature = "handlers")]
fn base64_encode_bytes(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

// ---- CORS for native (host-served) SSE streams (StreamConfig::cors_allowed_origins) ----
//
// A native stream has no guest to emit `Access-Control-*`, so the host wires CORS onto the serving
// path itself: it answers the preflight `OPTIONS` and echoes `Access-Control-Allow-Origin` (for an
// allowlisted origin only) onto the SSE response — reusing the control-plane allowlist machinery.

#[cfg(feature = "handlers")]
const STREAM_CORS_ORIGIN: &str = "https://app.example.com";

/// Build a router serving an SSE stream at `/_sites/blog/events` over `orders/created`, with the
/// given per-stream CORS `allowlist` and `allow_credentials` (`StreamConfig::cors_allow_credentials`).
/// Returns the app (one-shot) plus the `LogMessaging` handle so a test can publish into the fan-out.
/// Mirrors `stream_route_fans_out_text_and_binary_events`.
#[cfg(feature = "handlers")]
async fn stream_cors_app(
    allowlist: &[&str],
    allow_credentials: bool,
) -> (
    axum::Router,
    std::sync::Arc<boatramp_core::messaging::LogMessaging>,
) {
    use boatramp_core::config::{HandlersSiteConfig, StreamConfig};
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let manifest = Manifest {
        files: BTreeMap::new(),
        config: DeployConfig {
            streams: vec![
                StreamConfig::builder("/events")
                    .topics(vec!["orders/created".to_string()])
                    .cors_allowed_origins(allowlist.iter().map(|s| (*s).to_string()).collect())
                    .cors_allow_credentials(allow_credentials)
                    .build(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);
    (app, log)
}

#[cfg(feature = "handlers")]
fn stream_cors_conn(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    req
}

#[cfg(feature = "handlers")]
fn stream_cors_vary_has_origin(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get_all(header::VARY)
        .iter()
        .any(|v| v.as_bytes().eq_ignore_ascii_case(b"origin"))
}

/// A preflight `OPTIONS` from an allowed origin is answered by the host (the stream dispatch only
/// serves GET/POST, so without this it would 404): `204` + echoed origin, the stream allow-methods
/// (`GET, POST, OPTIONS`), the echoed request headers, `Max-Age`, and `Vary: Origin`.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_cors_preflight_from_allowed_origin() {
    let (app, _log) = stream_cors_app(&[STREAM_CORS_ORIGIN], false).await;

    let req = stream_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, STREAM_CORS_ORIGIN)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "last-event-id")
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.oneshot(req).await.unwrap();

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let headers = resp.headers();
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        STREAM_CORS_ORIGIN
    );
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_METHODS],
        "GET, POST, OPTIONS"
    );
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_HEADERS],
        "last-event-id"
    );
    assert!(headers.contains_key(header::ACCESS_CONTROL_MAX_AGE));
    assert!(stream_cors_vary_has_origin(headers));
}

/// A preflight from a NON-allowlisted origin is answered (allowlist is configured) but carries **no**
/// `Access-Control-*` headers — so the browser blocks the cross-origin stream.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_cors_preflight_from_disallowed_origin_gets_no_headers() {
    let (app, _log) = stream_cors_app(&[STREAM_CORS_ORIGIN], false).await;

    let req = stream_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.oneshot(req).await.unwrap();

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(
        !resp
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
}

/// The actual SSE `GET` from an allowed origin echoes `Access-Control-Allow-Origin` + `Vary: Origin`,
/// and the stream still works (a published event is framed verbatim) — CORS doesn't disturb the SSE
/// body.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_cors_sse_get_echoes_allowed_origin_and_streams() {
    use std::time::Duration;
    let (app, log) = stream_cors_app(&[STREAM_CORS_ORIGIN], false).await;

    let req = stream_cors_conn(
        Request::builder()
            .method("GET")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, STREAM_CORS_ORIGIN)
            .body(Body::empty())
            .unwrap(),
    );
    let response = app.oneshot(req).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/event-stream"))
    );
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        STREAM_CORS_ORIGIN
    );
    assert!(stream_cors_vary_has_origin(response.headers()));

    // SSE framing is intact: a publish reaches the connection as a verbatim event.
    use boatramp_core::messaging::Messaging;
    let mut body = response.into_body().into_data_stream();
    log.publish("default/blog/orders/created", b"hello")
        .await
        .unwrap();
    let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("timed out waiting for event")
        .expect("stream ended")
        .expect("body error");
    let text = String::from_utf8_lossy(&chunk);
    assert!(text.contains("event: orders/created"), "got: {text:?}");
    assert!(text.contains("data: hello"), "got: {text:?}");
}

/// An SSE `GET` from a NON-allowlisted origin gets no `Access-Control-Allow-Origin` (the browser
/// blocks it) — the host never reflects an unmatched origin.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_cors_sse_get_from_disallowed_origin_gets_no_headers() {
    let (app, _log) = stream_cors_app(&[STREAM_CORS_ORIGIN], false).await;

    let req = stream_cors_conn(
        Request::builder()
            .method("GET")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::empty())
            .unwrap(),
    );
    let response = app.oneshot(req).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/event-stream"))
    );
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
}

/// With NO allowlist configured (the default), the SSE stream is served with no `Access-Control-*`
/// headers at all — the same-origin default is unchanged — and a preflight `OPTIONS` is NOT
/// short-circuited (it is not a stream method, so it falls through, unchanged).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_cors_off_by_default_no_headers() {
    // GET with an Origin but no allowlist → served, no CORS headers.
    let (app, _log) = stream_cors_app(&[], false).await;
    let req = stream_cors_conn(
        Request::builder()
            .method("GET")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, STREAM_CORS_ORIGIN)
            .body(Body::empty())
            .unwrap(),
    );
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/event-stream"))
    );
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );

    // OPTIONS preflight with no allowlist → not short-circuited (no CORS headers).
    let (app2, _log2) = stream_cors_app(&[], false).await;
    let req2 = stream_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, STREAM_CORS_ORIGIN)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(Body::empty())
            .unwrap(),
    );
    let resp2 = app2.oneshot(req2).await.unwrap();
    assert!(
        !resp2
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
}

// ---- Opt-in credentialed CORS for native streams (StreamConfig::cors_allow_credentials) ----
//
// A cookie-auth (`credentials: "include"`) SPA needs `Access-Control-Allow-Credentials: true` on
// BOTH the preflight and the actual response before the browser lets a credentialed cross-origin
// request through. Opt-in, default `false` (asserted above by every `stream_cors_app(..., false)`
// case, none of which ever carries `ACAC`); with the flag `true` it is emitted alongside the
// SPECIFIC echoed origin only (never `*`).

/// With `cors_allow_credentials: true`, the preflight `OPTIONS` from an allowed origin carries
/// `Access-Control-Allow-Credentials: true` alongside the specific echoed origin + `Vary: Origin`.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_cors_credentials_preflight_from_allowed_origin_sets_acac() {
    let (app, _log) = stream_cors_app(&[STREAM_CORS_ORIGIN], true).await;

    let req = stream_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, STREAM_CORS_ORIGIN)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.oneshot(req).await.unwrap();

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let headers = resp.headers();
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        STREAM_CORS_ORIGIN
    );
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
    assert!(stream_cors_vary_has_origin(headers));
}

/// With `cors_allow_credentials: true`, the actual SSE `GET` response from an allowed origin also
/// carries `Access-Control-Allow-Credentials: true` alongside the echoed origin.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_cors_credentials_sse_get_echoes_acac() {
    let (app, _log) = stream_cors_app(&[STREAM_CORS_ORIGIN], true).await;

    let req = stream_cors_conn(
        Request::builder()
            .method("GET")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, STREAM_CORS_ORIGIN)
            .body(Body::empty())
            .unwrap(),
    );
    let response = app.oneshot(req).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        STREAM_CORS_ORIGIN
    );
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_CREDENTIALS],
        "true"
    );
    assert!(stream_cors_vary_has_origin(response.headers()));
}

/// With the flag at its default `false`, the preflight + actual response for an allowed origin
/// carry NO `Access-Control-Allow-Credentials` — the v0.77.1 behavior, unchanged.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_cors_credentials_default_false_omits_acac() {
    let (app, _log) = stream_cors_app(&[STREAM_CORS_ORIGIN], false).await;
    let req = stream_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, STREAM_CORS_ORIGIN)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(
        !resp
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
    );

    let (app2, _log2) = stream_cors_app(&[STREAM_CORS_ORIGIN], false).await;
    let req2 = stream_cors_conn(
        Request::builder()
            .method("GET")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, STREAM_CORS_ORIGIN)
            .body(Body::empty())
            .unwrap(),
    );
    let response = app2.oneshot(req2).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
    );
}

/// Security hardening: a `["*"]` allowlist + `cors_allow_credentials: true`, hit with a CRAFTED
/// literal `Origin: *` request header (no real browser ever sends one — a genuine browser origin
/// is always `scheme://host[:port]` or `null`), must NEVER pair `ACAC: true` with `ACAO: *` — the
/// one combination the Fetch spec disallows for a credentialed request. `ACAO: *` is still echoed
/// (that pre-existing echo-the-caller's-literal-origin behavior is unchanged); only the NEW `ACAC`
/// emission is guarded off when the echoed origin is literal `*`. Covers both the preflight and
/// the actual response.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_cors_credentials_literal_wildcard_origin_never_gets_acac() {
    let (app, _log) = stream_cors_app(&["*"], true).await;
    let req = stream_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, "*")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(resp.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert!(
        !resp
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
    );

    let (app2, _log2) = stream_cors_app(&["*"], true).await;
    let req2 = stream_cors_conn(
        Request::builder()
            .method("GET")
            .uri("/_sites/blog/events")
            .header(header::ORIGIN, "*")
            .body(Body::empty())
            .unwrap(),
    );
    let response = app2.oneshot(req2).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
    );
}

// ---- CORS for the host-served GraphQL subscription SSE stream
// (HandlerGraphqlConfig::cors_allowed_origins) ----
//
// Capability parity with the native-stream CORS above: a GraphQL subscription is ALSO served by
// the host as a graphql-sse stream (`serve_graphql_subscription` / `serve_graphql_run_subscription`
// in `stream.rs`), with no guest in the loop to emit `Access-Control-*`, so the same allowlist knob
// + the same control-plane CORS machinery apply to the `/graphql` endpoint.

#[cfg(feature = "handlers")]
const GRAPHQL_CORS_ORIGIN: &str = "https://app-dev.example";

/// Build a router serving a `/graphql` handler (topic-fan-out subscriptions, same fixture as
/// `graphql_subscription_scope_is_project_qualified_and_isolates_foreign_tenants`), with the given
/// per-endpoint CORS `allowlist` and `allow_credentials`
/// (`HandlerGraphqlConfig::cors_allow_credentials`). Mirrors `stream_cors_app`.
#[cfg(feature = "handlers")]
async fn graphql_cors_app(
    allowlist: &[&str],
    allow_credentials: bool,
) -> (
    axum::Router,
    std::sync::Arc<boatramp_core::messaging::LogMessaging>,
) {
    use boatramp_core::config::{
        HandlerConfig, HandlerGraphqlConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};

    // The `/graphql` handler's component is never run for a subscription (the graphql edge frames
    // the messaging topic as a graphql-sse stream and returns before loading the blob), but the
    // route must route to the handler and the manifest needs a valid entry — point it at http-200.
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let gw_hash = sha256_hex(HTTP_200);
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            cors_allowed_origins: allowlist
                                .iter()
                                .map(|s| (*s).to_string())
                                .collect(),
                            cors_allow_credentials: allow_credentials,
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);
    (app, log)
}

#[cfg(feature = "handlers")]
fn graphql_cors_conn(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40003))));
    req
}

/// A preflight `OPTIONS` to `/graphql` from an allowed origin is answered by the host (the
/// subscription path is served by the host with no guest in the loop, so without this it would
/// fall through to the handler component): `204` + echoed origin, the stream allow-methods
/// (`GET, POST, OPTIONS`), and `Vary: Origin`.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_cors_preflight_from_allowed_origin() {
    let (app, _log) = graphql_cors_app(&[GRAPHQL_CORS_ORIGIN], false).await;

    let req = graphql_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/graphql")
            .header(header::ORIGIN, GRAPHQL_CORS_ORIGIN)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.oneshot(req).await.unwrap();

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let headers = resp.headers();
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        GRAPHQL_CORS_ORIGIN
    );
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_METHODS],
        "GET, POST, OPTIONS"
    );
    assert!(stream_cors_vary_has_origin(headers));
}

/// A preflight from a NON-allowlisted origin is answered (allowlist is configured) but carries
/// **no** `Access-Control-*` headers — so the browser blocks the cross-origin subscription.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_cors_preflight_from_disallowed_origin_gets_no_headers() {
    let (app, _log) = graphql_cors_app(&[GRAPHQL_CORS_ORIGIN], false).await;

    let req = graphql_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/graphql")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.oneshot(req).await.unwrap();

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(
        !resp
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
}

/// A subscription POST from an allowed origin echoes `Access-Control-Allow-Origin` +
/// `Vary: Origin` onto the graphql-sse response, and the stream still opens
/// (`200 text/event-stream`) — CORS doesn't disturb the subscription.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_cors_subscription_echoes_allowed_origin() {
    let (app, _log) = graphql_cors_app(&[GRAPHQL_CORS_ORIGIN], false).await;

    let req = graphql_cors_conn(
        Request::builder()
            .method("POST")
            .uri("/_sites/blog/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, GRAPHQL_CORS_ORIGIN)
            .header(header::ACCEPT, "text/event-stream")
            .body(Body::from(
                r#"{"query":"subscription { messageAdded { id body } }"}"#,
            ))
            .unwrap(),
    );
    let response = app.oneshot(req).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/event-stream"))
    );
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        GRAPHQL_CORS_ORIGIN
    );
    assert!(stream_cors_vary_has_origin(response.headers()));
}

/// A subscription POST from a NON-allowlisted origin gets no `Access-Control-Allow-Origin` — the
/// host never reflects an unmatched origin — though the stream still opens (same-origin clients
/// are unaffected).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_cors_subscription_from_disallowed_origin_gets_no_headers() {
    let (app, _log) = graphql_cors_app(&[GRAPHQL_CORS_ORIGIN], false).await;

    let req = graphql_cors_conn(
        Request::builder()
            .method("POST")
            .uri("/_sites/blog/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, "https://evil.example")
            .header(header::ACCEPT, "text/event-stream")
            .body(Body::from(
                r#"{"query":"subscription { messageAdded { id body } }"}"#,
            ))
            .unwrap(),
    );
    let response = app.oneshot(req).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
}

// ---- Opt-in credentialed CORS for the GraphQL subscription stream
// (HandlerGraphqlConfig::cors_allow_credentials) ----
//
// Capability parity with the native-stream credentialed CORS above: a cookie-auth SPA
// subscribing to `/graphql` needs `Access-Control-Allow-Credentials: true` on both the preflight
// and the subscription response, or the browser blocks even the preflight. Opt-in, default
// `false` (asserted above by every `graphql_cors_app(..., false)` case, none of which ever
// carries `ACAC`).

/// With `cors_allow_credentials: true`, the preflight `OPTIONS` to `/graphql` from an allowed
/// origin carries `Access-Control-Allow-Credentials: true` alongside the specific echoed origin.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_cors_credentials_preflight_from_allowed_origin_sets_acac() {
    let (app, _log) = graphql_cors_app(&[GRAPHQL_CORS_ORIGIN], true).await;

    let req = graphql_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/graphql")
            .header(header::ORIGIN, GRAPHQL_CORS_ORIGIN)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.oneshot(req).await.unwrap();

    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    let headers = resp.headers();
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        GRAPHQL_CORS_ORIGIN
    );
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
    assert!(stream_cors_vary_has_origin(headers));
}

/// With `cors_allow_credentials: true`, the actual subscription response from an allowed origin
/// also carries `Access-Control-Allow-Credentials: true` alongside the echoed origin.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_cors_credentials_subscription_echoes_acac() {
    let (app, _log) = graphql_cors_app(&[GRAPHQL_CORS_ORIGIN], true).await;

    let req = graphql_cors_conn(
        Request::builder()
            .method("POST")
            .uri("/_sites/blog/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, GRAPHQL_CORS_ORIGIN)
            .header(header::ACCEPT, "text/event-stream")
            .body(Body::from(
                r#"{"query":"subscription { messageAdded { id body } }"}"#,
            ))
            .unwrap(),
    );
    let response = app.oneshot(req).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        GRAPHQL_CORS_ORIGIN
    );
    assert_eq!(
        response.headers()[header::ACCESS_CONTROL_ALLOW_CREDENTIALS],
        "true"
    );
    assert!(stream_cors_vary_has_origin(response.headers()));
}

/// With the flag at its default `false`, the preflight + subscription response for an allowed
/// origin carry NO `Access-Control-Allow-Credentials` — the v0.77.1 behavior, unchanged.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_cors_credentials_default_false_omits_acac() {
    let (app, _log) = graphql_cors_app(&[GRAPHQL_CORS_ORIGIN], false).await;
    let req = graphql_cors_conn(
        Request::builder()
            .method("OPTIONS")
            .uri("/_sites/blog/graphql")
            .header(header::ORIGIN, GRAPHQL_CORS_ORIGIN)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert!(
        !resp
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
    );

    let (app2, _log2) = graphql_cors_app(&[GRAPHQL_CORS_ORIGIN], false).await;
    let req2 = graphql_cors_conn(
        Request::builder()
            .method("POST")
            .uri("/_sites/blog/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ORIGIN, GRAPHQL_CORS_ORIGIN)
            .header(header::ACCEPT, "text/event-stream")
            .body(Body::from(
                r#"{"query":"subscription { messageAdded { id body } }"}"#,
            ))
            .unwrap(),
    );
    let response = app2.oneshot(req2).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
    );
}

/// #14 — the host `stream` subscription scope is project-qualified, so (a) a publish at the
/// PROJECT-QUALIFIED scope `default/blog/<topic>` — exactly where a deployed handler's
/// `wasi:messaging` binding lands (`ProjectRef::qualified`) — DOES fan out to the subscriber (the
/// fan-out the old bare-site scope made unreachable by any deployed producer), and (b) a FOREIGN
/// tenant's event seeded on `acme/blog/<topic>` in the same shared messaging keyspace is NEVER
/// delivered (zero foreign-tenant bytes). Two tenants seeded; the project prefix isolates.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_scope_is_project_qualified_and_isolates_foreign_tenants() {
    use boatramp_core::config::{HandlersSiteConfig, StreamConfig};
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_core::project::ProjectRef;
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::time::Duration;

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let manifest = Manifest {
        files: BTreeMap::new(),
        config: DeployConfig {
            streams: vec![
                StreamConfig::builder("/events")
                    .topics(vec!["orders/created".to_string()])
                    .build(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/blog/events")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40001))));
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body().into_data_stream();

    // Derive the two tenants' publish scopes the SAME way a guest `wasi:messaging` binding does
    // (`ProjectRef::qualified`), so the test tracks the real producer key — not a hardcoded string.
    let mine = format!(
        "{}/orders/created",
        ProjectRef::new("default").qualified("blog")
    );
    let foreign = format!(
        "{}/orders/created",
        ProjectRef::new("acme").qualified("blog")
    );
    assert_ne!(
        mine, foreign,
        "the project prefix must segregate the two tenants"
    );

    // Seed a FOREIGN tenant's event (acme) in the shared keyspace, then the subscriber's own (default).
    log.publish(&foreign, b"FOREIGN-TENANT").await.unwrap();
    log.publish(&mine, b"mine").await.unwrap();

    // The default-project subscriber receives ITS event — the guest-scope fan-out the bare-site
    // scope could not reach — and never the foreign tenant's bytes.
    let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("timed out waiting for the subscriber's own event")
        .expect("stream ended")
        .expect("body error");
    let text = String::from_utf8_lossy(&chunk);
    assert!(
        text.contains("data: mine"),
        "subscriber must receive its own project's guest-scoped event: {text:?}"
    );
    assert!(
        !text.contains("FOREIGN"),
        "a foreign tenant's bytes must never reach the subscriber: {text:?}"
    );
}

/// #14 (GraphQL-subscription surface) — the graphql-sse subscription stream subscribes the
/// PROJECT-QUALIFIED scope `default/blog/<topic>`, exactly where a deployed producer (a mutation
/// handler / function / consumer) publishes the subscription's execution result via
/// `wasi:messaging` (`ProjectRef::qualified`). This mirrors the host-`stream` #14 fix on the one
/// surface it left on the bare-site scope. The test is a genuine ≥2-tenant isolation proof:
///   - the subscriber (project `default`, site `blog`) receives ITS OWN project's event, published
///     at the real `ProjectRef::new("default").qualified("blog")` producer key — the fan-out the old
///     BARE-site scope (`blog/<topic>`) could not reach from any deployed producer; and
///   - a FOREIGN tenant's event seeded on `acme/blog/<topic>` in the SAME shared messaging keyspace
///     is NEVER delivered (zero foreign-tenant bytes) — the project prefix isolates.
///
/// RED WITHOUT THE FIX: with the bare-site scope the stream subscribes `blog/<topic>`, while BOTH
/// producers publish project-qualified (`default/blog/<topic>`, `acme/blog/<topic>`) — so the
/// subscriber receives NEITHER event and the "own event" read below times out (panics). The scopes
/// are derived through the real `ProjectRef::qualified`, so the test tracks the producer key rather
/// than a literal and stays honest if the scheme changes.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_subscription_scope_is_project_qualified_and_isolates_foreign_tenants() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::time::Duration;

    // The `/graphql` handler's component is never run for a subscription (the graphql edge frames the
    // messaging topic as a graphql-sse stream and returns before loading the blob), but the route must
    // route to the handler and the manifest needs a valid entry — point it at http-200.
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let gw_hash = sha256_hex(HTTP_200);
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);

    // A subscription POST: its single root field (`messageAdded`) names the messaging topic.
    let mut req = Request::builder()
        .method("POST")
        .uri("/_sites/blog/graphql")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"query":"subscription { messageAdded { id body } }"}"#,
        ))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40002))));
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/event-stream")),
        "a subscription must open a graphql-sse event stream"
    );
    let mut body = response.into_body().into_data_stream();

    // Derive the two tenants' producer scopes the SAME way a guest `wasi:messaging` binding does
    // (`ProjectRef::qualified`), so the test tracks the real producer key — not a hardcoded string.
    // Topic = the subscription's root field.
    let mine = format!(
        "{}/messageAdded",
        ProjectRef::new("default").qualified("blog")
    );
    let foreign = format!("{}/messageAdded", ProjectRef::new("acme").qualified("blog"));
    assert_ne!(
        mine, foreign,
        "the project prefix must segregate the two tenants"
    );

    // Seed a FOREIGN tenant's execution result (acme) in the shared keyspace, then the subscriber's
    // own (default) — each the `{"data": …}` a real producer publishes for the subscription.
    log.publish(
        &foreign,
        br#"{"data":{"messageAdded":{"id":"9","body":"FOREIGN-TENANT"}}}"#,
    )
    .await
    .unwrap();
    log.publish(
        &mine,
        br#"{"data":{"messageAdded":{"id":"1","body":"mine"}}}"#,
    )
    .await
    .unwrap();

    // The default-project subscriber receives ITS event — the guest-scope fan-out the bare-site scope
    // could not reach — framed as a graphql-sse `next`, and never the foreign tenant's bytes.
    let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
        .await
        .expect("timed out waiting for the subscriber's own event")
        .expect("stream ended")
        .expect("body error");
    let text = String::from_utf8_lossy(&chunk);
    assert!(
        text.contains("event: next"),
        "payload must be framed as a graphql-sse `next` event: {text:?}"
    );
    assert!(
        text.contains("\"body\":\"mine\""),
        "subscriber must receive its own project's guest-scoped event: {text:?}"
    );
    assert!(
        !text.contains("FOREIGN"),
        "a foreign tenant's bytes must never reach the subscriber: {text:?}"
    );
}

/// The per-site SSE connection cap (`maxStreamConnections`) is enforced: with a
/// cap of 1, a second concurrent connection to the same scope is refused with
/// `503` while the first is still open.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_per_site_connection_cap_returns_503() {
    use boatramp_core::config::{HandlersSiteConfig, StreamConfig};
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let manifest = Manifest {
        files: BTreeMap::new(),
        config: DeployConfig {
            streams: vec![
                StreamConfig::builder("/events")
                    .topics(vec!["orders/created".to_string()])
                    .build(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .max_stream_connections(Some(1))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let messaging: Arc<dyn Messaging> = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);

    let open = |ip: [u8; 4]| {
        let app = app.clone();
        async move {
            let mut req = Request::builder()
                .method("GET")
                .uri("/_sites/blog/events")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((ip, 40000))));
            app.oneshot(req).await.unwrap()
        }
    };

    // First connection holds the only permit (kept alive — not dropped).
    let first = open([127, 0, 0, 1]).await;
    assert_eq!(first.status(), StatusCode::OK);

    // Second connection (different IP, so the per-IP cap isn't the limiter) is
    // refused by the per-site cap.
    let second = open([127, 0, 0, 2]).await;
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Dropping the first releases its permit; a new connection then succeeds.
    drop(first);
    let third = open([127, 0, 0, 3]).await;
    assert_eq!(third.status(), StatusCode::OK);
}

/// WebSocket fan-out: a `websocket` stream route bridges both
/// ways — a publish to its topic reaches the client, and a message the client
/// sends is published to the configured `publish_topic`. Served over a real
/// listener (the upgrade needs a live connection, not `oneshot`). Handler
/// WebSocket routes take over the connection via boatramp-http's `on_upgrade`,
/// fulfilled by the unified `serve_connection`.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_stream_fans_out_and_publishes() {
    use boatramp_core::config::{HandlersSiteConfig, StreamConfig};
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};
    use futures::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::Message;

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // `/ws` is a WebSocket stream: it fans out `events` and publishes client
    // messages to `ingest`.
    let manifest = Manifest {
        files: BTreeMap::new(),
        config: DeployConfig {
            streams: vec![
                StreamConfig::builder("/ws")
                    .topics(vec!["events".to_string()])
                    .websocket(true)
                    .publish_topic(Some("ingest".to_string()))
                    .build(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            tokio::spawn(boatramp_server::serve_router_conn(tcp, peer, app.clone()));
        }
    });

    // Subscribe to the publish topic up front so the client→server direction is
    // observable (live broadcast only delivers post-subscribe messages). #14: the WS client→server
    // publish now lands at the project-qualified scope `default/blog/ingest` (same derivation as the
    // fan-out subscribe), so observe there.
    let mut ingest = log.subscribe("default/blog/ingest", None);

    let url = format!("ws://127.0.0.1:{port}/_sites/blog/ws");
    let (mut ws, _resp) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("websocket connects");

    // server→client: the subscription is registered in the upgrade task, so give
    // it a beat, then a publish reaches the client.
    tokio::time::sleep(Duration::from_millis(150)).await;
    // #14: project-qualified scope (the guest-producible key the WS stream now subscribes).
    log.publish("default/blog/events", b"hello-ws")
        .await
        .unwrap();
    let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("recv within timeout")
        .expect("a frame")
        .expect("ok frame");
    let data = msg.into_data();
    assert_eq!(&data[..], b"hello-ws", "downstream fan-out");

    // client→server: a message the client sends is published to `blog/ingest`.
    ws.send(Message::Text("from-client".into())).await.unwrap();
    let event = tokio::time::timeout(Duration::from_secs(5), ingest.next())
        .await
        .expect("publish within timeout")
        .expect("an event");
    assert_eq!(&event.payload[..], b"from-client", "upstream publish");
}

/// Serve a `/presence` WebSocket stream (topic and `publish_topic` both `presence`,
/// `publish_ephemeral: true`) on a real listener over a `LogMessaging` with `limits`. Returns the
/// port, the substrate and its KV.
#[cfg(feature = "handlers")]
async fn ws_presence_app(
    limits: boatramp_core::messaging::EphemeralLimits,
) -> (
    u16,
    Arc<boatramp_core::messaging::LogMessaging>,
    Arc<MemoryKv>,
) {
    use boatramp_core::config::{HandlersSiteConfig, StreamConfig};
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    // One topic both ways: every connected browser sees every other browser's presence frames.
    let manifest = Manifest {
        files: BTreeMap::new(),
        config: DeployConfig {
            streams: vec![
                StreamConfig::builder("/presence")
                    .topics(vec!["presence".to_string()])
                    .websocket(true)
                    .publish_topic(Some("presence".to_string()))
                    .publish_ephemeral(true)
                    .build(),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log =
        Arc::new(LogMessaging::new(storage.clone(), kv.clone()).with_ephemeral_limits(limits));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            tokio::spawn(boatramp_server::serve_router_conn(tcp, peer, app.clone()));
        }
    });
    (port, log, kv)
}

/// Browser presence over a WebSocket with `publish_ephemeral: true`: a frame one client sends is
/// fanned out to the OTHER connected client (and the sender) through the stream's `publish_topic`,
/// and nothing is stored — the KV keyspace is unchanged and there is nothing to claim. (Mutation:
/// publishing those frames durably adds KV records and turns this red.)
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_presence_frames_are_published_ephemerally() {
    use boatramp_core::kv::KvStore as _;
    use boatramp_core::messaging::Messaging;
    use futures::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::Message;

    let (port, log, kv) =
        ws_presence_app(boatramp_core::messaging::EphemeralLimits::default()).await;

    // An in-process observer on the same key proves the subscription is live before anyone types.
    let mut observer = log.subscribe("default/blog/presence", None);
    let url = format!("ws://127.0.0.1:{port}/_sites/blog/presence");
    let (mut alice, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("alice connects");
    let (mut bob, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("bob connects");

    let before = kv.list_prefix("").await.unwrap();
    // Wait (event-driven, generous) until both sockets' subscriptions are attached: a probe
    // publish is retried until bob sees it.
    let mut attached = false;
    for _ in 0..200 {
        log.publish_ephemeral("default/blog/presence", b"probe")
            .await
            .unwrap();
        if let Ok(Some(Ok(_))) = tokio::time::timeout(Duration::from_millis(100), bob.next()).await
        {
            attached = true;
            break;
        }
    }
    assert!(attached, "bob's subscription attaches");
    // Drain any probe copies already queued for alice / the observer.
    while tokio::time::timeout(Duration::from_millis(50), alice.next())
        .await
        .is_ok()
    {}
    while tokio::time::timeout(Duration::from_millis(50), observer.next())
        .await
        .is_ok()
    {}
    while tokio::time::timeout(Duration::from_millis(50), bob.next())
        .await
        .is_ok()
    {}

    alice
        .send(Message::Text("alice is typing".into()))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(30), bob.next())
        .await
        .expect("bob receives alice's presence")
        .expect("a frame")
        .expect("ok frame");
    assert_eq!(&got.into_data()[..], b"alice is typing");
    let seen = tokio::time::timeout(Duration::from_secs(30), observer.next())
        .await
        .expect("the observer sees it")
        .expect("an event");
    assert!(seen.is_ephemeral(), "published ephemerally, not durably");

    assert_eq!(
        kv.list_prefix("").await.unwrap(),
        before,
        "an ephemeral presence frame stores nothing"
    );
    assert!(
        log.claim("default/blog/presence", Duration::from_secs(30), 10, 5)
            .await
            .unwrap()
            .is_empty(),
        "nothing to claim"
    );
}

/// An ephemeral WebSocket frame over the node's ephemeral payload cap closes the connection with
/// `1009` (message too big) and the cap in the reason, and reaches no subscriber; frames within the
/// cap flow as usual before it.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_ephemeral_websocket_frame_closes_with_1009() {
    use boatramp_core::messaging::{EphemeralLimits, Messaging};
    use futures::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    let (port, log, _kv) =
        ws_presence_app(EphemeralLimits::default().with_max_payload_bytes(8)).await;
    let mut observer = log.subscribe("default/blog/presence", None);
    let url = format!("ws://127.0.0.1:{port}/_sites/blog/presence");
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("connects");

    ws.send(Message::Text("in-cap".into())).await.unwrap();
    let seen = tokio::time::timeout(Duration::from_secs(30), observer.next())
        .await
        .expect("the in-cap frame is published")
        .expect("an event");
    assert_eq!(&seen.payload[..], b"in-cap");

    ws.send(Message::Text("far over the cap".into()))
        .await
        .unwrap();
    let close = loop {
        match tokio::time::timeout(Duration::from_secs(30), ws.next())
            .await
            .expect("the server answers the oversized frame")
        {
            Some(Ok(Message::Close(frame))) => break frame,
            Some(Ok(_)) => continue, // its own in-cap echo
            other => panic!("expected a close frame, got {other:?}"),
        }
    };
    let close = close.expect("a close frame with a code");
    assert_eq!(close.code, CloseCode::Size);
    assert!(close.reason.contains("8-byte cap"), "{}", close.reason);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), observer.next())
            .await
            .is_err(),
        "the oversized frame reached no subscriber"
    );
}

/// The operator DLQ endpoint (`POST …/_boatramp/dlq`) redrives and purges a
/// consumer topic's dead-letter queue, namespacing the topic to the site.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_dlq_endpoint_redrives_and_purges() {
    use boatramp_core::config::HandlersSiteConfig;
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::time::Duration;

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);

    // Force a dead letter on the site-namespaced topic `default/blog/orders` (the operator endpoint
    // project-qualifies the scope-relative `orders` to the same `default/blog/…` keyspace the
    // dispatcher uses — v0.31.0 Finding 8), then claim past max_attempts=1.
    log.publish("default/blog/orders", b"poison").await.unwrap();
    for _ in 0..2 {
        let _ = log
            .claim("default/blog/orders", Duration::ZERO, 10, 1)
            .await
            .unwrap();
    }
    assert_eq!(
        log.dead_letter_count("default/blog/orders").await.unwrap(),
        1
    );

    // Redrive via the endpoint: the topic is given scope-relative (`orders`).
    let dlq = |action: &str| {
        let body = serde_json::json!({ "topic": "orders", "action": action });
        Request::builder()
            .method("POST")
            .uri("/api/sites/blog/_boatramp/dlq")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    };
    let response = app.clone().oneshot(dlq("redrive")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["affected"], 1);
    assert_eq!(
        log.dead_letter_count("default/blog/orders").await.unwrap(),
        0
    );
    assert_eq!(
        log.backlog("default/blog/orders").await.unwrap(),
        1,
        "requeued live"
    );

    // Dead-letter it again, then purge via the endpoint.
    for _ in 0..2 {
        let _ = log
            .claim("default/blog/orders", Duration::ZERO, 10, 1)
            .await
            .unwrap();
    }
    assert_eq!(
        log.dead_letter_count("default/blog/orders").await.unwrap(),
        1
    );
    let response = app.oneshot(dlq("purge")).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1 << 16)
        .await
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["affected"], 1);
    assert_eq!(
        log.dead_letter_count("default/blog/orders").await.unwrap(),
        0
    );
    assert_eq!(
        log.backlog("default/blog/orders").await.unwrap(),
        0,
        "purge drops it"
    );
}

// ---- operator / metrics endpoints ------------------------------------------

/// The operator endpoint reports per-handler invocation stats, consumer backlog
/// + dead-letter counts, and the Prometheus exporter renders the same counters.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_endpoint_reports_invocation_and_consumer_stats() {
    use boatramp_core::config::{ConsumerConfig, HandlerConfig, HandlersSiteConfig};
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");
    const EVENT_CONSUMER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/event-consumer.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // Store both components.
    let counter_hash = sha256_hex(KV_COUNTER);
    let consumer_hash = sha256_hex(EVENT_CONSUMER);
    for bytes in [KV_COUNTER, EVENT_CONSUMER] {
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(bytes)) }).boxed();
        deploy.put_blob(&sha256_hex(bytes), stream).await.unwrap();
    }

    let mut files = BTreeMap::new();
    files.insert(
        "counter.wasm".to_string(),
        FileEntry {
            hash: counter_hash,
            size: KV_COUNTER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    files.insert(
        "consumer.wasm".to_string(),
        FileEntry {
            hash: consumer_hash,
            size: EVENT_CONSUMER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/count".to_string(),
                methods: Vec::new(),
                component: "counter.wasm".to_string(),
                imports: vec!["wasi:keyvalue".to_string()],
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
            }],
            consumers: vec![ConsumerConfig {
                max_concurrency: None,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                backoff_ms: None,
                retention_ms: None,
                stats_topics: Vec::new(),
                tenant_secret_names: Vec::new(),
                upload_containers: Vec::new(),
                blobstore_containers: Vec::new(),
                egress_allowlist: Vec::new(),
                dynamic_egress_hosts: Vec::new(),
                dns_publish_zones: Vec::new(),
                dynamic_dns_zones: Vec::new(),
                dns_publish_ns_targets: Vec::new(),
                topic: "orders/created".to_string(),
                component: "consumer.wasm".to_string(),
                imports: vec!["wasi:keyvalue".to_string()],
                group: String::new(),
                start: Default::default(),
                lease_ms: None,
                max_attempts: None,
                max_batch: None,
                max_ack_pending: None,
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .allow_imports(vec!["wasi:keyvalue".to_string()])
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, Some(messaging));
    let app = router(deploy, Auth::disabled(), runtime);

    // Drive one handler invocation (records an http metric).
    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/blog/count")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    assert_eq!(
        app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::OK
    );

    // Two queued messages on the consumer topic → backlog 2 (router() runs no
    // background scheduler, so nothing drains them). The topic is the consumer's
    // PROJECT-QUALIFIED dispatch namespace `default/blog/orders/created` (v0.31.0
    // Finding 8): the operator stats endpoint reads the backlog on the SAME
    // namespaced topic the scheduler drains, so the publish must target it too.
    log.publish("default/blog/orders/created", b"a")
        .await
        .unwrap();
    log.publish("default/blog/orders/created", b"b")
        .await
        .unwrap();

    // Operator stats endpoint.
    let req = Request::builder()
        .method("GET")
        .uri("/api/sites/blog/_boatramp/handlers")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let stats: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let handlers = stats["handlers"].as_array().unwrap();
    let count_handler = handlers
        .iter()
        .find(|h| h["trigger"] == "http" && h["route"] == "/count")
        .expect("a /count http handler stat");
    assert_eq!(count_handler["invocations"], 1);
    assert_eq!(count_handler["ok"], 1);
    let consumers = stats["consumers"].as_array().unwrap();
    let consumer = consumers
        .iter()
        .find(|c| c["topic"] == "orders/created")
        .expect("a consumer stat");
    assert_eq!(consumer["backlog"], 2);
    assert_eq!(consumer["dead_letters"], 0);

    // Prometheus exporter renders the same counter.
    let req = Request::builder()
        .method("GET")
        .uri("/api/metrics")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("boatramp_handler_invocations_total"),
        "got: {text}"
    );
    assert!(text.contains("route=\"/count\""), "got: {text}");
}

/// End-to-end guest log capture: a handler that prints
/// to stdout/stderr has that output captured by the host and served back via
/// the per-site logs endpoint, with stream filtering.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_logs_captured_and_served() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(HTTP_200);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "h.wasm".to_string(),
        FileEntry {
            hash,
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/log".to_string(),
                methods: Vec::new(),
                component: "h.wasm".to_string(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    // Invoke the handler; it prints to stdout + stderr before responding. An inbound
    // `X-Request-Id` is honored by the access-log layer and threaded into the captured logs,
    // so we can assert the lines are correlated with the request.
    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/blog/log")
        .header("x-request-id", "req-abc123")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // Drain the body so the guest task is guaranteed complete (and its stdio
    // stream dropped/flushed) before we read the captured logs.
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(&body[..], b"logged\n");

    // All captured lines.
    let req = Request::builder()
        .method("GET")
        .uri("/api/sites/blog/_boatramp/logs")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let logs: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let entries = logs["entries"].as_array().unwrap();
    let lines: Vec<(&str, &str)> = entries
        .iter()
        .map(|e| (e["stream"].as_str().unwrap(), e["line"].as_str().unwrap()))
        .collect();
    assert!(
        lines.contains(&("stdout", "hello to stdout")),
        "captured: {lines:?}"
    );
    assert!(
        lines.contains(&("stderr", "hello to stderr")),
        "captured: {lines:?}"
    );
    // Every captured line is correlated with the request that produced it (the same id the
    // access-log line carries).
    assert!(
        entries.iter().all(|e| e["request_id"] == "req-abc123"),
        "each captured line carries its request id: {entries:?}"
    );

    // Stream filter: only stderr.
    let req = Request::builder()
        .method("GET")
        .uri("/api/sites/blog/_boatramp/logs?stream=stderr")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let logs: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let entries = logs["entries"].as_array().unwrap();
    assert!(!entries.is_empty());
    assert!(entries.iter().all(|e| e["stream"] == "stderr"));
}

/// A site that opts out of capture (`disable_log_capture`) captures nothing: the same handler
/// that writes to stdout/stderr produces no stored lines.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_logs_suppressed_when_capture_disabled() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(HTTP_200);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "h.wasm".to_string(),
        FileEntry {
            hash,
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/log".to_string(),
                methods: Vec::new(),
                component: "h.wasm".to_string(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .disable_log_capture(true)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/blog/log")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let _ = to_bytes(response.into_body(), usize::MAX).await.unwrap();

    // The handler wrote to stdout/stderr, but capture is off → no stored lines.
    let req = Request::builder()
        .method("GET")
        .uri("/api/sites/blog/_boatramp/logs")
        .body(Body::empty())
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let logs: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        logs["entries"].as_array().unwrap().is_empty(),
        "capture disabled → no captured lines: {logs}"
    );
}

// ---- wildcard preview host form --------------------------------------------

/// The wildcard preview host form `<id>.deploy.<site-host>` serves a specific
/// (non-current) deployment by id-prefix, resolving the site from the remaining
/// host — distinct from the live site served at the bare host.
#[tokio::test]
async fn preview_host_form_serves_deployment_by_id() {
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));

    // Two deployments with distinct index content.
    let put = |bytes: &'static [u8]| {
        let deploy = deploy.clone();
        async move {
            let hash = sha256_hex(bytes);
            let stream: ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
            deploy.put_blob(&hash, stream).await.unwrap();
            hash
        }
    };
    let mk = |hash: String, bytes: &[u8]| {
        let mut files = BTreeMap::new();
        files.insert(
            "index.html".to_string(),
            FileEntry {
                hash,
                size: bytes.len() as u64,
                content_type: Some("text/html".into()),
                variants: BTreeMap::new(),
            },
        );
        Manifest {
            files,
            config: DeployConfig::default(),
            ..Default::default()
        }
    };
    let h1 = put(b"v1").await;
    let h2 = put(b"v2").await;
    let id1 = deploy.put_manifest(&mk(h1, b"v1")).await.unwrap();
    let id2 = deploy.put_manifest(&mk(h2, b"v2")).await.unwrap();

    // Site `blog` answers to example.com; current deployment is v2.
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("example.com".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id2)
        .await
        .unwrap();

    let app = router(deploy, Auth::disabled(), HandlerRuntime::disabled());
    let get_host = |app: axum::Router, host: &str| {
        let host = host.to_string();
        async move {
            let mut req = Request::builder()
                .method("GET")
                .uri("/")
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let response = app.oneshot(req).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, body.to_vec())
        }
    };

    // Bare host → current (v2).
    let (status, body) = get_host(app.clone(), "example.com").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"v2");

    // Preview host form with an id prefix → the older deployment (v1).
    let prefix = &id1[..16];
    let (status, body) = get_host(app.clone(), &format!("{prefix}.deploy.example.com")).await;
    assert_eq!(status, StatusCode::OK, "preview host should serve by id");
    assert_eq!(body, b"v1");

    // A bogus id prefix under the preview host → 404.
    let (status, _) = get_host(app, "deadbeef.deploy.example.com").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Sandbox + env injection: a handler sees its
/// declared `env` but NOT the host's environment (no passthrough).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_env_injected_host_env_not_inherited() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(HTTP_200);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "h.wasm".to_string(),
        FileEntry {
            hash,
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                tenancy: None,
                token_claims: None,
                route: "/env".to_string(),
                methods: Vec::new(),
                component: "h.wasm".to_string(),
                imports: Vec::new(),
                streaming: false,
                limits: None,
                env: BTreeMap::from([("GREETING".to_string(), "hello".to_string())]),
                secrets: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "blog",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/blog/env")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let text = String::from_utf8_lossy(&body);
    // Declared env is visible; the host's PATH (always set in the test process)
    // is not — the guest gets only what the deploy/site granted.
    assert_eq!(text, "greeting=hello path_leaked=false", "got: {text}");
}

/// **Task #492 — per-guest secret allowlist, END-TO-END, CI-hard.** Two handlers sharing an
/// IDENTICAL 2-entry `[handlers].secrets` pool. Handler A declares an allowlist that grants ONLY
/// `SECRET_A`; handler B declares nothing (⇒ the whole pool). Each is served at route `/env` — the
/// only path the committed `http-200` guest branches on (it echoes the `GREETING` env var) — so the
/// two live on distinct sites (`blog-a`/`blog-b`) carrying the SAME pool definition; the difference
/// under test is purely the per-handler allowlist. `GREETING` is the guest-observable proxy for "the
/// secret A must NOT receive": if A's filter drops it, A's guest reports `greeting=unset`; B's guest,
/// with the whole pool, reports the injected value.
///
/// Driven through the REAL `router()` → handler dispatch → `build_bindings` → `resolve_env` →
/// engine, so the filter is load-bearing end-to-end. **Non-hollow:** it asserts A's guest sees
/// `greeting=unset` (the ungranted secret is ABSENT). Remove the `filter_site_secrets` call from the
/// resolve choke point and A would receive the whole pool, its guest would echo the injected value,
/// and this assertion fails — the exact regression the field exists to prevent. (The positive grant
/// — A DOES receive its granted `SECRET_A` — is asserted at the resolved-env layer in
/// `boatramp_server`'s `resolve_env_applies_the_per_guest_secret_allowlist`, since the guest only
/// surfaces `GREETING`.)
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_secret_allowlist_scopes_the_site_pool_end_to_end() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    // Two host env vars back the shared pool. `GREETING` is the guest-observable proxy for the
    // secret handler A must NOT receive; `SECRET_A` is the one A IS granted. Unique names so a
    // concurrently-running test can't clobber them.
    // Injected via a MapEnv (below) rather than the process environment.

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(HTTP_200);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    // One `[handlers].secrets` pool DEFINITION, injected to each handler — the shared pool.
    let pool = || {
        BTreeMap::from([
            (
                "GREETING".to_string(),
                "env:BR_ALLOWLIST_GATE_GREETING".to_string(),
            ),
            (
                "SECRET_A".to_string(),
                "env:BR_ALLOWLIST_GATE_A".to_string(),
            ),
        ])
    };
    // The same component on route `/env` (the only path the http-200 guest echoes env for), with a
    // per-handler `secrets` allowlist — the #492 field under test.
    let manifest = |allowlist: Vec<String>| {
        let mut files = BTreeMap::new();
        files.insert(
            "h.wasm".to_string(),
            FileEntry {
                hash: hash.clone(),
                size: HTTP_200.len() as u64,
                content_type: None,
                variants: BTreeMap::new(),
            },
        );
        Manifest {
            files,
            config: DeployConfig {
                handlers: vec![HandlerConfig {
                    verify_caller: None,
                    no_secrets: false,
                    tenancy: None,
                    token_claims: None,
                    route: "/env".to_string(),
                    methods: Vec::new(),
                    component: "h.wasm".to_string(),
                    imports: Vec::new(),
                    streaming: false,
                    limits: None,
                    env: BTreeMap::new(),
                    secrets: allowlist,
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
                }],
                ..Default::default()
            },
            ..Default::default()
        }
    };
    let site = |cfg: Option<HandlersSiteConfig>| SiteConfig {
        handlers: cfg,
        ..Default::default()
    };

    // Site A: handler granted ONLY `SECRET_A` — the pool's `GREETING` must be filtered out.
    let id_a = deploy
        .put_manifest(&manifest(vec!["SECRET_A".to_string()]))
        .await
        .unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog-a", &id_a)
        .await
        .unwrap();
    // Site B: handler declares no allowlist ⇒ the whole (identical) pool.
    let id_b = deploy.put_manifest(&manifest(Vec::new())).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "blog-b", &id_b)
        .await
        .unwrap();
    for s in ["blog-a", "blog-b"] {
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                s,
                &site(Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .secrets(pool())
                        .build(),
                )),
            )
            .await
            .unwrap();
    }

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    // Single-tenant/dev posture so the pool's `env:` refs resolve from the host env (the
    // multi-tenant default refuses them — unrelated to this feature).
    runtime.set_allow_env_secret_refs(true);
    // The two host env vars backing the shared pool are injected via a MapEnv rather than the
    // process environment. `GREETING` is the guest-observable proxy for the secret A must NOT
    // receive; `SECRET_A` is the one A IS granted.
    runtime.set_env_source(Arc::new(
        boatramp_core::env::MapEnv::new()
            .with("BR_ALLOWLIST_GATE_GREETING", "leaked-secret-b")
            .with("BR_ALLOWLIST_GATE_A", "value-a"),
    ));
    let app = router(deploy, Auth::disabled(), runtime);

    let call = |app: axum::Router, site: &str| {
        let uri = format!("/_sites/{site}/env");
        async move {
            let mut req = Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40001))));
            let response = app.oneshot(req).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            String::from_utf8_lossy(&body).to_string()
        }
    };

    // Handler A's allowlist grants only `SECRET_A`, so the pool's `GREETING` entry is FILTERED
    // OUT — the guest sees no GREETING and reports `unset`. (If the filter were removed, A would
    // receive the whole pool and report `greeting=leaked-secret-b`, failing here.)
    let a = call(app.clone(), "blog-a").await;
    assert_eq!(
        a, "greeting=unset path_leaked=false",
        "handler A must NOT receive the ungranted `GREETING` secret; got: {a}"
    );

    // Handler B declares no allowlist ⇒ the whole pool, so it DOES receive `GREETING`.
    let b = call(app, "blog-b").await;
    assert_eq!(
        b, "greeting=leaked-secret-b path_leaked=false",
        "handler B (no allowlist) must receive the whole site pool; got: {b}"
    );

    println!("SECRET ALLOWLIST SCOPED OK");
}

// ---- domain ownership verification -----------------------------------------

/// A scripted ownership probe: returns canned TXT/HTTP results so the
/// verification *endpoints* can be driven without live DNS/HTTP. The inner
/// state is shared across router clones (it rides as an `Arc`).
#[derive(Clone, Default)]
struct ScriptedProbe {
    http_body: Arc<Mutex<String>>,
    txt: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl DomainProbe for ScriptedProbe {
    async fn lookup_txt(&self, _name: &str) -> Result<Vec<String>, VerifyError> {
        Ok(self.txt.lock().unwrap().clone())
    }
    async fn fetch_http(&self, _url: &str) -> Result<String, VerifyError> {
        Ok(self.http_body.lock().unwrap().clone())
    }
}

#[tokio::test]
async fn domain_verification_flow_gates_attachment() {
    let deploy = seed().await;
    let probe = ScriptedProbe::default();
    let app = router_with(
        deploy.clone(),
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            probe: Some(Arc::new(probe.clone())),
            ..Default::default()
        },
    );

    let send = |req: Request<Body>| {
        let app = app.clone();
        async move {
            let mut req = req;
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
    };

    // 1. Start an HTTP-token challenge — the host is NOT attached yet.
    let (status, body) = send(post(
        "/api/sites/test/domains/app.example.com/verification?method=http",
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    let challenge: DomainVerification = serde_json::from_slice(&body).unwrap();
    assert!(!challenge.verified);
    assert_eq!(challenge.host, "app.example.com");
    let cfg = deploy
        .get_site_config(ProjectRef::DEFAULT, "test")
        .await
        .unwrap();
    assert!(
        cfg.is_none_or(|c| c.domains.primary.is_none()),
        "unverified host must not be attached"
    );

    // 2. Check while the token is absent → fails, still not attached.
    let (status, body) = send(post(
        "/api/sites/test/domains/app.example.com/verification/check",
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(result["passed"], serde_json::json!(false));
    assert_eq!(result["attached"], serde_json::json!(false));

    // 3. Publish the token, re-check → passes and attaches as the primary.
    *probe.http_body.lock().unwrap() = challenge.token.clone();
    let (status, body) = send(post(
        "/api/sites/test/domains/app.example.com/verification/check",
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(result["passed"], serde_json::json!(true));
    assert_eq!(result["attached"], serde_json::json!(true));

    // The host now routes and is in the site config.
    assert_eq!(
        deploy
            .resolve_site_by_host("app.example.com")
            .await
            .unwrap()
            .map(|o| o.site)
            .as_deref(),
        Some("test")
    );
    let cfg = deploy
        .get_site_config(ProjectRef::DEFAULT, "test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(cfg.domains.primary.as_deref(), Some("app.example.com"));

    // 4. The challenge is listed (verified); deleting it drops the record.
    let (status, body) = send(get("/api/sites/test/domain-verifications")).await;
    assert_eq!(status, StatusCode::OK);
    let list: Vec<DomainVerification> = serde_json::from_slice(&body).unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].verified);

    let req = Request::builder()
        .method("DELETE")
        .uri("/api/sites/test/domains/app.example.com/verification")
        .body(Body::empty())
        .unwrap();
    let (status, _) = send(req).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, body) = send(get("/api/sites/test/domain-verifications")).await;
    let list: Vec<DomainVerification> = serde_json::from_slice(&body).unwrap();
    assert!(list.is_empty());
}

// ---- operational request limits --------------------------------------------

#[tokio::test]
async fn upload_size_limit_rejects_oversize_blob() {
    let deploy = seed().await;
    let app = router_with(
        deploy,
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            limits: ServerLimits {
                max_upload_bytes: Some(8),
                ..Default::default()
            },
            ..Default::default()
        },
    );

    let put = |bytes: &'static [u8]| {
        let app = app.clone();
        async move {
            let hash = sha256_hex(bytes);
            // Real HTTP clients send Content-Length for a sized body; the
            // in-process `oneshot` path doesn't add it, so set it explicitly to
            // exercise the up-front size check (the path production hits).
            let mut req = Request::builder()
                .method("PUT")
                .uri(format!("/api/blobs/{hash}"))
                .header(header::CONTENT_LENGTH, bytes.len())
                .body(Body::from(bytes))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            app.oneshot(req).await.unwrap().status()
        }
    };

    // A 12-byte body exceeds the 8-byte cap → rejected up front (Content-Length).
    assert_eq!(put(b"hello world!").await, StatusCode::PAYLOAD_TOO_LARGE);
    // A 5-byte body is under the cap and stores (hash matches its own bytes).
    assert_eq!(put(b"hello").await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn cache_control_smart_defaults_for_assets_and_html() {
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
    let js: &'static [u8] = b"console.log(1)";
    let html: &'static [u8] = b"<h1>hi</h1>";
    for bytes in [js, html] {
        let hash = sha256_hex(bytes);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
    }
    let mut files = BTreeMap::new();
    files.insert(
        "assets/app.a1b2c3d4.js".to_string(),
        file(js, Some("text/javascript")).1,
    );
    files.insert("index.html".to_string(), file(html, Some("text/html")).1);
    let id = deploy
        .put_manifest(&Manifest {
            files,
            ..Default::default()
        })
        .await
        .unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "fp", &id)
        .await
        .unwrap();

    // Fingerprinted asset → immutable, no config or header rule needed.
    let (status, headers, _) = send(&deploy, get("/_sites/fp/assets/app.a1b2c3d4.js")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );

    // HTML entry → must-revalidate so a new deploy is picked up.
    let (status, headers, _) = send(&deploy, get("/_sites/fp/index.html")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers[header::CACHE_CONTROL],
        "public, max-age=0, must-revalidate"
    );
}

// ---- blob integrity scrub + activate cache coherence -----------------------

#[tokio::test]
async fn scrub_detects_corrupted_blob() {
    let storage = Arc::new(MemStorage::default());
    let deploy = DeployStore::new(storage.clone(), Arc::new(MemoryKv::new()));
    let bytes: &'static [u8] = b"genuine content";
    let hash = sha256_hex(bytes);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    // A healthy store scrubs clean.
    let report = deploy.scrub_blobs().await.unwrap();
    assert_eq!(report.checked, 1);
    assert!(report.is_clean());

    // Corrupt the stored bytes under the same key (bit-rot / tampering).
    let key = storage
        .objects
        .lock()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    storage
        .objects
        .lock()
        .unwrap()
        .insert(key, b"tampered!".to_vec());

    let report = deploy.scrub_blobs().await.unwrap();
    assert_eq!(report.checked, 1);
    assert!(!report.is_clean());
    assert_eq!(report.mismatched.len(), 1);
    assert_eq!(report.mismatched[0].expected, hash);
    assert_ne!(report.mismatched[0].actual, hash);
}

#[tokio::test]
async fn activate_is_visible_immediately_through_cache() {
    use boatramp_core::kv::CachedKv;

    let storage = Arc::new(MemStorage::default());
    // Wrap KV in the same write-through LRU `serve` uses, to prove activate is
    // coherent (no stale current-pointer after a re-deploy).
    let kv = Arc::new(CachedKv::new(Arc::new(MemoryKv::new()), 256));
    let deploy = DeployStore::new(storage.clone(), kv);

    let publish = |body: &'static [u8]| {
        let deploy = deploy.clone();
        async move {
            let hash = sha256_hex(body);
            let stream: ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(body)) }).boxed();
            deploy.put_blob(&hash, stream).await.unwrap();
            let mut files = BTreeMap::new();
            files.insert("index.html".to_string(), file(body, Some("text/html")).1);
            deploy
                .put_manifest(&Manifest {
                    files,
                    ..Default::default()
                })
                .await
                .unwrap()
        }
    };
    let a = publish(b"<h1>A</h1>").await;
    let b = publish(b"<h1>B</h1>").await;

    deploy.activate(ProjectRef::DEFAULT, "s", &a).await.unwrap();
    // First read caches `current/s`.
    let m = deploy
        .current_manifest(ProjectRef::DEFAULT, "s")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.id().unwrap(), a);

    // Re-activate: the write-through cache must now reflect B, not stale A.
    deploy.activate(ProjectRef::DEFAULT, "s", &b).await.unwrap();
    let m = deploy
        .current_manifest(ProjectRef::DEFAULT, "s")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.id().unwrap(), b);
}

#[tokio::test]
async fn http_redirect_router_upgrades_to_https() {
    use boatramp_core::domain_verify::VerificationMethod;
    use boatramp_core::security::SecurityPosture;
    use boatramp_server::http_redirect_router;

    // A pending HTTP challenge on a host attached to no site (created near "now"
    // so it is within the challenge TTL when the handler checks it).
    let deploy = seed().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let v = deploy
        .start_domain_verification(
            ProjectRef::DEFAULT,
            &boatramp_core::site::SiteName::new("docs"),
            "docs.example",
            VerificationMethod::Http,
            now,
        )
        .await
        .unwrap();

    let app = http_redirect_router(deploy, SecurityPosture::default());

    // A normal request is 308-upgraded to HTTPS (port stripped, path+query kept).
    let mut req = Request::builder()
        .uri("/path?q=1")
        .body(Body::empty())
        .unwrap();
    req.headers_mut()
        .insert(header::HOST, "example.com:8080".parse().unwrap());
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        resp.headers()[header::LOCATION],
        "https://example.com/path?q=1"
    );

    // …but the domain-ownership challenge is served directly on :80 (never
    // redirected), so an unattached host can verify before it has a cert.
    let mut req = Request::builder()
        .uri(format!(
            "/.well-known/boatramp-domain-verification/{}",
            v.token
        ))
        .body(Body::empty())
        .unwrap();
    req.headers_mut()
        .insert(header::HOST, "docs.example".parse().unwrap());
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert_eq!(body.as_ref(), v.token.as_bytes());
}

/// The self-serve edge route on the **main** router: a pending HTTP challenge is
/// served before host routing, so a host that isn't attached to any site (and
/// would otherwise fall through to the default site and 404 its own challenge)
/// verifies itself. Wrong tokens and DNS-method challenges are never served.
#[tokio::test]
async fn self_serve_domain_challenge_before_host_routing() {
    use boatramp_core::domain_verify::VerificationMethod;

    let deploy = seed().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let v = deploy
        .start_domain_verification(
            ProjectRef::DEFAULT,
            &boatramp_core::site::SiteName::new("docs"),
            "docs.example",
            VerificationMethod::Http,
            now,
        )
        .await
        .unwrap();

    // Matching (Host, token) → 200 + the token, ahead of the `serve_by_host`
    // fallback (which would have served the default site / 404).
    let mut req = Request::builder()
        .uri(format!(
            "/.well-known/boatramp-domain-verification/{}",
            v.token
        ))
        .body(Body::empty())
        .unwrap();
    req.headers_mut()
        .insert(header::HOST, "docs.example".parse().unwrap());
    let (status, _, body) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, v.token.as_bytes());

    // A wrong token for the same host → 404 (never leaks the real token).
    let mut req = Request::builder()
        .uri("/.well-known/boatramp-domain-verification/deadbeefdeadbeefdeadbeefdeadbeef")
        .body(Body::empty())
        .unwrap();
    req.headers_mut()
        .insert(header::HOST, "docs.example".parse().unwrap());
    let (status, _, _) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A DNS-method challenge is never served over the HTTP edge route.
    let dv = deploy
        .start_domain_verification(
            ProjectRef::DEFAULT,
            &boatramp_core::site::SiteName::new("d2"),
            "dns.example",
            VerificationMethod::Dns,
            now,
        )
        .await
        .unwrap();
    let mut req = Request::builder()
        .uri(format!(
            "/.well-known/boatramp-domain-verification/{}",
            dv.token
        ))
        .body(Body::empty())
        .unwrap();
    req.headers_mut()
        .insert(header::HOST, "dns.example".parse().unwrap());
    let (status, _, _) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// A raw `PUT /config` that introduces a **new** domain is refused until that
/// domain's ownership is verified — so a site-writer can't squat an unowned
/// host by listing it directly (the verify→attach flow stays the only way in).
#[tokio::test]
async fn put_config_gate_requires_verified_new_domain() {
    use boatramp_core::domain_verify::VerificationMethod;

    let deploy = seed().await;
    let (auth, token) = token_auth(&[GrantedRole::scoped("publisher", "docs")]).await;

    let put_config = |token: &str| {
        let body = serde_json::json!({ "domains": { "primary": "unowned.example" } });
        let req = Request::builder()
            .method("PUT")
            .uri("/api/sites/docs/config")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        with_bearer(req, token)
    };

    // Unverified → 403.
    let (status, _, _) = send_as(&deploy, auth.clone(), put_config(&token), [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Prove ownership, then the same PUT is accepted.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    deploy
        .start_domain_verification(
            ProjectRef::DEFAULT,
            &boatramp_core::site::SiteName::new("docs"),
            "unowned.example",
            VerificationMethod::Http,
            now,
        )
        .await
        .unwrap();
    deploy
        .mark_domain_verified(
            ProjectRef::DEFAULT,
            &boatramp_core::site::SiteName::new("docs"),
            "unowned.example",
        )
        .await
        .unwrap();
    let (status, _, _) = send_as(&deploy, auth, put_config(&token), [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// The bootstrap-TLS identity endpoint serves the root-key attestation verbatim
/// and unauthenticated when set, and `404`s when not (`--tls rpk` off / no issuer).
#[tokio::test]
async fn bootstrap_identity_endpoint_serves_the_attestation() {
    let deploy = seed().await;
    let get_att = |opts: ServerOptions| {
        let deploy = deploy.clone();
        async move {
            let mut req = Request::builder()
                .uri("/.well-known/boatramp-bootstrap-identity")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = router_with(deploy, Auth::disabled(), HandlerRuntime::disabled(), opts)
                .oneshot(req)
                .await
                .unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
    };

    // With an attestation set → 200 + the blob verbatim.
    let (status, body) = get_att(ServerOptions {
        bootstrap_attestation: Some("attestation-blob-abc".into()),
        ..Default::default()
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"attestation-blob-abc");

    // Without one → 404.
    let (status, _) = get_att(ServerOptions::default()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---- OIDC → token exchange -------------------------------------------------

#[cfg(feature = "oidc")]
#[tokio::test]
async fn oidc_exchange_mints_a_token() {
    use boatramp_server::OidcVerifier;
    use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, encode};
    use std::collections::HashMap;

    // An HS256 verifier exercises the same validate→claim path RS256 uses.
    let secret = b"conformance-oidc-secret-0123456789";
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_issuer(&["https://issuer.test"]);
    validation.validate_aud = false;
    let mut keys = HashMap::new();
    keys.insert("k1".to_string(), DecodingKey::from_secret(secret));
    let verifier = Arc::new(OidcVerifier::new(keys, validation, "scope"));

    let deploy = seed().await;
    let signer = LocalSigner::generate(TokenAlg::Es256);
    let public = signer.public_key();
    let app = router_with(
        deploy,
        Auth::with_key(public, Arc::new(MemoryKv::new())),
        HandlerRuntime::disabled(),
        ServerOptions {
            issuer: Some(Arc::new(signer) as Arc<dyn boatramp_core::cose::Signer>),
            oidc_verifier: Some(verifier),
            ..Default::default()
        },
    );

    // An IdP JWT whose `scope` claim names the `admin` role.
    let mut jwt_header = Header::new(Algorithm::HS256);
    jwt_header.kid = Some("k1".to_string());
    let claims = serde_json::json!({
        "iss": "https://issuer.test",
        "exp": 4_102_444_800i64,
        "scope": "admin"
    });
    let jwt = encode(&jwt_header, &claims, &EncodingKey::from_secret(secret)).unwrap();

    // Exchange the JWT for a short-TTL token.
    let exchange = with_conn(
        Request::builder()
            .method("POST")
            .uri("/api/auth/exchange")
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .body(Body::empty())
            .unwrap(),
    );
    let resp = app.clone().oneshot(exchange).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let token = parsed["token"].as_str().expect("exchange returns a token");

    // The minted (admin) token authorizes the control plane.
    let req = with_conn(with_bearer(get("/api/sites/test/current"), token));
    let status = app.clone().oneshot(req).await.unwrap().status();
    assert_eq!(status, StatusCode::OK);

    // A bogus JWT is rejected by the exchange.
    let bad = with_conn(
        Request::builder()
            .method("POST")
            .uri("/api/auth/exchange")
            .header(header::AUTHORIZATION, "Bearer not.a.jwt")
            .body(Body::empty())
            .unwrap(),
    );
    assert_eq!(
        app.oneshot(bad).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

/// A default posture with mandatory domain-verification **disabled** — the
/// operator-excluded path (`[security] require_domain_verification = false`). The
/// host-routing / default-site / implicit-routing tests below exercise *routing*,
/// so they opt out of the DV-2 serve gate (which otherwise 421s any unmatched,
/// non-local host before routing is even consulted).
fn routing_posture() -> boatramp_core::security::SecurityPosture {
    boatramp_core::security::SecurityPosture {
        require_domain_verification: false,
        ..Default::default()
    }
}

#[tokio::test]
async fn unmatched_host_serves_default_site() {
    let deploy = seed().await; // site "test" with an index
    let app = router_with(
        deploy.clone(),
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            default_site: Some("test".to_string()),
            posture: routing_posture(),
            ..Default::default()
        },
    );
    let send = |host: &'static str| {
        let app = app.clone();
        async move {
            let mut req = Request::builder().uri("/").body(Body::empty()).unwrap();
            req.headers_mut()
                .insert(header::HOST, host.parse().unwrap());
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec();
            (status, body)
        }
    };

    // A host that matches no domain falls back to the default site, not 404.
    let (status, body) = send("nope.example.org").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>home</h1>");
}

#[tokio::test]
async fn unmatched_host_without_default_is_404() {
    let deploy = seed().await;
    let app = router_with(
        deploy,
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            posture: routing_posture(),
            ..Default::default()
        },
    );
    let mut req = Request::builder().uri("/").body(Body::empty()).unwrap();
    req.headers_mut()
        .insert(header::HOST, "nope.example.org".parse().unwrap());
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

// ---- implicit host routing (first-label / sole-site) -----------------------

/// Publish and activate a one-file site named `site` whose `/` serves `body`.
async fn publish_site(deploy: &DeployStore, site: &str, body: &'static [u8]) {
    let hash = sha256_hex(body);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(body)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let (_h, entry) = file(body, Some("text/html"));
    let mut files = BTreeMap::new();
    files.insert("index.html".to_string(), entry);
    let manifest = Manifest {
        files,
        config: DeployConfig::default(),
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, site, &id)
        .await
        .unwrap();
}

/// A `GET /` against `app` with the given `Host`, returning `(status, body)`.
async fn get_host(app: axum::Router, host: &'static str) -> (StatusCode, Vec<u8>) {
    let mut req = Request::builder().uri("/").body(Body::empty()).unwrap();
    req.headers_mut()
        .insert(header::HOST, host.parse().unwrap());
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, body)
}

#[tokio::test]
async fn implicit_first_label_routes_to_named_site() {
    // Two sites, implicit routing on: the first host label names a served site,
    // resolved at root with no domain registered (`blog.localhost` → site `blog`).
    let deploy = seed().await; // site "test" (home)
    publish_site(&deploy, "blog", b"<h1>blog</h1>").await;
    let app = router_with(
        deploy.clone(),
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            implicit_routing: true,
            ..Default::default()
        },
    );

    let (status, body) = get_host(app.clone(), "blog.localhost").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>blog</h1>");

    let (status, body) = get_host(app.clone(), "test.localhost").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>home</h1>");

    // A label that names no site 404s — implicit routing is not a wildcard.
    let (status, _) = get_host(app, "ghost.localhost").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Implicit first-label routing serves a gateway-only site (no deployment) through its gateway,
/// like every other routing mode.
#[tokio::test]
async fn implicit_first_label_routes_to_a_gateway_only_site() {
    let port = spawn_mock_upstream().await;
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "gwonly",
            &SiteConfig {
                gateway: Some(GatewayConfig {
                    upstreams: BTreeMap::from([(
                        "app".to_string(),
                        Upstream {
                            target: format!("http://127.0.0.1:{port}"),
                            ..Default::default()
                        },
                    )]),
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
        .unwrap();
    let app = router_with(
        deploy.clone(),
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            implicit_routing: true,
            posture: boatramp_core::security::SecurityProfile::SingleTenant.preset(),
            ..Default::default()
        },
    );
    let (status, body) = get_host(app.clone(), "gwonly.localhost").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(String::from_utf8_lossy(&body), "UP:/");
    let (status, _) = get_host(app, "ghost.localhost").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn sole_site_is_not_auto_served_without_default() {
    // A sole site is **not** implicitly served for an unmatched host: a default
    // site must be set explicitly by the operator — there is no "sole-site
    // auto-default". (Even with exactly one site, a zero-config unmatched host is
    // a 404, not that site.)
    let deploy = seed().await; // only "test"
    let app = router_with(
        deploy.clone(),
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            implicit_routing: true,
            posture: routing_posture(),
            ..Default::default()
        },
    );
    let (status, _) = get_host(app, "random.example").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Setting the default site explicitly is what makes an unmatched host serve it.
    let app = router_with(
        deploy.clone(),
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            implicit_routing: true,
            default_site: Some("test".to_string()),
            posture: routing_posture(),
            ..Default::default()
        },
    );
    let (status, body) = get_host(app, "random.example").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>home</h1>");
}

#[tokio::test]
async fn implicit_routing_off_is_strict() {
    // The strict (multi-tenant) default ⇒ implicit_routing false: a site's name as
    // a host label does not resolve; only an explicit domain / default_site do.
    let deploy = seed().await; // site "test"
    let app = router_with(
        deploy,
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            posture: routing_posture(),
            ..Default::default()
        },
    );
    let (status, _) = get_host(app, "test.localhost").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn explicit_domain_beats_implicit_first_label() {
    // Precedence: a registered domain wins over first-label routing, even when the
    // label names a different site. `blog.example.com` is registered to "test", so
    // it serves "test" — not the site literally named "blog".
    let deploy = seed().await; // "test" (home)
    publish_site(&deploy, "blog", b"<h1>blog</h1>").await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("blog.example.com".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let app = router_with(
        deploy,
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            implicit_routing: true,
            ..Default::default()
        },
    );
    let (status, body) = get_host(app, "blog.example.com").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body, b"<h1>home</h1>",
        "explicit domain wins over the label"
    );
}

// ---- dynamic daemon config -------------------------------------------------

#[tokio::test]
async fn daemon_config_default_site_hot_swaps() {
    let deploy = seed().await; // site "test" serves <h1>home</h1>
    let app = router_with(
        deploy.clone(),
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            posture: routing_posture(),
            ..Default::default()
        },
    );
    // Baseline: an unmatched host 404s (no default_site configured).
    assert_eq!(
        get_host(app.clone(), "nope.example").await.0,
        StatusCode::NOT_FOUND
    );

    // PUT a dynamic default_site → 200 with a generation.
    let body = serde_json::json!({ "version": 1, "default_site": "test" }).to_string();
    let mut put = Request::builder()
        .method("PUT")
        .uri("/api/daemon/config")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    put.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = app.clone().oneshot(put).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Hot-swapped: the same running server now serves the default site — no restart.
    let (status, body) = get_host(app.clone(), "nope.example").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"<h1>home</h1>");

    // /healthz reports the config generation hash (convergence signal).
    let mut hz = Request::builder()
        .uri("/healthz")
        .body(Body::empty())
        .unwrap();
    hz.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let hzresp = app.oneshot(hz).await.unwrap();
    let hzbody = to_bytes(hzresp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    assert!(
        hzbody.starts_with(b"ok gen="),
        "healthz reports the generation, got {:?}",
        String::from_utf8_lossy(&hzbody)
    );
}

#[tokio::test]
async fn daemon_config_rejects_ceiling_violation() {
    // A dynamic upload cap above the posture ceiling is rejected (validate-before-
    // commit), leaving the stored config unchanged.
    let deploy = seed().await;
    let options = ServerOptions {
        // multi-tenant posture ⇒ a finite max_upload_bytes ceiling.
        posture: boatramp_core::security::SecurityProfile::MultiTenant.preset(),
        ..Default::default()
    };
    let app = router_with(
        deploy,
        Auth::disabled(),
        HandlerRuntime::disabled(),
        options,
    );
    let body = serde_json::json!({ "version": 1, "max_upload_bytes": 0 }).to_string(); // 0 = unlimited > ceiling
    let mut put = Request::builder()
        .method("PUT")
        .uri("/api/daemon/config")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    put.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = app.oneshot(put).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn daemon_config_get_advertises_posture_ceilings() {
    // The GET response carries the static `limits` (the posture-derived upload ceiling)
    // so the CLI can run the SAME validation at set time and refuse an over-ceiling /
    // loosening write cleanly and early — instead of surfacing a late apply-time 400.
    let posture = boatramp_core::security::SecurityProfile::MultiTenant.preset();
    let deploy = seed().await;
    let options = ServerOptions {
        posture,
        ..Default::default()
    };
    let app = router_with(
        deploy,
        Auth::disabled(),
        HandlerRuntime::disabled(),
        options,
    );
    let mut get = Request::builder()
        .uri("/api/daemon/config")
        .body(Body::empty())
        .unwrap();
    get.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = app.oneshot(get).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // The advertised ceiling equals the file posture's upload cap — the value a client
    // cannot otherwise know, and the one `validate_limits` checks a write against.
    assert_eq!(
        v["limits"]["max_upload_ceiling"].as_u64(),
        Some(posture.max_upload_bytes),
        "GET advertises the posture-derived upload ceiling: {v}"
    );
    // And it deserializes back into the shared ConfigLimits the CLI validates against.
    let limits: boatramp_core::daemon_config::ConfigLimits =
        serde_json::from_value(v["limits"].clone()).unwrap();
    assert_eq!(limits.max_upload_ceiling, posture.max_upload_bytes);
}

// ---- configurable WAF ------------------------------------------------------

#[tokio::test]
async fn waf_blocks_by_user_agent_and_anomaly() {
    use boatramp_core::waf::{AnomalyRules, UserAgentRules, WafConfig};

    let deploy = seed().await;
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                // Attach a domain so the host fallback resolves to this site and
                // its access policy (incl. WAF) runs.
                domains: DomainConfig {
                    primary: Some("test.local".into()),
                    ..Default::default()
                },
                access: AccessConfig {
                    waf: WafConfig {
                        user_agent: UserAgentRules {
                            enabled: true,
                            deny: vec!["(?i)evilbot".into()],
                            allow: Vec::new(),
                        },
                        anomaly: AnomalyRules {
                            enabled: true,
                            threshold: 1,
                            suspicious_paths: vec!["/.env".into()],
                            suspicious_path_score: 1,
                            ..Default::default()
                        },
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let send = |path: &'static str, ua: Option<&'static str>| {
        let deploy = deploy.clone();
        async move {
            let mut req = Request::builder().uri(path).body(Body::empty()).unwrap();
            req.headers_mut()
                .insert(header::HOST, "test.local".parse().unwrap());
            if let Some(ua) = ua {
                req.headers_mut()
                    .insert(header::USER_AGENT, ua.parse().unwrap());
            }
            send(&deploy, req).await.0
        }
    };

    // A denied UA is blocked.
    assert_eq!(
        send("/", Some("Mozilla EvilBot/9")).await,
        StatusCode::FORBIDDEN
    );
    // A suspicious path trips the anomaly score (threshold 1).
    assert_eq!(
        send("/.env", Some("Mozilla/5.0")).await,
        StatusCode::FORBIDDEN
    );
    // A normal request is served (WAF allows it).
    assert_eq!(send("/", Some("Mozilla/5.0")).await, StatusCode::OK);
}

#[tokio::test]
async fn oversized_variant_is_not_served() {
    // A "br" variant that isn't smaller than identity is a decompression-bomb
    // smell; the server must fall back to identity.
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
    let identity: &'static [u8] = b"hello world";
    // A real but *oversized* "br" variant blob (bigger than identity).
    let variant_bytes: &'static [u8] = b"this is a bogus, oversized br variant payload";
    for bytes in [identity, variant_bytes] {
        let hash = sha256_hex(bytes);
        let stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
        deploy.put_blob(&hash, stream).await.unwrap();
    }
    let hash = sha256_hex(identity);

    let mut entry = FileEntry {
        hash: hash.clone(),
        size: identity.len() as u64,
        content_type: Some("application/javascript".into()),
        variants: BTreeMap::new(),
    };
    // The "br" variant is larger than identity (≥ identity → rejected).
    entry.variants.insert(
        "br".to_string(),
        Variant {
            hash: sha256_hex(variant_bytes),
            size: variant_bytes.len() as u64,
        },
    );
    let mut files = BTreeMap::new();
    files.insert("a.js".to_string(), entry);
    let id = deploy
        .put_manifest(&Manifest {
            files,
            ..Default::default()
        })
        .await
        .unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "v", &id)
        .await
        .unwrap();

    let mut req = get("/_sites/v/a.js");
    req.headers_mut()
        .insert(header::ACCEPT_ENCODING, "br".parse().unwrap());
    let (status, headers, body) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !headers.contains_key(header::CONTENT_ENCODING),
        "identity served, not the oversized variant"
    );
    assert_eq!(body, identity);
}

#[tokio::test]
async fn protected_previews_require_a_token() {
    let deploy = seed().await;
    let id = deploy
        .current_manifest(ProjectRef::DEFAULT, "test")
        .await
        .unwrap()
        .unwrap()
        .id()
        .unwrap();
    let (auth, token) = token_auth(&[GrantedRole::global("admin")]).await;
    let app = router_with(
        deploy,
        auth,
        HandlerRuntime::disabled(),
        ServerOptions {
            protect_previews: true,
            ..Default::default()
        },
    );
    let send = |bearer: Option<String>| {
        let app = app.clone();
        let uri = format!("/_deploy/{id}/");
        async move {
            let mut req = Request::builder().uri(uri).body(Body::empty()).unwrap();
            if let Some(b) = bearer {
                req.headers_mut().insert(
                    header::AUTHORIZATION,
                    format!("Bearer {b}").parse().unwrap(),
                );
            }
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            app.oneshot(req).await.unwrap().status()
        }
    };
    // No token → 401; a bogus token → 401; a valid token → served.
    assert_eq!(send(None).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(Some("nope".to_string())).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(send(Some(token)).await, StatusCode::OK);
}

// ---- on-the-fly compression ------------------------------------------------

#[cfg(feature = "compression")]
#[tokio::test]
async fn on_the_fly_compression_for_variantless_responses() {
    use boatramp_core::config::CompressionConfig;

    let deploy = seed().await; // index.html (text/html) has no precompressed variant
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("test.local".into()),
                    ..Default::default()
                },
                compression: CompressionConfig {
                    enabled: true,
                    min_size: 1, // compress even the tiny seed index
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let mut req = Request::builder().uri("/").body(Body::empty()).unwrap();
    req.headers_mut()
        .insert(header::HOST, "test.local".parse().unwrap());
    req.headers_mut()
        .insert(header::ACCEPT_ENCODING, "gzip".parse().unwrap());
    let (status, headers, body) = send(&deploy, req).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_ENCODING], "gzip");
    assert!(
        headers[header::VARY]
            .to_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("accept-encoding")
    );
    // The body is gzip-framed (magic bytes) and differs from the identity bytes.
    assert_ne!(body, b"<h1>home</h1>");
    assert_eq!(&body[..2], &[0x1f, 0x8b], "gzip magic");

    // Without Accept-Encoding, the identity body is served unchanged.
    let mut req = Request::builder().uri("/").body(Body::empty()).unwrap();
    req.headers_mut()
        .insert(header::HOST, "test.local".parse().unwrap());
    let (status, headers, body) = send(&deploy, req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key(header::CONTENT_ENCODING));
    assert_eq!(body, b"<h1>home</h1>");
}

// ---- push cache invalidation -----------------------------------------------

#[tokio::test]
async fn cache_invalidate_endpoint_pops_keys() {
    use boatramp_core::kv::{CachedKv, KvStore, MemoryKv};

    // A cache over a shared backend; the endpoint must pop a key so the next
    // read sees a value a "peer" wrote directly to the backing store.
    let backing = Arc::new(MemoryKv::new());
    backing
        .put("current/site", b"dep-1".to_vec())
        .await
        .unwrap();
    let cache: Arc<dyn KvStore> = Arc::new(CachedKv::new(backing.clone(), 64));
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), cache.clone());

    // Warm the cache, then a peer changes the backing store under it.
    assert_eq!(
        cache.get("current/site").await.unwrap(),
        Some(b"dep-1".to_vec())
    );
    backing
        .put("current/site", b"dep-2".to_vec())
        .await
        .unwrap();
    assert_eq!(
        cache.get("current/site").await.unwrap(),
        Some(b"dep-1".to_vec())
    ); // still cached

    // Push invalidation for that key, through the real router over this deploy.
    let req = Request::builder()
        .method("POST")
        .uri("/api/cache/invalidate")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(r#"{"keys":["current/site"]}"#))
        .unwrap();
    let (status, _, _) = send_as(&deploy, Auth::disabled(), req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The next read now sees the peer's value (the key was popped).
    assert_eq!(
        cache.get("current/site").await.unwrap(),
        Some(b"dep-2".to_vec())
    );
}

#[tokio::test]
async fn list_sites_endpoint() {
    let deploy = seed().await; // site "test" has a current deployment
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "configured",
            &SiteConfig::default(), // a site with config but no deployment
        )
        .await
        .unwrap();

    let (status, _, body) = send(&deploy, get("/api/sites")).await;
    assert_eq!(status, StatusCode::OK);
    let mut sites: Vec<String> = serde_json::from_slice(&body).unwrap();
    sites.sort();
    assert_eq!(sites, vec!["configured".to_string(), "test".to_string()]);

    // RBAC: listing all sites needs system·read — an admin token may, a
    // site-scoped viewer may not.
    let (admin_auth, admin_token) = token_auth(&[GrantedRole::global("admin")]).await;
    let req = with_bearer(get("/api/sites"), &admin_token);
    let (status, _, _) = send_as(&deploy, admin_auth, req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::OK);

    let (viewer_auth, viewer_token) = token_auth(&[GrantedRole::scoped("viewer", "test")]).await;
    let req = with_bearer(get("/api/sites"), &viewer_token);
    let (status, _, _) = send_as(&deploy, viewer_auth, req, [127, 0, 0, 1]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// ---- CORS for the control-plane API (ServerOptions::cors_allowed_origins) ---
//
// The dogfood console is same-origin (no CORS); these cover the
// separately-hosted-console case where the operator sets an allowlist.

const ALLOWED_ORIGIN: &str = "https://console.example.com";

/// Build the app with a CORS `allowlist`; with an empty list CORS stays off.
fn cors_app(deploy: &DeployStore, auth: Auth, allowlist: &[&str]) -> axum::Router {
    router_with(
        deploy.clone(),
        auth,
        HandlerRuntime::disabled(),
        ServerOptions {
            cors_allowed_origins: allowlist
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            ..Default::default()
        },
    )
}

/// Drive one request through `app`, attaching the `ConnectInfo` the middleware
/// expects, and return the status + response headers.
async fn cors_send(
    app: axum::Router,
    mut req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap) {
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let resp = app.oneshot(req).await.unwrap();
    (resp.status(), resp.headers().clone())
}

/// A preflight `OPTIONS` is answered with `204` + the allow-headers **above the
/// auth layer** — it carries no `Authorization`, so it must not 401/405.
#[tokio::test]
async fn cors_preflight_is_answered_before_auth() {
    let deploy = seed().await;
    let (auth, _) = token_auth(&[GrantedRole::global("admin")]).await;
    let app = cors_app(&deploy, auth, &[ALLOWED_ORIGIN]);

    let req = Request::builder()
        .method("OPTIONS")
        .uri("/api/sites")
        .header(header::ORIGIN, ALLOWED_ORIGIN)
        .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
        .header(header::ACCESS_CONTROL_REQUEST_HEADERS, "authorization")
        .body(Body::empty())
        .unwrap();
    let (status, headers) = cors_send(app, req).await;

    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], ALLOWED_ORIGIN);
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_METHODS],
        "GET, POST, PUT, DELETE, OPTIONS"
    );
    // The browser's requested headers are echoed back.
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_HEADERS],
        "authorization"
    );
    assert!(headers.contains_key(header::ACCESS_CONTROL_MAX_AGE));
}

/// An actual API request from an allowed origin gets the origin echoed back,
/// with `Vary: Origin`.
#[tokio::test]
async fn cors_actual_request_echoes_allowed_origin() {
    let deploy = seed().await;
    let (auth, admin) = token_auth(&[GrantedRole::global("admin")]).await;
    let app = cors_app(&deploy, auth, &[ALLOWED_ORIGIN]);

    let mut req = with_bearer(get("/api/auth/whoami"), &admin);
    req.headers_mut()
        .insert(header::ORIGIN, ALLOWED_ORIGIN.parse().unwrap());
    let (status, headers) = cors_send(app, req).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], ALLOWED_ORIGIN);
    assert!(
        headers
            .get_all(header::VARY)
            .iter()
            .any(|v| v.as_bytes().eq_ignore_ascii_case(b"origin"))
    );
}

/// A `*` allowlist permits any origin, echoing the specific origin (not literal
/// `*`), which keeps it `Vary`-correct.
#[tokio::test]
async fn cors_wildcard_allows_any_origin() {
    let deploy = seed().await;
    let (auth, admin) = token_auth(&[GrantedRole::global("admin")]).await;
    let app = cors_app(&deploy, auth, &["*"]);

    let mut req = with_bearer(get("/api/auth/whoami"), &admin);
    req.headers_mut()
        .insert(header::ORIGIN, "https://anything.example".parse().unwrap());
    let (status, headers) = cors_send(app, req).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
        "https://anything.example"
    );
}

/// An origin outside the allowlist gets no `Access-Control-*` headers, so the
/// browser blocks the cross-origin read.
#[tokio::test]
async fn cors_disallowed_origin_gets_no_headers() {
    let deploy = seed().await;
    let (auth, admin) = token_auth(&[GrantedRole::global("admin")]).await;
    let app = cors_app(&deploy, auth, &[ALLOWED_ORIGIN]);

    let mut req = with_bearer(get("/api/auth/whoami"), &admin);
    req.headers_mut()
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    let (status, headers) = cors_send(app, req).await;

    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
}

/// With the default (empty) allowlist the CORS layer is never installed, so an
/// `Origin` request is served with no `Access-Control-*` headers — the
/// same-origin dogfood behavior is unchanged.
#[tokio::test]
async fn cors_off_by_default_no_headers() {
    let deploy = seed().await;
    let (auth, admin) = token_auth(&[GrantedRole::global("admin")]).await;
    let app = router_with(
        deploy.clone(),
        auth,
        HandlerRuntime::disabled(),
        ServerOptions::default(),
    );

    let mut req = with_bearer(get("/api/auth/whoami"), &admin);
    req.headers_mut()
        .insert(header::ORIGIN, ALLOWED_ORIGIN.parse().unwrap());
    let (status, headers) = cors_send(app, req).await;

    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
}

// ---- FI: site handlers can invoke sibling functions (mesh orchestrator) ------

/// Deploy the `invoke-caller` guest as a **site handler** (`GET /run`, imports
/// `invoke`) with `allow_imports`/`invoke_targets` as given, plus an `http-200`
/// function named `greeter` as its invoke target. Dispatch a request through the real
/// `router()` and return `(status, body, deploy)`. This mirrors the top-level-function
/// invoke path — only the caller is a site handler reached over HTTP.
#[cfg(feature = "handlers")]
async fn mesh_dispatch(
    allow_imports: Vec<String>,
    invoke_targets: Vec<String>,
) -> (StatusCode, String, DeployStore) {
    use boatramp_core::config::{DeployConfig, HandlerConfig, HandlersSiteConfig, SiteConfig};
    use boatramp_core::function::{Function, FunctionVersion, Lifecycle, Owner};
    use boatramp_handlers::{HandlerEngine, Limits};

    const INVOKE_CALLER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/invoke-caller.wasm");
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // The caller (site handler) blob.
    let caller_hash = sha256_hex(INVOKE_CALLER);
    let caller_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(INVOKE_CALLER)) }).boxed();
    deploy.put_blob(&caller_hash, caller_stream).await.unwrap();

    // The callee: a `greeter` function (an http-200 guest that returns a body).
    let greeter_hash = sha256_hex(HTTP_200);
    let greeter_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy
        .put_blob(&greeter_hash, greeter_stream)
        .await
        .unwrap();
    deploy
        .put_function(
            ProjectRef::DEFAULT,
            &Function {
                name: "greeter".into(),
                owner: Owner::Project("default".into()),
                versions: vec![FunctionVersion {
                    id: "v1".into(),
                    component: greeter_hash.clone(),
                    created: 0,
                    lifecycle: Lifecycle::Independent,
                }],
                active: "v1".into(),
                aliases: Default::default(),
                config: Default::default(),
            },
        )
        .await
        .unwrap();

    let mut files = BTreeMap::new();
    files.insert(
        "caller.wasm".to_string(),
        FileEntry {
            hash: caller_hash.clone(),
            size: INVOKE_CALLER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/run".into(),
                methods: Vec::new(),
                component: "caller.wasm".into(),
                imports: vec!["invoke".into()],
                streaming: false,
                limits: None,
                env: BTreeMap::new(),
                invoke_targets,
                stats_topics: Vec::new(),
                tenant_secret_names: Vec::new(),
                upload_containers: Vec::new(),
                blobstore_containers: Vec::new(),
                egress_allowlist: Vec::new(),
                dynamic_egress_hosts: Vec::new(),
                dns_publish_zones: Vec::new(),
                dynamic_dns_zones: Vec::new(),
                dns_publish_ns_targets: Vec::new(),
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "orch", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "orch",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .allow_imports(allow_imports)
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    // The invoker resolves + runs sibling functions — the same one the top-level
    // function path uses (`set_invoker`).
    runtime.set_invoker(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/orch/run")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned(), deploy)
}

/// A site handler granted `invoke` with the target on its allowlist reaches the sibling
/// function and echoes its response — and the callee is metered (quota-admitted) exactly
/// as on the top-level invoke path.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_handler_invokes_a_granted_sibling() {
    let (status, body, deploy) = mesh_dispatch(vec!["invoke".into()], vec!["greeter".into()]).await;
    assert_eq!(status, StatusCode::OK, "body: {body}");
    // The invoke-caller guest echoes `greeter said (<status>): <callee-body>`.
    assert!(body.starts_with("greeter said (200):"), "body: {body}");
    // Quota-admission: the callee ran and was metered against `greeter`.
    let metering = deploy
        .get_metering(ProjectRef::DEFAULT, "greeter")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(metering.invocations, 1);
}

/// A target outside the handler's `invoke_targets` is refused by the host with
/// `target-not-allowed`, before the callee runs.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_handler_invoke_target_outside_allowlist() {
    let (status, body, deploy) = mesh_dispatch(vec!["invoke".into()], vec!["other".into()]).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "body: {body}");
    assert!(body.contains("not in the allowlist"), "body: {body}");
    // The callee never ran.
    assert!(
        deploy
            .get_metering(ProjectRef::DEFAULT, "greeter")
            .await
            .unwrap()
            .is_none()
    );
}

/// Deny-by-default: `invoke` is imported and allowed, but the handler names **no**
/// targets, so the capability is not wired and the guest's invoke is access-denied.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_handler_empty_targets_cannot_invoke() {
    let (status, body, _) = mesh_dispatch(vec!["invoke".into()], Vec::new()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "body: {body}");
    assert!(body.contains("capability not granted"), "body: {body}");
}

/// The site can withhold `invoke` entirely: with the capability off the site's
/// `allow_imports`, it is not wired even though the handler names targets.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_handler_invoke_withheld_by_site() {
    let (status, body, _) = mesh_dispatch(Vec::new(), vec!["greeter".into()]).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "body: {body}");
    assert!(body.contains("capability not granted"), "body: {body}");
}

// ---- GraphQL federation gateway end-to-end (real subgraph functions) --------

/// A federated GraphQL query is planned against the registered subgraphs and executed by
/// dispatching each fetch to a **real subgraph function** over the in-process invoke path,
/// then stitched — exercised end-to-end through the real `router()`, engine, and
/// `FunctionInvoker`, not the mock runner the gateway unit tests use. The `accounts`
/// subgraph returns two keyed users; the gateway builds `_entities` representations from
/// their keys and dispatches a dependent fetch to the `reviews` subgraph, which resolves
/// each user's reviews from those representations; the gateway joins each user to its own.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn federation_gateway_stitches_real_subgraph_functions() {
    federation_gate(
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-accounts.wasm"),
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-reviews.wasm"),
        "raw",
    )
    .await;
}

/// The same gate with both subgraphs written on the handler SDK (`subgraph`:
/// `examples/handlers/graphql-{accounts,reviews}-sdk`), which also carry the manifest's
/// `subgraph` marker.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn federation_gateway_stitches_real_subgraph_functions_rust_sdk() {
    federation_gate(
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-accounts-sdk.wasm"),
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-reviews-sdk.wasm"),
        "rust-sdk",
    )
    .await;
}

/// The same gate with the JavaScript SDK's subgraphs (`@boatramp/sdk/subgraph`:
/// `examples/handlers/graphql-{accounts,reviews}-js`, built into `BOATRAMP_JS_SDK_FIXTURES`).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the JS SDK components built (BOATRAMP_JS_SDK_FIXTURES)"]
async fn federation_gateway_stitches_real_subgraph_functions_js_sdk() {
    let accounts = js_fixture::js_sdk_fixture("graphql-accounts-js");
    let reviews = js_fixture::js_sdk_fixture("graphql-reviews-js");
    federation_gate(&accounts, &reviews, "js-sdk").await;
}

/// A component that self-declares a subgraph (the SDK's `#[handler(…, subgraph)]` /
/// `subgraph(...)` manifest marker) is AUTO-REGISTERED by a plain function deploy through the real
/// `PUT /api/functions/<name>` path: the host reads the marker, introspects the pending version's
/// `{ _service { sdl } }` on the engine and publishes the SDL. The raw fixture (no marker) deploys
/// without touching the registry.
#[cfg(feature = "handlers")]
async fn subgraph_auto_registration_gate(marked: &[u8], label: &str) {
    use boatramp_core::kv::KvStore;
    use boatramp_handlers::{HandlerEngine, Limits};
    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let engine = HandlerEngine::new(Limits::default(), 4).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    runtime.set_invoker(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let put = |name: &'static str, component: Vec<u8>| {
        let (app, deploy) = (app.clone(), deploy.clone());
        async move {
            let hash = sha256_hex(&component);
            let stream: ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(component)) }).boxed();
            deploy.put_blob(&hash, stream).await.unwrap();
            let req = Request::builder()
                .method("PUT")
                .uri(format!("/api/functions/{name}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({ "component": hash })).unwrap(),
                ))
                .unwrap();
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };

    let (status, body) = put("accounts", marked.to_vec()).await;
    assert!(status.is_success(), "{status}: {body}");
    let sdl = kv
        .get("graphql/default/subgraph/accounts")
        .await
        .unwrap()
        .expect("the marked subgraph was auto-registered on deploy");
    let sdl = String::from_utf8(sdl).unwrap();
    assert!(sdl.contains("type User @key(fields: \"id\")"), "{sdl}");

    const RAW: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-accounts.wasm");
    let (status, body) = put("legacy", RAW.to_vec()).await;
    assert!(status.is_success(), "{status}: {body}");
    assert!(
        kv.get("graphql/default/subgraph/legacy")
            .await
            .unwrap()
            .is_none(),
        "a component without the marker deploys without touching the registry"
    );
    println!("SUBGRAPH AUTO-REGISTRATION OK [{label}]");
}

#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_self_declared_subgraph_auto_registers_on_deploy_rust_sdk() {
    subgraph_auto_registration_gate(
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-accounts-sdk.wasm"),
        "rust-sdk",
    )
    .await;
}

#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the JS SDK components built (BOATRAMP_JS_SDK_FIXTURES)"]
async fn a_self_declared_subgraph_auto_registers_on_deploy_js_sdk() {
    let accounts = js_fixture::js_sdk_fixture("graphql-accounts-js");
    subgraph_auto_registration_gate(&accounts, "js-sdk").await;
}

/// The review's L1 gate: a GUARDED SDK subgraph (`require_caller` + a `Query` type rule — no
/// anonymous request reads anything, `_service` included) still AUTO-REGISTERS on deploy, because
/// the host's own `{ _service { sdl } }` fetch carries the host-only `x-boatramp-trigger:
/// subgraph-introspection` marker (over the trusted `HostAssertions` channel) — while a direct
/// anonymous introspection through the invoke API is refused, with or without a client-forged copy
/// of the marker (the guest-boundary seal strips it).
#[cfg(feature = "handlers")]
async fn guarded_subgraph_gate(component: &[u8], label: &str) {
    use boatramp_core::kv::KvStore;
    use boatramp_handlers::{HandlerEngine, Limits};
    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let engine = HandlerEngine::new(Limits::default(), 4).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    runtime.set_invoker(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let hash = sha256_hex(component);
    let bytes = component.to_vec();
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let req = Request::builder()
        .method("PUT")
        .uri("/api/functions/guarded")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({ "component": hash })).unwrap(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert!(
        status.is_success(),
        "{status}: {}",
        String::from_utf8_lossy(&body)
    );
    let sdl = kv
        .get("graphql/default/subgraph/guarded")
        .await
        .unwrap()
        .expect("the guarded subgraph was auto-registered: the host's marked introspection reads _service");
    let sdl = String::from_utf8(sdl).unwrap();
    assert!(sdl.contains("type Secret @key(fields: \"id\")"), "{sdl}");

    for forged in [false, true] {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/api/functions/guarded/invoke")
            .header("content-type", "application/json");
        if forged {
            builder = builder.header("x-boatramp-trigger", "subgraph-introspection");
        }
        let mut req = builder
            .body(Body::from(r#"{"query":"{ _service { sdl } }"}"#))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40100))));
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            status.is_success(),
            "invoke (forged={forged}) {status}: {text}"
        );
        let v: serde_json::Value =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert!(
            v["data"]["_service"].is_null() && v["errors"].is_array(),
            "an anonymous introspection (forged marker: {forged}) must be refused: {text}"
        );
        assert!(
            !text.contains("type Secret"),
            "the SDL leaked (forged={forged}): {text}"
        );
    }

    // Explicit registration (`boatramp graphql subgraph function guarded` →
    // `PUT /api/graphql/subgraphs/{name}/function`) carries the SAME host marker as the deploy-time
    // fetch, so it also reads a guarded subgraph's `_service`. Drop the auto-registered entry first
    // so the explicit path alone must re-publish it.
    kv.delete("graphql/default/subgraph/guarded").await.unwrap();
    let req = Request::builder()
        .method("PUT")
        .uri("/api/graphql/subgraphs/guarded/function")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    assert!(
        status.is_success(),
        "explicit registration of a guarded subgraph: {status}: {}",
        String::from_utf8_lossy(&body)
    );
    let sdl = kv
        .get("graphql/default/subgraph/guarded")
        .await
        .unwrap()
        .expect("explicit registration re-published the guarded subgraph's SDL");
    assert!(
        String::from_utf8(sdl)
            .unwrap()
            .contains("type Secret @key(fields: \"id\")")
    );
    println!("GUARDED SUBGRAPH AUTO-REGISTRATION OK [{label}]");
}

#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guarded_subgraph_auto_registers_but_refuses_anonymous_introspection_rust_sdk() {
    guarded_subgraph_gate(
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-guarded-sdk.wasm"),
        "rust-sdk",
    )
    .await;
}

#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs the JS SDK components built (BOATRAMP_JS_SDK_FIXTURES)"]
async fn a_guarded_subgraph_auto_registers_but_refuses_anonymous_introspection_js_sdk() {
    let guarded = js_fixture::js_sdk_fixture("graphql-guarded-js");
    guarded_subgraph_gate(&guarded, "js-sdk").await;
}

#[cfg(feature = "handlers")]
async fn federation_gate(accounts: &[u8], reviews: &[u8], label: &str) {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::kv::KvStore;
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // The two subgraphs are ordinary functions; the gateway invokes each by name.
    deploy_test_function(&deploy, "accounts", accounts, Vec::new()).await;
    deploy_test_function(&deploy, "reviews", reviews, Vec::new()).await;

    // Seed the subgraph registry the way a successful publish would (the publish path has
    // its own unit tests). These two compose into a `User` supergraph: `accounts` owns the
    // entity + `users`; `reviews` contributes `User.reviews` via an `@external` key.
    kv.put(
        "graphql/default/subgraph/accounts",
        b"type Query { users: [User] } type User @key(fields: \"id\") { id: ID! name: String }"
            .to_vec(),
    )
    .await
    .unwrap();
    kv.put(
        "graphql/default/subgraph/reviews",
        b"type Query { topReviews: [Review] } type Review { id: ID! body: String } extend type User @key(fields: \"id\") { id: ID! @external reviews: [Review] }"
            .to_vec(),
    )
    .await
    .unwrap();

    // The gateway site: a handler route a federated query reaches. Its component is never
    // run for a federated query (the gateway returns before loading it), but the manifest
    // needs a valid entry, so point it at http-200.
    let gw_hash = sha256_hex(HTTP_200);
    let gw_bytes = HTTP_200.to_vec();
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(gw_bytes)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "gw", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "gw",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            federated: true,
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    // The gateway dispatches subgraph fetches through the runtime invoker (the same one
    // the top-level function + site-handler invoke paths use).
    runtime.set_invoker(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("POST")
        .uri("/_sites/gw/graphql")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"query":"{ users { name reviews { body } } }"}"#,
        ))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    let out: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // Each user is stitched to its OWN reviews, resolved by key through the real invoke
    // path: Alice(id 1) → "review for 1", Bob(id 2) → "review for 2". A swapped or dropped
    // join would fail here, unlike the unit test's canned mock runner.
    let users = out["data"]["users"].as_array().expect("users array");
    assert_eq!(users.len(), 2, "out: {out}");
    assert_eq!(out["data"]["users"][0]["name"], serde_json::json!("Alice"));
    assert_eq!(
        out["data"]["users"][0]["reviews"][0]["body"],
        serde_json::json!("review for 1")
    );
    assert_eq!(out["data"]["users"][1]["name"], serde_json::json!("Bob"));
    assert_eq!(
        out["data"]["users"][1]["reviews"][0]["body"],
        serde_json::json!("review for 2")
    );
    println!("FEDERATION GATEWAY STITCH OK [{label}]");
}

/// CI PERF GATE (image-serve-latency Ask B — gateway follow-up): the federated `/graphql` gateway
/// **entry** must ALSO be bounded by the per-component serve-admission gate, not just the `/img`
/// plain-handler path. This is the second half of the fix the user flagged: "on startup the graphql
/// wasm building trashes concurrency too". On a shim bump / cold start a burst of federated queries
/// fans *each* one out to its subgraphs; with no gate at the gateway entry those fanouts oversubscribe
/// the scheduler exactly like the un-gated `/img` path did (the measured 17ms → 962ms@24 balloon). The
/// fix (`handler_dispatch.rs`) acquires the same `graphql:{project}` admission permit before the
/// federated dispatch, so this proves the gateway serve is gated, mirroring
/// [`serve_admission_gate_bounds_concurrency`] for the plain path.
///
/// Deterministic (no timing assertion), same technique as the `/img` gate test: the runtime data-KV is
/// a [`ConcurrencyProbeKv`]. Every subgraph invoke in a federated fanout does a `load_project_tenancy`
/// read on it (`function_runtime.rs`), and that work runs AFTER the gateway admission permit is held —
/// so the max concurrent probe ops tracks the max concurrent gateway-entry serves. The supergraph
/// composition is memoized after the warm-up request, so the burst's probe ops are the per-invoke
/// tenancy reads, not registry churn. We fire N concurrent federated queries at ONE gateway and assert:
///   - with the gate at cap=1, concurrency stays bounded to a single query's fanout breadth;
///   - with the gate DISABLED (cap=0), the N fanouts overlap to well above that (proving the gate — not
///     some other limit — is what bounds the gateway path, and that cap=0 restores legacy unbounded).
/// Marker `GATEWAY-ADMISSION-GATE OK` is grepped by capability.yml so a regression that silently stops
/// gating the gateway fails CI loudly.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_admission_gate_bounds_concurrency() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    const ACCOUNTS: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-accounts.wasm");
    const REVIEWS: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-reviews.wasm");
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
    const N: usize = 6;

    // Max concurrent gateway-entry serves observed when firing N federated queries at one gateway with
    // the runtime's serve-admission cap set to `cap` (0 = gate disabled).
    async fn max_concurrent_gateway_serves(cap: usize) -> usize {
        let storage = Arc::new(MemStorage::default());
        let max_seen = Arc::new(AtomicUsize::new(0));
        // One probe KV backs BOTH the deploy/registry and the runtime data-KV (as the real node does).
        // Every read during a federated serve happens inside the gateway admission gate, so the probe
        // observes exactly the gated concurrency.
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(ConcurrencyProbeKv {
            inner: MemoryKv::new(),
            inflight: Arc::new(AtomicUsize::new(0)),
            max_seen: max_seen.clone(),
            delay: std::time::Duration::from_millis(40),
            // Count ONLY reads of the `accounts` subgraph's function record
            // (`project/default/functions/accounts`, read by `get_function` inside the fanout invoke).
            // That read happens strictly AFTER the gateway admission permit is held — the gateway entry
            // resolves the `gw` SITE and its caller-facts tenancy (`config/tenancy`) PRE-gate, but never
            // touches a subgraph function record — so this key's concurrency == the gateway serve
            // concurrency. (We key on one subgraph: accounts is invoked exactly once per federated query,
            // so the per-query signal is clean.)
            count_filter: Some("functions/accounts"),
        });
        let deploy = DeployStore::new(storage.clone(), kv.clone());

        // Two ordinary subgraph functions the gateway invokes by name.
        deploy_test_function(&deploy, "accounts", ACCOUNTS, Vec::new()).await;
        deploy_test_function(&deploy, "reviews", REVIEWS, Vec::new()).await;
        kv.put(
            "graphql/default/subgraph/accounts",
            b"type Query { users: [User] } type User @key(fields: \"id\") { id: ID! name: String }"
                .to_vec(),
        )
        .await
        .unwrap();
        kv.put(
            "graphql/default/subgraph/reviews",
            b"type Query { topReviews: [Review] } type Review { id: ID! body: String } extend type User @key(fields: \"id\") { id: ID! @external reviews: [Review] }"
                .to_vec(),
        )
        .await
        .unwrap();

        // The gateway site (its component is never run for a federated op; point it at http-200).
        let gw_hash = sha256_hex(HTTP_200);
        let gw_stream: ByteStream =
            futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
        deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
        let mut files = BTreeMap::new();
        files.insert(
            "gw.wasm".to_string(),
            FileEntry {
                hash: gw_hash.clone(),
                size: HTTP_200.len() as u64,
                content_type: None,
                variants: BTreeMap::new(),
            },
        );
        let manifest = Manifest {
            files,
            config: DeployConfig {
                handlers: vec![HandlerConfig {
                    verify_caller: None,
                    no_secrets: false,
                    secrets: Vec::new(),
                    tenancy: None,
                    token_claims: None,
                    route: "/graphql".into(),
                    methods: Vec::new(),
                    component: "gw.wasm".into(),
                    imports: Vec::new(),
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
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let id = deploy.put_manifest(&manifest).await.unwrap();
        deploy
            .activate(ProjectRef::DEFAULT, "gw", &id)
            .await
            .unwrap();
        deploy
            .set_site_config(
                ProjectRef::DEFAULT,
                "gw",
                &SiteConfig {
                    handlers: Some(
                        HandlersSiteConfig::builder()
                            .enabled(true)
                            .graphql(Some(HandlerGraphqlConfig {
                                enabled: true,
                                federated: true,
                                ..Default::default()
                            }))
                            .build(),
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
        let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
        runtime.set_invoker(deploy.clone());
        runtime.set_serve_concurrency(cap);
        let app = router(deploy.clone(), Auth::disabled(), runtime);

        let fire = |app: axum::Router| async move {
            let mut req = Request::builder()
                .method("POST")
                .uri("/_sites/gw/graphql")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"query":"{ users { name reviews { body } } }"}"#,
                ))
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        };
        // Warm the compile + supergraph-composition caches once so the burst is all-warm (cold compile
        // + first compose would otherwise skew the probe).
        fire(app.clone()).await;
        max_seen.store(0, SeqCst); // ignore the warm-up request
        let handles: Vec<_> = (0..N).map(|_| tokio::spawn(fire(app.clone()))).collect();
        for h in handles {
            h.await.unwrap();
        }
        max_seen.load(SeqCst)
    }

    let gated = max_concurrent_gateway_serves(1).await;
    let unbounded = max_concurrent_gateway_serves(0).await;

    // cap=1 admits one gateway serve at a time, and each query invokes the `accounts` subgraph exactly
    // once, so the gated case can see at most one such invoke in flight. The point is it does NOT scale
    // with N, unlike the disabled case.
    assert!(
        gated <= 2,
        "gateway admission gate (cap=1) must keep concurrent gateway serves bounded (≤ 2), saw {gated}"
    );
    assert!(
        unbounded > gated,
        "with the gateway gate disabled (cap=0), {N} concurrent federated queries must overlap to \
         MORE concurrent serves than the gated case (proving the gateway gate — not some other limit \
         — is what bounds it); gated={gated}, unbounded={unbounded}"
    );
    println!(
        "GATEWAY-ADMISSION-GATE OK (cap=1 → max {gated} concurrent gateway serves; disabled → max {unbounded} of {N})"
    );
}

/// A federated **mutation** end to end: a `mutation { agent(input: …) }` planned by the real
/// planner, dispatched by the gateway to the `agent` subgraph over the invoke path, and its
/// result returned — the exact path that shipped broken (the planner sent an anonymous *query*
/// and dropped the argument, so the Mutation field never ran → `data:null`). The `agent`
/// subgraph fixture **echoes the argument it received** (`ran:<input>`), so this asserts the
/// mutation keyword *and* the argument survived router → planner → gateway → invoke → guest —
/// not a canned answer. Covers both the inline-argument and the variable form.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn federation_gateway_executes_a_mutation_forwarding_its_argument() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::kv::KvStore;
    use boatramp_handlers::{HandlerEngine, Limits};

    const AGENT: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-agent.wasm");
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    deploy_test_function(&deploy, "agent", AGENT, Vec::new()).await;
    // Register the agent subgraph — a supergraph with a `Mutation.agent` root field.
    kv.put(
        "graphql/default/subgraph/agent",
        b"type Query { ping: String } type Mutation { agent(input: String): String }".to_vec(),
    )
    .await
    .unwrap();

    // The gateway site (its component is never run for a federated op; point it at http-200).
    let gw_hash = sha256_hex(HTTP_200);
    let gw_bytes = HTTP_200.to_vec();
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(gw_bytes)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "gw", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "gw",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            federated: true,
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    runtime.set_invoker(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // Helper: POST a GraphQL body to the gateway and return the parsed JSON.
    async fn post_graphql(app: &axum::Router, body: &'static str) -> serde_json::Value {
        let mut req = Request::builder()
            .method("POST")
            .uri("/_sites/gw/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40001))));
        let response = app.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "body: {}",
            String::from_utf8_lossy(&bytes)
        );
        serde_json::from_slice(&bytes).unwrap()
    }

    // Inline-argument form: the guest echoes the input it received, proving the mutation
    // keyword AND the argument reached the subgraph. A regression (anonymous op or dropped
    // arg) makes the guest error or echo `<missing>` — either fails the assertion.
    let out = post_graphql(&app, r#"{"query":"mutation { agent(input: \"hi\") }"}"#).await;
    assert_eq!(
        out["data"]["agent"],
        serde_json::json!("ran:hi"),
        "out: {out}"
    );

    // Variable form (the common client shape): the variable value must be forwarded.
    let out = post_graphql(
        &app,
        r#"{"query":"mutation T($input: String){ agent(input: $input) }","variables":{"input":"bye"}}"#,
    )
    .await;
    assert_eq!(
        out["data"]["agent"],
        serde_json::json!("ran:bye"),
        "out: {out}"
    );
}

/// #500 HARD GATE — the GraphQL edge (query guard, federation/data planner, and the GraphiQL
/// explorer) is a property of the graphql ENDPOINT ROUTE, never a site-wide browser fallback. On a
/// graphql-enabled site (`graphiql: true`) a browser GET (`Accept: text/html`) to a DIFFERENT declared
/// route (an OIDC-style `/authorize`) must reach that route's own guest handler — NOT be shadowed by the
/// GraphiQL IDE, which is the exact production browser-login blocker. The `/graphql` endpoint itself still
/// serves GraphiQL. **Mutation-verified:** reverting the `handler.route == <graphql route>` gate in
/// `dispatch_handler` makes GET `/authorize` return the GraphiQL IDE → this gate FAILS (proven locally by
/// reverting that filter).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_edge_is_scoped_to_the_endpoint_route_not_the_whole_site() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // One handler component serves BOTH the graphql endpoint and a sibling guest GET route.
    let hash = sha256_hex(HTTP_200);
    let bytes = HTTP_200.to_vec();
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "h.wasm".to_string(),
        FileEntry {
            hash: hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let handler_on = |route: &str| HandlerConfig {
        verify_caller: None,
        no_secrets: false,
        secrets: Vec::new(),
        tenancy: None,
        token_claims: None,
        route: route.into(),
        methods: Vec::new(),
        component: "h.wasm".into(),
        imports: Vec::new(),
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
    let manifest = Manifest {
        files,
        config: DeployConfig {
            // `/graphql` is the graphql endpoint; `/authorize` is a sibling guest GET route.
            handlers: vec![handler_on("/graphql"), handler_on("/authorize")],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "gw", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "gw",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            graphiql: true,
                            // `route` defaults to `/graphql`, so the edge is scoped there.
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // GET a site path with an explicit `Accept`, returning (status, body-as-string).
    async fn get_accept(app: &axum::Router, path: &str, accept: &str) -> (StatusCode, String) {
        let mut req = Request::builder()
            .method("GET")
            .uri(format!("/_sites/gw{path}"))
            .header(header::ACCEPT, accept)
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40002))));
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let raw = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8_lossy(&raw).into_owned())
    }

    // (1) THE FIX: a real browser GET (`Accept: text/html`) to the sibling guest route is NOT
    // shadowed by GraphiQL — the guest handler runs (http-200 → 200, a non-GraphiQL body).
    let (status, body) = get_accept(&app, "/authorize", "text/html").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the sibling guest route must run its own handler: {body}"
    );
    assert!(
        !body.contains("GraphiQL"),
        "a browser GET to a sibling guest route must NOT be shadowed by the GraphiQL IDE: {body}"
    );

    // (2) The graphql endpoint itself STILL serves the GraphiQL IDE to a browser GET (unchanged).
    let (status, body) = get_accept(&app, "/graphql", "text/html").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("GraphiQL"),
        "the /graphql endpoint should still serve the GraphiQL IDE: {body}"
    );

    // (3) `Accept: */*` to the guest route also reaches the guest (was already correct pre-fix).
    let (status, body) = get_accept(&app, "/authorize", "*/*").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("GraphiQL"), "{body}");

    // (4) First-match hazard (Security review #1): a broader handler declared BEFORE the graphql
    // handler (a `/**` catch-all) wins the route match, but the edge — the query
    // depth/complexity/introspection guard, and GraphiQL — must STILL engage on `/graphql`, because
    // it is keyed on the REQUEST PATH matching the graphql route, not on the matched handler's route
    // string. A raw `handler.route == "/graphql"` gate would see the matched `/**` handler and
    // silently disable the guard on the real endpoint. So GET `/graphql` here must still be GraphiQL.
    let mut files2 = BTreeMap::new();
    files2.insert(
        "h.wasm".to_string(),
        FileEntry {
            hash: hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest2 = Manifest {
        files: files2,
        config: DeployConfig {
            // `/**` is declared FIRST and matches every path (including `/graphql`).
            handlers: vec![handler_on("/**"), handler_on("/graphql")],
            ..Default::default()
        },
        ..Default::default()
    };
    let id2 = deploy.put_manifest(&manifest2).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "gw2", &id2)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "gw2",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            graphiql: true,
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mut req = Request::builder()
        .method("GET")
        .uri("/_sites/gw2/graphql")
        .header(header::ACCEPT, "text/html")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40003))));
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let raw = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let body = String::from_utf8_lossy(&raw);
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("GraphiQL"),
        "the edge (guard + GraphiQL) must engage on /graphql even when a broader handler is \
         declared first — the guard must not be silently disabled: {body}"
    );

    println!("GRAPHQL EDGE ROUTE-SCOPED OK");
}

// ---- GraphQL edge-visibility end-to-end (#495) ------------------------------

/// #495 edge-visibility HARD GATE. A federated root field marked `@edgeHidden` (here the trust-boundary
/// `Mutation.agent`) must be UNREACHABLE from the anonymous external `/graphql` edge — the op fails to
/// plan EXACTLY like an unknown field (no existence oracle) and the subgraph resolver is NEVER invoked —
/// while a visible sibling (`Query.users`) still resolves (non-breaking). Drives the real router →
/// compose → plan → execute path with two real subgraph functions.
///
/// The `agent` fixture echoes `ran:<input>` when it runs, so a leak is directly observable: if the edge
/// ever plans+dispatches the hidden op, `ran:probe` appears in the external response. **Mutation-verified:**
/// neutering the hidden-root check in `graphql_plan::resolve_root` makes `agent` run and `ran:probe`
/// appear → this gate FAILS (proven locally by reverting that check).
#[cfg(feature = "handlers")]
#[tokio::test]
async fn edge_visibility_hides_an_internal_op_from_the_external_edge() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::kv::KvStore;
    use boatramp_handlers::{HandlerEngine, Limits};

    const ACCOUNTS: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-accounts.wasm");
    const AGENT: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-agent.wasm");
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    deploy_test_function(&deploy, "accounts", ACCOUNTS, Vec::new()).await;
    deploy_test_function(&deploy, "agent", AGENT, Vec::new()).await;

    // `accounts` owns a VISIBLE `Query.users`. `agent` owns a `Mutation.agent` marked `@edgeHidden` —
    // the internal, invoke-only op that must not be reachable from the browser edge.
    kv.put(
        "graphql/default/subgraph/accounts",
        b"type Query { users: [User] } type User @key(fields: \"id\") { id: ID! name: String }"
            .to_vec(),
    )
    .await
    .unwrap();
    kv.put(
        "graphql/default/subgraph/agent",
        b"type Query { ping: String } type Mutation { agent(input: String): String @edgeHidden }"
            .to_vec(),
    )
    .await
    .unwrap();

    let gw_hash = sha256_hex(HTTP_200);
    let gw_bytes = HTTP_200.to_vec();
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(gw_bytes)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "gw", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "gw",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            federated: true,
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    runtime.set_invoker(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    async fn post(app: &axum::Router, body: &str) -> (StatusCode, String) {
        let mut req = Request::builder()
            .method("POST")
            .uri("/_sites/gw/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    // G7 — non-breaking: the VISIBLE root still resolves through the real invoke path.
    let (vis_status, vis_body) = post(&app, r#"{"query":"{ users { name } }"}"#).await;
    assert_eq!(vis_status, StatusCode::OK, "visible op body: {vis_body}");
    assert!(
        vis_body.contains("Alice"),
        "the visible `users` op must still resolve (non-breaking): {vis_body}"
    );

    // Baseline: a genuinely-unknown root field's external outcome.
    let (unknown_status, unknown_body) =
        post(&app, r#"{"query":"mutation { totallyUnknownField }"}"#).await;

    // G1 — the edge-hidden op must (a) be byte-identical to an unknown field (no existence oracle) and
    // (b) NEVER invoke the `agent` resolver (no `ran:` echo).
    let (hidden_status, hidden_body) =
        post(&app, r#"{"query":"mutation { agent(input: \"probe\") }"}"#).await;
    assert!(
        !hidden_body.contains("ran:probe"),
        "the edge-hidden `agent` resolver MUST NOT run on the anonymous external edge: {hidden_body}"
    );
    assert_eq!(
        (hidden_status, hidden_body.as_str()),
        (unknown_status, unknown_body.as_str()),
        "an edge-hidden op must be byte-identical to an unknown field (no oracle)"
    );

    // G2 — a fragment-wrapped edge-hidden op is closed the same way (the shared `expanded_root_fields`
    // helper covers inline + named-spread forms), still no execution, still oracle-free.
    let (frag_status, frag_body) = post(
        &app,
        r#"{"query":"mutation { ...F } fragment F on Mutation { agent(input: \"probe2\") }"}"#,
    )
    .await;
    assert!(
        !frag_body.contains("ran:probe2"),
        "a fragment-wrapped edge-hidden op MUST NOT run: {frag_body}"
    );
    assert_eq!(
        (frag_status, frag_body.as_str()),
        (unknown_status, unknown_body.as_str()),
        "a fragment-wrapped edge-hidden op must also match the unknown-field outcome (no oracle)"
    );

    println!("EDGE VISIBILITY INTERNAL OK");
}

// ---- GraphQL declarative data connector end-to-end (real libsql) ------------

/// A site configured with `[handlers.graphql.data]` serves a GraphQL API generated from its
/// managed database — no resolver code. This drives the real router → dispatch → introspect
/// → compile-to-SQL → libsql path end to end, and checks the two guarantees that make it a
/// product rather than a footgun: deny-by-default column exposure, and a row-level filter
/// bound to the host-asserted `project` claim (so one tenant's rows never leak to another).
#[cfg(feature = "handlers")]
#[tokio::test]
async fn graphql_data_connector_serves_from_the_database_with_row_isolation() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlerGraphqlDataConfig,
        HandlerGraphqlRowTerm, HandlerGraphqlTableConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::sql::{SqlBackends, SqlValue};
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::collections::BTreeMap;

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    // Per-site embedded libsql databases under a temp dir.
    let sql_dir =
        std::env::temp_dir().join(format!("boatramp-conf-gqldata-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sql_dir);
    let sql: Arc<dyn SqlBackends> = Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));

    // Seed the `shop` site's database: two tenants' rows in one `users` table. Only the
    // `default`-tenant rows should ever be visible to a `default`-project request.
    {
        let backend = sql.database("default", "shop", "").await.unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, tenant TEXT)",
            &[],
        )
        .await
        .unwrap();
        for (id, name, tenant) in [
            (1_i64, "Alice", "default"),
            (2, "Bob", "default"),
            (3, "Zed", "other"),
        ] {
            tx.execute(
                "INSERT INTO users (id, name, tenant) VALUES (?1, ?2, ?3)",
                &[
                    SqlValue::Integer(id),
                    SqlValue::Text(name.into()),
                    SqlValue::Text(tenant.into()),
                ],
            )
            .await
            .unwrap();
        }
        // A related table so a nested relationship query resolves in one SQL statement.
        // `posts.author_id` references `users.id`; posts also carry a tenant, so the
        // depth-1 row filter must hide a post whose tenant differs even when its author is
        // visible.
        tx.execute(
            "CREATE TABLE posts (id INTEGER PRIMARY KEY, \
             author_id INTEGER REFERENCES users(id), title TEXT, tenant TEXT)",
            &[],
        )
        .await
        .unwrap();
        for (id, author, title, tenant) in [
            (10_i64, 1_i64, "Hello", "default"),
            (11, 1, "Hidden", "other"),
        ] {
            tx.execute(
                "INSERT INTO posts (id, author_id, title, tenant) VALUES (?1, ?2, ?3, ?4)",
                &[
                    SqlValue::Integer(id),
                    SqlValue::Integer(author),
                    SqlValue::Text(title.into()),
                    SqlValue::Text(tenant.into()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // The data-connector site: a placeholder component (never run — the connector answers
    // before it would load), a route, and `[handlers.graphql.data]` exposing users(id,name)
    // + posts(id,title), each with a row filter `tenant = {claim:project}`.
    let gw_hash = sha256_hex(HTTP_200);
    let gw_bytes = HTTP_200.to_vec();
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(gw_bytes)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "shop", &id)
        .await
        .unwrap();
    let tenant_filter = || {
        vec![HandlerGraphqlRowTerm {
            column: "tenant".into(),
            claim: "project".into(),
        }]
    };
    let data_cfg = HandlerGraphqlDataConfig {
        enabled: true,
        tables: BTreeMap::from([
            (
                "users".to_string(),
                HandlerGraphqlTableConfig {
                    columns: vec!["id".into(), "name".into()],
                    row_filter: tenant_filter(),
                    resolvers: Default::default(),
                },
            ),
            (
                "posts".to_string(),
                HandlerGraphqlTableConfig {
                    columns: vec!["id".into(), "title".into()],
                    row_filter: tenant_filter(),
                    resolvers: Default::default(),
                },
            ),
        ]),
        ..Default::default()
    };
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "shop",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            data: Some(data_cfg),
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let post = |body: &'static str| {
        let mut req = Request::builder()
            .method("POST")
            .uri("/_sites/shop/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        req
    };

    // A list query returns only this project's rows (Zed, tenant `other`, is filtered out),
    // ordered, with exactly the exposed columns.
    let response = app
        .clone()
        .oneshot(post(
            r#"{"query":"{ users(order_by: {id: asc}) { id name } }"}"#,
        ))
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let out: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let users = out["data"]["users"].as_array().expect("users array");
    assert_eq!(
        users.len(),
        2,
        "row filter should hide the other tenant: {out}"
    );
    assert_eq!(out["data"]["users"][0]["name"], serde_json::json!("Alice"));
    assert_eq!(out["data"]["users"][1]["name"], serde_json::json!("Bob"));

    // A `_by_pk` on a hidden tenant's row returns null (the row filter still applies).
    let response = app
        .clone()
        .oneshot(post(r#"{"query":"{ users_by_pk(id: 3) { name } }"}"#))
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let out: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        out["data"]["users_by_pk"].is_null(),
        "hidden row leaked: {out}"
    );

    // A nested relationship resolves in one SQL statement (no N+1). Alice's posts come back
    // nested, and the depth-1 row filter hides her `other`-tenant post — proving isolation
    // holds through the relationship, not just at the root.
    let response = app
        .clone()
        .oneshot(post(
            r#"{"query":"{ users(order_by: {id: asc}) { name posts { id title } } }"}"#,
        ))
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let out: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(out["data"]["users"][0]["name"], serde_json::json!("Alice"));
    let alice_posts = out["data"]["users"][0]["posts"]
        .as_array()
        .unwrap_or_else(|| panic!("posts should be a nested array: {out}"));
    assert_eq!(
        alice_posts.len(),
        1,
        "the other-tenant post must be hidden: {out}"
    );
    assert_eq!(alice_posts[0]["title"], serde_json::json!("Hello"));
    assert_eq!(alice_posts[0]["id"], serde_json::json!(10));
    // Bob has no posts — a to-many with no matches is an empty array, not null.
    assert_eq!(out["data"]["users"][1]["posts"], serde_json::json!([]));

    // Mutations are off by default: a write is refused (deny-by-default), not executed.
    let response = app
        .clone()
        .oneshot(post(
            r#"{"query":"mutation { insert_users(object: {id: \"9\"}) { affected_rows } }"}"#,
        ))
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let out: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(
        out["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("not enabled")
    );

    // An unexposed column is rejected (deny-by-default), never returned.
    let response = app
        .oneshot(post(r#"{"query":"{ users { tenant } }"}"#))
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let out: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(out["data"].is_null());
    assert!(
        out["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("tenant")
    );

    let _ = std::fs::remove_dir_all(&sql_dir);
}

/// The data connector resolves a field on a SQL-backed type with a **wasm function** — a
/// mostly-SQL type with one custom field — via a single batched invoke (a local `_entities`
/// fetch), joined by key. This is GraphQL→SQL and GraphQL→Wasi blended at field grain within
/// one endpoint (no federation gateway). Drives the real router, connector, invoker, and
/// libsql end to end.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn graphql_data_connector_delegates_a_field_to_a_wasm_function() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlerGraphqlDataConfig,
        HandlerGraphqlTableConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::sql::{SqlBackends, SqlValue};
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::collections::BTreeMap;

    const REVIEWS: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-reviews.wasm");
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let sql_dir =
        std::env::temp_dir().join(format!("boatramp-conf-gqldeleg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sql_dir);
    let sql: Arc<dyn SqlBackends> = Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));

    // The SQL side: a `widgets`-site users table (id TEXT so the key round-trips as a string).
    {
        let backend = sql.database("default", "widgets", "").await.unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute("CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT)", &[])
            .await
            .unwrap();
        for (id, name) in [("1", "Alice"), ("2", "Bob")] {
            tx.execute(
                "INSERT INTO users (id, name) VALUES (?1, ?2)",
                &[SqlValue::Text(id.into()), SqlValue::Text(name.into())],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // The wasm side: the `reviews` function resolves the delegated field via `_entities`.
    deploy_test_function(&deploy, "reviews", REVIEWS, Vec::new()).await;

    let gw_hash = sha256_hex(HTTP_200);
    let gw_bytes = HTTP_200.to_vec();
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(gw_bytes)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "widgets", &id)
        .await
        .unwrap();
    let data_cfg = HandlerGraphqlDataConfig {
        enabled: true,
        tables: BTreeMap::from([(
            "users".to_string(),
            HandlerGraphqlTableConfig {
                columns: vec!["id".into(), "name".into()],
                row_filter: Vec::new(),
                // `reviews` is not a column — resolve it with the `reviews` function.
                resolvers: BTreeMap::from([("reviews".to_string(), "reviews".to_string())]),
            },
        )]),
        ..Default::default()
    };
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "widgets",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            data: Some(data_cfg),
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
    runtime.set_invoker(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("POST")
        .uri("/_sites/widgets/graphql")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"query":"{ users { name reviews { body } } }"}"#,
        ))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let out: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // `name` from SQL, `reviews` from the wasm function, joined by key in one batched invoke.
    let users = out["data"]["users"]
        .as_array()
        .unwrap_or_else(|| panic!("users array expected: {out}"));
    assert_eq!(users.len(), 2, "{out}");
    assert_eq!(out["data"]["users"][0]["name"], serde_json::json!("Alice"));
    assert_eq!(
        out["data"]["users"][0]["reviews"][0]["body"],
        serde_json::json!("review for 1")
    );
    assert_eq!(out["data"]["users"][1]["name"], serde_json::json!("Bob"));
    assert_eq!(
        out["data"]["users"][1]["reviews"][0]["body"],
        serde_json::json!("review for 2")
    );

    let _ = std::fs::remove_dir_all(&sql_dir);
}

/// Mutations through the data connector (opt-in): insert, update, and delete compile to
/// parameterized writes in a transaction, and the row filter is enforced on every write — an
/// inserted row is forced to belong to the tenant, and update/delete only touch the tenant's
/// rows. Drives the real router, connector, and libsql end to end.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn graphql_data_connector_mutations_write_with_row_isolation() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlerGraphqlDataConfig,
        HandlerGraphqlRowTerm, HandlerGraphqlTableConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::sql::SqlBackends;
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::collections::BTreeMap;

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let sql_dir = std::env::temp_dir().join(format!("boatramp-conf-gqlmut-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sql_dir);
    let sql: Arc<dyn SqlBackends> = Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));
    {
        let backend = sql.database("default", "store", "").await.unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(
            "CREATE TABLE items (id TEXT PRIMARY KEY, name TEXT, tenant TEXT)",
            &[],
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let gw_hash = sha256_hex(HTTP_200);
    let gw_bytes = HTTP_200.to_vec();
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(gw_bytes)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "store", &id)
        .await
        .unwrap();
    let data_cfg = HandlerGraphqlDataConfig {
        enabled: true,
        mutations: true,
        tables: BTreeMap::from([(
            "items".to_string(),
            HandlerGraphqlTableConfig {
                columns: vec!["id".into(), "name".into()],
                row_filter: vec![HandlerGraphqlRowTerm {
                    column: "tenant".into(),
                    claim: "project".into(),
                }],
                resolvers: Default::default(),
            },
        )]),
        ..Default::default()
    };
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "store",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            data: Some(data_cfg),
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let call = |app: axum::Router, body: &'static str| async move {
        let mut req = Request::builder()
            .method("POST")
            .uri("/_sites/store/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        let response = app.oneshot(req).await.unwrap();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
    };

    // Insert — the row filter forces `tenant` to the project claim, so the row is ours.
    let out = call(
        app.clone(),
        r#"{"query":"mutation { insert_items(object: {id: \"1\", name: \"Widget\"}) { affected_rows } }"}"#,
    )
    .await;
    assert_eq!(
        out["data"]["insert_items"]["affected_rows"],
        serde_json::json!(1),
        "{out}"
    );

    // The inserted row is visible (its forced tenant matches the row filter).
    let out = call(app.clone(), r#"{"query":"{ items { id name } }"}"#).await;
    assert_eq!(out["data"]["items"][0]["name"], serde_json::json!("Widget"));

    // Update, then observe.
    let out = call(
        app.clone(),
        r#"{"query":"mutation { update_items(where: {id: {_eq: \"1\"}}, _set: {name: \"Gadget\"}) { affected_rows } }"}"#,
    )
    .await;
    assert_eq!(
        out["data"]["update_items"]["affected_rows"],
        serde_json::json!(1),
        "{out}"
    );
    let out = call(app.clone(), r#"{"query":"{ items { name } }"}"#).await;
    assert_eq!(out["data"]["items"][0]["name"], serde_json::json!("Gadget"));

    // Delete, then observe the empty set.
    let out = call(
        app.clone(),
        r#"{"query":"mutation { delete_items(where: {id: {_eq: \"1\"}}) { affected_rows } }"}"#,
    )
    .await;
    assert_eq!(
        out["data"]["delete_items"]["affected_rows"],
        serde_json::json!(1),
        "{out}"
    );
    let out = call(app, r#"{"query":"{ items { id } }"}"#).await;
    assert_eq!(out["data"]["items"], serde_json::json!([]));

    let _ = std::fs::remove_dir_all(&sql_dir);
}

/// A federated supergraph where one subgraph is **SQL-backed** (the data connector, reading
/// a managed database) and the other is a **wasm function** — the point where GraphQL→SQL
/// and GraphQL→Wasi compose. The gateway plans one query across both: `users` (with their
/// columns) comes from the SQL subgraph, and each user's `reviews` from the wasm subgraph via
/// an `_entities` fetch, stitched on the `@key`. Drives the real router, gateway, invoker,
/// and libsql end to end.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn federation_composes_a_sql_subgraph_with_a_wasm_subgraph() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::kv::KvStore;
    use boatramp_core::sql::{SqlBackends, SqlValue};
    use boatramp_handlers::{HandlerEngine, Limits};

    const REVIEWS: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-reviews.wasm");
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let sql_dir = std::env::temp_dir().join(format!("boatramp-conf-gqlfed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sql_dir);
    let sql: Arc<dyn SqlBackends> = Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));

    // The SQL subgraph's data: an `accounts`-site `users` table (id is TEXT so the entity
    // key round-trips as a string through the wasm subgraph's representations).
    {
        let backend = sql.database("default", "accounts", "").await.unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute("CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT)", &[])
            .await
            .unwrap();
        for (id, name) in [("1", "Alice"), ("2", "Bob")] {
            tx.execute(
                "INSERT INTO users (id, name) VALUES (?1, ?2)",
                &[SqlValue::Text(id.into()), SqlValue::Text(name.into())],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // The wasm subgraph: the `reviews` function resolves `User.reviews` via `_entities`.
    deploy_test_function(&deploy, "reviews", REVIEWS, Vec::new()).await;

    // Register both subgraphs. `accounts` is SQL-backed (SDL + a backend spec pointing at the
    // accounts site's database); `reviews` is a function (the default backend, no spec).
    kv.put(
        "graphql/default/subgraph/accounts",
        b"type users @key(fields: \"id\") { id: ID! name: String } type Query { users: [users!]! }"
            .to_vec(),
    )
    .await
    .unwrap();
    kv.put(
        "graphql/default/subgraph/reviews",
        b"type Review { id: ID! body: String } extend type users @key(fields: \"id\") { id: ID! @external reviews: [Review] }"
            .to_vec(),
    )
    .await
    .unwrap();
    kv.put(
        "graphql/default/subgraph-backend/accounts",
        br#"{"kind":"sql","site":"accounts","config":{"enabled":true,"tables":{"users":{"columns":["id","name"]}}}}"#
            .to_vec(),
    )
    .await
    .unwrap();

    // The gateway site.
    let gw_hash = sha256_hex(HTTP_200);
    let gw_bytes = HTTP_200.to_vec();
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(gw_bytes)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "gw", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "gw",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            federated: true,
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
    runtime.set_invoker(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let mut req = Request::builder()
        .method("POST")
        .uri("/_sites/gw/graphql")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            r#"{"query":"{ users { name reviews { body } } }"}"#,
        ))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
    let response = app.oneshot(req).await.unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let out: serde_json::Value = serde_json::from_slice(&body).unwrap();

    // Names came from the SQL subgraph; reviews from the wasm subgraph; stitched by key.
    let users = out["data"]["users"]
        .as_array()
        .unwrap_or_else(|| panic!("users array expected: {out}"));
    assert_eq!(users.len(), 2, "{out}");
    assert_eq!(out["data"]["users"][0]["name"], serde_json::json!("Alice"));
    assert_eq!(
        out["data"]["users"][0]["reviews"][0]["body"],
        serde_json::json!("review for 1")
    );
    assert_eq!(out["data"]["users"][1]["name"], serde_json::json!("Bob"));
    assert_eq!(
        out["data"]["users"][1]["reviews"][0]["body"],
        serde_json::json!("review for 2")
    );

    let _ = std::fs::remove_dir_all(&sql_dir);
}

/// Registering a SQL federation subgraph through the admin API: `PUT
/// /api/graphql/subgraphs/{name}/sql` introspects the named site's database, generates the
/// `@key` SDL (no hand-written SDL), and records the SQL backend. The registered subgraph then
/// composes with a wasm subgraph and serves a federated query — end to end, no raw kv writes.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn registering_a_sql_subgraph_via_the_admin_api_composes_and_serves() {
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::kv::KvStore;
    use boatramp_core::sql::{SqlBackends, SqlValue};
    use boatramp_handlers::{HandlerEngine, Limits};

    const REVIEWS: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/graphql-reviews.wasm");
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let sql_dir = std::env::temp_dir().join(format!("boatramp-conf-gqlreg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sql_dir);
    let sql: Arc<dyn SqlBackends> = Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));
    {
        let backend = sql.database("default", "accounts", "").await.unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute("CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT)", &[])
            .await
            .unwrap();
        for (id, name) in [("1", "Alice"), ("2", "Bob")] {
            tx.execute(
                "INSERT INTO users (id, name) VALUES (?1, ?2)",
                &[SqlValue::Text(id.into()), SqlValue::Text(name.into())],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    deploy_test_function(&deploy, "reviews", REVIEWS, Vec::new()).await;
    // The wasm subgraph's SDL (a function subgraph, seeded directly as usual).
    kv.put(
        "graphql/default/subgraph/reviews",
        b"type Review { id: ID! body: String } extend type users @key(fields: \"id\") { id: ID! @external reviews: [Review] }"
            .to_vec(),
    )
    .await
    .unwrap();

    // The gateway site.
    let gw_hash = sha256_hex(HTTP_200);
    let gw_bytes = HTTP_200.to_vec();
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(gw_bytes)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let gw_id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "gw", &gw_id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "gw",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            federated: true,
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
    runtime.set_invoker(deploy.clone());
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let with_conn = |mut req: Request<Body>| {
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        req
    };

    // Register the `accounts` SQL subgraph through the admin API — boatramp introspects the
    // accounts database and generates the SDL; no SDL is supplied.
    let register = with_conn(
        Request::builder()
            .method("PUT")
            .uri("/api/graphql/subgraphs/accounts/sql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"site":"accounts","config":{"enabled":true,"tables":{"users":{"columns":["id","name"]}}}}"#,
            ))
            .unwrap(),
    );
    let response = app.clone().oneshot(register).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "register: {}",
        String::from_utf8_lossy(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
    );

    // The composed supergraph now lists both subgraphs and the `User` entity.
    let response = app
        .clone()
        .oneshot(with_conn(
            Request::builder()
                .method("GET")
                .uri("/api/graphql/supergraph")
                .body(Body::empty())
                .unwrap(),
        ))
        .await
        .unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let summary: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let subgraphs = summary["subgraphs"].as_array().expect("subgraphs");
    assert!(
        subgraphs.iter().any(|s| s == "accounts") && subgraphs.iter().any(|s| s == "reviews"),
        "supergraph: {summary}"
    );

    // A federated query resolves `users` (columns from the introspected SQL subgraph) and
    // `reviews` (from the wasm subgraph), stitched by key.
    let query = with_conn(
        Request::builder()
            .method("POST")
            .uri("/_sites/gw/graphql")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"query":"{ users { name reviews { body } } }"}"#,
            ))
            .unwrap(),
    );
    let response = app.oneshot(query).await.unwrap();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let out: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        out["data"]["users"][0]["name"],
        serde_json::json!("Alice"),
        "{out}"
    );
    assert_eq!(
        out["data"]["users"][0]["reviews"][0]["body"],
        serde_json::json!("review for 1")
    );
    assert_eq!(out["data"]["users"][1]["name"], serde_json::json!("Bob"));

    let _ = std::fs::remove_dir_all(&sql_dir);
}

/// The data connector isolates rows by a claim from a **verified application bearer token**
/// (the app's own IdP), not only the host `project` — the multi-tenant-within-one-project
/// case. A token for tenant `acme` sees only acme's rows (at the root, through a relationship,
/// and on a mutation, which forces the tenant onto the new row); tenant `globex` sees only its
/// own; and a request with no valid token is denied (the claim is absent → `MissingClaim`),
/// never shown all rows. Drives the real router, connector, and libsql end to end.
#[cfg(all(feature = "handlers", feature = "oidc"))]
#[tokio::test]
async fn graphql_data_connector_isolates_by_a_verified_app_token_claim() {
    use base64::Engine;
    use boatramp_core::config::{
        DeployConfig, HandlerConfig, HandlerGraphqlConfig, HandlerGraphqlDataConfig,
        HandlerGraphqlRowTerm, HandlerGraphqlTableConfig, HandlerGraphqlTokenClaims,
        HandlersSiteConfig, SiteConfig,
    };
    use boatramp_core::sql::{SqlBackends, SqlValue};
    use boatramp_handlers::{HandlerEngine, Limits};
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
    const ISS: &str = "https://idp.test";

    // The app IdP: a fixed Ed25519 key, its JWKS mapped into a host env var (as an operator
    // would), and a signer that mints a token carrying the tenant claim `tid`.
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let b64url = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let jwks = serde_json::json!({ "keys": [ {
        "kty": "OKP", "crv": "Ed25519", "kid": "app",
        "x": b64url(key.verifying_key().as_bytes()),
    } ] })
    .to_string();
    // Injected into the runtime via a MapEnv below (never the process environment).
    let sign = |tid: &str| {
        let header = b64url(
            serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": "app" })
                .to_string()
                .as_bytes(),
        );
        let payload = b64url(
            serde_json::json!({ "iss": ISS, "exp": 4_102_444_800_i64, "tid": tid })
                .to_string()
                .as_bytes(),
        );
        let signing_input = format!("{header}.{payload}");
        format!(
            "{signing_input}.{}",
            b64url(&key.sign(signing_input.as_bytes()).to_bytes())
        )
    };

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let sql_dir = std::env::temp_dir().join(format!("boatramp-conf-gqlmt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sql_dir);
    let sql: Arc<dyn SqlBackends> = Arc::new(boatramp_storage::LibsqlSqlBackends::local(&sql_dir));

    // Two tenants' data. `comment` c3 belongs to globex but hangs off acme's note n1 — so the
    // relationship-depth filter must hide it from acme even though its parent is visible.
    {
        let backend = sql.database("default", "app", "").await.unwrap();
        let mut tx = backend.begin().await.unwrap();
        tx.execute(
            "CREATE TABLE note (id TEXT PRIMARY KEY, body TEXT, tid TEXT)",
            &[],
        )
        .await
        .unwrap();
        tx.execute(
            "CREATE TABLE comment (id TEXT PRIMARY KEY, note_id TEXT REFERENCES note(id), \
             body TEXT, tid TEXT)",
            &[],
        )
        .await
        .unwrap();
        for (id, body, tid) in [("n1", "acme note", "acme"), ("n2", "globex note", "globex")] {
            tx.execute(
                "INSERT INTO note (id, body, tid) VALUES (?1, ?2, ?3)",
                &[
                    SqlValue::Text(id.into()),
                    SqlValue::Text(body.into()),
                    SqlValue::Text(tid.into()),
                ],
            )
            .await
            .unwrap();
        }
        for (id, note_id, body, tid) in [
            ("c1", "n1", "acme comment", "acme"),
            ("c2", "n2", "globex comment", "globex"),
            ("c3", "n1", "globex snoop", "globex"),
        ] {
            tx.execute(
                "INSERT INTO comment (id, note_id, body, tid) VALUES (?1, ?2, ?3, ?4)",
                &[
                    SqlValue::Text(id.into()),
                    SqlValue::Text(note_id.into()),
                    SqlValue::Text(body.into()),
                    SqlValue::Text(tid.into()),
                ],
            )
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }

    // The data-connector site: both tables filtered by `tid = {claim:tid}`, mutations on, and
    // claims sourced from the app IdP.
    let gw_hash = sha256_hex(HTTP_200);
    let gw_bytes = HTTP_200.to_vec();
    let gw_stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from(gw_bytes)) }).boxed();
    deploy.put_blob(&gw_hash, gw_stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "gw.wasm".to_string(),
        FileEntry {
            hash: gw_hash.clone(),
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/graphql".into(),
                methods: Vec::new(),
                component: "gw.wasm".into(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "app", &id)
        .await
        .unwrap();
    let tid_filter = || {
        vec![HandlerGraphqlRowTerm {
            column: "tid".into(),
            claim: "tid".into(),
        }]
    };
    let data_cfg = HandlerGraphqlDataConfig {
        enabled: true,
        mutations: true,
        claims_from_token: Some(HandlerGraphqlTokenClaims {
            issuer: ISS.into(),
            jwks_env: Some("TEST_GQL_MT_JWKS".into()),
            jwks_url: None,
            audience: None,
            token_persona_claim: None,
            persona_issuer: None,
            issuer_trust: None,
            jwks: None,
            system_when: None,
        }),
        tables: BTreeMap::from([
            (
                "note".to_string(),
                HandlerGraphqlTableConfig {
                    columns: vec!["id".into(), "body".into()],
                    row_filter: tid_filter(),
                    resolvers: Default::default(),
                },
            ),
            (
                "comment".to_string(),
                HandlerGraphqlTableConfig {
                    columns: vec!["id".into(), "body".into(), "note_id".into()],
                    row_filter: tid_filter(),
                    resolvers: Default::default(),
                },
            ),
        ]),
        ..Default::default()
    };
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "app",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .graphql(Some(HandlerGraphqlConfig {
                            enabled: true,
                            data: Some(data_cfg),
                            ..Default::default()
                        }))
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, Some(sql), None);
    // The app IdP's JWKS is injected via a MapEnv rather than the process environment; the GDC's
    // `claims_from_token.jwks_env` names `TEST_GQL_MT_JWKS`, resolved through this source.
    runtime.set_env_source(Arc::new(
        boatramp_core::env::MapEnv::new().with("TEST_GQL_MT_JWKS", jwks.clone()),
    ));
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    let call = |app: axum::Router, token: Option<&str>, body: &'static str| {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/_sites/app/graphql")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(t) = token {
            builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let mut req = builder.body(Body::from(body)).unwrap();
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        async move {
            let response = app.oneshot(req).await.unwrap();
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        }
    };

    let acme = sign("acme");
    let globex = sign("globex");

    // Acme sees only its note, and — through the relationship — only its comment (globex's c3
    // on acme's note is hidden by the depth filter).
    let out = call(
        app.clone(),
        Some(&acme),
        r#"{"query":"{ note { id body comment { body } } }"}"#,
    )
    .await;
    let notes = out["data"]["note"]
        .as_array()
        .unwrap_or_else(|| panic!("{out}"));
    assert_eq!(notes.len(), 1, "acme sees only its note: {out}");
    assert_eq!(
        out["data"]["note"][0]["body"],
        serde_json::json!("acme note")
    );
    let comments = out["data"]["note"][0]["comment"].as_array().unwrap();
    assert_eq!(
        comments.len(),
        1,
        "depth filter hides globex's comment on acme's note: {out}"
    );
    assert_eq!(comments[0]["body"], serde_json::json!("acme comment"));

    // Globex sees only its own note.
    let out = call(
        app.clone(),
        Some(&globex),
        r#"{"query":"{ note { body } }"}"#,
    )
    .await;
    assert_eq!(out["data"]["note"].as_array().unwrap().len(), 1);
    assert_eq!(
        out["data"]["note"][0]["body"],
        serde_json::json!("globex note")
    );

    // No token → the `tid` claim is absent → denied (never "all rows").
    let out = call(app.clone(), None, r#"{"query":"{ note { id } }"}"#).await;
    assert!(
        out["data"].is_null(),
        "no token must not return rows: {out}"
    );
    assert!(out["errors"][0]["message"].as_str().is_some());

    // A mutation forces the tenant onto the new row: acme inserts a comment, and it's tagged
    // acme, so acme (and only acme) then sees it.
    let out = call(
        app.clone(),
        Some(&acme),
        r#"{"query":"mutation { insert_comment(object: {id: \"c9\", note_id: \"n1\", body: \"fresh\"}) { affected_rows } }"}"#,
    )
    .await;
    assert_eq!(
        out["data"]["insert_comment"]["affected_rows"],
        serde_json::json!(1),
        "{out}"
    );
    let out = call(
        app.clone(),
        Some(&acme),
        r#"{"query":"{ note { comment { body } } }"}"#,
    )
    .await;
    let bodies: Vec<&str> = out["data"]["note"][0]["comment"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["body"].as_str())
        .collect();
    assert!(
        bodies.contains(&"fresh"),
        "acme sees its inserted comment: {out}"
    );
    // Globex still cannot see acme's new comment.
    let out = call(app, Some(&globex), r#"{"query":"{ comment { body } }"}"#).await;
    let globex_bodies: Vec<&str> = out["data"]["comment"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["body"].as_str())
        .collect();
    assert!(
        !globex_bodies.contains(&"fresh"),
        "globex must not see acme's insert: {out}"
    );

    let _ = std::fs::remove_dir_all(&sql_dir);
}

/// End-to-end gate for the opt-in **host-verified caller** (`HandlerConfig::verify_caller`), driven
/// through the real `router()` with an OBSERVABLE guest (`kv-counter`, which increments a per-site
/// KV counter and echoes `hits=N`). Proves the SYNC/HTTP lane deliverable. (1) An opting-in route
/// with a VALID app bearer runs the guest (`hits=1`). (2) A tampered-sig / expired / wrong-issuer /
/// MISSING bearer is rejected `401` and the guest NEVER runs — witnessed by the counter: after the
/// four rejections the next valid request is only `hits=2` (the guest advanced exactly on the two
/// valid tokens, not the four bad ones), i.e. fail-closed BEFORE the guest, not merely a 401 wrapper
/// around a guest that already ran. (3) A route that does NOT opt in still serves a guest handed the
/// RAW (even non-JWT) bearer untouched (`hits=1`) — the non-breaking, app-bearer-opaque path is
/// unchanged.
///
/// The verified claims (`sub` + scalars) the guest receives on the header are asserted by the
/// companion host-seam unit test (`handler_dispatch::verify_caller_tests`), since the stock
/// `kv-counter` fixture does not echo request headers. Marker `VERIFY-CALLER E2E OK`.
#[cfg(all(feature = "handlers", feature = "oidc"))]
#[tokio::test]
async fn verify_caller_forwards_verified_sub_and_fails_closed_before_guest() {
    use base64::Engine;
    use boatramp_core::config::{HandlerConfig, HandlerGraphqlTokenClaims, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");
    const ISS: &str = "https://idp.test";

    // The app IdP: a deterministic Ed25519 key, its JWKS mapped into a host env var, and a signer.
    let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let b64url = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let jwks = serde_json::json!({ "keys": [ {
        "kty": "OKP", "crv": "Ed25519", "kid": "app",
        "x": b64url(key.verifying_key().as_bytes()),
    } ] })
    .to_string();
    let sign = |iss: &str, exp: i64| {
        use ed25519_dalek::Signer;
        let header = b64url(
            serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": "app" })
                .to_string()
                .as_bytes(),
        );
        let payload = b64url(
            serde_json::json!({ "iss": iss, "exp": exp, "sub": "u42" })
                .to_string()
                .as_bytes(),
        );
        let signing_input = format!("{header}.{payload}");
        format!(
            "{signing_input}.{}",
            b64url(&key.sign(signing_input.as_bytes()).to_bytes())
        )
    };

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());

    let hash = sha256_hex(KV_COUNTER);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    // Deploy `kv-counter` on `/me` for a site, with an optional `verify_caller`.
    let deploy_site = |site: &'static str, verify: Option<HandlerGraphqlTokenClaims>| {
        let deploy = deploy.clone();
        let hash = hash.clone();
        async move {
            let mut files = BTreeMap::new();
            files.insert(
                "c.wasm".to_string(),
                FileEntry {
                    hash: hash.clone(),
                    size: KV_COUNTER.len() as u64,
                    content_type: None,
                    variants: BTreeMap::new(),
                },
            );
            let manifest = Manifest {
                files,
                config: DeployConfig {
                    handlers: vec![HandlerConfig {
                        verify_caller: verify,
                        no_secrets: false,
                        secrets: Vec::new(),
                        tenancy: None,
                        token_claims: None,
                        route: "/me".to_string(),
                        methods: Vec::new(),
                        component: "c.wasm".to_string(),
                        imports: vec!["wasi:keyvalue".to_string()],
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
                    }],
                    ..Default::default()
                },
                ..Default::default()
            };
            let id = deploy.put_manifest(&manifest).await.unwrap();
            deploy
                .activate(ProjectRef::DEFAULT, site, &id)
                .await
                .unwrap();
            deploy
                .set_site_config(
                    ProjectRef::DEFAULT,
                    site,
                    &SiteConfig {
                        handlers: Some(
                            HandlersSiteConfig::builder()
                                .enabled(true)
                                .allow_imports(vec!["wasi:keyvalue".to_string()])
                                .build(),
                        ),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
    };

    let verify_cfg = HandlerGraphqlTokenClaims {
        issuer: ISS.to_string(),
        jwks_env: Some("VC_JWKS".to_string()),
        ..Default::default()
    };
    // "secured" opts in to verify_caller; "plain" does not (raw-bearer passthrough).
    deploy_site("secured", Some(verify_cfg)).await;
    deploy_site("plain", None).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    // The app IdP's JWKS is injected via a MapEnv (never the process environment).
    runtime.set_env_source(Arc::new(
        boatramp_core::env::MapEnv::new().with("VC_JWKS", jwks.clone()),
    ));
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // Fire a GET at a site's `/me` with an optional bearer; return (status, body-string).
    let call = |app: axum::Router, site: &str, bearer: Option<String>| {
        let uri = format!("/_sites/{site}/me");
        async move {
            let mut b = Request::builder().method("GET").uri(uri);
            if let Some(t) = bearer {
                b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
            }
            let mut req = b.body(Body::empty()).unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&body).to_string())
        }
    };

    let valid = sign(ISS, 4_102_444_800); // 2100-01-01
    let expired = sign(ISS, 1_000_000_000);
    let wrong_iss = sign("https://evil.test", 4_102_444_800);
    let tampered = format!("{valid}x");

    // (1) opt-in + valid → the guest runs (hits=1).
    let (st, body) = call(app.clone(), "secured", Some(valid.clone())).await;
    assert_eq!(st, StatusCode::OK, "valid token is served: {body}");
    assert_eq!(body, "hits=1\n", "the guest ran exactly once");

    // (2) opt-in + each bad token → 401, and the guest must NOT run (counter stays at 1).
    for (label, bearer) in [
        ("missing bearer", None),
        ("tampered signature", Some(tampered)),
        ("expired", Some(expired)),
        ("wrong issuer", Some(wrong_iss)),
    ] {
        let (st, body) = call(app.clone(), "secured", bearer).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "{label} must be rejected 401 (got body: {body})"
        );
    }
    // The witness: after four rejections, the next valid request is only hits=2 — so the guest
    // advanced exactly on the two VALID tokens, never on the four rejected ones (fail-closed BEFORE
    // the guest, not a 401 wrapped around a guest that already ran its side effect).
    let (st, body) = call(app.clone(), "secured", Some(valid)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        body, "hits=2\n",
        "the guest ran only on the two valid tokens — the four 401s never reached it"
    );

    // (3) a route that does NOT opt in serves the guest with the RAW (even non-JWT) bearer
    // untouched — the non-breaking, app-bearer-opaque path is unchanged.
    let (st, body) = call(app.clone(), "plain", Some("not-a-jwt".to_string())).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "a non-opting handler still serves: {body}"
    );
    assert_eq!(
        body, "hits=1\n",
        "the non-opting guest ran, handed the raw bearer unchanged"
    );

    println!("VERIFY-CALLER E2E OK");
}

/// Canonical-path guard (host-route confusion): a handler route is matched on the RAW path, so a
/// path a guest's URL parser would rewrite (`..`, `%2e%2e`, `.%2E`, `.`, `\\`) must never reach the
/// guest — a JavaScript component re-parsing `/partner/../admin/x` would dispatch its admin route
/// under the host's partner-route verification. Each such request is `400` and the guest never runs
/// (witnessed by the `kv-counter` hit count); a canonical path still serves. Marker
/// `HANDLER CANONICAL-PATH GUARD OK`.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn handler_routes_refuse_non_canonical_paths_before_the_guest() {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");
    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(KV_COUNTER);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(KV_COUNTER)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "c.wasm".to_string(),
        FileEntry {
            hash: hash.clone(),
            size: KV_COUNTER.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let handler = HandlerConfig {
        route: "/partner/**".to_string(),
        component: "c.wasm".to_string(),
        imports: vec!["wasi:keyvalue".to_string()],
        ..serde_json::from_value(serde_json::json!({ "route": "/", "component": "c.wasm" }))
            .unwrap()
    };
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![handler],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "web", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "web",
            &SiteConfig {
                handlers: Some(
                    HandlersSiteConfig::builder()
                        .enabled(true)
                        .allow_imports(vec!["wasi:keyvalue".to_string()])
                        .build(),
                ),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy.clone(), Auth::disabled(), runtime);
    let call = |app: axum::Router, path: &str| {
        let uri = format!("/_sites/web{path}");
        async move {
            let mut req = Request::builder()
                .method("GET")
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&body).to_string())
        }
    };
    let (st, body) = call(app.clone(), "/partner/x").await;
    assert_eq!((st, body.as_str()), (StatusCode::OK, "hits=1\n"));
    for bad in [
        "/partner/../admin/x",
        "/partner/%2e%2e/admin/x",
        "/partner/.%2E/admin/x",
        "/partner/./x",
        "/partner/%2E/x",
        "/partner/a\\..\\x",
    ] {
        let (st, body) = call(app.clone(), bad).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad} must be refused: {body}");
    }
    let (st, body) = call(app.clone(), "/partner/a.b/...").await;
    assert_eq!(
        (st, body.as_str()),
        (StatusCode::OK, "hits=2\n"),
        "the guest ran only on the two canonical paths"
    );
    println!("HANDLER CANONICAL-PATH GUARD OK");
}

/// F1 gate (Security review): observe the GUEST-VISIBLE `x-boatramp-verified-claims` header end to
/// end, via the `http-200` fixture's `/echo-header` branch (which reflects the header the guest
/// actually received). This is the mutation-resistant proof of the SOLE-WRITER invariant for the
/// majority (NON-opting) path: the unconditional strip at dispatch entry is the only thing that
/// makes it safe for a non-opting guest to trust the header, and nothing else observes it (the
/// host-seam unit test and the kv-counter e2e both re-strip via the helper / can't echo headers).
///
/// (1) A NON-opting route: a client-supplied spoof NEVER reaches the guest (body shows
/// `verified-claims=ABSENT`) — delete the entry strip and this turns RED. The raw bearer is
/// preserved. (2) An opting route: the guest RECEIVES the host-forwarded VERIFIED claims (sub=u42),
/// and a client spoof is OVERWRITTEN by the verified value, never passed through. (3) An opting
/// route with a bad token: 401, and the guest never ran (no echo body). Marker
/// `VERIFY-CALLER HEADER-VISIBILITY OK`.
#[cfg(all(feature = "handlers", feature = "oidc"))]
#[tokio::test]
async fn verify_caller_strip_and_forward_are_visible_to_the_guest() {
    use base64::Engine;
    use boatramp_core::config::{HandlerConfig, HandlerGraphqlTokenClaims, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
    const ISS: &str = "https://idp.test";

    let key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let b64url = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let jwks = serde_json::json!({ "keys": [ {
        "kty": "OKP", "crv": "Ed25519", "kid": "app",
        "x": b64url(key.verifying_key().as_bytes()),
    } ] })
    .to_string();
    let sign = |iss: &str, exp: i64| {
        use ed25519_dalek::Signer;
        let header = b64url(
            serde_json::json!({ "alg": "EdDSA", "typ": "JWT", "kid": "app" })
                .to_string()
                .as_bytes(),
        );
        let payload = b64url(
            serde_json::json!({ "iss": iss, "exp": exp, "sub": "u42" })
                .to_string()
                .as_bytes(),
        );
        let signing_input = format!("{header}.{payload}");
        format!(
            "{signing_input}.{}",
            b64url(&key.sign(signing_input.as_bytes()).to_bytes())
        )
    };

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(HTTP_200);
    let stream: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&hash, stream).await.unwrap();

    // Deploy http-200 on `/echo-header` for a site, with an optional `verify_caller`.
    let deploy_site = |site: &'static str, verify: Option<HandlerGraphqlTokenClaims>| {
        let deploy = deploy.clone();
        let hash = hash.clone();
        async move {
            let mut files = BTreeMap::new();
            files.insert(
                "c.wasm".to_string(),
                FileEntry {
                    hash: hash.clone(),
                    size: HTTP_200.len() as u64,
                    content_type: None,
                    variants: BTreeMap::new(),
                },
            );
            let manifest = Manifest {
                files,
                config: DeployConfig {
                    handlers: vec![HandlerConfig {
                        verify_caller: verify,
                        no_secrets: false,
                        secrets: Vec::new(),
                        tenancy: None,
                        token_claims: None,
                        route: "/echo-header".to_string(),
                        methods: Vec::new(),
                        component: "c.wasm".to_string(),
                        imports: Vec::new(),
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
                    }],
                    ..Default::default()
                },
                ..Default::default()
            };
            let id = deploy.put_manifest(&manifest).await.unwrap();
            deploy
                .activate(ProjectRef::DEFAULT, site, &id)
                .await
                .unwrap();
            deploy
                .set_site_config(
                    ProjectRef::DEFAULT,
                    site,
                    &SiteConfig {
                        handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
    };

    let verify_cfg = HandlerGraphqlTokenClaims {
        issuer: ISS.to_string(),
        jwks_env: Some("VC_JWKS".to_string()),
        ..Default::default()
    };
    deploy_site("vc-secure", Some(verify_cfg)).await;
    deploy_site("vc-plain", None).await;

    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    runtime.set_env_source(Arc::new(
        boatramp_core::env::MapEnv::new().with("VC_JWKS", jwks.clone()),
    ));
    let app = router(deploy.clone(), Auth::disabled(), runtime);

    // GET /echo-header on a site, with optional bearer + optional client spoof of the trusted header.
    let call =
        |app: axum::Router, site: &str, bearer: Option<String>, spoof: Option<&'static str>| {
            let uri = format!("/_sites/{site}/echo-header");
            async move {
                let mut b = Request::builder().method("GET").uri(uri);
                if let Some(t) = bearer {
                    b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
                }
                if let Some(s) = spoof {
                    b = b.header("x-boatramp-verified-claims", s);
                }
                let mut req = b.body(Body::empty()).unwrap();
                req.extensions_mut()
                    .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
                let resp = app.oneshot(req).await.unwrap();
                let status = resp.status();
                let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
                (status, String::from_utf8_lossy(&body).to_string())
            }
        };

    let valid = sign(ISS, 4_102_444_800);
    let tampered = format!("{valid}x");

    // (2)+(overwrite) opting route, valid token, AND a client spoof: the guest must receive the
    // VERIFIED claims (sub=u42), never the attacker's spoof.
    let (st, body) = call(
        app.clone(),
        "vc-secure",
        Some(valid.clone()),
        Some(r#"{"sub":"attacker"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "valid opting request is served: {body}");
    assert!(
        body.contains(r#""sub":"u42""#),
        "the guest received the host-forwarded VERIFIED claims: {body}"
    );
    assert!(
        !body.contains("attacker"),
        "the client spoof was overwritten by the verified value, not forwarded: {body}"
    );

    // (3) opting route, bad token: 401 and the guest never ran (no echo body).
    let (st, body) = call(app.clone(), "vc-secure", Some(tampered), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "a bad token is rejected");
    assert!(
        !body.contains("verified-claims="),
        "the guest never ran on a rejected token (no echo): {body}"
    );

    // (1) THE F1 MUTATION GATE — a NON-opting route with a client spoof: the guest must see
    // `verified-claims=ABSENT` (the entry strip removed it). Delete the dispatch-entry strip and the
    // guest would echo the spoof here, turning this RED. The raw bearer is preserved untouched.
    let (st, body) = call(
        app.clone(),
        "vc-plain",
        Some("not-a-jwt".to_string()),
        Some(r#"{"sub":"attacker"}"#),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "a non-opting route still serves: {body}"
    );
    assert!(
        body.contains("verified-claims=ABSENT"),
        "a non-opting guest must NEVER receive a client-supplied verified-claims header: {body}"
    );
    assert!(
        !body.contains("attacker"),
        "the client spoof must not reach a non-opting guest: {body}"
    );
    assert!(
        body.contains("authorization=Bearer not-a-jwt"),
        "the raw bearer reaches the non-opting guest unchanged: {body}"
    );

    const HOST_AUTHORITY_HEADERS: [&str; 5] = [
        "x-boatramp-verified-claims",
        "x-boatramp-verified-issuer-trust",
        "x-boatramp-stream-principal",
        "x-boatramp-trigger",
        "x-boatramp-egress-depth",
    ];
    // (4) HOST-AUTHORITY SWEEP on the HTTP serve lane: a client forging EVERY reserved
    // `x-boatramp-*` header (any case) — on a non-opting AND an opting route — gets none of them to
    // the guest; on the opting route ONLY the host's verified claims arrive.
    let forge_all = |site: &str, bearer: Option<String>| {
        let uri = format!("/_sites/{site}/echo-header");
        let app = app.clone();
        async move {
            let mut b = Request::builder().method("GET").uri(uri);
            if let Some(t) = bearer {
                b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
            }
            // Hard-coded (NOT the implementation's `RESERVED`), so shrinking the reserved set is
            // caught here rather than silently shrinking the forgery too.
            for name in HOST_AUTHORITY_HEADERS {
                b = b
                    .header(name, r#"{"sub":"attacker"}"#)
                    .header(name.to_ascii_uppercase(), r#"{"sub":"attacker2"}"#);
            }
            let mut req = b.body(Body::empty()).unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let body = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            (status, String::from_utf8_lossy(&body).to_string())
        }
    };
    let (st, body) = forge_all("vc-plain", None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    for field in [
        "verified-claims",
        "verified-issuer-trust",
        "stream-principal",
        "trigger",
        "egress-depth",
    ] {
        assert!(
            body.contains(&format!("{field}=ABSENT")),
            "HTTP lane: a client-forged {field} must never reach the guest: {body}"
        );
    }
    assert!(!body.contains("attacker"), "{body}");
    let (st, body) = forge_all("vc-secure", Some(valid.clone())).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        body.contains(r#""sub":"u42""#),
        "verified claims forwarded: {body}"
    );
    // The host's issuer-trust verdict (single-issuer verifier) arrives beside the claims, and the
    // client's forged value of it does not.
    assert!(
        body.contains("verified-issuer-trust=single\n"),
        "the host-asserted issuer-trust verdict reaches the opting guest: {body}"
    );
    for field in ["stream-principal", "trigger", "egress-depth"] {
        assert!(
            body.contains(&format!("{field}=ABSENT")),
            "HTTP lane (opting): a client-forged {field} must never reach the guest: {body}"
        );
    }
    assert!(!body.contains("attacker"), "{body}");

    println!("VERIFY-CALLER HEADER-VISIBILITY OK");
}

/// HOST-AUTHORITY HEADER GATE — the EXTERNAL invoke lane (`POST /api/functions/<name>/invoke`): a
/// caller forging `x-boatramp-stream-principal` (any case, repeated) at the REAL `stream-authz`
/// authorizer (which trusts the header and grants `principal/<sub>/events` for it) gets NO principal
/// to the guest — the grant carries no `principal/` topic. Pre-fix the forged principal reached the
/// authorizer verbatim (it granted `principal/mallory/events`).
#[cfg(feature = "handlers")]
#[tokio::test]
async fn external_invoke_cannot_forge_a_stream_principal() {
    use boatramp_handlers::{HandlerEngine, Limits};
    const STREAM_AUTHZ: &[u8] = include_bytes!("fixtures/stream-authz.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "stream-authz", STREAM_AUTHZ, Vec::new()).await;
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);

    let mut req = invoke_request("stream-authz", None, None);
    for (name, sub) in [
        ("x-boatramp-stream-principal", "mallory"),
        ("X-Boatramp-Stream-Principal", "mallory2"),
    ] {
        req.headers_mut().append(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            axum::http::HeaderValue::from_str(&format!(r#"{{"sub":"{sub}"}}"#)).unwrap(),
        );
    }
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body =
        String::from_utf8_lossy(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).to_string();
    assert!(
        body.contains("shared//events"),
        "the authorizer ran: {body}"
    );
    assert!(
        !body.contains("principal/") && !body.contains("mallory"),
        "external invoke: a caller-forged stream principal must never reach the authorizer: {body}"
    );
    println!("STREAM-PRINCIPAL EXTERNAL-INVOKE STRIP OK");
}

/// The host-authority seal holds on the SPLIT control surface too (`[serve.control_listen]`): the
/// external invoke lane now lives on the dedicated CONTROL router, and a caller forging
/// `x-boatramp-stream-principal` / `-verified-issuer-trust` / `-egress-depth` there gets none of them
/// to the guest (the invoke builder's strip + egress-depth pin and the engine's `seal` are router-
/// independent). The PUBLIC router answers the same `/api/functions/<name>/invoke` with the terminal
/// control-surface tombstone (404) — the authorizer never runs there.
#[cfg(feature = "handlers")]
#[tokio::test]
async fn split_control_invoke_still_seals_host_authority_headers() {
    use boatramp_handlers::{HandlerEngine, Limits};
    const STREAM_AUTHZ: &[u8] = include_bytes!("fixtures/stream-authz.wasm");

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    deploy_test_function(&deploy, "stream-authz", STREAM_AUTHZ, Vec::new()).await;
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv.clone(), storage, None, None);
    let (public, control, _fast) = boatramp_server::router_with_fast_split(
        deploy,
        Auth::disabled(),
        runtime,
        boatramp_server::ServerOptions::default(),
        &boatramp_server::ControlListenTarget::Tcp("127.0.0.1:0".parse().unwrap()),
    );
    let forged = || {
        let mut req = invoke_request("stream-authz", None, None);
        for (name, value) in [
            ("x-boatramp-stream-principal", r#"{"sub":"mallory"}"#),
            ("X-Boatramp-Stream-Principal", r#"{"sub":"mallory2"}"#),
            ("x-boatramp-verified-issuer-trust", "single"),
            ("x-boatramp-egress-depth", "deadbeefdeadbeef:7"),
        ] {
            req.headers_mut().append(
                axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                axum::http::HeaderValue::from_static(value),
            );
        }
        req
    };

    let resp = control.clone().oneshot(forged()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body =
        String::from_utf8_lossy(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).to_string();
    assert!(
        body.contains("shared//events"),
        "the authorizer ran: {body}"
    );
    assert!(
        !body.contains("principal/") && !body.contains("mallory"),
        "split control invoke: a caller-forged stream principal must never reach the guest: {body}"
    );

    let resp = public.clone().oneshot(forged()).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::NOT_FOUND,
        "the public listener tombstones /api in the split build"
    );
    let body =
        String::from_utf8_lossy(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).to_string();
    assert!(
        !body.contains("events"),
        "the authorizer never runs on the public listener: {body}"
    );
    println!("SPLIT-CONTROL HOST-AUTHORITY SEAL OK");
}

// ---- 0.2.0 project-scoped API ---------------------------------------------

/// A `/api/projects/<proj>/…` request operates on that project's data, and the
/// legacy `/api/sites/<site>/…` route stays scoped to the `default` project — the
/// tenant boundary is enforced end-to-end through the `project_scope` rewrite +
/// `ProjectContext` threading, not just in the store.
#[tokio::test]
async fn project_route_scopes_resources_and_isolates_the_default_project() {
    use boatramp_core::project::ProjectRef;
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));

    // Create the project.
    let (status, _, _) = send(
        &deploy,
        json_request(
            "POST",
            "/api/projects",
            &serde_json::json!({"name": "acme"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, body) = send(&deploy, get("/api/projects")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("\"acme\""));

    // PUT a site config under the project, via `/api/projects/acme/sites/blog/config`.
    // A distinctive non-domain field (a CSP header) so the round-trip is observable
    // without tripping the (correct) unverified-domain gate on a `domains` change.
    let cfg = serde_json::to_value(SiteConfig {
        security: SecurityConfig {
            csp: Some("acme-policy".into()),
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let (status, _, body) = send(
        &deploy,
        json_request("PUT", "/api/projects/acme/sites/blog/config", &cfg),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "PUT: {status} — {}",
        String::from_utf8_lossy(&body)
    );

    // GET it back through the project route: it round-trips (the CSP is set).
    let (status, _, body) = send(&deploy, get("/api/projects/acme/sites/blog/config")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        String::from_utf8_lossy(&body).contains("acme-policy"),
        "acme/blog config: {}",
        String::from_utf8_lossy(&body)
    );

    // The legacy default-project route sees the DEFAULT (no CSP) — isolation.
    let (status, _, body) = send(&deploy, get("/api/sites/blog/config")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !String::from_utf8_lossy(&body).contains("acme-policy"),
        "default project must not see acme's site: {}",
        String::from_utf8_lossy(&body)
    );

    // Store-level confirmation: the config lives under acme, not default.
    assert!(
        deploy
            .get_site_config(ProjectRef::new("acme"), "blog")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        deploy
            .get_site_config(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap()
            .is_none()
    );

    // Deleting a non-empty project is refused; deleting the site then the project works.
    let (status, _, _) = send(
        &deploy,
        Request::builder()
            .method("DELETE")
            .uri("/api/projects/acme")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _) = send(
        &deploy,
        Request::builder()
            .method("DELETE")
            .uri("/api/projects/acme/sites/blog")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = send(
        &deploy,
        Request::builder()
            .method("DELETE")
            .uri("/api/projects/acme")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// Build a bare project entity for a test (so a project-scoped write clears the
/// existence guard). Pre-seeds directly rather than via the create API, which needs a
/// system-admin token.
fn test_project(name: &str) -> boatramp_core::project::Project {
    boatramp_core::project::Project {
        version: boatramp_core::SCHEMA_VERSION,
        name: name.to_string(),
        created_at: 0,
        meta: Default::default(),
        config: Default::default(),
        secrets_ref: None,
    }
}

/// A `project_admin:acme` token authorizes writes to project `acme` but is refused
/// (403) on project `shop` — the authz runs on the original project-qualified path.
/// `shop` is deliberately absent: the write is refused by **authz** (403) before the
/// existence guard, so the guard never becomes a project-existence oracle.
#[tokio::test]
async fn project_admin_token_cannot_cross_projects() {
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
    // `acme` must exist for the authorized write to reach the handler (the missing-
    // project guard runs after authz).
    deploy.put_project(&test_project("acme")).await.unwrap();
    let (auth, token) =
        token_auth_bound(&deploy, &[GrantedRole::scoped("project_admin", "acme")]).await;
    let cfg = serde_json::to_value(SiteConfig::default()).unwrap();

    // Its own project: allowed (a 2xx, not a 401/403).
    let req = with_bearer(
        json_request("PUT", "/api/projects/acme/sites/blog/config", &cfg),
        &token,
    );
    let (status, _, _) = send_as(&deploy, auth.clone(), req, [127, 0, 0, 1]).await;
    assert!(
        status.is_success(),
        "project_admin:acme must write acme; got {status}"
    );

    // Another project: forbidden by authz (403), NOT 404 — an unauthorized caller must
    // not learn whether `shop` exists.
    let req = with_bearer(
        json_request("PUT", "/api/projects/shop/sites/blog/config", &cfg),
        &token,
    );
    let (status, _, _) = send_as(&deploy, auth, req, [127, 0, 0, 1]).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "project_admin:acme must NOT write shop"
    );
}

/// An **authorized** write to a project that was never created is rejected with 404
/// (not silently written as a ghost tenant invisible to `project ls`). The guard runs
/// after authz, so a caller authorized for the target (a global admin) still gets the honest 404.
/// A token SCOPED to the uncreated name is not authorized for it at all (its grant binds to no
/// incarnation): 403, and nothing written either.
#[tokio::test]
async fn writing_to_a_nonexistent_project_is_rejected_not_ghosted() {
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
    let cfg = serde_json::to_value(SiteConfig::default()).unwrap();
    // `project_admin:ghost` names `ghost`, but `ghost` is never created: no incarnation to bind.
    let (auth, token) =
        token_auth_bound(&deploy, &[GrantedRole::scoped("project_admin", "ghost")]).await;
    let req = with_bearer(
        json_request("PUT", "/api/projects/ghost/sites/blog/config", &cfg),
        &token,
    );
    let (status, _, _) = send_as(&deploy, auth, req, [127, 0, 0, 1]).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a grant on an uncreated project authorizes nothing"
    );
    // A global admin IS authorized for `ghost`: the existence guard answers.
    let (auth, token) = token_auth_bound(&deploy, &[GrantedRole::global("admin")]).await;
    let req = with_bearer(
        json_request("PUT", "/api/projects/ghost/sites/blog/config", &cfg),
        &token,
    );
    let (status, _, _) = send_as(&deploy, auth, req, [127, 0, 0, 1]).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a write to an uncreated project must 404, not manufacture a ghost"
    );
    // And nothing was written under the ghost project.
    assert!(
        deploy
            .get_site_config(ProjectRef::new("ghost"), "blog")
            .await
            .unwrap()
            .is_none()
    );
}

/// DRAFT live-gate for the read-only `messaging-stats` capability, driven against the REAL
/// `LogMessaging` substrate (Postgres not needed — messaging is KV/state-backed).
///
/// It seeds a genuine dead-letter on a tenant's bus topic (publish → claim past `max_attempts` with a
/// zero lease, exactly how the substrate dead-letters), then drives the host `StatsBinding` a granted
/// guest would hit:
///   * the granted component reads its OWN resolved tenant's dead-letter count via the declared
///     `bus:sync/{tenant}/import` template — the host fills `{tenant}` with the resolved tenant;
///   * a bus topic naming a DIFFERENT (foreign) tenant, or one outside the declared template, is
///     REFUSED (`not-declared`) — the guest can never name another tenant's bus topic;
///   * an ungranted component (no binding) is `access-denied`.
///
/// NOTE (shim): a fully-compiled guest live-gate additionally needs the `messaging-stats` guest
/// interface wrapped in the guest-compat shim (a `compat` fn), tracked separately. This host-level
/// gate exercises the real substrate + the real tenant-substitution security property end to end.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messaging_stats_reads_own_tenant_dlq_and_refuses_others() {
    use boatramp_core::messaging::{LogMessaging, Messaging};
    use boatramp_handlers::{Bindings, StatsRefused};
    use std::time::Duration;

    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let log = Arc::new(LogMessaging::new(storage.clone(), kv.clone()));
    let messaging: Arc<dyn Messaging> = log.clone();

    // The resolved tenant this invocation is confined to (the same value the SQL scope injector would
    // resolve from the principal). The declared bus template carries a `{tenant}` the host fills.
    let tenant = "t-42";
    // The concrete bus topic THIS tenant's stats template resolves to (`{project}/bus/` + filled name).
    let own_bus_topic = "acme/bus/sync/t-42/import";
    // A DIFFERENT tenant's topic — the oracle a guest must never be able to read.
    let foreign_bus_topic = "acme/bus/sync/victim/import";

    // Seed a real dead-letter on the OWN tenant's topic: publish one message, then claim it past
    // `max_attempts = 1` with a zero lease so the next claim dead-letters it (the substrate's own
    // dead-letter path — no synthetic bookkeeping).
    messaging.publish(own_bus_topic, b"job-1").await.unwrap();
    let _first = messaging
        .claim(own_bus_topic, Duration::ZERO, 10, 1)
        .await
        .unwrap();
    // Next claim: the message has hit max_attempts → dead-lettered.
    let _second = messaging
        .claim(own_bus_topic, Duration::ZERO, 10, 1)
        .await
        .unwrap();
    assert_eq!(
        messaging.dead_letter_count(own_bus_topic).await.unwrap(),
        1,
        "seeded a real dead-letter on the OWN tenant's bus topic"
    );
    // Also seed one on the FOREIGN tenant's topic, so a leak would be observable if the guard failed.
    messaging
        .publish(foreign_bus_topic, b"secret")
        .await
        .unwrap();
    let _ = messaging
        .claim(foreign_bus_topic, Duration::ZERO, 10, 1)
        .await
        .unwrap();
    let _ = messaging
        .claim(foreign_bus_topic, Duration::ZERO, 10, 1)
        .await
        .unwrap();
    assert_eq!(
        messaging
            .dead_letter_count(foreign_bus_topic)
            .await
            .unwrap(),
        1
    );

    // Build the granted binding exactly as the server's `build_bindings` does: the component-private
    // prefix, the shared `{project}/bus/` prefix, the DECLARED template, and the host-resolved tenant.
    let bindings = Bindings::new("import-worker").with_messaging_stats(
        "acme/import-worker/",
        "acme/bus/",
        messaging.clone(),
        vec!["sync/{tenant}/import".to_string()],
        Some(tenant.to_string()),
    );
    let stats = bindings.messaging_stats().expect("granted");

    // (1) The granted component reads its OWN resolved tenant's dead-letter count via the template —
    // the host substituted `{tenant}` = `t-42`.
    let own = stats
        .read_topic_stats("bus:sync/{tenant}/import")
        .await
        .expect("own-tenant read allowed");
    assert_eq!(
        own.dead_letter_count, 1,
        "read t-42's seeded DLQ via the host-filled template"
    );
    assert_eq!(own.in_flight, 0);

    // (2a) Naming a DIFFERENT tenant's concrete topic (not the declared template) is REFUSED — the
    // guest can never read another tenant's bus stats, even though a dead-letter exists there.
    assert_eq!(
        stats
            .read_topic_stats("bus:sync/victim/import")
            .await
            .unwrap_err(),
        StatsRefused::NotDeclared,
        "a foreign-tenant bus topic is refused (no oracle)"
    );
    // (2b) A bus topic outside any declared template is refused.
    assert_eq!(
        stats
            .read_topic_stats("bus:some/other/topic")
            .await
            .unwrap_err(),
        StatsRefused::NotDeclared
    );

    // (3) An ungranted component (no messaging-stats binding) is access-denied at the WIT layer.
    let ungranted = Bindings::new("import-worker");
    assert!(
        ungranted.messaging_stats().is_none(),
        "no grant ⇒ no binding ⇒ access-denied"
    );

    // A component with NO resolved tenant cannot read a `{tenant}` template (fail-closed).
    let anon = Bindings::new("import-worker").with_messaging_stats(
        "acme/import-worker/",
        "acme/bus/",
        messaging.clone(),
        vec!["sync/{tenant}/import".to_string()],
        None,
    );
    assert_eq!(
        anon.messaging_stats()
            .unwrap()
            .read_topic_stats("bus:sync/{tenant}/import")
            .await
            .unwrap_err(),
        StatsRefused::NotDeclared,
        "a {tenant} template with no resolved tenant is refused"
    );

    // (4) SECURITY (review HIGH-1) end-to-end: a resolved tenant that contains `/` must NOT be able
    // to reshape a `{tenant}` template into another tenant's topic. A binding whose host-resolved
    // tenant is `victim/import`, filling template `sync/{tenant}`, would otherwise resolve to
    // `acme/bus/sync/victim/import` — the foreign topic seeded above. It must be REFUSED.
    let slash = Bindings::new("import-worker").with_messaging_stats(
        "acme/import-worker/",
        "acme/bus/",
        messaging.clone(),
        vec!["sync/{tenant}".to_string()],
        Some("victim/import".to_string()),
    );
    assert_eq!(
        slash
            .messaging_stats()
            .expect("granted")
            .read_topic_stats("bus:sync/{tenant}")
            .await
            .unwrap_err(),
        StatsRefused::NotDeclared,
        "a slash-bearing resolved tenant cannot reshape the topic to a foreign tenant's"
    );

    println!("MESSAGING-STATS TENANT-SCOPED OK");
}

/// CI-hard live gate for the per-tenant sealed-secret capability (task #493). Drives the REAL
/// `TenantSecretStore` (memory KV + a reversible XOR envelope) + the REAL guest binding
/// (`Bindings::with_tenant_secrets`, the exact call the server's `build_bindings` makes) + the REAL
/// control-plane router, asserting the LIVE outcome at every step (never the report):
///
/// * tenant A `set`s `oauth_secret`, A `get` returns EXACTLY it, **B `get` returns `none`** for the
///   same name over the SAME store (structural per-tenant isolation);
/// * a no-resolved-tenant invocation is refused with `no-resolved-tenant` BEFORE any store access
///   (the value is never written, so B cannot observe it);
/// * a `/`-bearing resolved tenant is refused before store access (the host validates the resolved
///   tenant is a single key segment — a mutation that read a guest-supplied/unvalidated tenant would
///   let it reshape the key to a sibling's and this assertion would fail);
/// * a control-plane `PUT tenant=A` then a guest `get` resolving to A returns it / to B `none`
///   (the control-plane write + the guest read compose byte-identical segments over ONE store);
/// * a `*`/`..`-bearing control-plane `{tenant}` is `400` before any store write;
/// * the value never appears in a `list` (names + metadata only) or in the control-plane list body.
///
/// Non-hollow by construction: every assertion observes the sealed store's actual bytes (A's value,
/// B's absence) or the actual HTTP status — a regression that dropped the tenant confinement, read a
/// guest-supplied tenant, skipped the segment validation, or leaked a value would flip a concrete
/// assertion, not merely a printed string. Runs entirely in-engine with a memory store — NO live DB.
// The server's `handlers` feature unconditionally enables `boatramp-handlers/tenant-secrets`, so
// gating on `handlers` is sufficient (the binding + `with_tenant_secrets` are always present here).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tenant_secrets_scoped_end_to_end() {
    use boatramp_core::envelope::{EnvelopeError, KeyEnvelope};
    use boatramp_core::secret_store::TenantSecretStore;
    use boatramp_handlers::Bindings;

    // A reversible XOR envelope: a "sealed" blob is visibly different from the plaintext (so we can
    // assert at-rest confidentiality) yet round-trips — the same double the store's unit tests use.
    struct XorEnvelope;
    #[async_trait::async_trait]
    impl KeyEnvelope for XorEnvelope {
        async fn wrap(&self, p: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(p.iter().map(|b| b ^ 0x5a).collect())
        }
        async fn unwrap(&self, c: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
            Ok(c.iter().map(|b| b ^ 0x5a).collect())
        }
    }

    let kv = Arc::new(MemoryKv::new());
    let store = Arc::new(TenantSecretStore::new(kv.clone(), Arc::new(XorEnvelope)));

    // The load-bearing secret + its two firms. `SECRET_VALUE` must NEVER appear at rest, on a list,
    // or in a log.
    const SECRET_VALUE: &[u8] = b"firm-a-oauth-client-secret";

    // Build the guest binding exactly as `build_bindings` does for a resolved-tenant invocation:
    // the store, the project (host-stamped), the resolved OWN-tenant, the name allowlist, and the
    // two independent rights. This is the REAL binding the engine links.
    let bind = |tenant: Option<&str>, read: bool, write: bool| {
        Bindings::new("social")
            .with_tenant_secrets(
                store.clone(),
                "default",
                tenant.map(str::to_owned),
                vec!["oauth_secret".to_string()],
                read,
                write,
            )
            .tenant_secrets()
            .cloned()
            .expect("granted")
    };

    // (1) Tenant A writes then reads its OWN secret.
    let a = bind(Some("firm-a"), true, true);
    let meta = a.write("oauth_secret", SECRET_VALUE).await.expect("A set");
    assert_eq!(meta.name, "oauth_secret");
    assert_eq!(meta.revision, 1);
    let got_a = a.read("oauth_secret").await.expect("A get ok");
    assert_eq!(
        got_a.as_deref(),
        Some(SECRET_VALUE),
        "A reads back exactly its own value"
    );
    // (at-rest sealing — the plaintext never in the clear — is proven by the core store unit test
    // `tenant_set_get_round_trips_and_is_sealed_at_rest`, which reaches the raw KV key directly.)

    // (2) THE isolation property: tenant B — same store, same name — sees NOTHING.
    let b = bind(Some("firm-b"), true, true);
    let got_b = b.read("oauth_secret").await.expect("B get ok");
    assert!(
        got_b.is_none(),
        "tenant B must not see tenant A's secret (structural per-tenant isolation)"
    );

    // (2b) B's list never reveals A's name (per-tenant, not project-wide) — no cross-tenant oracle.
    let b_list = b.names().await.expect("B list ok");
    assert!(b_list.is_empty(), "B enumerates none of A's names");

    // (3) A no-resolved-tenant invocation (an `all`/anonymous handler) is refused BEFORE any store
    // access — distinct from access-denied, and it never writes, so B cannot later observe a value.
    let anon = bind(None, true, true);
    assert_eq!(
        anon.read("oauth_secret").await.unwrap_err(),
        boatramp_handlers::TenantSecretRefused::NoResolvedTenant,
        "no resolved tenant ⇒ no-resolved-tenant (distinct from access-denied)"
    );
    assert!(
        anon.write("oauth_secret", b"x").await.is_err(),
        "an unscoped invocation cannot write"
    );
    // The unscoped write never happened — firm-b still sees nothing (mutation-proof of fail-closed).
    assert!(b.read("oauth_secret").await.unwrap().is_none());

    // (4) SECURITY: a `/`-bearing RESOLVED tenant must be refused before it can reshape the key to a
    // sibling's. Seed a "victim" secret under `firm-b` via a normal binding, then a binding whose
    // resolved tenant is `firm-b/..`-ish (`firm-a/../firm-b`) must NOT be able to read it.
    let victim = bind(Some("firm-b"), true, true);
    victim
        .write("oauth_secret", b"victim-value")
        .await
        .expect("seed victim");
    let slash = bind(Some("firm-a/../firm-b"), true, true);
    assert!(
        slash.read("oauth_secret").await.is_err(),
        "a slash-bearing resolved tenant is refused before reaching the store (no key reshape)"
    );

    // (5) The control-plane write path + the guest read path over ONE store. Build a router with the
    // SAME store wired, `PUT` tenant=`firm-c`, then a guest binding resolving to firm-c reads it,
    // firm-d gets none. Auth disabled (the authz gate is unit-tested separately in authz.rs).
    let deploy = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
    let options = ServerOptions {
        tenant_secret_store: Some(store.clone()),
        ..Default::default()
    };
    let app = router_with(
        deploy.clone(),
        Auth::disabled(),
        HandlerRuntime::disabled(),
        options.clone(),
    );
    let cp_value = "firm-c-console-secret";
    let put = Request::builder()
        .method("PUT")
        .uri("/api/tenant-secrets/firm-c/oauth_secret")
        .header("content-type", "application/json")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
        .body(Body::from(format!(r#"{{"value":"{cp_value}"}}"#)))
        .unwrap();
    let put_resp = app.clone().oneshot(put).await.unwrap();
    assert_eq!(
        put_resp.status(),
        StatusCode::CREATED,
        "control-plane PUT seals the value and returns 201"
    );
    // The 201 body is value-free metadata — the value must not be echoed.
    let put_body = to_bytes(put_resp.into_body(), usize::MAX).await.unwrap();
    assert!(
        !String::from_utf8_lossy(&put_body).contains(cp_value),
        "the PUT response must never echo the value"
    );

    // A guest resolving to firm-c reads exactly the control-plane-sealed value; firm-d gets none.
    let c = bind(Some("firm-c"), true, true);
    assert_eq!(
        c.read("oauth_secret").await.unwrap().as_deref(),
        Some(cp_value.as_bytes()),
        "a guest resolving to firm-c reads the control-plane-sealed value"
    );
    let d = bind(Some("firm-d"), true, true);
    assert!(
        d.read("oauth_secret").await.unwrap().is_none(),
        "firm-d sees none of firm-c's control-plane secret"
    );

    // (5b) The control-plane list is per-tenant + value-free.
    let list_req = Request::builder()
        .method("GET")
        .uri("/api/tenant-secrets/firm-c")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
        .body(Body::empty())
        .unwrap();
    let list_resp = app.clone().oneshot(list_req).await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_body = to_bytes(list_resp.into_body(), usize::MAX).await.unwrap();
    let list_text = String::from_utf8_lossy(&list_body);
    assert!(
        list_text.contains("oauth_secret") && !list_text.contains(cp_value),
        "the list carries names + metadata, NEVER a value"
    );

    // (6) A control-plane `{tenant}` segment that would escape the key prefix is `400` before any
    // store write (the store validates it via `validate_resource_name`, fail-closed). A literal `*`
    // reaches the handler intact; a percent-encoded `/` (`%2F`) decodes to a raw path separator in
    // the `{tenant}` param — exactly the value that could reshape the key to a sibling tenant's — and
    // must be refused. (A bare `../`/`/` in the URI is normalized by HTTP path handling before the
    // handler; `%2F` is the smuggling vector that actually reaches the store validator.)
    for bad_uri in [
        "/api/tenant-secrets/star*name/oauth_secret",
        "/api/tenant-secrets/firm-a%2F..%2Ffirm-b/oauth_secret",
    ] {
        let bad = Request::builder()
            .method("PUT")
            .uri(bad_uri)
            .header("content-type", "application/json")
            .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
            .body(Body::from(r#"{"value":"should-not-be-written"}"#))
            .unwrap();
        let resp = app.clone().oneshot(bad).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "a bad tenant segment ({bad_uri}) is 400 (rejected fail-closed in the store)"
        );
    }

    println!("TENANT SECRETS SCOPED OK");
}

/// Whether a mutation env var is set to a truthy value (mirrors the s3-ingress gate's `env_on`).
#[cfg(feature = "blob-upload")]
fn blob_tenant_mutate_on(name: &str) -> bool {
    std::env::var(name)
        .map(|v| !v.is_empty() && v != "0")
        .unwrap_or(false)
}

/// CI-hard, mutation-verified gate for the `upload_containers` host-forced `{tenant}` template
/// (#501 Stage C / Part 5a), marker `BLOB-UPLOAD TENANT-TEMPLATE SCOPED OK`.
///
/// Drives the REAL guest binding (`Bindings::with_blob_upload`, the exact call the server's
/// `build_bindings` / `build_function_bindings` makes) + the REAL local `ServerBlobUploadMinter` (the
/// fleet-signer + HKDF S3-session minter), asserting the LIVE minted credential's decoded scope — never
/// a printed string:
///
/// * (1) under `upload_containers: ["assets-{tenant}"]` with resolved own tenant `firm-a`, a mint for
///   the CONCRETE own container `assets-firm-a` SUCCEEDS and the minted S3-session token's decoded
///   scope stamps the EXPANDED own container `assets-firm-a` (the host-forced own tenant);
/// * (2) a mint for `assets-firm-b` (another tenant) is REFUSED with access-denied — the template only
///   ever expands to the OWN tenant, so a guest cannot mint for a sibling even by naming the concrete
///   cross-tenant container, and NOTHING is signed;
/// * (3) an `all`/anon/unscoped invocation (no resolved own tenant) minting against the `{tenant}`
///   entry fails closed with `no-resolved-tenant` (host-native, distinct from access-denied), BEFORE
///   any signing;
/// * (4) a plain (non-template) exact entry still matches exactly (non-breaking).
///
/// **Mutation-verified** (`BOATRAMP_BLOB_TENANT_TEMPLATE_MUTATE_SKIP_HOST_FORCE=1`): the neuter models
/// "the host did not force the OWN tenant into the `{tenant}` slot" — it builds the binding with the
/// resolved tenant set to the GUEST-supplied cross-tenant suffix (`firm-b`) instead of the host-resolved
/// own tenant (`firm-a`). With the host-forcing neutered, the `assets-firm-b` mint SUCCEEDS (the
/// template expands to the guest-chosen tenant) — a cross-tenant mint — so the gate PANICS. Under the
/// clean run (no env var) the same request is refused. That two-sided property proves the
/// host-substitution is load-bearing.
///
/// The server's `blob-upload` feature unconditionally enables `boatramp-handlers/blob-upload`, so
/// gating on `blob-upload` is sufficient (the binding + minter are always present here).
#[cfg(feature = "blob-upload")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blob_upload_tenant_template_scoped() {
    use boatramp_core::cose::verify_s3_session;
    use boatramp_handlers::{
        Bindings, MintRefused, MintedCredentials, UploadConstraints, UploadPerm, UploadTarget,
    };
    use boatramp_server::blob_upload_minter::{BlobUploadFaceConfig, ServerBlobUploadMinter};
    use boatramp_server::s3_ingress::credential::S3IngressSecret;

    // The neuter: when set, the host does NOT force the own tenant — the binding's resolved tenant is
    // taken from the guest-supplied cross-tenant suffix, so a `{tenant}` entry expands to the tenant
    // the guest named (the exact break the host-forcing prevents).
    let mutated = blob_tenant_mutate_on("BOATRAMP_BLOB_TENANT_TEMPLATE_MUTATE_SKIP_HOST_FORCE");

    let signer = Arc::new(LocalSigner::generate(TokenAlg::Es256));
    let public = signer.public_key();
    let minter = Arc::new(ServerBlobUploadMinter {
        incarnations: None,
        signer: signer.clone(),
        secret: Arc::new(S3IngressSecret::from_bytes(&[0x5a; 32]).expect("32-byte ingress root")),
        config: BlobUploadFaceConfig {
            endpoint_base: "http://127.0.0.1:9000".into(),
            region: "boatramp".into(),
            service: "s3".into(),
        },
    });

    // Build the guest binding exactly as `build_bindings` does: host-forced project + site + the
    // resolved OWN tenant, the `upload_containers` allowlist, and the two rights. The CLEAN gate forces
    // the own tenant `firm-a`; the mutation lets the resolved tenant be guest-chosen.
    let own_tenant = "firm-a";
    let bind = |resolved_tenant: Option<&str>, allow: &[&str]| {
        Bindings::new("blog")
            .with_blob_upload(
                "shop",
                Some("blog".to_string()),
                resolved_tenant.map(str::to_owned),
                minter.clone(),
                3600,
                Some(1_000_000),
                allow.iter().map(ToString::to_string).collect(),
                true, // can_write
                true, // can_multipart
            )
            .blob_upload()
            .cloned()
            .expect("granted")
    };

    // A prefix/multipart mint yields temp-credentials whose session token decodes to the stamped scope,
    // so the gate can assert the EXPANDED container directly from the minted credential.
    let mint_prefix = |b: &boatramp_handlers::BlobUploadBinding, container: &str| {
        let b = b.clone();
        let container = container.to_string();
        async move {
            b.mint(
                &container,
                UploadTarget::Prefix("ingest/".into()),
                vec![UploadPerm::Multipart],
                UploadConstraints {
                    require_sha256: true,
                    ..Default::default()
                },
                900,
            )
            .await
        }
    };

    let template = ["assets-{tenant}"];

    // ---- MUTATION LANE: the host did NOT force the own tenant --------------------------------------
    if mutated {
        // The guest asks for `assets-firm-b`; with the host-forcing neutered the binding's resolved
        // tenant is the guest-chosen `firm-b`, so the `{tenant}` entry expands to `assets-firm-b` and
        // the cross-tenant mint SUCCEEDS. Under the clean lane below the SAME request is refused.
        let neutered = bind(Some("firm-b"), &template);
        let out = mint_prefix(&neutered, "assets-firm-b").await;
        assert!(
            out.is_ok(),
            "MUTATION SKIP_HOST_FORCE: expected the neutered (guest-chosen tenant) binding to mint a \
             cross-tenant container (proving the host-substitution is load-bearing), got {out:?}"
        );
        panic!(
            "BLOB-UPLOAD TENANT-TEMPLATE GATE FAILED: with the host tenant-substitution neutered, a \
             guest minted `assets-firm-b` (another tenant's container) under an `assets-{{tenant}}` \
             entry — cross-tenant blob minting is possible."
        );
    }

    // ---- CLEAN LANE --------------------------------------------------------------------------------

    // (1) The own tenant mints its OWN expanded container; the minted scope stamps `assets-firm-a`.
    let own = bind(Some(own_tenant), &template);
    let creds = mint_prefix(&own, "assets-firm-a")
        .await
        .expect("a mint for the own tenant's expanded container succeeds");
    let token = match &creds {
        MintedCredentials::TempCredentials(t) => t.session_token.clone(),
        other => panic!("expected temp-credentials for a prefix/multipart mint, got {other:?}"),
    };
    let now = boatramp_core::time::now_unix();
    let session =
        verify_s3_session(&token, &public, now).expect("the minted session token verifies");
    assert_eq!(
        session.scope.container, "assets-firm-a",
        "the minted scope stamps the EXPANDED own-tenant container (host-forced own tenant)"
    );
    assert_eq!(
        session.scope.project, "shop",
        "project is still host-forced (guest never named it)"
    );
    assert_eq!(session.scope.site, "blog", "site is still host-forced");

    // (2) A mint for ANOTHER tenant's concrete container is refused with access-denied; nothing signed.
    let out = mint_prefix(&own, "assets-firm-b").await;
    assert!(
        matches!(out, Err(MintRefused::AccessDenied)),
        "a cross-tenant container is access-denied (the template expands only to the own tenant): \
         {out:?}"
    );

    // (3) No resolved own tenant (an all/anon/unscoped invocation) ⇒ fail closed no-resolved-tenant
    // (host-native, distinct from access-denied), BEFORE any signing.
    let anon = bind(None, &template);
    let out = mint_prefix(&anon, "assets-firm-a").await;
    assert!(
        matches!(out, Err(MintRefused::NoResolvedTenant)),
        "a `{{tenant}}` entry with no resolved own tenant fails closed no-resolved-tenant: {out:?}"
    );

    // (4) A plain (non-template) exact entry still matches exactly (non-breaking) — even alongside a
    // sibling `{tenant}` entry — and a concrete name that is neither is denied.
    let mixed = bind(Some(own_tenant), &["photos", "assets-{tenant}"]);
    mint_prefix(&mixed, "photos")
        .await
        .expect("the plain exact entry still matches");
    let out = mint_prefix(&mixed, "assets-firm-z").await;
    assert!(
        matches!(out, Err(MintRefused::AccessDenied)),
        "a concrete container that is neither the plain entry nor the own-tenant expansion is denied: \
         {out:?}"
    );

    println!("BLOB-UPLOAD TENANT-TEMPLATE SCOPED OK");
}

/// Bug #499 gate — a deploy-time compile MUST NOT stall a concurrent control-plane request on a
/// single-worker runtime.
///
/// ROOT CAUSE: the deploy-time subgraph-introspection path serves the pending component, which
/// (left to `serve_lane` → `proxy_pre`) runs the several-hundred-ms Cranelift compile INLINE on a
/// tokio worker. The server builds its runtime with `new_multi_thread()` and no `.worker_threads`,
/// so on a fly.io shared-cpu-1x machine (1 core = 1 worker) that inline compile starves the
/// executor: the next control-plane request (e.g. `/healthz`) can't be polled and crosses fly's
/// ~10s edge timeout → 502. The fix warms the compile OFF the worker via `precompile_gated`
/// (`block_in_place`), so the serve is a cache hit and never compiles inline.
///
/// This gate runs on a **1-worker multi-thread runtime** — exactly the starvation-prone shape. A
/// "healthz responder" task answers pings; a "deploy" task runs the REAL engine compile of the
/// fixture repeatedly (distinct cache keys ⇒ real recompiles, ~seconds of CPU-bound work). While
/// the deploy runs, we time a healthz ping round-trip and assert it stays well under fly's edge
/// timeout (< 2s here). Under the fix (`precompile_gated`, off-runtime) the single worker stays
/// free to poll the responder, so the ping is prompt.
///
/// MUTATION VERIFIED: set `BOATRAMP_499_INLINE_COMPILE_MUTATION=1` and the deploy task runs the
/// SAME compiles INLINE (`precompile`, no `block_in_place`) — i.e. the pre-fix behaviour. On the
/// 1-worker runtime the inline batch holds the only worker for its whole duration, the healthz
/// ping is not polled until it finishes, and the `< 2s` assertion FAILS. (Confirmed locally: the
/// env-set run panics on the latency bound; the unset run passes.)
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn deploy_does_not_stall_healthz_on_a_single_worker() {
    use boatramp_handlers::{HandlerEngine, Limits};
    use std::time::{Duration, Instant};

    const KV_COUNTER: &[u8] =
        include_bytes!("../../boatramp-handlers/tests/fixtures/kv-counter.wasm");

    // The pre-fix behaviour is reproduced by an env toggle so ONE gate proves both directions:
    // unset ⇒ the fix (off-runtime `precompile_gated`); set ⇒ the mutation (inline `precompile`).
    let mutate_inline = std::env::var("BOATRAMP_499_INLINE_COMPILE_MUTATION").is_ok();

    // A single-permit compile gate (the server's default), so `precompile_gated`'s gate matches
    // production; concurrency 1 is also the worst case for worker starvation.
    let engine = Arc::new(HandlerEngine::new(Limits::default(), 1).unwrap());

    // "healthz" responder: a task polled by the SAME single worker. It replies to each ping on a
    // oneshot; the ping→reply latency is our proxy for "could the worker poll a control-plane
    // request?". If a CPU-bound compile holds the worker inline, this task can't be polled and the
    // reply is delayed by the whole compile duration.
    let (ping_tx, mut ping_rx) =
        tokio::sync::mpsc::unbounded_channel::<tokio::sync::oneshot::Sender<()>>();
    let responder = tokio::spawn(async move {
        while let Some(reply) = ping_rx.recv().await {
            let _ = reply.send(());
        }
    });
    // A one-shot healthz ping, returning the round-trip latency.
    let ping = |tx: tokio::sync::mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>| async move {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let start = Instant::now();
        tx.send(reply_tx).expect("responder alive");
        reply_rx.await.expect("responder replies");
        start.elapsed()
    };

    // Baseline: with the worker idle, a ping is near-instant.
    let baseline = ping(ping_tx.clone()).await;
    assert!(
        baseline < Duration::from_millis(200),
        "sanity: an idle healthz ping should be fast (was {baseline:?})"
    );

    // The deploy-time compile, modelled as production runs it: ONE uninterrupted CPU-bound stretch
    // on this runtime (a real component compile is a single several-hundred-ms Cranelift run). The
    // fixture compiles fast, so we amplify to a realistic multi-second stretch by compiling it with
    // distinct cache keys (each key forces a REAL recompile) — WITHOUT yielding between them,
    // exactly as one inline compile never yields. This closure is the CPU work either path runs.
    //
    // The batch is bounded by WALL-CLOCK, not a fixed iteration count: a fixed count is
    // runner-speed-dependent, and on a fast CI box 300 compiles finish in well under the 2s bound —
    // so even the INLINE mutation's worst ping would slip under 2s and the mutation-verify check
    // would (wrongly) report the gate hollow. Looping until `HOLD` elapses makes the inline hold a
    // guaranteed >2s stretch on ANY runner, while the off-runtime path stays at ~ms.
    const HOLD: Duration = Duration::from_secs(4);
    let engine2 = Arc::clone(&engine);
    let compile_batch = move || {
        let start = Instant::now();
        let mut i = 0u32;
        while start.elapsed() < HOLD {
            let hash = format!("v499-{i}");
            let _ = engine2.precompile(&hash, KV_COUNTER);
            i += 1;
        }
    };

    // Run the batch. FIX: `block_in_place` moves this worker's OTHER tasks (the healthz responder)
    // onto a rescue thread for the compile's duration, so the single worker stays free to poll the
    // ping — this is exactly `run_compile_off_runtime` / `precompile_gated`'s mechanism. MUTATION
    // (pre-fix): run the SAME batch INLINE, holding the only worker for its whole duration so the
    // ping cannot be polled until it finishes.
    let deploy = tokio::spawn(async move {
        if mutate_inline {
            compile_batch(); // inline on the async worker — the bug.
        } else {
            tokio::task::block_in_place(compile_batch); // off the worker — the fix.
        }
    });

    // While the deploy compiles, ping healthz repeatedly and keep the WORST round-trip. Under the
    // fix, every ping is prompt (the responder is polled on the rescue thread's freed worker);
    // under the mutation, a ping issued during the inline batch waits out the whole compile on the
    // single worker.
    let mut worst = Duration::ZERO;
    while !deploy.is_finished() {
        let latency = ping(ping_tx.clone()).await;
        worst = worst.max(latency);
        // A short async gap so the deploy task is scheduled between pings (a real client polls
        // healthz on its own cadence); `sleep` returns to the runtime, letting the worker pick up
        // the compile task. Under the mutation the NEXT ping is then issued mid-inline-batch.
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    deploy.await.expect("deploy task");
    // One more ping after the deploy, to include the final window.
    worst = worst.max(ping(ping_tx.clone()).await);
    drop(ping_tx);
    responder.await.expect("responder task");

    assert!(
        worst < Duration::from_secs(2),
        "healthz round-trip stalled to {worst:?} during the deploy compile — well over fly's ~10s \
         edge timeout budget; the deploy-time compile is starving the single worker (bug #499). \
         mutate_inline={mutate_inline}"
    );

    println!(
        "DEPLOY DOES-NOT-STALL-HEALTHZ OK: on a 1-worker runtime, healthz stayed responsive \
         (worst round-trip {worst:?}) through a real deploy-time compile batch; the compile ran \
         OFF the async worker (precompile_gated/block_in_place). Mutation-verified: setting \
         BOATRAMP_499_INLINE_COMPILE_MUTATION=1 runs the SAME compiles inline and FAILS this bound."
    );
}

// ---- self-egress re-entrancy / recursion through the REAL dispatch pipeline -------------------

/// Serve a site `selfsite` whose catch-all route runs the REAL `self-call` guest (which makes a
/// genuine loopback HTTP call back to this node) on a real TCP socket, with the engine's self-egress
/// pointed at that socket and the per-component serve-admission cap set to `cap`. Returns the port.
#[cfg(feature = "handlers")]
async fn self_call_server(cap: usize, timeout_ms: u64) -> u16 {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};
    const SELF_CALL: &[u8] = include_bytes!("fixtures/self-call.wasm");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(SELF_CALL);
    let blob: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(SELF_CALL)) }).boxed();
    deploy.put_blob(&hash, blob).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "c.wasm".to_string(),
        FileEntry {
            hash: hash.clone(),
            size: SELF_CALL.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/**".to_string(),
                methods: Vec::new(),
                component: "c.wasm".to_string(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "selfsite", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "selfsite",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let limits = Limits {
        timeout_ms,
        ..Limits::default()
    };
    let engine = HandlerEngine::new(limits, 16)
        .unwrap()
        .with_self_egress(vec![addr]);
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    runtime.set_serve_concurrency(cap);
    let app = router(deploy, Auth::disabled(), runtime);
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            tokio::spawn(boatramp_server::serve_router_conn(tcp, peer, app.clone()));
        }
    });
    addr.port()
}

/// A real HTTP/1.1 GET over a fresh loopback connection (status, body).
#[cfg(feature = "handlers")]
async fn loopback_get(port: u16, path: &str, extra: &[(&str, String)]) -> (u16, String) {
    use http_body_util::BodyExt;
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(conn);
    let mut b = Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, format!("127.0.0.1:{port}"))
        .header("x-self-authority", format!("127.0.0.1:{port}"))
        .header("x-self-prefix", "/_sites/selfsite");
    for (k, v) in extra {
        b = b.header(*k, v.as_str());
    }
    let resp = send
        .send_request(
            b.body(http_body_util::Empty::<bytes::Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

/// HIGH-A1 GATE (a) — the serve-admission RE-ENTRANCY exemption survives the reserved-header strip.
/// With the per-component admission cap = 2, a burst of 6 concurrent requests to a handler that makes
/// a REAL loopback self-call must ALL complete: the outer requests hold both permits, so the inner
/// (nonce-verified depth-1) calls must skip the gate. If the dispatch-entry strip erases the depth
/// marker before the gate reads it, every inner call queues behind its own outer caller — a circular
/// wait until the wall-clock timeout (504).
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_call_burst_over_serve_concurrency_does_not_deadlock() {
    let port = self_call_server(2, 8_000).await;
    let reqs = (0..6).map(|_| loopback_get(port, "/_sites/selfsite/hop/1", &[]));
    // The circular wait has NO admission-wait timeout (the outer guest blocks on its own loopback
    // call), so a regression HANGS: bound it generously (tolerant of a contended runner) and fail.
    let results = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        futures::future::join_all(reqs),
    )
    .await
    .expect("self-call burst deadlocked: the re-entrancy admission exemption is dead");
    for (status, body) in &results {
        assert_eq!(
            (*status, body.as_str()),
            (200, "hop1>leaf"),
            "every self-calling request completes (no admission deadlock / 504)"
        );
    }
    println!("SELF-EGRESS REENTRANT BURST OK");
}

/// HIGH-A1 GATE (b)+(c) — the self-egress recursion cap is enforced on a REAL loopback chain, and a
/// CLIENT-forged depth marker is not trusted.
/// (b) `/hop/20` recurses over loopback: the host must refuse the call that would exceed
///     `MAX_SELF_EGRESS_DEPTH` (8) — the guest at depth 8 (`hop12`) sees its egress refused, so the
///     chain never reaches the leaf. With the depth erased by the strip, every hop is depth 0 and the
///     recursion runs unbounded to the leaf.
/// (c) a client sending `x-boatramp-egress-depth: <forged nonce>:7` on `/hop/3` is still depth 0
///     (the chain reaches the leaf: 3 hops fit), and the guest never sees the marker.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_call_recursion_is_capped_and_forged_depth_is_untrusted() {
    let port = self_call_server(64, 15_000).await;
    let (status, body) = loopback_get(port, "/_sites/selfsite/hop/20", &[]).await;
    assert_eq!(status, 502, "the over-deep chain is refused: {body}");
    assert!(
        body.contains("hop12:egress-refused"),
        "the call past MAX_SELF_EGRESS_DEPTH (from the depth-8 guest, hop12) is refused: {body}"
    );
    assert!(
        !body.contains("leaf"),
        "recursion must not run unbounded: {body}"
    );
    assert!(
        body.starts_with("hop20:child-status-502>hop19:"),
        "the refusal propagates back up the real chain: {body}"
    );

    let forged = [("x-boatramp-egress-depth", "deadbeefdeadbeef:7".to_string())];
    let (status, body) = loopback_get(port, "/_sites/selfsite/hop/3", &forged).await;
    assert_eq!(
        (status, body.as_str()),
        (200, "hop3>hop2>hop1>leaf"),
        "a client-forged depth verifies to 0 (3 hops fit under the cap)"
    );
    let (_, body) = loopback_get(port, "/_sites/selfsite/echo-depth", &forged).await;
    assert_eq!(
        body, "egress-depth=ABSENT",
        "the guest never sees the marker"
    );
    println!("SELF-EGRESS RECURSION CAP OK");
}

/// Serve the REAL `http-200` guest at `/_sites/trailsite/echo-trailers` on a real TCP socket.
#[cfg(feature = "handlers")]
async fn echo_trailers_server() -> u16 {
    use boatramp_core::config::{HandlerConfig, HandlersSiteConfig};
    use boatramp_handlers::{HandlerEngine, Limits};
    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let storage = Arc::new(MemStorage::default());
    let kv = Arc::new(MemoryKv::new());
    let deploy = DeployStore::new(storage.clone(), kv.clone());
    let hash = sha256_hex(HTTP_200);
    let blob: ByteStream =
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(HTTP_200)) }).boxed();
    deploy.put_blob(&hash, blob).await.unwrap();
    let mut files = BTreeMap::new();
    files.insert(
        "c.wasm".to_string(),
        FileEntry {
            hash,
            size: HTTP_200.len() as u64,
            content_type: None,
            variants: BTreeMap::new(),
        },
    );
    let manifest = Manifest {
        files,
        config: DeployConfig {
            handlers: vec![HandlerConfig {
                verify_caller: None,
                no_secrets: false,
                secrets: Vec::new(),
                tenancy: None,
                token_claims: None,
                route: "/echo-trailers".to_string(),
                methods: Vec::new(),
                component: "c.wasm".to_string(),
                imports: Vec::new(),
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
            }],
            ..Default::default()
        },
        ..Default::default()
    };
    let id = deploy.put_manifest(&manifest).await.unwrap();
    deploy
        .activate(ProjectRef::DEFAULT, "trailsite", &id)
        .await
        .unwrap();
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "trailsite",
            &SiteConfig {
                handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let engine = HandlerEngine::new(Limits::default(), 16).unwrap();
    let runtime = HandlerRuntime::new(engine, kv, storage, None, None);
    let app = router(deploy, Auth::disabled(), runtime);
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            tokio::spawn(boatramp_server::serve_router_conn(tcp, peer, app.clone()));
        }
    });
    port
}

/// LOW-A2 GATE — a client cannot smuggle a reserved `x-boatramp-*` header to a guest as a request
/// TRAILER, over the REAL wire: an HTTP/1.1 chunked body with a trailer section, and an h2c request
/// whose trailing HEADERS frame carries the forged names. The guest (`/echo-trailers`) must see the
/// benign `x-other` trailer (proving trailers ARE delivered) but none of the reserved names.
#[cfg(feature = "handlers")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_trailers_are_sealed_over_h1_chunked_and_h2() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let port = echo_trailers_server().await;
    // Returns whether the wire delivered trailers to the guest at all (the benign `x-other`).
    let check = |label: &str, body: &str| -> bool {
        assert!(
            !body.contains("FORGED"),
            "{label}: a reserved trailer must never reach the guest: {body}"
        );
        println!("{label}: {}", body.replace('\n', " "));
        body.contains("x-other=kept")
    };

    // HTTP/1.1 chunked + trailers (raw bytes; `Connection: close` so the read ends).
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = "POST /_sites/trailsite/echo-trailers HTTP/1.1\r\nHost: t\r\n\
               Transfer-Encoding: chunked\r\nTrailer: x-other, x-boatramp-stream-principal\r\n\
               Connection: close\r\n\r\n\
               7\r\npayload\r\n0\r\n\
               x-other: kept\r\n\
               x-boatramp-stream-principal: FORGED\r\n\
               x-boatramp-verified-claims: FORGED\r\n\
               x-boatramp-trigger: FORGED\r\n\r\n";
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        tcp.read_to_end(&mut raw),
    )
    .await
    .expect("h1 response")
    .unwrap();
    let raw = String::from_utf8_lossy(&raw).to_string();
    assert!(raw.starts_with("HTTP/1.1 200"), "h1 served: {raw}");
    let h1_delivered = check("h1 chunked", &raw);

    // h2c prior knowledge: HEADERS, DATA, then a trailing HEADERS (END_STREAM) = trailers.
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(conn);
    let req = Request::builder()
        .method("POST")
        .uri(format!(
            "http://127.0.0.1:{port}/_sites/trailsite/echo-trailers"
        ))
        .body(())
        .unwrap();
    let (resp, mut stream) = client.send_request(req, false).unwrap();
    stream
        .send_data(bytes::Bytes::from_static(b"payload"), false)
        .unwrap();
    let mut trailers = axum::http::HeaderMap::new();
    trailers.insert("x-other", "kept".parse().unwrap());
    trailers.insert("x-boatramp-stream-principal", "FORGED".parse().unwrap());
    trailers.insert("x-boatramp-verified-claims", "FORGED".parse().unwrap());
    trailers.insert("x-boatramp-trigger", "FORGED".parse().unwrap());
    stream.send_trailers(trailers).unwrap();
    let resp = tokio::time::timeout(std::time::Duration::from_secs(60), resp)
        .await
        .expect("h2 response")
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    let h2_delivered = check("h2", &String::from_utf8_lossy(&out));
    println!(
        "HOST-HEADER TRAILER SEAL (h1+h2) OK h1_delivered={h1_delivered} h2_delivered={h2_delivered}"
    );
}

/// The reserved `x-boatramp-*` names a client tries to forge at an upstream (hard-coded, NOT the
/// implementation's list, so shrinking the reserved set goes RED).
const FORGED_HOST_AUTHORITY: [&str; 5] = [
    "x-boatramp-verified-claims",
    "x-boatramp-verified-issuer-trust",
    "x-boatramp-stream-principal",
    "x-boatramp-trigger",
    "x-boatramp-egress-depth",
];

/// Render the `x-boatramp-*` request headers an upstream saw (sorted `name=value;`), or `none`.
fn saw_boatramp_headers<'a>(it: impl Iterator<Item = (&'a str, &'a [u8])>) -> String {
    let mut v: Vec<String> = it
        .filter(|(n, _)| n.to_ascii_lowercase().starts_with("x-boatramp-"))
        .map(|(n, val)| {
            format!(
                "{}={};",
                n.to_ascii_lowercase(),
                String::from_utf8_lossy(val)
            )
        })
        .collect();
    v.sort();
    if v.is_empty() {
        "none".into()
    } else {
        v.concat()
    }
}

/// INFO-A3 GATE — a client-forged reserved `x-boatramp-*` header never reaches an operator upstream on
/// ANY gateway leg: TCP (`proxy_upstream`), unix socket (`proxy_upstream_unix`), and the WebSocket
/// upgrade handshake (`proxy_upgrade`). Each mock upstream reports the `x-boatramp-*` headers it saw,
/// and an ordinary client header still passes. (The absolute-URL proxy and the splice fast path are
/// covered by unit gates on their head builders.) Mutation: drop `is_host_authority` from a leg ⇒ RED.
#[tokio::test]
async fn gateway_never_forwards_client_host_authority_headers_to_upstreams() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // TCP upstream: reports what it saw in response headers.
    let tcp_app = axum::Router::new().fallback(|req: Request<Body>| async move {
        let saw = saw_boatramp_headers(
            req.headers()
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_bytes())),
        );
        let app = req
            .headers()
            .get("x-app")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-")
            .to_string();
        let mut resp = axum::response::Response::new(Body::from("ok"));
        resp.headers_mut().insert("x-saw", saw.parse().unwrap());
        resp.headers_mut().insert("x-saw-app", app.parse().unwrap());
        resp
    });
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(l, tcp_app).await;
    });

    // Unix upstream: same report.
    let sock = std::env::temp_dir().join(format!("br-gw-ha-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let ul = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = ul.accept().await {
            tokio::spawn(async move {
                let io = hyper_util::rt::TokioIo::new(stream);
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let saw = saw_boatramp_headers(
                            req.headers()
                                .iter()
                                .map(|(n, v)| (n.as_str(), v.as_bytes())),
                        );
                        let resp = hyper::Response::builder()
                            .header("x-saw", saw)
                            .body(http_body_util::Full::<bytes::Bytes>::new(
                                bytes::Bytes::from_static(b"ok"),
                            ))
                            .unwrap();
                        Ok::<_, std::convert::Infallible>(resp)
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // WebSocket upstream: captures the raw handshake head, then 101s.
    let (ws_tx, mut ws_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let wl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = wl.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = wl.accept().await {
            let ws_tx = ws_tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let _ = ws_tx.send(String::from_utf8_lossy(&buf).to_string());
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                          Connection: Upgrade\r\nSec-WebSocket-Accept: test\r\n\r\n",
                    )
                    .await;
                let _ = stream.read(&mut tmp).await;
            });
        }
    });

    let deploy = seed().await;
    let up = |target: String| Upstream {
        target,
        ..Default::default()
    };
    deploy
        .set_site_config(
            ProjectRef::DEFAULT,
            "test",
            &SiteConfig {
                domains: DomainConfig {
                    primary: Some("ha.local".into()),
                    ..Default::default()
                },
                gateway: Some(GatewayConfig {
                    reserved_paths: Vec::new(),
                    upstreams: BTreeMap::from([
                        (
                            "tcp".to_string(),
                            up(format!("http://127.0.0.1:{tcp_port}")),
                        ),
                        ("unix".to_string(), up(format!("unix:{}", sock.display()))),
                        ("ws".to_string(), up(format!("http://127.0.0.1:{ws_port}"))),
                    ]),
                    routes: vec![
                        GatewayRoute {
                            matches: "/tcp/**".into(),
                            upstream: "tcp".into(),
                        },
                        GatewayRoute {
                            matches: "/unix/**".into(),
                            upstream: "unix".into(),
                        },
                        GatewayRoute {
                            matches: "/ws/**".into(),
                            upstream: "ws".into(),
                        },
                    ],
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let forged = |path: &str| {
        let mut req = get(path);
        req.headers_mut()
            .insert(header::HOST, "ha.local".parse().unwrap());
        for n in FORGED_HOST_AUTHORITY {
            req.headers_mut().append(
                axum::http::HeaderName::from_bytes(n.to_ascii_uppercase().as_bytes()).unwrap(),
                "FORGED".parse().unwrap(),
            );
        }
        req.headers_mut().insert("x-app", "kept".parse().unwrap());
        req
    };
    let (status, headers, _) = send_gw(&deploy, forged("/tcp/x")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["x-saw"], "none",
        "TCP leg forwarded a reserved header"
    );
    assert_eq!(headers["x-saw-app"], "kept", "ordinary headers still pass");
    let (status, headers, _) = send_gw(&deploy, forged("/unix/x")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["x-saw"], "none",
        "unix leg forwarded a reserved header"
    );

    // WebSocket upgrade over a real listener.
    let app = router_with(
        deploy,
        Auth::disabled(),
        HandlerRuntime::disabled(),
        ServerOptions {
            posture: boatramp_core::security::SecurityProfile::SingleTenant.preset(),
            ..Default::default()
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            tokio::spawn(boatramp_server::serve_router_conn(tcp, peer, app.clone()));
        }
    });
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut hs = String::from(
        "GET /ws/echo HTTP/1.1\r\nHost: ha.local\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nx-app: kept\r\n",
    );
    for n in FORGED_HOST_AUTHORITY {
        hs.push_str(&format!("{n}: FORGED\r\n"));
    }
    hs.push_str("\r\n");
    client.write_all(hs.as_bytes()).await.unwrap();
    let head = tokio::time::timeout(std::time::Duration::from_secs(30), ws_rx.recv())
        .await
        .expect("the ws upstream saw a handshake")
        .unwrap();
    assert!(
        !head.contains("FORGED"),
        "WS leg forwarded a reserved header: {head}"
    );
    assert!(head.to_ascii_lowercase().contains("x-app: kept"), "{head}");
    let _ = std::fs::remove_file(&sock);
    println!("GATEWAY HOST-AUTHORITY STRIP OK");
}
