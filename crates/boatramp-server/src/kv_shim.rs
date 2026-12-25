//! The compute **kv-shim** (PLAN-compute-bindings) — the key/value analogue of the
//! [`sql_shim`](crate::sql_shim) / [`blob_shim`](crate::blob_shim), symmetric with them end to end.
//!
//! An opaque compute workload (container / micro-VM) cannot import the WASI `wasi:keyvalue` host
//! interface a handler uses. This shim gives it the *same* per-site-scoped [`KvStore`] namespace over
//! a plain HTTP wire: a single per-node endpoint exposing `GET`/`PUT`/`DELETE` on `{KV_URL}/{*key}`
//! (the handler's DEFAULT/unnamed bucket) and on `{KV_URL}/b/{bucket}/{*key}` (a NAMED bucket), so an
//! off-the-shelf HTTP client in the guest reads/writes exactly the keys a `wasi:keyvalue` handler for
//! the same `(project, site)` sees — under `hkv/{project-qualified-site}/{key}` (default bucket) or
//! `hkv/{project-qualified-site}/{bucket}/{key}` (named), the SAME [`KvStore`] (the node's one
//! control-plane store, `inner.kv`) the host binding reads/writes. A handler and a native worker
//! therefore share ONE key/value namespace.
//!
//! ## Why two routes, not blob's single `{container}` segment
//!
//! `wasi:keyvalue`'s `store.open("")` is the handler's DEFAULT bucket and composes NO extra path
//! segment (`hkv/{site}/{key}`); `wasi:blobstore` has no such default — every blob object lives in
//! SOME named container, so the blob-shim's single `{container}/{*key}` route always has one. Reusing
//! that shape for kv would force every default-bucket key one segment deeper than the handler's
//! (`hkv/{site}/default/{key}` ≠ `hkv/{site}/{key}`), breaking the shared-namespace guarantee for the
//! common (unnamed) case. So the kv-shim routes the default bucket through the bare `{*key}` path and
//! reserves `/b/{bucket}/{*key}` for an explicitly named one.
//!
//! ## Isolation (mirrors the sql/blob-shim's token→resolved-scope model)
//!
//! Requests authenticate with `Authorization: Bearer <token>`; the token maps to a [`KvScope`]
//! **already resolved for exactly one `project/site`** (the same `inner.kv` store + `hkv/{qualified-
//! site}/` prefix a handler gets). The SITE is carried by the TOKEN's stored `site_prefix`, NEVER by a
//! client-supplied or guessable field, so a workload is structurally incapable of naming another
//! tenant's site — exactly like the WASI handler. A `--bind kv:<name>` token is additionally bound to
//! one bucket (a request naming a DIFFERENT bucket is rejected); a bare `--bind kv` token is site-wide
//! (any bucket — including the default — is reachable). Unlike the blob-shim's object keys (which
//! address a real filesystem/object-store key hierarchy and so need a `..`-escape screen), a
//! [`KvStore`] key is an OPAQUE flat string with no path semantics: `hkv/{site}/{bucket}/{key}`
//! composed as one literal string can never "escape" its site/bucket prefix regardless of what
//! characters `key` contains, so there is no analogous traversal screen here — the control-plane
//! store (SlateDB / SQL / in-memory) never interprets `/` in a key as a path separator. The token is
//! boatramp-minted (HMAC over the per-node secret — persisted sealed, so a running replica's token
//! survives a node restart), instance-scoped, and revoked when its replica stops; no long-lived
//! credential ever enters the guest.
//!
//! ## Network posture (listener bind)
//!
//! The listener binds the **host the operator names in `compute.kv_shim_url`** — the compute
//! bridge-gateway IP / loopback that makes it reachable from the guests — via [`crate::shim_bind_addr`],
//! NEVER all interfaces on its own. This is a token-gated DATA plane over the whole `hkv/{site}/`
//! namespace (the SAME control-plane store every site's metadata and every OTHER handler's keyvalue
//! data lives in) whose per-replica token is injected into an often-untrusted guest env, so it MUST NOT
//! be reachable off-node: operators point `kv_shim_url` at the bridge gateway (or loopback), never a
//! public address. (An explicit `0.0.0.0` in the URL is honored as the operator's own choice.)
//!
//! ## Shared data-plane keying (the `default`-project collision is CLOSED, not inherited)
//!
//! Like the blob/sql-shims, this shim treats the compute WORKLOAD's name as the site identity:
//! `qualified_site = ProjectRef::new(project).qualified(workload)`. [`ProjectRef::qualified`] is
//! unconditionally two-segment (`{project}/{base}`) for EVERY project INCLUDING the reserved
//! `default` (`default/{base}`) — the pre-`v0.31.0` bare-default branch (`qualified(DEFAULT, x) ==
//! x`) is gone — and project creation separately refuses the name `default` (both Finding 8 fixes;
//! see `ProjectRef::qualified`'s own `qualified_is_two_segment_for_every_project_including_default`
//! test and the `DEFAULT-SCOPE DISJOINTNESS`/`RESERVATION` CI gates). So a `default`-project
//! workload can never alias a named project's `hkv/` subtree: `default.qualified("acme")` is
//! `"default/acme"`, never bare `"acme"`, and is prefix-disjoint from the real project `acme`'s own
//! `"acme/…"` scope. The one sharing this composition DOES imply — by design, not a flaw — is that
//! a compute workload and a `wasi:keyvalue` handler SITE that happen to share the same name under
//! the same project see the IDENTICAL `hkv/{project}/{name}/` subtree; that is the shared-namespace
//! property this shim exists to provide.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use boatramp_core::compute::{
    BindingKind, ComputeBinding, ComputeBindingResolver, SurfaceContribution,
};
use boatramp_core::kv::{KvError, KvStore};
use boatramp_core::project::{ProjectRef, validate_key_segment};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

/// Default per-value PUT ceiling (1 MiB — [`KvStore`] is documented for "small values") when the
/// operator sets no `compute.kv_shim_max_value_bytes`. Bounds a single write so a compromised/buggy
/// guest cannot exhaust the control-plane store with one unbounded PUT. `0` (operator-configured) =
/// unlimited.
pub const DEFAULT_MAX_VALUE_BYTES: u64 = 1024 * 1024;

/// A token-resolved kv capability: the node's [`KvStore`], the key prefix the token is confined to
/// (`hkv/{project-qualified-site}/` — host-stamped, never client-supplied), and the one bucket it may
/// touch when the binding named one.
#[derive(Clone)]
struct KvScope {
    store: Arc<dyn KvStore>,
    /// `hkv/{project-qualified-site}/` — the EXACT per-site prefix a `wasi:keyvalue` handler for this
    /// `(project, site)` is confined to (see `Bindings::with_keyvalue`).
    site_prefix: String,
    /// The one bucket a `--bind kv:<name>` token is bound to, or `None` for a site-wide `--bind kv`
    /// token (which may address any bucket, or none, WITHIN the site).
    bucket: Option<String>,
}

/// The token → (scope, incarnation binding it was minted under) registry.
type Registry = HashMap<[u8; 32], (KvScope, crate::shim_token::ShimBinding)>;

/// The shim's token → resolved [`KvScope`] registry, shared with the HTTP handlers.
///
/// The registry is keyed on `SHA-256(salt ∥ token)`, never the raw bearer token, so token ADMISSION
/// (the `HashMap` key compare) is timing-safe — see [`crate::blob_shim::BlobShim`] for the identical
/// rationale.
#[derive(Clone)]
pub struct KvShim {
    registry: Arc<RwLock<Registry>>,
    salt: [u8; 32],
    /// Per-value PUT ceiling in bytes (`0` = unlimited); a larger write is refused `413`.
    max_value_bytes: u64,
}

impl Default for KvShim {
    fn default() -> Self {
        Self::new()
    }
}

impl KvShim {
    /// A fresh, empty shim with a per-instance random admission salt and the default per-value PUT
    /// ceiling ([`DEFAULT_MAX_VALUE_BYTES`]).
    pub fn new() -> Self {
        let mut salt = [0u8; 32];
        // A failed RNG only weakens the (defense-in-depth) salt to zero — admission stays timing-safe
        // because the key is still a preimage-resistant hash of a 256-bit secret token.
        let _ = getrandom::getrandom(&mut salt);
        Self {
            registry: Arc::new(RwLock::new(HashMap::new())),
            salt,
            max_value_bytes: DEFAULT_MAX_VALUE_BYTES,
        }
    }

    /// Set the per-value PUT ceiling (`0` = unlimited). Builder used by [`spawn_kv_shim`].
    pub fn with_max_value_bytes(mut self, max_value_bytes: u64) -> Self {
        self.max_value_bytes = max_value_bytes;
        self
    }

    /// The registry key for a bearer `token`: `SHA-256(salt ∥ token)`.
    fn key(&self, token: &str) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.salt);
        hasher.update(token.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(&hasher.finalize());
        out
    }

    /// Register a bearer `token` for an already-resolved, site-scoped `scope`.
    /// Idempotent: re-registering the same token replaces the mapping.
    async fn register(&self, token: &str, scope: KvScope, binding: crate::shim_token::ShimBinding) {
        let key = self.key(token);
        self.registry.write().await.insert(key, (scope, binding));
    }

    /// Drop a token when its workload replica is torn down.
    async fn deregister(&self, token: &str) {
        let key = self.key(token);
        self.registry.write().await.remove(&key);
    }

    /// Resolve a presented bearer `token` to its [`KvScope`], or `None` for a missing or
    /// unknown/mismatched token (fail-closed authentication — anti-hollow gate case ii). The
    /// `admit_unmatched` mutation seam admits a missing/unknown token to SOME registered scope —
    /// exactly the breach the gate must catch; it is compiled out of every shipped build.
    async fn authenticate(&self, token: Option<&str>) -> Option<KvScope> {
        let reg = self.registry.read().await;
        if let Some(t) = token
            && let Some((scope, binding)) = reg.get(&self.key(t)).cloned()
        {
            drop(reg);
            // Admitted only while the token's project still has the incarnation it was minted
            // under (see `crate::shim_token`).
            return binding.still_current().await.then_some(scope);
        }
        if kv_mutation().as_deref() == Some("admit_unmatched") {
            return reg.values().next().map(|(scope, _)| scope.clone());
        }
        None
    }

    /// The axum router: the default-bucket `{GET,PUT,DELETE} /{*key}` plus the named-bucket
    /// `{GET,PUT,DELETE} /b/{bucket}/{*key}`. Mount it on a node-internal listener (see
    /// [`spawn_kv_shim`]).
    pub fn router(&self) -> Router {
        Router::new()
            .route(
                "/b/{bucket}/{*key}",
                get(get_named).put(put_named).delete(delete_named),
            )
            .route(
                "/{*key}",
                get(get_default).put(put_default).delete(delete_default),
            )
            .with_state(self.clone())
    }
}

/// Resolves a workload's `kv` [`ComputeBinding`]s to a shim endpoint + credential injected into the
/// guest env. Holds the node's single [`KvStore`] — unlike the sql/blob shims, kv has no PER-PROJECT
/// backend to look up; every site shares the SAME control-plane store, namespaced by key prefix — the
/// shim registry, the guest-reachable shim base URL, and a per-node secret used to derive a token that
/// is **deterministic** (recomputable at release / re-register without persisting it) yet
/// **unguessable** (keyed by the secret). The direct analogue of
/// [`crate::blob_shim::BlobShimResolver`].
pub struct KvShimResolver {
    store: Arc<dyn KvStore>,
    shim: KvShim,
    base_url: String,
    tokens: crate::shim_token::ShimTokens,
}

impl KvShimResolver {
    /// `base_url` is the shim URL reachable from the guest; `secret` is a per-node random used only
    /// to key the token derivation.
    pub fn new(store: Arc<dyn KvStore>, shim: KvShim, base_url: String, secret: [u8; 32]) -> Self {
        Self {
            store,
            shim,
            base_url,
            tokens: crate::shim_token::ShimTokens::new(secret),
        }
    }

    /// The token key is the node's persisted one, so a running replica's token can be
    /// re-registered after a node restart ([`ComputeBindingResolver::reregister`]).
    #[must_use]
    pub fn with_persisted_token_key(mut self) -> Self {
        self.tokens.set_persistent();
        self
    }

    /// Mix each project's INCARNATION (read from `kv`) into the tokens this resolver mints, so a
    /// project deleted and created again never re-issues the earlier project's token (see
    /// [`crate::shim_token`]).
    #[must_use]
    pub fn with_incarnations(mut self, kv: Arc<dyn boatramp_core::kv::KvStore>) -> Self {
        self.tokens.set_incarnations(kv);
        self
    }

    /// The [`KvScope`] for a `kv` binding on this `(project, workload)`: the SAME store +
    /// `hkv/{qualified-site}/` prefix the `wasi:keyvalue` host binding resolves, with the workload
    /// name standing in as the site identity (exactly as the sql/blob-shims treat the workload name
    /// as their site). A `--bind kv:<name>` additionally binds the one named bucket; an invalid
    /// bucket name fails closed (`None` returned ⇒ the binding is skipped). Pure given the provider,
    /// so the convention is unit-testable.
    fn scope(&self, project: &str, workload: &str, binding: &ComputeBinding) -> Option<KvScope> {
        // The bucket, when named (`--bind kv:<name>`), must be a safe single segment — reject
        // separators/control chars at resolve time (fail closed), mirroring the blob-shim's
        // `validate_key_segment("container", …)` choke point.
        let bucket = if binding.name.is_empty() {
            None
        } else {
            if validate_key_segment("bucket", &binding.name).is_err() {
                tracing::warn!(
                    %project, %workload, name = %binding.name,
                    "kv binding: invalid bucket name; binding skipped"
                );
                return None;
            }
            Some(binding.name.clone())
        };
        let qualified_site = ProjectRef::new(project).qualified(workload);
        Some(KvScope {
            store: self.store.clone(),
            site_prefix: format!("hkv/{qualified_site}/"),
            bucket,
        })
    }
}

#[async_trait::async_trait]
impl ComputeBindingResolver for KvShimResolver {
    async fn resolve(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
    ) -> Vec<(String, String)> {
        let mut env = Vec::new();
        for binding in bindings {
            if binding.kind != BindingKind::Kv {
                continue;
            }
            let Some(scope) = self.scope(project, workload, binding) else {
                continue;
            };
            let (token, shim_binding) = self.tokens.mint(project, workload, replica, binding).await;
            self.shim.register(&token, scope, shim_binding).await;
            let url_env = binding.url_env();
            env.push((url_env.clone(), self.base_url.clone()));
            env.push((format!("{url_env}_AUTH_TOKEN"), token));
        }
        env
    }

    async fn contribute(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
        _env: &std::collections::BTreeMap<String, String>,
    ) -> SurfaceContribution {
        // PLAN-compute-managed-resources Phase 3: contribute the `{{kv.url}}` / `{{kv.token}}`
        // template namespace alongside the back-compat `BOATRAMP_KV_URL`(+`_AUTH_TOKEN`) defaults.
        // The token is the SAME registry-backed HMAC bearer `resolve` mints, registered here — so
        // it is already revoked-on-stop by `release` (deregister); a node restart keeps it only for
        // the running replica it was minted for (`reregister`): it is NOT a stateless, replica-
        // outliving credential. Exposing it as a var simply lets the operator place it in whatever
        // env var an off-the-shelf client reads.
        let mut out = SurfaceContribution::default();
        let kv_bindings: Vec<&ComputeBinding> = bindings
            .iter()
            .filter(|b| b.kind == BindingKind::Kv)
            .collect();
        let single = kv_bindings.len() == 1;
        for binding in kv_bindings {
            let Some(scope) = self.scope(project, workload, binding) else {
                continue;
            };
            let (token, shim_binding) = self.tokens.mint(project, workload, replica, binding).await;
            self.shim.register(&token, scope, shim_binding).await;
            let url_env = binding.url_env();
            out.defaults.push((url_env.clone(), self.base_url.clone()));
            out.defaults
                .push((format!("{url_env}_AUTH_TOKEN"), token.clone()));
            // Bare `kv.*` for the sole / empty-name binding; `kv.<name>.*` for a named one (mirrors
            // the sql surface so a `--bind kv:cache` answers both `{{kv.url}}` and `{{kv.cache.url}}`).
            if binding.name.is_empty() || single {
                out.vars.insert("kv.url".to_string(), self.base_url.clone());
                out.vars.insert("kv.token".to_string(), token.clone());
            }
            if !binding.name.is_empty() {
                out.vars
                    .insert(format!("kv.{}.url", binding.name), self.base_url.clone());
                out.vars
                    .insert(format!("kv.{}.token", binding.name), token.clone());
            }
        }
        out
    }

    fn token_key_fingerprint(&self) -> Option<String> {
        self.tokens.fingerprint()
    }

    async fn reregister(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
    ) -> boatramp_core::compute::Reregistration {
        use boatramp_core::compute::Reregistration;
        let mut out = Reregistration::NotMine;
        for binding in bindings {
            if binding.kind != BindingKind::Kv {
                continue;
            }
            match self
                .tokens
                .reregister(project, workload, replica, binding)
                .await
            {
                crate::shim_token::Reregister::Current => {
                    out = out.combine(Reregistration::Current);
                }
                crate::shim_token::Reregister::Lost => {
                    out = out.combine(Reregistration::NeedsRelaunch);
                }
                crate::shim_token::Reregister::Mint(token, shim_binding) => {
                    let Some(scope) = self.scope(project, workload, binding) else {
                        continue;
                    };
                    self.shim.register(&token, scope, shim_binding).await;
                    out = out.combine(Reregistration::Restored);
                }
            }
        }
        out
    }

    async fn release(
        &self,
        project: &str,
        workload: &str,
        replica: u32,
        bindings: &[ComputeBinding],
    ) {
        for binding in bindings {
            if binding.kind == BindingKind::Kv {
                self.shim
                    .deregister(
                        &self
                            .tokens
                            .release(project, workload, replica, binding)
                            .await,
                    )
                    .await;
            }
        }
    }
}

/// Activate the compute kv-shim: bind its listener and build the resolver to hand the compute
/// reconcile. `shim_url` is the guest-reachable base URL (e.g. `http://10.0.0.1:8084`, or the docker
/// bridge gateway); the shim binds the **host:port the URL names** — the compute bridge-gateway IP /
/// loopback the operator configured — NOT all interfaces (see [`crate::shim_bind_addr`]).
/// `max_value_bytes` caps a single PUT (`None` ⇒ [`DEFAULT_MAX_VALUE_BYTES`]; `Some(0)` ⇒ unlimited).
/// Returns `None` — the feature stays off — when there is no kv store, no `shim_url`, or the host:port
/// does not resolve / bind. The direct analogue of [`crate::blob_shim::spawn_blob_shim`].
pub async fn spawn_kv_shim(
    kv: Option<Arc<dyn KvStore>>,
    shim_url: Option<String>,
    max_value_bytes: Option<u64>,
    token_key: Option<[u8; 32]>,
) -> Option<Arc<dyn ComputeBindingResolver>> {
    let kv = kv?;
    let base_url = shim_url?;
    let Some(bind) = crate::shim_bind_addr(&base_url) else {
        tracing::warn!(%base_url, "compute.kv_shim_url has no resolvable host:port; kv bindings disabled");
        return None;
    };
    let Some(secret) = crate::shim_token::secret_or_random(token_key) else {
        tracing::error!("getrandom failed; kv bindings disabled");
        return None;
    };
    let shim =
        KvShim::new().with_max_value_bytes(max_value_bytes.unwrap_or(DEFAULT_MAX_VALUE_BYTES));
    let router = shim.router();
    match crate::shim_port::claim("kv-shim", bind).await {
        Ok(listener) => {
            // TCP_NODELAY: the shim serves small control responses (GET/PUT/DELETE) to the guest's
            // `kv` binding over keep-alive; Nagle would add a ~40 ms delayed-ACK stall to each.
            // Mirrors the sql/blob-shims. See `disable_nagle`.
            use axum::serve::ListenerExt;
            let listener = listener.tap_io(crate::disable_nagle);
            tokio::spawn(async move {
                if let Err(err) = axum::serve(listener, router).await {
                    tracing::error!(error = %err, "compute kv-shim listener exited");
                }
            });
            tracing::info!(%bind, %base_url, "compute kv-shim listening");
        }
        Err(why) => {
            // Fail closed: a workload bound to kv is not launched while the port is not held
            // (whoever holds it would receive the workload's token).
            tracing::error!(%bind, %why, "compute kv-shim: port not held; kv-bound workloads wait");
            return Some(Arc::new(crate::shim_port::Unavailable::new(
                boatramp_core::compute::BindingKind::Kv,
                why,
            )));
        }
    }
    // The store is the control plane's: each project's incarnation is mixed into its tokens.
    let mut resolver =
        KvShimResolver::new(kv.clone(), shim, base_url, secret).with_incarnations(kv);
    if token_key.is_some() {
        resolver = resolver.with_persisted_token_key();
    }
    Some(Arc::new(resolver))
}

// ---- the enforced authorization + key-composition decision -------------------

/// A fail-closed refusal from [`authorize`]. Distinct, greppable categories — never collapsed —
/// each mapped to a status by [`IntoResponse`].
#[derive(Debug)]
enum Denied {
    /// Missing or unknown/mismatched bearer token (gate case ii) → 401.
    Unauthenticated,
    /// A bucket-bound token named a DIFFERENT bucket (gate case i) → 403.
    CrossBucket,
    /// The requested bucket is not a safe single path segment → 400.
    BadBucket(String),
}

impl IntoResponse for Denied {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthenticated => (
                StatusCode::UNAUTHORIZED,
                "missing or unknown bearer token\n",
            )
                .into_response(),
            Self::CrossBucket => (
                StatusCode::FORBIDDEN,
                "bucket not permitted by this token's scope\n",
            )
                .into_response(),
            Self::BadBucket(e) => {
                (StatusCode::BAD_REQUEST, format!("invalid bucket: {e}\n")).into_response()
            }
        }
    }
}

/// **THE single enforced authorization + key-composition decision** (mirrors the blob-shim's
/// `authorize` / the egress gate's `tcp_connect_decision`): every HTTP method handler resolves its
/// target through here, so the TESTED code is the ENFORCED code. Given the token-resolved `scope`
/// (`None` ⇒ the bearer was missing/unknown) and the client-named `requested` bucket (`None` for the
/// bare default-bucket route, `Some(name)` for `/b/{name}/…`), return the backend plus the FINAL
/// storage key — `hkv/{project-qualified-site}/{key}` for the default bucket, or
/// `hkv/{project-qualified-site}/{bucket}/{key}` for a named one — or a fail-closed [`Denied`].
///
/// The SITE is taken ONLY from `scope.site_prefix` (token-bound), never from any client field, so
/// **cross-site is structurally impossible**. A bucket-bound token's bare route resolves to ITS OWN
/// bucket (so a `--bind kv:<name>` token needs no `/b/` path at all to reach its bucket); a site-wide
/// token's bare route resolves to the TRUE default (unnamed) bucket, matching the handler's
/// `store.open("")`. The two anti-hollow mutation seams (test / `compute-kv-shim-gate-mutation` only,
/// compiled out of ships) each neuter ONE enforced check so the CI gate can prove it load-bearing:
/// `allow_cross_bucket` drops the bucket bind (i), and `admit_unmatched` (in
/// [`KvShim::authenticate`]) admits an unmatched token (ii).
fn authorize(
    scope: Option<&KvScope>,
    requested: Option<&str>,
    key: &str,
) -> Result<(Arc<dyn KvStore>, String), Denied> {
    // (ii) authentication: no resolved scope ⇒ fail closed.
    let scope = scope.ok_or(Denied::Unauthenticated)?;
    // (i) cross-bucket: a bucket-bound token admits ONLY its own bucket. The site is already fixed
    // by `scope.site_prefix`, so this is the only client-named dimension.
    if let Some(bound) = scope.bucket.as_deref()
        && let Some(r) = requested
    {
        let permitted = r == bound || kv_mutation().as_deref() == Some("allow_cross_bucket");
        if !permitted {
            return Err(Denied::CrossBucket);
        }
    }
    // The effective bucket: the client-requested one when present, else the token's own bound
    // bucket (the bare-route shorthand), else the TRUE default (unnamed) bucket.
    let bucket = requested.or(scope.bucket.as_deref());
    // The bucket must be a single safe segment (defense-in-depth; mirrors the blob-shim's belt —
    // there is no traversal risk on a flat KV store, but a malformed bucket name is still rejected).
    if let Some(b) = bucket {
        validate_key_segment("bucket", b).map_err(|e| Denied::BadBucket(e.to_string()))?;
    }
    // Compose under the TOKEN's site prefix: `hkv/{qualified-site}/{key}` for the default bucket, or
    // `hkv/{qualified-site}/{bucket}/{key}` for a named one — the EXACT key a `wasi:keyvalue` handler
    // for this site reads/writes.
    let full_key = match bucket {
        Some(b) => format!("{}{b}/{key}", scope.site_prefix),
        None => format!("{}{key}", scope.site_prefix),
    };
    Ok((scope.store.clone(), full_key))
}

/// Extract the `Authorization: Bearer <token>` value.
fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|s| s.trim().to_string())
}

/// Authenticate the request's bearer token and authorize the `(bucket, key)` pair to a confined
/// storage key. The common prelude of every method handler.
async fn resolve_target(
    shim: &KvShim,
    headers: &HeaderMap,
    requested: Option<&str>,
    key: &str,
) -> Result<(Arc<dyn KvStore>, String), Response> {
    let token = bearer(headers);
    let scope = shim.authenticate(token.as_deref()).await;
    authorize(scope.as_ref(), requested, key).map_err(IntoResponse::into_response)
}

/// Map a [`KvError`] to a client status, logging a genuine backend fault for the operator while
/// giving the guest a coarse, non-leaking reason.
fn kv_fault(op: &str, key: &str, err: KvError) -> Response {
    tracing::warn!(op, key, error = %err, "compute kv-shim backend fault");
    (StatusCode::BAD_GATEWAY, "kv backend unavailable\n").into_response()
}

/// The `413 Payload Too Large` refusal for an over-cap PUT.
fn oversize(cap: u64) -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        format!("value exceeds the {cap}-byte per-value limit\n"),
    )
        .into_response()
}

// ---- method handlers (two routes each; shared body) --------------------------

async fn get_default(
    State(shim): State<KvShim>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Response {
    get_value(shim, headers, None, key).await
}

async fn get_named(
    State(shim): State<KvShim>,
    headers: HeaderMap,
    Path((bucket, key)): Path<(String, String)>,
) -> Response {
    get_value(shim, headers, Some(bucket), key).await
}

/// `GET`: read the value for `key` (in `bucket`, or the default when `None`).
async fn get_value(
    shim: KvShim,
    headers: HeaderMap,
    bucket: Option<String>,
    key: String,
) -> Response {
    let (store, skey) = match resolve_target(&shim, &headers, bucket.as_deref(), &key).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match store.get(&skey).await {
        Ok(Some(value)) => (StatusCode::OK, value).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "key not found\n").into_response(),
        Err(err) => kv_fault("get", &skey, err),
    }
}

async fn put_default(
    State(shim): State<KvShim>,
    headers: HeaderMap,
    Path(key): Path<String>,
    body: Body,
) -> Response {
    put_value(shim, headers, None, key, body).await
}

async fn put_named(
    State(shim): State<KvShim>,
    headers: HeaderMap,
    Path((bucket, key)): Path<(String, String)>,
    body: Body,
) -> Response {
    put_value(shim, headers, Some(bucket), key, body).await
}

/// `PUT`: set `key` (in `bucket`, or the default when `None`) to the request body, bounded by the
/// per-value cap.
async fn put_value(
    shim: KvShim,
    headers: HeaderMap,
    bucket: Option<String>,
    key: String,
    body: Body,
) -> Response {
    let (store, skey) = match resolve_target(&shim, &headers, bucket.as_deref(), &key).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let cap = shim.max_value_bytes;
    // Fast path: an honest `Content-Length` over the cap is refused BEFORE reading the body.
    if cap != 0
        && let Some(len) = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        && len > cap
    {
        return oversize(cap);
    }
    // `to_bytes` enforces the cap while draining a chunked / Content-Length-lying client too — the
    // body is never buffered past `limit`.
    let limit = if cap == 0 { usize::MAX } else { cap as usize };
    let bytes = match to_bytes(body, limit).await {
        Ok(b) => b,
        Err(_) => return oversize(cap),
    };
    match store.put(&skey, bytes.to_vec()).await {
        Ok(()) => (StatusCode::OK, key).into_response(),
        Err(err) => kv_fault("put", &skey, err),
    }
}

async fn delete_default(
    State(shim): State<KvShim>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Response {
    delete_value(shim, headers, None, key).await
}

async fn delete_named(
    State(shim): State<KvShim>,
    headers: HeaderMap,
    Path((bucket, key)): Path<(String, String)>,
) -> Response {
    delete_value(shim, headers, Some(bucket), key).await
}

/// `DELETE`: remove `key` (in `bucket`, or the default when `None`); deleting a missing key is not
/// an error, matching [`KvStore::delete`].
async fn delete_value(
    shim: KvShim,
    headers: HeaderMap,
    bucket: Option<String>,
    key: String,
) -> Response {
    let (store, skey) = match resolve_target(&shim, &headers, bucket.as_deref(), &key).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match store.delete(&skey).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => kv_fault("delete", &skey, err),
    }
}

/// The active compute-kv-shim gate mutation (PLAN-compute-bindings anti-hollow gate), or `None`.
/// Present ONLY under `cfg(test)` (the in-crate gate) or the `compute-kv-shim-gate-mutation` feature;
/// a shipped build has neither, so [`authorize`] / [`KvShim::authenticate`] evaluate every check
/// unconditionally and this is a dead `None`. Each recognized value neuters ONE check so the CI gate
/// can prove it goes RED: `allow_cross_bucket` (bypass the bucket bind), `admit_unmatched` (admit a
/// missing/unknown token). NOT a backdoor — it only reads a test env var.
#[cfg(any(test, feature = "compute-kv-shim-gate-mutation"))]
fn kv_mutation() -> Option<String> {
    std::env::var("BOATRAMP_COMPUTEKV_MUTATION").ok()
}
#[cfg(not(any(test, feature = "compute-kv-shim-gate-mutation")))]
#[inline]
fn kv_mutation() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes as body_to_bytes;
    use axum::http::Request;
    use boatramp_core::kv::MemoryKv;
    use tower::ServiceExt as _;

    fn resolver(shim: &KvShim, store: Arc<dyn KvStore>) -> KvShimResolver {
        KvShimResolver::new(
            store,
            shim.clone(),
            "http://10.0.0.1:8084".to_string(),
            [9u8; 32],
        )
    }

    fn kv_binding(name: &str) -> ComputeBinding {
        ComputeBinding::new(BindingKind::Kv).with_name(name)
    }

    /// Drive one request through the real router (the enforced HTTP path).
    async fn request(
        shim: &KvShim,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: &[u8],
    ) -> (StatusCode, Vec<u8>) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        let req = builder.body(Body::from(body.to_vec())).unwrap();
        let resp = shim.router().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = body_to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec();
        (status, bytes)
    }

    #[tokio::test]
    async fn resolver_injects_url_and_token_and_release_revokes() {
        let shim = KvShim::new();
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let resolver = resolver(&shim, store);
        let bindings = vec![kv_binding("cache")];

        let env = resolver.resolve("default", "api", 0, &bindings).await;
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        assert_eq!(
            get("BOATRAMP_KV_URL").as_deref(),
            Some("http://10.0.0.1:8084")
        );
        let token = get("BOATRAMP_KV_URL_AUTH_TOKEN").expect("token env injected");

        // Deterministic: resolving again mints the identical env (recomputable without persistence).
        assert_eq!(resolver.resolve("default", "api", 0, &bindings).await, env);

        // The token now authorizes a PUT to its bound bucket via the bare route (no `/b/` needed) …
        let (status, _) = request(&shim, "PUT", "/greeting", Some(&token), b"hi").await;
        assert_eq!(status, StatusCode::OK);
        // … and release revokes it.
        resolver.release("default", "api", 0, &bindings).await;
        let (status, _) = request(&shim, "PUT", "/greeting", Some(&token), b"hi").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// PLAN-compute-managed-resources Phase 3: `contribute` exposes the `{{kv.url}}` / `{{kv.token}}`
    /// var namespace (bare + named) alongside the back-compat defaults, and the token it carries is
    /// the SAME registry-backed bearer — so it is REVOKED ON STOP by `release` (deregister).
    #[tokio::test]
    async fn contribute_exposes_kv_vars_and_token_is_revoked_on_stop() {
        let shim = KvShim::new();
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let resolver = resolver(&shim, store);
        let bindings = vec![kv_binding("cache")];

        let c = resolver
            .contribute(
                "acme",
                "api",
                0,
                &bindings,
                &std::collections::BTreeMap::new(),
            )
            .await;
        // Bare + named vars for the single binding.
        assert_eq!(
            c.vars.get("kv.url").map(String::as_str),
            Some("http://10.0.0.1:8084")
        );
        let token = c.vars.get("kv.token").expect("kv.token var").clone();
        assert_eq!(c.vars.get("kv.cache.token"), Some(&token));
        assert_eq!(
            c.vars.get("kv.cache.url").map(String::as_str),
            Some("http://10.0.0.1:8084")
        );
        // The back-compat default env carries the SAME token.
        let def_token = c
            .defaults
            .iter()
            .find(|(k, _)| k == "BOATRAMP_KV_URL_AUTH_TOKEN")
            .map(|(_, v)| v.clone())
            .expect("default token");
        assert_eq!(def_token, token);

        // The token authorizes a request NOW …
        let (status, _) = request(&shim, "PUT", "/x", Some(&token), b"z").await;
        assert_eq!(status, StatusCode::OK);
        // … and release (replica stop) REVOKES it — the token is registry-backed, not stateless.
        resolver.release("acme", "api", 0, &bindings).await;
        let (status, _) = request(&shim, "PUT", "/x", Some(&token), b"z").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn named_project_qualifies_the_site_prefix() {
        // A non-default project qualifies the site: `hkv/{project}/{workload}/…`.
        let shim = KvShim::new();
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let resolver = resolver(&shim, store.clone());
        let bindings = vec![kv_binding("cache")];
        let env = resolver.resolve("acme", "api", 0, &bindings).await;
        let token = env
            .iter()
            .find(|(k, _)| k == "BOATRAMP_KV_URL_AUTH_TOKEN")
            .map(|(_, v)| v.clone())
            .unwrap();
        let (status, _) = request(&shim, "PUT", "/x", Some(&token), b"z").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            store.get("hkv/acme/api/cache/x").await.unwrap(),
            Some(b"z".to_vec()),
            "a named project lands keys under hkv/{{project}}/{{site}}/{{bucket}}/…"
        );
    }

    #[tokio::test]
    async fn site_wide_token_reaches_the_true_default_bucket_and_any_named_one() {
        // A bare `--bind kv` (empty name) is site-wide: the bare route reaches the handler's TRUE
        // default bucket (no extra segment), and the named route reaches any bucket the client names.
        let shim = KvShim::new();
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let resolver = resolver(&shim, store.clone());
        let env = resolver
            .resolve("default", "api", 0, &[kv_binding("")])
            .await;
        let token = env
            .iter()
            .find(|(k, _)| k == "BOATRAMP_KV_URL_AUTH_TOKEN")
            .map(|(_, v)| v.clone())
            .unwrap();

        // Default bucket: no `{bucket}` segment in the composed key.
        let (status, _) = request(&shim, "PUT", "/greeting", Some(&token), b"hi").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            store.get("hkv/default/api/greeting").await.unwrap(),
            Some(b"hi".to_vec())
        );

        // Any named bucket is also reachable.
        let (status, _) = request(&shim, "PUT", "/b/cache/k", Some(&token), b"v").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            store.get("hkv/default/api/cache/k").await.unwrap(),
            Some(b"v".to_vec())
        );
    }

    #[tokio::test]
    async fn get_and_delete_round_trip() {
        let shim = KvShim::new();
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let resolver = resolver(&shim, store);
        let env = resolver
            .resolve("default", "api", 0, &[kv_binding("docs")])
            .await;
        let token = env
            .iter()
            .find(|(k, _)| k == "BOATRAMP_KV_URL_AUTH_TOKEN")
            .map(|(_, v)| v.clone())
            .unwrap();

        request(&shim, "PUT", "/a.txt", Some(&token), b"0123456789").await;
        let (status, body) = request(&shim, "GET", "/a.txt", Some(&token), b"").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"0123456789");

        // A missing key is a 404, not a backend fault.
        let (status, _) = request(&shim, "GET", "/missing.txt", Some(&token), b"").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Delete then re-read confirms removal; deleting again is still a success (idempotent).
        let (status, _) = request(&shim, "DELETE", "/a.txt", Some(&token), b"").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = request(&shim, "GET", "/a.txt", Some(&token), b"").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = request(&shim, "DELETE", "/a.txt", Some(&token), b"").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    /// Security LOW: a PUT above the per-value cap is refused `413` and nothing is stored; an
    /// at/under-cap PUT succeeds.
    #[tokio::test]
    async fn put_rejects_oversize_value_with_413() {
        let shim = KvShim::new().with_max_value_bytes(4);
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let resolver = resolver(&shim, store.clone());
        let env = resolver
            .resolve("default", "api", 0, &[kv_binding("")])
            .await;
        let token = env
            .iter()
            .find(|(k, _)| k == "BOATRAMP_KV_URL_AUTH_TOKEN")
            .map(|(_, v)| v.clone())
            .unwrap();
        // 10 bytes > 4-byte cap → 413, nothing stored.
        let (status, _) = request(&shim, "PUT", "/big", Some(&token), b"0123456789").await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(store.get("hkv/default/api/big").await.unwrap().is_none());
        // At/under the cap → OK.
        let (status, _) = request(&shim, "PUT", "/ok", Some(&token), b"1234").await;
        assert_eq!(status, StatusCode::OK);
    }

    /// Security HIGH: the shim binds the HOST the `kv_shim_url` names (bridge-gateway IP / loopback),
    /// NEVER widening to all interfaces on its own. Shares the helper every compute shim tests.
    #[test]
    fn bind_addr_honors_configured_host_never_all_interfaces() {
        let a = crate::shim_bind_addr("http://127.0.0.1:8084/").expect("ip:port");
        assert_eq!(a.ip(), std::net::IpAddr::from([127, 0, 0, 1]));
        assert_eq!(a.port(), 8084);
        assert!(!a.ip().is_unspecified(), "must not widen to all interfaces");
        assert_eq!(crate::shim_bind_addr("10.0.0.1:9000").unwrap().port(), 9000);
        assert!(
            crate::shim_bind_addr("http://0.0.0.0:8084")
                .unwrap()
                .ip()
                .is_unspecified()
        );
        assert!(crate::shim_bind_addr("http://").is_none());
    }

    /// A shim port another process already holds: the shim renders no URL or token, reports its
    /// bindings unavailable (so a workload bound to it is not launched), and records the port as
    /// not held (the `port_unavailable` alert). Once it can bind, it is available again.
    #[tokio::test]
    async fn a_held_shim_port_blocks_bound_workloads_instead_of_handing_out_its_url() {
        use boatramp_core::compute::{BindingKind, port_claims};
        let squatter = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = squatter.local_addr().unwrap();
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let resolver = spawn_kv_shim(
            Some(store.clone()),
            Some(format!("http://{addr}")),
            None,
            None,
        )
        .await
        .expect("a resolver that refuses, not none");
        let bindings = vec![ComputeBinding::new(BindingKind::Kv)];
        assert!(
            resolver
                .resolve("acme", "web", 0, &bindings)
                .await
                .is_empty(),
            "no URL or token for a port boatramp does not hold"
        );
        let why = resolver.unavailable("acme", "web", &bindings).await;
        assert!(
            why.as_deref()
                .is_some_and(|w| w.contains(&addr.to_string())),
            "{why:?}"
        );
        assert!(
            resolver
                .unavailable("acme", "web", &[ComputeBinding::new(BindingKind::Blob)])
                .await
                .is_none(),
            "other kinds are not affected"
        );
        assert!(port_claims::unbound("kv-shim").contains(&addr.port()));
        assert!(
            boatramp_core::health_alert::held_records::snapshot()
                .contains_key("port-unavailable/kv-shim"),
            "the alert source is raised"
        );
        drop(squatter);
        let resolver = spawn_kv_shim(Some(store), Some(format!("http://{addr}")), None, None)
            .await
            .unwrap();
        assert!(
            resolver
                .unavailable("acme", "web", &bindings)
                .await
                .is_none()
        );
        assert!(
            port_claims::unbound("kv-shim").is_empty(),
            "held again: the alert clears"
        );
    }

    /// **Live serve-path gate** (PLAN-compute-managed-resources Phase 3, marker
    /// `PHASE3 KV TOKEN REVOKED-ON-STOP OK`). Unlike the in-process router gate above, this binds a
    /// REAL loopback socket via [`spawn_kv_shim`] and drives REAL HTTP with `reqwest`, proving the
    /// token injected at LAUNCH (`resolve`) authenticates against the live shim AND is REVOKED on
    /// STOP (`release` → deregister) — the registry-backed, replica-leased token never outlives its
    /// replica. `#[ignore]` (binds a port); run explicitly on the Linux box. Do NOT run in CI's
    /// default lane.
    #[tokio::test]
    #[ignore = "live serve-path gate: binds a real loopback socket + drives real HTTP; run on the Linux box"]
    async fn kv_token_revoked_on_stop_live() {
        use tokio::net::TcpListener;
        // Reserve a free loopback port, then point the shim at it.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let base_url = format!("http://{addr}");
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let resolver = spawn_kv_shim(Some(store), Some(base_url.clone()), None, None)
            .await
            .expect("kv-shim binds the loopback socket");
        let bindings = vec![kv_binding("cache")];

        // LAUNCH: resolve mints + registers the per-replica token.
        let env = resolver.resolve("acme", "api", 0, &bindings).await;
        let token = env
            .iter()
            .find(|(k, _)| k == "BOATRAMP_KV_URL_AUTH_TOKEN")
            .map(|(_, v)| v.clone())
            .expect("token injected");
        let client = reqwest::Client::new();
        let ok = client
            .put(format!("{base_url}/live-key"))
            .bearer_auth(&token)
            .body("v")
            .send()
            .await
            .expect("PUT to the live shim");
        assert_eq!(
            ok.status().as_u16(),
            200,
            "the injected token must authenticate against the live shim"
        );

        // STOP: release REVOKES the token; the same token is now rejected over the real socket.
        resolver.release("acme", "api", 0, &bindings).await;
        let revoked = client
            .put(format!("{base_url}/live-key"))
            .bearer_auth(&token)
            .body("v")
            .send()
            .await
            .expect("PUT to the live shim");
        assert_eq!(
            revoked.status().as_u16(),
            401,
            "a replica-leased token MUST be revoked after release (stop)"
        );
        println!("PHASE3 KV TOKEN REVOKED-ON-STOP OK");
    }

    /// A running replica outlives a node restart, but the shim's registry starts empty. With the
    /// node's PERSISTED token key, `reregister` re-registers exactly the token the replica holds,
    /// so it authenticates again (and a second call is `Current`); with a per-process key the token
    /// is lost and the replica needs a relaunch (nothing is registered for it).
    #[tokio::test]
    async fn reregister_restores_a_running_replicas_token_after_a_restart() {
        use boatramp_core::compute::Reregistration;
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::test_support::create_projects(&store, &["acme"]).await;
        let key = [7u8; 32];
        let resolver = |shim: KvShim, persisted: bool| {
            let r = KvShimResolver::new(store.clone(), shim, "http://shim".into(), key)
                .with_incarnations(store.clone());
            if persisted {
                r.with_persisted_token_key()
            } else {
                r
            }
        };
        let bindings = [kv_binding("cache")];
        let before = KvShim::new();
        let env = resolver(before.clone(), true)
            .resolve("acme", "api", 0, &bindings)
            .await;
        let token = env
            .iter()
            .find(|(k, _)| k == "BOATRAMP_KV_URL_AUTH_TOKEN")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert!(before.authenticate(Some(&token)).await.is_some());

        // The node restarts: a new process, a new (empty) shim, the same persisted key.
        let after = KvShim::new();
        let restarted = resolver(after.clone(), true);
        assert!(
            after.authenticate(Some(&token)).await.is_none(),
            "empty after a restart"
        );
        assert_eq!(
            restarted.reregister("acme", "api", 0, &bindings).await,
            Reregistration::Restored
        );
        assert!(
            after.authenticate(Some(&token)).await.is_some(),
            "the replica's own token authenticates again"
        );
        assert_eq!(
            restarted.reregister("acme", "api", 0, &bindings).await,
            Reregistration::Current
        );

        // A per-process key cannot re-derive it: the replica needs a relaunch.
        let lost = KvShim::new();
        assert_eq!(
            resolver(lost.clone(), false)
                .reregister("acme", "api", 0, &bindings)
                .await,
            Reregistration::NeedsRelaunch
        );
        assert!(lost.authenticate(Some(&token)).await.is_none());
        // Bindings of another kind are not the kv shim's.
        let other = ComputeBinding::new(BindingKind::Blob).with_name("x");
        assert_eq!(
            restarted.reregister("acme", "api", 0, &[other]).await,
            Reregistration::NotMine
        );
    }

    /// MEDIUM-1 (round 5): a shim token is admitted only while its project still has the
    /// incarnation the token was minted under — a replica of a deleted project whose token is still
    /// registered (the reconcile has not torn it down yet) reaches nothing, not even after a project
    /// of the same name is created again.
    #[tokio::test]
    async fn a_registered_token_dies_with_its_project_incarnation() {
        let shim = KvShim::new();
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        crate::test_support::create_projects(&store, &["acme"]).await;
        let resolver =
            KvShimResolver::new(store.clone(), shim.clone(), "http://shim".into(), [3; 32])
                .with_incarnations(store.clone());
        let env = resolver
            .resolve("acme", "api", 0, &[kv_binding("cache")])
            .await;
        let token = env
            .iter()
            .find(|(k, _)| k == "BOATRAMP_KV_URL_AUTH_TOKEN")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert!(shim.authenticate(Some(&token)).await.is_some());
        let deploy = boatramp_core::deploy::DeployStore::new(
            Arc::new(crate::test_support::MemStorage::default()),
            store.clone(),
        );
        deploy.purge_project("acme").await.unwrap();
        assert!(
            shim.authenticate(Some(&token)).await.is_none(),
            "the deleted project's token is not admitted"
        );
        crate::test_support::create_projects(&store, &["acme"]).await;
        assert!(
            shim.authenticate(Some(&token)).await.is_none(),
            "nor once the name is created again"
        );
    }

    /// **CI mutation gate** (PLAN-compute-bindings anti-hollow, marker `COMPUTE KV-SHIM SCOPED OK`).
    /// Drives the ENFORCED [`authorize`] / [`KvShim::authenticate`] decision across the two security
    /// dimensions + proves the SHARED-NAMESPACE property (through the REAL guest `wasi:keyvalue`
    /// read-path, not just a string-equality check on the raw store), and prints the marker so the
    /// merge gate can assert it RAN. MUTATION-VERIFIED: the SAME test re-run under each
    /// `BOATRAMP_COMPUTEKV_MUTATION` neuters ONE check and MUST FAIL — `allow_cross_bucket` (i: a
    /// token scoped to one bucket reaches a different bucket), `admit_unmatched` (ii: an
    /// unauthenticated/mismatched token is admitted).
    #[cfg(feature = "handlers")]
    #[tokio::test]
    async fn compute_kv_shim_scoped_gate() {
        let shim = KvShim::new();
        let store: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let resolver = resolver(&shim, store.clone());

        // Bucket-bound to "cache" (`--bind kv:cache`); project default, so the qualified site is
        // the two-segment `default/api` → prefix `hkv/default/api/`.
        let env = resolver
            .resolve("default", "api", 0, &[kv_binding("cache")])
            .await;
        let token = env
            .iter()
            .find(|(k, _)| k == "BOATRAMP_KV_URL_AUTH_TOKEN")
            .map(|(_, v)| v.clone())
            .unwrap();
        let scope = shim
            .authenticate(Some(&token))
            .await
            .expect("scope registered");

        // ---- (i) cross-bucket / cross-site confinement --------------------------------
        assert!(
            matches!(
                authorize(Some(&scope), Some("secrets"), "k"),
                Err(Denied::CrossBucket)
            ),
            "a bucket-bound token must refuse a DIFFERENT bucket"
        );
        // … while its own bucket (named explicitly, or via the bare-route shorthand) composes the
        // EXACT site-scoped key, and the composed key ALWAYS begins with the token's own (never
        // client-named) site prefix — so cross-SITE is structurally impossible.
        let (_, key) = authorize(Some(&scope), Some("cache"), "k").expect("own bucket admitted");
        assert_eq!(key, "hkv/default/api/cache/k");
        let (_, key_bare) = authorize(Some(&scope), None, "k").expect("bare route ⇒ own bucket");
        assert_eq!(key_bare, key);
        assert!(key.starts_with(&scope.site_prefix));

        // ---- (ii) authentication -------------------------------------------------------
        assert!(
            shim.authenticate(None).await.is_none(),
            "a missing bearer token must not authenticate"
        );
        assert!(
            shim.authenticate(Some("not-a-real-token")).await.is_none(),
            "an unknown/mismatched bearer token must not authenticate"
        );

        // ---- SHARED-NAMESPACE positive proof -------------------------------------------
        // A value written via the shim PUT is readable through the REAL guest `wasi:keyvalue`
        // read-path (`store.get`) — the same `Bucket::key` composition a handler's import uses.
        let (status, _) = request(
            &shim,
            "PUT",
            "/b/cache/shared.txt",
            Some(&token),
            b"from-shim",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let via_guest = boatramp_handlers::read_value_through_guest_binding(
            store.clone(),
            // The shim composes the two-segment default scope `hkv/default/api/…`, so the guest
            // read-through must name the qualified site `default/api`.
            "default/api",
            "cache",
            "shared.txt",
        )
        .await
        .expect("guest wasi:keyvalue read-through of the shim's write");
        assert_eq!(
            via_guest,
            Some(b"from-shim".to_vec()),
            "the shim PUT is guest-readable at the same key"
        );

        // And the reverse: a value a `wasi:keyvalue` handler wrote (landed at the SAME key) is
        // served by the shim GET.
        store
            .put(
                "hkv/default/api/cache/from-guest.txt",
                b"from-guest".to_vec(),
            )
            .await
            .unwrap();
        let (status, body) =
            request(&shim, "GET", "/b/cache/from-guest.txt", Some(&token), b"").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body, b"from-guest",
            "the shim reads what the guest binding wrote"
        );

        println!("COMPUTE KV-SHIM SCOPED OK");
    }
}
