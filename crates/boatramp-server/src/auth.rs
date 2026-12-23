//! Control-plane authorization for the publishing/management API.
//!
//! Every `/api/*` route is gated by the **COSE/CWT + Cedar** authorizer: the
//! request maps to a required [`Right`] (action × resource), the bearer token
//! (a `COSE_Sign1` CWT, RFC 8392/9052) is verified against the root public key,
//! checked against the KV revocation store, then decided by the Cedar policy
//! generated from the RBAC model. There are no legacy single-secret or opaque-KV
//! tokens — COSE is the one credential model (the OIDC→token exchange lives at
//! `/api/auth/exchange`). If no root key is configured, auth is **disabled**
//! (every request allowed — development only); public serving is never gated.

use boatramp_core::time::now_unix;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderName, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use boatramp_core::authz::{self, Action, AuthzPolicy, Resource, Right};
use boatramp_core::cache_coherence::AuthzFence;
use boatramp_core::cedar::CompiledCedar;
use boatramp_core::cose::{
    self, POP_MAX_BODY_HASH_BYTES, PopClaims, TokenAlg, TokenError, TokenPublicKey,
};
use boatramp_core::kv::{KvError, KvStore};
use boatramp_core::tenancy::PrincipalKind;

/// The header carrying a per-request proof-of-possession (base64url `COSE_Sign1`),
/// signed by the token's holder (`cnf`) key. Lower-case per HTTP/2 conventions.
const POP_HEADER: HeaderName = HeaderName::from_static("boatramp-pop");

use authz::ROOT_ANCHOR_PREFIX;

/// Whether the MF-3 fence mutation seam is armed — the shared-mode authz read then IGNORES the
/// fence and always serves from the local cache, so a missed invalidation keeps being honored and
/// `shared_stale_authz_fence_denies_on_missed_invalidation` goes RED (proving the fence read-through
/// is load-bearing). ALWAYS `false` in a shipped build: the env check compiles in ONLY under
/// `cfg(test)` (this crate's own gates) or the `shared-mode-gate-mutation` feature (a downstream
/// test lane). Shares the one `BOATRAMP_KVSQL_MUTATION` env var, mirroring the WS1–4 seams.
///
/// `pub(crate)` so the GraphQL registry fence ([`crate::graphql_cache`]) reuses the SAME seam — the
/// `remove_authz_fence` mutation drives BOTH the authz-policy read and the registry read back onto
/// the stale cache, so the policy gate AND the registry gate go RED under the one seam.
pub(crate) fn authz_fence_removed() -> bool {
    #[cfg(any(test, feature = "shared-mode-gate-mutation"))]
    {
        std::env::var("BOATRAMP_KVSQL_MUTATION").as_deref() == Ok("remove_authz_fence")
    }
    #[cfg(not(any(test, feature = "shared-mode-gate-mutation")))]
    {
        false
    }
}

/// Whether the MF-4 fail-closed mutation seam is armed — a shared-mode authz read ERROR then reverts
/// to the pre-MF-4 FAIL-OPEN behavior (an unreachable store reads as "not revoked" / falls to the
/// looser default policy), so `shared_fail_closed_on_db_unreachable` goes RED (proving the
/// fail-closed branch is load-bearing). Same gating as [`authz_fence_removed`].
fn authz_fail_open_reverted() -> bool {
    #[cfg(any(test, feature = "shared-mode-gate-mutation"))]
    {
        std::env::var("BOATRAMP_KVSQL_MUTATION").as_deref() == Ok("revert_authz_fail_open")
    }
    #[cfg(not(any(test, feature = "shared-mode-gate-mutation")))]
    {
        false
    }
}

/// Whether `method` is a control-plane WRITE (mutating). Mirrors the `is_write` classification in
/// [`require_auth`] — in shared mode a write's authz decision ALWAYS reads through to the live store
/// (never trusts the cache), so a tightened policy / revoked grant is confirmed before the write and
/// a partition sheds the write (503) rather than letting a stale-authorized mutation proceed.
fn is_write_method(method: &str) -> bool {
    !matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
}

/// The classification of a bearer presented to a session-channel gate
/// ([`Auth::classify_channel_bearer`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelBearer {
    /// A valid, unrevoked, plain (non-`cnf`) bearer — admit the channel.
    Valid,
    /// A valid, unrevoked, but holder-bound (`cnf`) token — reject: a channel can't
    /// carry a per-request PoP proof for its downstream in-process calls.
    HolderBound,
    /// Missing, malformed, unverifiable, expired, or revoked.
    Invalid,
}

/// Control-plane auth configuration: the token trust anchor (root public key)
/// plus the KV that holds the RBAC policy (`authz/policy`) and revocation markers
/// (`authz/revoked/<id>`). `None` ⇒ auth disabled (development).
#[derive(Clone, Default)]
pub struct Auth {
    inner: Option<Arc<AuthInner>>,
}

struct AuthInner {
    public: TokenPublicKey,
    kv: Arc<dyn KvStore>,
    /// The fleet's canonical public origin (a PoP proof's required `aud`). `None`
    /// ⇒ a holder-bound token cannot be verified here (fails closed).
    pop_origin: Option<String>,
    /// Require **every** token to be holder-bound (`cnf`) and PoP-proven. A `cnf`
    /// token *always* requires a proof regardless of this knob; when `true`, a
    /// plain (non-`cnf`) token is additionally rejected.
    require_pop: bool,
    /// Require **every** token to be **channel-bound** (Stage 5): presented over a
    /// mutual-RPK TLS channel whose client key equals the token's terminal holder
    /// (`cnf`). When `true`, a holder-bound token whose presented channel key ≠
    /// `leaf_cnf` (or is absent) is rejected, and a plain (non-`cnf`) token — which
    /// cannot be channel-bound — is rejected too (no downgrade to an unbound bearer).
    /// Off by default; additive to the PoP checks (never replaces the per-request PoP
    /// a `cnf` token already requires). Set from the `require_channel_bound_tokens`
    /// posture knob via [`with_channel_binding`](Auth::with_channel_binding).
    require_channel_bound: bool,
    /// Whether a role token minted before project incarnations existed (no bindings) keeps its
    /// grants on a project of that era (the `honour_unbound_tokens` posture knob; on by default
    /// in 0.78). Off ⇒ such a token's project-scoped grants are void everywhere.
    honour_unbound_tokens: bool,
    /// Node-local replay guard for PoP proof `jti`s (window-bounded).
    replay: PopReplayCache,
    /// **Shared-mode (multi-writer) authz guard** (MF-3 stale-authz fence + MF-4 fail-closed).
    /// `None` in single-writer / Raft mode — the authz reads use `kv` directly and a read error is
    /// best-effort (today's behavior, UNCHANGED). `Some` in multi-writer `shared` mode — the fence
    /// routes authz reads cache-vs-read-through, control-plane WRITES always read through, and a
    /// store-unreachable read error FAILS CLOSED (deny / shed 503). See [`SharedAuthz`].
    shared: Option<SharedAuthz>,
    /// Memoized compiled RBAC policy (U11-4b). The authz hot path recompiled the
    /// Cedar `PolicySet` from the stored policy on **every** request; this caches the
    /// parse+compile so it runs once per DISTINCT stored policy, keyed by the exact
    /// stored bytes. A policy change (new `authz/policy` bytes) misses the cache and
    /// recompiles, so a stale authz decision is never served after a policy update.
    /// Does not change the MF-3 fence / MF-4 fail-closed store-read behavior — the
    /// store is still read (and fenced) every call; only the compile is memoized.
    policy_cache: Mutex<Option<CachedPolicy>>,
}

/// A memoized compiled RBAC policy for [`AuthInner::policy`], keyed by the exact
/// stored policy bytes it was compiled from (U11-4b). `bytes == None` is the
/// built-in default policy (used when `authz/policy` is absent, unreadable in a
/// fail-open posture, malformed, or uncompilable — all of which resolve to the
/// default). Invalidation is purely by content: a differing stored-bytes value
/// misses this entry and triggers a recompile.
struct CachedPolicy {
    /// The stored policy bytes this entry compiled from, or `None` for the default.
    bytes: Option<Vec<u8>>,
    /// The resolved policy (the stored one, or the default on any fallback) — shared
    /// so the caller can `normalize_grants` against the SAME policy that was compiled.
    policy: Arc<AuthzPolicy>,
    /// The Cedar authorizer compiled from `policy`.
    compiled: Arc<CompiledCedar>,
}

impl CachedPolicy {
    /// Whether this entry was compiled from exactly `bytes` (the current stored
    /// policy, or `None` for absent/default).
    fn matches(&self, bytes: Option<&[u8]>) -> bool {
        self.bytes.as_deref() == bytes
    }
}

/// The shared-mode authz guard carried by [`AuthInner`] in multi-writer mode (MF-3 + MF-4). Built by
/// the node bootstrap ONLY when the control-plane KV backend declares
/// [`WriterModel::MultiWriter`](boatramp_core::kv::WriterModel); single-writer deployments never
/// construct one, so their authz path is byte-for-byte unchanged.
#[derive(Clone)]
struct SharedAuthz {
    /// The UNCACHED backing control-plane store — the authoritative source the fence reads the authz
    /// keyspace THROUGH when it cannot trust the cache (`AuthInner::kv` is the `CachedKv` fast path;
    /// this is its inner store). A read error here is a genuine partition signal → fail closed.
    backing: Arc<dyn KvStore>,
    /// The MF-3 currency fence, shared (by `Arc`) with the cache poller: the poller trips it when a
    /// poll cannot reach the store; the authorizer confirms it after a successful read-through.
    fence: Arc<AuthzFence>,
}

/// A node-local, window-bounded replay guard for PoP proof `jti`s. Bounds
/// **same-node** proof replay within the freshness window; there is deliberately
/// **no** cross-node cache (boatramp's `KvStore` has no atomic CAS outside Raft, so
/// a correct shared cache would cost a consensus round-trip per request). A
/// captured proof can therefore be replayed on a *different* node within the
/// ~`POP_WINDOW_SECS` window — an accepted, documented trade-off, bounded further
/// by the tight window + `ath` token binding + `cti` revocation.
#[derive(Clone, Default)]
struct PopReplayCache {
    seen: Arc<Mutex<HashMap<String, u64>>>,
}

impl PopReplayCache {
    fn new() -> Self {
        Self {
            seen: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Record `jti` as seen at `now`; returns `false` if it was already seen within
    /// its validity window (a replay), `true` if fresh. Prunes expired entries on
    /// each call so the map stays bounded by the in-flight proof count.
    fn check_and_insert(&self, jti: &str, now: u64) -> bool {
        let ttl = cose::POP_WINDOW_SECS + cose::POP_SKEW_SECS;
        let expiry = now.saturating_add(ttl);
        let mut seen = self.seen.lock().expect("pop replay cache mutex poisoned");
        seen.retain(|_, exp| *exp > now);
        if seen.contains_key(jti) {
            return false;
        }
        seen.insert(jti.to_string(), expiry);
        true
    }
}

impl Auth {
    /// No authentication (development default).
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Enable token auth: verify tokens against the root public key `public`, and
    /// read the RBAC policy + revocation markers from `kv` (front it with the
    /// shared `CachedKv` so policy reads are cheap and ride cache invalidation).
    pub fn with_key(public: TokenPublicKey, kv: Arc<dyn KvStore>) -> Self {
        Self {
            inner: Some(Arc::new(AuthInner {
                public,
                kv,
                pop_origin: None,
                require_pop: false,
                require_channel_bound: false,
                honour_unbound_tokens: true,
                replay: PopReplayCache::new(),
                shared: None,
                policy_cache: Mutex::new(None),
            })),
        }
    }

    /// Enable the **multi-writer `shared`-mode authz guard** (MF-3 stale-authz fence + MF-4
    /// fail-closed). `backing` is the UNCACHED control-plane store (the `CachedKv`'s inner store)
    /// the fence reads the authz keyspace through when it cannot trust the cache; `fence` is the
    /// [`AuthzFence`] shared with the cache poller. A no-op when auth is disabled. Call it ONLY for a
    /// multi-writer backend; a single-writer / Raft node must NOT (its authz path stays unchanged).
    /// Builder-style and order-independent — [`with_pop`](Self::with_pop) preserves it.
    pub fn with_shared_authz(self, backing: Arc<dyn KvStore>, fence: Arc<AuthzFence>) -> Self {
        match self.inner {
            Some(inner) => Self {
                inner: Some(Arc::new(AuthInner {
                    public: inner.public.clone(),
                    kv: inner.kv.clone(),
                    pop_origin: inner.pop_origin.clone(),
                    require_pop: inner.require_pop,
                    require_channel_bound: inner.require_channel_bound,
                    honour_unbound_tokens: inner.honour_unbound_tokens,
                    replay: inner.replay.clone(),
                    shared: Some(SharedAuthz { backing, fence }),
                    policy_cache: Mutex::new(None),
                })),
            },
            None => Self { inner: None },
        }
    }

    /// Configure per-request proof-of-possession enforcement (DPoP): the fleet's
    /// canonical origin a proof must bind (`pop_origin`, the proof `aud`) and
    /// whether **every** token must be holder-bound (`require_pop`). A no-op when
    /// auth is disabled. A holder-bound (`cnf`) token always requires a valid proof
    /// regardless of `require_pop`.
    pub fn with_pop(self, pop_origin: Option<String>, require_pop: bool) -> Self {
        match self.inner {
            Some(inner) => Self {
                inner: Some(Arc::new(AuthInner {
                    public: inner.public.clone(),
                    kv: inner.kv.clone(),
                    pop_origin,
                    require_pop,
                    require_channel_bound: inner.require_channel_bound,
                    honour_unbound_tokens: inner.honour_unbound_tokens,
                    replay: PopReplayCache::new(),
                    shared: inner.shared.clone(),
                    policy_cache: Mutex::new(None),
                })),
            },
            None => Self { inner: None },
        }
    }

    /// Configure the **channel-binding** posture (Stage 5, `require_channel_bound_tokens`):
    /// when `require` is on, every control-plane request must present its token's
    /// holder (`cnf`) key as the mutual-RPK TLS client identity — the presented
    /// channel key must equal the token's terminal `cnf`. A no-op when auth is
    /// disabled. Additive to [`with_pop`](Self::with_pop) and order-independent — like
    /// `with_shared_authz`, it reconstructs `AuthInner`, carrying every other field
    /// forward (so calling it after `with_pop` keeps the PoP posture).
    pub fn with_channel_binding(self, require: bool) -> Self {
        match self.inner {
            Some(inner) => Self {
                inner: Some(Arc::new(AuthInner {
                    public: inner.public.clone(),
                    kv: inner.kv.clone(),
                    pop_origin: inner.pop_origin.clone(),
                    require_pop: inner.require_pop,
                    require_channel_bound: require,
                    honour_unbound_tokens: inner.honour_unbound_tokens,
                    replay: inner.replay.clone(),
                    shared: inner.shared.clone(),
                    policy_cache: Mutex::new(None),
                })),
            },
            None => Self { inner: None },
        }
    }

    /// Configure whether a role token minted before project incarnations existed (no
    /// incarnation bindings) keeps its project-scoped grants on a project created before 0.78
    /// (the `honour_unbound_tokens` posture knob). A no-op when auth is disabled; carries every
    /// other field forward.
    pub fn with_unbound_tokens(self, honour: bool) -> Self {
        match self.inner {
            Some(inner) => Self {
                inner: Some(Arc::new(AuthInner {
                    public: inner.public.clone(),
                    kv: inner.kv.clone(),
                    pop_origin: inner.pop_origin.clone(),
                    require_pop: inner.require_pop,
                    require_channel_bound: inner.require_channel_bound,
                    honour_unbound_tokens: honour,
                    replay: inner.replay.clone(),
                    shared: inner.shared.clone(),
                    policy_cache: Mutex::new(None),
                })),
            },
            None => Self { inner: None },
        }
    }

    /// Whether no authentication is configured.
    pub fn is_disabled(&self) -> bool {
        self.inner.is_none()
    }

    /// The root public key (verification trust anchor), when auth is enabled —
    /// so a self-service handler like `whoami` can verify the presented token.
    pub fn public_key(&self) -> Option<TokenPublicKey> {
        self.inner.as_ref().map(|i| i.public.clone())
    }

    /// Whether the already-verified, normalized granted `roles` satisfy `required` under the LIVE
    /// RBAC policy — a defense-in-depth, in-handler re-check for a cross-resource coupling the
    /// path-level [`require_auth`] gate cannot express. (Example: `put_compute` is gated at
    /// `Project·Deploy`, but a `blob` binding that shares a SITE's blob tape must ALSO hold that
    /// site's own blob-write right — a custom policy could grant `Project·Deploy` without the
    /// per-site grant, and this closes that gap.) Uses the SAME fenced, fail-closed policy load the
    /// middleware uses — pass `is_write = true` at a write/mint point so a shared-mode node reads
    /// THROUGH to the live store — and the SAME normalize-then-Cedar decision. Returns `Ok(true)` /
    /// `Ok(false)`; `Err(KvError)` when the policy store is UNREACHABLE, so the caller fails CLOSED
    /// (shed / deny — NEVER allow). When auth is **disabled** (dev) returns `Ok(true)`: the control
    /// plane is already open and no RBAC principal exists.
    pub async fn authorize_roles(
        &self,
        roles: &[authz::GrantedRole],
        required: &Right,
        is_write: bool,
    ) -> Result<bool, KvError> {
        let Some(inner) = self.inner.as_ref() else {
            return Ok(true); // auth disabled (dev) — the control plane is already open
        };
        // MF-3/MF-4: the SAME fenced, fail-closed policy load `authorize` uses. A store-unreachable
        // read → `Err` → the caller fails CLOSED (never falls to the looser built-in default).
        let (policy, compiled) = inner.policy(is_write).await?;
        // Normalize (idempotent on already-normalized grants) against the SAME policy the authorizer
        // compiled from, then decide with the compiled Cedar authorizer — one verdict source.
        let roles = policy.normalize_grants(roles);
        Ok(compiled.authorize(&roles, required))
    }

    /// The "any valid token" gate (protected previews): a token that is
    /// authentic, unexpired, and not revoked — no RBAC right required. Returns
    /// `false` when auth is disabled (no tokens exist to present).
    pub async fn verify_bearer(&self, bearer: &str) -> bool {
        let Some(inner) = &self.inner else {
            return false;
        };
        // No per-request PoP here, so require a SEALED presentation (C1): an unsealed
        // (onward-delegatable) prefix is refused rather than honored as a plain
        // bearer — truncation resistance by construction.
        let Ok(verified) = inner.verify_presented_any(bearer, now_unix()).await else {
            return false;
        };
        !inner.is_revoked_or_unreadable(&verified.cti).await
    }

    /// Classify a bearer for a session-channel gate (the HTTP `/mcp` endpoint): a
    /// channel authenticates once, then re-authorizes each operation per call, so it
    /// needs a valid **plain** bearer. A holder-bound (`cnf`) token can't produce a
    /// per-request PoP proof for the in-process calls, so it's reported distinctly
    /// (the gate rejects it with a clear message rather than letting every tool call
    /// fail an opaque PoP check).
    pub async fn classify_channel_bearer(&self, bearer: &str) -> ChannelBearer {
        let Some(inner) = &self.inner else {
            return ChannelBearer::Invalid;
        };
        let Ok(verified) = inner.verify_credential_any(bearer, now_unix()).await else {
            return ChannelBearer::Invalid;
        };
        if inner.is_revoked_or_unreadable(&verified.cti).await {
            return ChannelBearer::Invalid;
        }
        if verified.leaf_cnf.is_some() {
            return ChannelBearer::HolderBound;
        }
        ChannelBearer::Valid
    }

    /// Verify a mesh **join token** against the primary root, then — on failure —
    /// the replicated rotation anchor set, returning its single-use `jti`. Because
    /// the anchor set is operator-managed (`auth rotate-root`), a cluster can mint
    /// join tokens with a **distinct mesh-admission key** trusted alongside (not
    /// instead of) the admin-token root — narrowing the admission blast radius
    /// (F8) without a separate signer config or imposing KMS. `Err` when auth is
    /// disabled or the token verifies under no trusted anchor.
    pub async fn verify_join_token(&self, token: &str, now: u64) -> Result<String, TokenError> {
        let Some(inner) = self.inner.as_ref() else {
            return Err(TokenError::Invalid("auth disabled".into()));
        };
        match cose::verify_join(token, &inner.public, now) {
            Ok(jti) => Ok(jti),
            Err(primary_err) => {
                for anchor in inner.rotation_anchors().await {
                    if let Ok(jti) = cose::verify_join(token, &anchor, now) {
                        return Ok(jti);
                    }
                }
                Err(primary_err)
            }
        }
    }

    /// Verify an **overlay-enroll invitation** against the primary root, then — on failure — the
    /// replicated rotation anchor set, returning the verified single-use `jti`, role and scope. The
    /// exact anchor-set shape of [`verify_join_token`](Self::verify_join_token): an overlay enrollment
    /// can be minted under a distinct admission key trusted alongside the admin-token root, without a
    /// separate signer config. The caller MUST still verify the enrollee's possession proof and spend
    /// the `jti` single-use at admission. `Err` when auth is disabled or the invitation verifies under
    /// no trusted anchor.
    pub async fn verify_overlay_enroll_token(
        &self,
        token: &str,
        now: u64,
    ) -> Result<cose::VerifiedOverlayEnroll, TokenError> {
        let Some(inner) = self.inner.as_ref() else {
            return Err(TokenError::Invalid("auth disabled".into()));
        };
        match cose::verify_overlay_enroll(token, &inner.public, now) {
            Ok(v) => Ok(v),
            Err(primary_err) => {
                for anchor in inner.rotation_anchors().await {
                    if let Ok(v) = cose::verify_overlay_enroll(token, &anchor, now) {
                        return Ok(v);
                    }
                }
                Err(primary_err)
            }
        }
    }

    /// Verify a root-signed **`overlay-member` credential** against the primary root, then — on
    /// failure — the replicated rotation anchor set, returning the vouched member key/role/scope
    /// (overlay follow-up #3). Modeled exactly on [`verify_overlay_enroll_token`](Self::verify_overlay_enroll_token):
    /// the credential may have been minted under a distinct admission key trusted alongside the
    /// admin-token root (a make-before-break rotation anchor). The caller MUST still bind the
    /// returned `member_key` to the dialing/exposing holder key before trusting the attributes.
    /// `Err` when auth is disabled or the credential verifies under no trusted anchor (bad
    /// signature / expired / wrong kind / unknown role — all fail-closed).
    pub async fn verify_overlay_member_token(
        &self,
        token: &str,
        now: u64,
    ) -> Result<cose::VerifiedOverlayMember, TokenError> {
        let Some(inner) = self.inner.as_ref() else {
            return Err(TokenError::Invalid("auth disabled".into()));
        };
        match cose::verify_overlay_member(token, &inner.public, now) {
            Ok(v) => Ok(v),
            Err(primary_err) => {
                for anchor in inner.rotation_anchors().await {
                    if let Ok(v) = cose::verify_overlay_member(token, &anchor, now) {
                        return Ok(v);
                    }
                }
                Err(primary_err)
            }
        }
    }

    /// Load the **overlay flow policy** for a mint decision, through the SAME MF-3-fenced,
    /// fail-closed store the RBAC policy uses (overlay follow-up #3). Returns one of the four
    /// states ([`FlowPolicyLoad`]). `is_write` should be `true` at a mint point (dial/expose are
    /// POSTs), so a shared-mode node reads THROUGH to the live store rather than a possibly-stale
    /// cache. When auth is **disabled** (dev) there is no fenced store and no principal, so the
    /// gate is reported OFF (the dev control plane is already open).
    pub async fn overlay_flow_policy(&self, is_write: bool) -> FlowPolicyLoad {
        match self.inner.as_ref() {
            None => FlowPolicyLoad::Off,
            Some(inner) => inner.overlay_flow_policy(is_write).await,
        }
    }

    /// Like [`verify_bearer`](Self::verify_bearer), but returns the token's
    /// granted roles on success. `whoami` uses this so it reports an identity
    /// only for a token that is authentic, **unexpired, and unrevoked** — not for
    /// any signature-valid blob. `None` when auth is disabled or any
    /// check fails.
    pub async fn verify_bearer_roles(&self, bearer: &str) -> Option<Vec<authz::GrantedRole>> {
        let inner = self.inner.as_ref()?;
        // `whoami` has no per-request PoP, so require a SEALED presentation (C1, as
        // `verify_bearer`): an unsealed prefix cannot disclose the root's roles.
        let verified = inner.verify_presented_any(bearer, now_unix()).await.ok()?;
        if inner.is_revoked_or_unreadable(&verified.cti).await {
            return None;
        }
        Some(verified.roles)
    }

    /// Authorize an API request, or reject it. Callers guard on
    /// [`Auth::is_disabled`] first (a disabled auth allows everything). `pop_proof`
    /// is the presented `Boatramp-PoP` header (if any); `body_hash` is the hex
    /// SHA-256 of the (buffered) request body for a write, or `None`.
    ///
    /// The path-only convenience over [`authorize_with_query`] (no query ⇒ the query-scoped
    /// project export/import endpoints resolve to a target-less, fail-closed Project·Admin).
    /// Production always goes through `authorize_with_query` (from `require_auth`), so this
    /// path-only form is used only by the test suite — `#[cfg(test)]` to keep the non-test lib
    /// free of dead code.
    #[cfg(test)]
    async fn authorize(
        &self,
        bearer: &str,
        method: &str,
        path: &str,
        pop_proof: Option<&str>,
        body_hash: Option<String>,
    ) -> Result<(PrincipalKind, VerifiedPrincipal), Reject> {
        self.authorize_with_query(bearer, method, path, None, pop_proof, body_hash, None)
            .await
    }

    /// Like [`authorize`](Self::authorize) but also given the request's raw `query` string, so a
    /// query-scoped endpoint (the native project export/import, scoped by `?project=`) authorizes
    /// against a per-project `Project·Admin` on that exact target. `query` feeds ONLY the
    /// required-right derivation ([`Right::required_for`]); PoP binding stays on `path` (the query
    /// is never part of the DPoP `htp`), so holder-bound proofs are unaffected.
    #[allow(clippy::too_many_arguments)] // one more per-request credential input (the channel key)
    async fn authorize_with_query(
        &self,
        bearer: &str,
        method: &str,
        path: &str,
        query: Option<&str>,
        pop_proof: Option<&str>,
        body_hash: Option<String>,
        channel_key: Option<&[u8]>,
    ) -> Result<(PrincipalKind, VerifiedPrincipal), Reject> {
        let inner = self
            .inner
            .as_ref()
            .expect("authorize called on disabled auth");
        // Endpoints not gated by a right (the OIDC→token exchange) authenticate
        // by other means; the router still requires *some* bearer to reach here.
        let Some(required) = Right::required_for(method, path, query) else {
            // Endpoints gated only by holding *some* bearer (the handler verifies it): no RBAC
            // principal is derived here, so carry an empty one — these paths never reach the
            // overlay mint gate (which reads the principal).
            return Ok((PrincipalKind::Tenant, VerifiedPrincipal::empty()));
        };
        let now = now_unix();
        // A control-plane WRITE confirms its authz against the live store (never a stale cache) in
        // shared mode, and a partitioned node sheds the write (503) — there is no leader to absorb it.
        let is_write = is_write_method(method);
        let verified = inner
            .verify_credential_any(bearer, now)
            .await
            .map_err(Reject::from_token_err)?;
        // MF-4 — revocation fails CLOSED in shared mode: `Ok(true)` is revoked; `Ok(false)` is a
        // clean absence (honor the token); `Err` is a store-unreachable partition → SHED (deny /
        // 503), never silently treat an unreadable marker as "not revoked" (the pre-MF-4 hole).
        match inner.revocation(&verified.cti, is_write).await {
            Ok(true) => return Err(Reject::forbidden("token revoked\n")),
            Ok(false) => {}
            Err(_) if inner.fail_closed() && !authz_fail_open_reverted() => {
                return Err(Reject::shed());
            }
            Err(err) => {
                // Single-writer / local mode (a genuine local-store fault, not a routine partition),
                // OR the `revert_authz_fail_open` mutation: preserve the pre-MF-4 fail-OPEN behavior
                // (treat as not revoked) — this is what keeps a single-node deployment UNCHANGED.
                tracing::warn!(%err, "could not read token revocation marker; treating as not revoked");
            }
        }
        // Proof-of-possession (DPoP): a holder-bound (`cnf`) credential MUST carry a
        // valid per-request proof — always, regardless of the posture knob (RFC 9449:
        // a `cnf` token is presented with a proof or not at all). Never silently
        // accept it as a plain bearer (the anti-downgrade invariant). The
        // `require_pop` knob additionally forbids a non-`cnf` token fleet-wide.
        //
        // This is also the caveat-enforcing path's defense against chain-prefix
        // TRUNCATION (the PoP half of `cose::verify_presented`, C1): the proof must
        // verify against `leaf_cnf` — the *terminal* holder of the presented chain —
        // so a delegate can only present a prefix ending at a key it actually holds
        // (its own position). It cannot strip the trailing narrowing blocks to a
        // shorter prefix ending at a parent holder key it does not possess: that
        // prefix's `leaf_cnf` is the parent's key, and the PoP against it fails. A
        // sealed leaf (`leaf_cnf == None`) has no un-presented narrowing by construction.
        match &verified.leaf_cnf {
            Some(leaf_cnf) => {
                inner.verify_pop(leaf_cnf, pop_proof, method, path, bearer, body_hash, now)?;
            }
            None if inner.require_pop => {
                return Err(Reject::unauthorized(
                    "proof-of-possession required: present a holder-bound (cnf) token\n",
                ));
            }
            None => {}
        }
        // Channel binding (Stage 5, `require_channel_bound_tokens`): when the posture
        // requires it, the credential MUST be presented over a mutual-RPK TLS channel
        // whose client key equals the token's terminal holder (`leaf_cnf`). The TLS 1.3
        // handshake already proved possession of that key (rustls verified the client's
        // `CertificateVerify` before this request existed), so asserting `channel_key ==
        // leaf_cnf` binds the bearer to *this* channel: a token captured off-channel or
        // replayed on a different channel presents a different (or no) client key and is
        // rejected here. This is ADDITIVE to the PoP check above (it never substitutes
        // for the per-request proof a `cnf` token already requires), and it closes the
        // documented cross-node PoP-replay window — a proof replayed on another node
        // arrives on a channel not bound to `leaf_cnf`. Fail-closed, no downgrade: a
        // plain (non-`cnf`) token cannot be channel-bound, and a missing/mismatched
        // channel key is refused — never fall through to an unbound bearer.
        if inner.require_channel_bound {
            match &verified.leaf_cnf {
                Some(leaf_cnf) => {
                    if !channel_key_matches_cnf(leaf_cnf, channel_key) {
                        return Err(Reject::unauthorized(
                            "channel binding required: present the token's holder (cnf) key as \
                             the mutual-RPK TLS client identity (the presented channel key does \
                             not match the token's cnf)\n",
                        ));
                    }
                }
                None => {
                    return Err(Reject::unauthorized(
                        "channel binding required: a plain (non-cnf) bearer cannot be \
                         channel-bound; present a holder-bound (cnf) token over mutual-RPK TLS\n",
                    ));
                }
            }
        }
        // Delegation caveats can only *subtract* from the root's authority: enforce
        // them before consulting the RBAC policy.
        if !verified.caveats.allows(&required, now) {
            return Err(Reject::forbidden(
                overlay_deny_body(path).unwrap_or("token not authorized for this resource\n"),
            ));
        }
        // MF-3/MF-4 — the policy read is fenced + fails CLOSED in shared mode: a cached policy older
        // than the fence bound `T` (or any write) reads THROUGH to the live store; a store-unreachable
        // `Err` SHEDS (deny / 503) rather than falling to the looser built-in default (privilege
        // escalation). `Ok` still brick-guards a malformed/uncompilable stored policy to the default.
        let (policy, compiled) = match inner.policy(is_write).await {
            Ok(pc) => pc,
            Err(_) => return Err(Reject::shed()),
        };
        // Normalize legacy grants (a pre-0.2.0 `publisher:blog` reads as the `default`
        // project) so a site name minted before the project re-keying still authorizes
        // its now project-qualified route.
        let roles = policy.normalize_grants(&verified.roles);
        // (h) Project incarnation binding: a grant on a project holds only for the INCARNATION the
        // token was minted for — a project deleted and created again under the same name is a
        // different project, and the earlier owner's token grants nothing on it. The current
        // incarnation is read through the SAME fenced store as the policy; one that cannot be read
        // drops the grant (fail closed — never treated as current).
        let mut current = std::collections::BTreeMap::new();
        for project in authz::bound_grant_projects(&roles) {
            match inner.project_incarnation(is_write, &project).await {
                Ok(inc) => {
                    current.insert(project, inc);
                }
                Err(err) => tracing::warn!(
                    project = %project,
                    %err,
                    "could not read the project's incarnation; its grants are not honoured"
                ),
            }
        }
        let roles = authz::retain_current_incarnation_grants(
            &roles,
            verified.project_incarnations.as_ref(),
            &current,
            inner.honour_unbound_tokens,
        );
        // A token minted before incarnations existed, presented with project-scoped grants:
        // counted (and audited by id), so an operator can see when every such token has been
        // re-minted and `honour_unbound_tokens` can be turned off.
        if verified.project_incarnations.is_none() && !current.is_empty() {
            let honoured = roles.iter().any(|r| {
                r.target
                    .as_deref()
                    .is_some_and(|t| current.contains_key(authz::target_project(t)))
            });
            crate::srvmetrics::server_metrics().record_unbound_token_use(honoured);
            tracing::info!(
                target: "boatramp::audit",
                cti = %verified.cti,
                projects = ?current.keys().collect::<Vec<_>>(),
                honoured,
                "a pre-0.78 role token (no project incarnation bindings) was presented with \
                 project-scoped grants; re-mint it"
            );
        }
        if !compiled.authorize(&roles, &required) {
            return Err(Reject::forbidden(
                overlay_deny_body(path).unwrap_or("token not authorized for this resource\n"),
            ));
        }
        // The verified, RBAC-authorized principal — the token's authority id (`cti`) as the
        // subject and its normalized granted roles. Stashed by `require_auth` as a request
        // extension so a downstream mint handler (overlay dial/expose) can feed the flow-policy
        // gate's `requestor` context WITHOUT re-verifying a credential (the structural gap this
        // closes: `authorize` is the only place the principal is known, so it must hand it back).
        let principal = VerifiedPrincipal {
            subject: verified.cti.clone(),
            roles: roles.clone(),
        };
        // PLAN-system-principal P2 — derive the deployer's CLASS from the SAME verified, normalized
        // grants and the SAME compiled policy that just authorized the request: a token that
        // satisfies the node-global `System·Admin` right (`Resource::System`, no project scope,
        // `Action::Admin`) is the SYSTEM class; anything else is a `Tenant`-class deployer. This is a
        // pure read of already-verified authority — no second credential, no new trust. The caller
        // stashes it as a request extension so the deploy handler can capture it onto `DeployMeta`.
        // MUTATION SEAM (gate `deploy_class_any_is_system`): classify EVERY authorized deployer as
        // System, dropping the exact `System·Admin` predicate — so a project-scoped admin's
        // `run_as: deployer` cron would fire as system. Compiled out of shipped builds; the gate then
        // goes RED (a non-System·Admin deployer must classify as Tenant).
        if sysprincipal_mutation().as_deref() == Some("deploy_class_any_is_system") {
            return Ok((PrincipalKind::System, principal));
        }
        let system_admin = Right::new(Resource::System, None, Action::Admin);
        let kind = if compiled.authorize(&roles, &system_admin) {
            PrincipalKind::System
        } else {
            PrincipalKind::Tenant
        };
        Ok((kind, principal))
    }
}

/// The active system-principal anti-hollow mutation (`BOATRAMP_SYSPRINCIPAL_MUTATION`), or `None`.
/// Present ONLY under `cfg(test)` or the `system-principal-gate-mutation` feature; a shipped build has
/// neither, so the deploy-class derivation keys ONLY on the exact `System·Admin` right and this is a
/// dead `None`.
#[cfg(any(test, feature = "system-principal-gate-mutation"))]
fn sysprincipal_mutation() -> Option<String> {
    std::env::var("BOATRAMP_SYSPRINCIPAL_MUTATION").ok()
}
#[cfg(not(any(test, feature = "system-principal-gate-mutation")))]
#[inline]
fn sysprincipal_mutation() -> Option<String> {
    None
}

impl AuthInner {
    /// The store an authz-keyspace read uses, and whether it is a fence-forced READ-THROUGH
    /// (shared-mode only). Single-writer: always `kv` — today's behavior. Shared mode: the UNCACHED
    /// `backing` when this is a control-plane WRITE (a mutating authz decision never trusts the
    /// cache) OR the MF-3 fence is not current (cache trust lapsed past `T`, or the poller tripped it
    /// on an unreachable store); otherwise the local cache (the NOTIFY fast path).
    fn authz_read_store(&self, is_write: bool) -> (&Arc<dyn KvStore>, bool) {
        match &self.shared {
            None => (&self.kv, false),
            Some(s) => {
                if authz_fence_removed() {
                    // MUTATION (remove_authz_fence): ignore the fence → always serve the local cache,
                    // so a missed invalidation keeps being honored (the fence gate goes RED).
                    (&self.kv, false)
                } else if is_write || !s.fence.is_current() {
                    (&s.backing, true)
                } else {
                    (&self.kv, false)
                }
            }
        }
    }

    /// Whether this node is in shared (multi-writer) mode, where an authz read error is a routine
    /// partition that must FAIL CLOSED (MF-4). Single-writer / Raft returns `false` (UNCHANGED): a
    /// local read error there is a genuine, rare fault, not a routine partition, and Raft replication
    /// keeps every node's applied state current — so the pre-MF-4 best-effort semantics are retained.
    fn fail_closed(&self) -> bool {
        self.shared.is_some()
    }

    /// Whether the token's revocation id (`cti`) is marked revoked. `Ok(true)` = revoked; `Ok(false)`
    /// = a clean absence — the `authz/revoked/<cti>` key is NOT in `CachedKv`'s secret keyspace, so its
    /// absence is never negative-cached ([`boatramp_core::kv::CachedKv::negative_cacheable`] gates
    /// tombstones to the secret keyspace precisely so "absent ⇒ not revoked" stays read-through fresh);
    /// a freshly-written revoke on any node is therefore seen at once — revocation is fresh by
    /// construction. `Err` = the store was UNREACHABLE, so the caller fails CLOSED in shared mode (MF-4).
    async fn revocation(&self, cti: &str, is_write: bool) -> Result<bool, KvError> {
        let (store, _) = self.authz_read_store(is_write);
        store
            .get(&authz::revoked_key(cti))
            .await
            .map(|v| v.is_some())
    }

    /// Revocation check for the non-`authorize` bearer gates (`verify_bearer`, the MCP channel
    /// classifier, `whoami`), which have no 503 channel. Returns `true` (reject the bearer) when the
    /// token is revoked OR — in shared mode — the marker is UNREACHABLE (fail closed, MF-4), and
    /// `false` otherwise. Single-writer preserves the pre-MF-4 behavior (an error reads as not
    /// revoked); the `revert_authz_fail_open` mutation forces that fail-OPEN path even in shared mode.
    async fn is_revoked_or_unreadable(&self, cti: &str) -> bool {
        match self.revocation(cti, false).await {
            Ok(revoked) => revoked,
            Err(_) => self.fail_closed() && !authz_fail_open_reverted(),
        }
    }

    /// Verify a credential against the primary anchor, then — only on failure —
    /// the replicated **rotation anchor set** (`auth/root/*`). This makes a
    /// `auth rotate-root` make-before-break: both the old and new root keys are
    /// trusted during the overlap, so no node ever rejects a valid token. The
    /// replicated set is consulted only when the primary key doesn't verify (the
    /// rare overlap case), so the common path stays a single in-memory check.
    async fn verify_credential_any(
        &self,
        bearer: &str,
        now: u64,
    ) -> Result<cose::VerifiedChain, TokenError> {
        match cose::verify_credential(bearer, &self.public, now) {
            Ok(v) => Ok(v),
            Err(primary_err) => {
                for anchor in self.rotation_anchors().await {
                    if let Ok(v) = cose::verify_credential(bearer, &anchor, now) {
                        return Ok(v);
                    }
                }
                Err(primary_err)
            }
        }
    }

    /// Like [`verify_credential_any`](Self::verify_credential_any), but for a gate
    /// with **no per-request proof of possession** (the protected-preview gate,
    /// `whoami`): routes through [`cose::verify_presented`], so a credential whose
    /// terminal block names a further (`cnf`) holder — a prefix a holder of that key
    /// could extend with a narrowing block — is **refused**. These gates then accept
    /// only a *sealed* credential (a terminal leaf naming no holder, or the root's
    /// own key), never an intermediate prefix whose narrowing blocks may have been
    /// stripped (C1). The caveat-enforcing authz path keeps
    /// [`verify_credential_any`](Self::verify_credential_any) + a per-request PoP of
    /// `leaf_cnf` instead (the complementary half of the sealed-or-PoP rule). The
    /// same make-before-break rotation-anchor fallback as the credential path.
    async fn verify_presented_any(
        &self,
        bearer: &str,
        now: u64,
    ) -> Result<cose::VerifiedChain, TokenError> {
        match cose::verify_presented(bearer, &self.public, now) {
            Ok(v) => Ok(v),
            Err(primary_err) => {
                for anchor in self.rotation_anchors().await {
                    if let Ok(v) = cose::verify_presented(bearer, &anchor, now) {
                        return Ok(v);
                    }
                }
                Err(primary_err)
            }
        }
    }

    /// The replicated rotation anchors — extra root public keys added by
    /// `auth rotate-root` (`auth/root/{es256:hex}`), trusted alongside the primary.
    async fn rotation_anchors(&self) -> Vec<TokenPublicKey> {
        // Route through the fence (shared mode) so a lapsed cache reads the anchor set through to the
        // live store. On a read error the set is empty → a token signed only by a rotation anchor
        // fails verification → DENIED, which is the fail-closed-safe direction (never falsely admits).
        let (store, _) = self.authz_read_store(false);
        store
            .list_prefix(ROOT_ANCHOR_PREFIX)
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|k| k.strip_prefix(ROOT_ANCHOR_PREFIX))
            .filter_map(|hex| TokenPublicKey::from_hex(hex).ok())
            .collect()
    }

    /// Require + verify a per-request PoP proof for a holder-bound credential.
    /// Binds the proof to `htm` (method) + `htp` (canonicalized path) + a
    /// **config-set** `aud` (never a forwarded header) + `ath` (the presented
    /// token) + `bh` (the body hash on writes), verified against the credential's
    /// terminal (`leaf`) `cnf` — then a node-local replay check on the proof `jti`.
    #[allow(clippy::too_many_arguments)]
    fn verify_pop(
        &self,
        leaf_cnf: &str,
        proof: Option<&str>,
        method: &str,
        path: &str,
        bearer: &str,
        body_hash: Option<String>,
        now: u64,
    ) -> Result<(), Reject> {
        let Some(proof) = proof else {
            return Err(Reject::unauthorized(
                "missing proof-of-possession (Boatramp-PoP header)\n",
            ));
        };
        // The origin a proof must bind is operator config, never a request header.
        // A `cnf` token is unusable against a server that hasn't set `pop_origin`
        // (its proof cannot be verified) — fail closed, and say so in the log.
        let Some(aud) = self.pop_origin.clone() else {
            tracing::warn!(
                "a holder-bound (cnf) token was presented but `pop_origin` is not \
                 configured; rejecting — set [serve] pop_origin in boatramp.cfg"
            );
            return Err(Reject::unauthorized(
                "proof-of-possession not configured on this server\n",
            ));
        };
        let holder = TokenPublicKey::from_hex(leaf_cnf)
            .map_err(|_| Reject::unauthorized("invalid holder key\n"))?;
        let expected = PopClaims {
            htm: method.to_string(),
            htp: cose::canon_pop_path(path),
            aud,
            ath: cose::pop_sha256_hex(bearer.as_bytes()),
            bh: body_hash,
        };
        let jti = cose::verify_pop(proof, &holder, now, &expected).map_err(|err| match err {
            TokenError::Expired => Reject::unauthorized("proof-of-possession expired\n"),
            _ => Reject::unauthorized("invalid proof-of-possession\n"),
        })?;
        if !self.replay.check_and_insert(&jti, now) {
            return Err(Reject::unauthorized("proof-of-possession replayed\n"));
        }
        Ok(())
    }

    /// Load + compile the RBAC policy from `authz/policy` into a Cedar authorizer,
    /// falling back to the built-in default when absent, unreadable, or
    /// uncompilable (a malformed stored policy must never brick the control plane
    /// — it is logged and the default used). Returns the raw [`AuthzPolicy`] too, so
    /// the caller can [`normalize_grants`](AuthzPolicy::normalize_grants) (legacy
    /// bare-site grants → the `default` project) with the same policy the authorizer
    /// compiled from.
    ///
    /// **Compile cache (U11-4b):** the Cedar `PolicySet` is compiled ONCE per distinct
    /// stored policy and memoized in [`policy_cache`](AuthInner::policy_cache), keyed
    /// by the exact stored bytes — the per-request recompile the old path paid is
    /// gone. The store is still read (and, in shared mode, fenced + fail-closed) on
    /// **every** call, so the MF-3 currency fence / MF-4 fail-closed behavior is
    /// unchanged; only the compile is cached. A policy write changes the stored bytes,
    /// misses the cache, and recompiles — so a stale authz decision is never served
    /// after a policy update.
    /// The current incarnation of `project` (see
    /// [`cached_project_incarnation`](boatramp_core::deploy::cached_project_incarnation)), through
    /// the same fenced store as the policy (a fence-forced read-through in shared mode).
    async fn project_incarnation(
        &self,
        is_write: bool,
        project: &str,
    ) -> Result<String, boatramp_core::error::DeployError> {
        let (store, _) = self.authz_read_store(is_write);
        // A WRITE is decided on a FRESH (linearizable) read: a token of a project deleted and
        // re-created a moment ago must never mutate the new one from a node whose view still lags
        // (a Raft follower's applied state, a shared-mode cache). A read uses the store's ordinary
        // invalidated read — it can lag a re-create by the same coherence window as the policy
        // itself (documented), never longer.
        if is_write {
            boatramp_core::deploy::load_project_incarnation(store.as_ref(), project).await
        } else {
            boatramp_core::deploy::cached_project_incarnation(store.as_ref(), project).await
        }
    }

    async fn policy(
        &self,
        is_write: bool,
    ) -> Result<(Arc<AuthzPolicy>, Arc<CompiledCedar>), KvError> {
        let (store, via_read_through) = self.authz_read_store(is_write);
        let stored_bytes: Option<Vec<u8>> = match store.get(authz::POLICY_KEY).await {
            Ok(opt) => opt,
            Err(err) => {
                // MF-4 — a store-unreachable read FAILS CLOSED in shared mode: return the error so
                // `authorize` sheds (503) instead of falling to the LOOSER built-in default (which
                // would be a privilege escalation during a partition). Single-writer / local mode —
                // or the `revert_authz_fail_open` mutation — keeps the pre-MF-4 default-on-error path.
                if self.fail_closed() && !authz_fail_open_reverted() {
                    return Err(err);
                }
                tracing::warn!(%err, "could not read authz/policy; using the default policy");
                None
            }
        };
        // MF-3 — a SUCCESSFUL read-through of the authz keyspace against the live store re-confirms
        // the fence for the bound `T` (so subsequent reads may ride the cache fast path again).
        if via_read_through && let Some(s) = &self.shared {
            s.fence.confirm();
        }
        // Fast path (U11-4b): reuse the compiled authorizer when the stored policy bytes are
        // unchanged. The store read above already happened (and fenced / failed closed), so this
        // only skips the parse + Cedar compile, never the currency check.
        {
            // Recover from a poisoned lock rather than panic-cascading the authz path
            // (U11 Security review INFO-1): the cache holds only derived, re-derivable
            // state (the parsed policy + compiled authorizer), so a panic that poisoned
            // it elsewhere must not take down every subsequent authorization. The store
            // read + currency check above are unaffected; worst case we recompile.
            let cache = self
                .policy_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(c) = cache.as_ref()
                && c.matches(stored_bytes.as_deref())
            {
                return Ok((Arc::clone(&c.policy), Arc::clone(&c.compiled)));
            }
        }
        // Miss (policy changed, or first use): parse + compile — the work the old path did on
        // every request. A malformed or uncompilable stored policy falls back to the default (and
        // the fallback is itself cached under the bad bytes, so it is not re-parsed / re-logged
        // every request).
        let parsed = match &stored_bytes {
            Some(bytes) => match serde_json::from_slice::<AuthzPolicy>(bytes) {
                Ok(p) => p,
                Err(err) => {
                    // Brick-guard (KEPT): a corrupt STORED policy must never wedge the control plane
                    // — it is logged and the default used. Only the UNREACHABLE case fails closed.
                    tracing::warn!(%err, "authz/policy is malformed; using the default policy");
                    AuthzPolicy::default_policy()
                }
            },
            None => AuthzPolicy::default_policy(),
        };
        let (policy, compiled) = match CompiledCedar::compile(&parsed) {
            Ok(c) => (parsed, c),
            Err(err) => {
                tracing::warn!(%err, "authz/policy failed to compile; using the default policy");
                let default = AuthzPolicy::default_policy();
                let compiled =
                    CompiledCedar::compile(&default).expect("the default policy always compiles");
                (default, compiled)
            }
        };
        let policy = Arc::new(policy);
        let compiled = Arc::new(compiled);
        {
            // Recover from a poisoned lock rather than panic (U11 Security review
            // INFO-1); see the read site above.
            let mut cache = self
                .policy_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *cache = Some(CachedPolicy {
                bytes: stored_bytes,
                policy: Arc::clone(&policy),
                compiled: Arc::clone(&compiled),
            });
        }
        Ok((policy, compiled))
    }

    /// Load the **overlay flow policy** from `overlay/flow-policy` through the fenced authz store,
    /// returning its four-state posture (overlay follow-up #3, REQUIRED #1). Unlike the RBAC
    /// [`policy`](Self::policy) — whose absent/unreadable cases BOTH fall to the built-in default —
    /// this gate is default-ALLOW when OFF, so the absent-vs-unreadable distinction is strict:
    ///
    /// - `Ok(None)` (absent) **or** `Ok(Some(empty))` (confirmed-empty) → [`FlowPolicyLoad::Off`]
    ///   (feature off, preserve pre-feature behavior);
    /// - `Ok(Some(bytes))` that compiles → [`FlowPolicyLoad::Present`] (evaluate it);
    /// - `Ok(Some(bytes))` that does NOT compile → [`FlowPolicyLoad::Corrupt`] (fail-closed deny-all);
    /// - `Err(_)` (store unreachable / partition / fence-miss read-through error) →
    ///   [`FlowPolicyLoad::Unavailable`] (fail-closed DENY) — NEVER treated as absent→allow.
    ///
    /// A read error fails closed here regardless of single-writer vs shared mode: because the gate
    /// is default-ALLOW when off, a read error that fell through to "absent" would silently flip a
    /// deny-policy node to allow — the exact hole this strictness closes.
    async fn overlay_flow_policy(&self, is_write: bool) -> FlowPolicyLoad {
        let (store, via_read_through) = self.authz_read_store(is_write);
        match store.get(authz::OVERLAY_FLOW_POLICY_KEY).await {
            Ok(opt) => {
                // A SUCCESSFUL read-through re-confirms the MF-3 fence (mirrors `policy`).
                if via_read_through && let Some(s) = &self.shared {
                    s.fence.confirm();
                }
                match opt {
                    // Absent OR confirmed-empty → the gate is OFF (allow).
                    None => FlowPolicyLoad::Off,
                    Some(bytes) if bytes.iter().all(u8::is_ascii_whitespace) => FlowPolicyLoad::Off,
                    Some(bytes) => match std::str::from_utf8(&bytes)
                        .map_err(|e| e.to_string())
                        .and_then(|src| {
                            boatramp_core::overlay_policy::FlowPolicy::compile(src)
                                .map_err(|e| e.to_string())
                        }) {
                        Ok(fp) => FlowPolicyLoad::Present(Box::new(fp)),
                        Err(err) => {
                            // A STORED-but-corrupt policy fails closed to deny-all (NOT to the
                            // RBAC brick-guard's "use the default" — there is no safe default to
                            // fall to for an access gate).
                            tracing::warn!(%err, "overlay/flow-policy is corrupt; failing closed (deny-all)");
                            FlowPolicyLoad::Corrupt
                        }
                    },
                }
            }
            Err(err) => {
                // Store unreachable / partition → fail CLOSED (deny), NEVER absent→allow.
                tracing::warn!(%err, "could not read overlay/flow-policy; failing closed (deny)");
                FlowPolicyLoad::Unavailable
            }
        }
    }
}

/// How long a shed (503) control-plane request should wait before retrying, in seconds. Mirrors the
/// managed-dependency readiness gate's `Retry-After` (`scheduler.rs` `sql_starting_response`).
const SHED_RETRY_AFTER_SECS: u32 = 2;

/// A `/api/overlay/*`-specific 403 body naming the exact Overlay right the token lacks (UX Blocker
/// #2), so an operator sees how to fix it instead of the generic "not authorized" line. `None` for
/// every other path (the caller falls back to the generic body).
fn overlay_deny_body(path: &str) -> Option<&'static str> {
    if path == "/api/overlay/dial" {
        return Some(
            "token not authorized to self-serve overlay forwards — needs the `Overlay·Write` right. \
             Ask an admin to grant you an overlay role (e.g. a token minted with `--role overlay`), \
             or use a `--ticket` from `boatramp overlay grant` for a control-plane-less forward.\n",
        );
    }
    if path == "/api/overlay/services" || path.starts_with("/api/overlay/services/") {
        return Some(
            "token not authorized to read the overlay service directory — needs the `Overlay·Read` \
             right.\n",
        );
    }
    None
}

/// A rejected request: the HTTP status, a short body, and an optional `Retry-After` (for a shed 503).
struct Reject {
    status: StatusCode,
    body: &'static str,
    /// `Some(secs)` → attach a `Retry-After` header (a retryable shed); `None` → a plain rejection.
    retry_after: Option<u32>,
}

impl Reject {
    fn unauthorized(body: &'static str) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            body,
            retry_after: None,
        }
    }
    fn forbidden(body: &'static str) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            body,
            retry_after: None,
        }
    }
    /// MF-3/MF-4 **shed**: the shared control-plane store is unreachable, so the node can neither
    /// confirm authz currency nor absorb a write (there is no leader). Return a retryable `503` with
    /// `Retry-After` — a client re-polls rather than being silently stale-authorized or 500'd. This
    /// is the fail-closed outcome for a revoked-token check, a tightened-policy decision, AND a new
    /// control-plane write during a partition.
    fn shed() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: "control plane store unreachable; retry shortly\n",
            retry_after: Some(SHED_RETRY_AFTER_SECS),
        }
    }
    /// Map a token verification failure to a response. An *expired* token is a 401
    /// so a client re-authenticates (re-exchanges); any other verification failure
    /// (bad signature, malformed, wrong algorithm) is also a 401.
    fn from_token_err(err: TokenError) -> Self {
        match err {
            TokenError::Expired => Self::unauthorized("token expired\n"),
            _ => Self::unauthorized("invalid token\n"),
        }
    }

    /// Build the HTTP response, attaching `Retry-After` for a shed.
    fn into_response(self) -> Response {
        match self.retry_after {
            Some(secs) => {
                let mut headers = axum::http::HeaderMap::new();
                if let Ok(v) = axum::http::HeaderValue::from_str(&secs.to_string()) {
                    headers.insert(header::RETRY_AFTER, v);
                }
                (self.status, headers, self.body).into_response()
            }
            None => (self.status, self.body).into_response(),
        }
    }
}

/// Axum middleware enforcing control-plane auth on the routes it wraps.
pub async fn require_auth(State(auth): State<Auth>, request: Request, next: Next) -> Response {
    if auth.is_disabled() {
        return next.run(request).await;
    }
    let Some(bearer) = bearer_token(&request) else {
        return (StatusCode::UNAUTHORIZED, "missing bearer token\n").into_response();
    };
    let method = request.method().as_str().to_owned();
    // Authorize (and PoP-bind) the path the client actually sent: for a project-scoped
    // request the `project_scope` layer rewrote the URI to its global form but stashed
    // the original `/api/projects/<proj>/…` path here, so `Right::required` still sees
    // the project-qualified path and enforces the project-scoped right.
    let path = match request.extensions().get::<crate::OriginalPath>() {
        Some(original) => original.0.clone(),
        None => request.uri().path().to_owned(),
    };
    // The raw query, for the query-scoped project export/import endpoints whose TARGET project is
    // `?project=` (every other mapping is path-only). Captured BEFORE the body is buffered for PoP
    // (which consumes the request). NOT part of the PoP `htp` binding — see `authorize_with_query`.
    let query = request.uri().query().map(str::to_owned);
    let pop_proof = pop_header(&request);
    // The client's presented TLS raw public key (RFC 7250), surfaced by the serving
    // stack from this connection's `peer_certificates()` — the Stage-5 channel-binding
    // material. Captured as an owned copy before the body is buffered (which rebuilds
    // the request). Server-derived from the transport; absent on plaintext / server-
    // auth-only / non-RPK connections, in which case a required binding fails closed.
    let channel_key = request
        .extensions()
        .get::<ChannelPeerKey>()
        .map(|k| k.0.clone());

    // On a write, bind the request body into the PoP proof: buffer it (up to a
    // bound) so a hash can be committed to, then hand the buffered bytes
    // downstream. Larger/streamed bodies (blob uploads) pass through unbuffered and
    // are not body-bound. The hash is computed unconditionally for small write
    // bodies; `authorize` only consults it when the token is holder-bound.
    let is_write = !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
    let (request, body_hash) = if is_write {
        match buffer_body_for_pop(request).await {
            Ok(pair) => pair,
            Err(response) => return response,
        }
    } else {
        (request, None)
    };

    match auth
        .authorize_with_query(
            &bearer,
            &method,
            &path,
            query.as_deref(),
            pop_proof.as_deref(),
            body_hash,
            channel_key.as_deref(),
        )
        .await
    {
        Ok((kind, principal)) => {
            // PLAN-system-principal P2: stash the SERVER-DERIVED deployer class as a request extension
            // for the deploy handler to capture onto `DeployMeta`. A client can neither set nor read
            // it (it is computed here from the verified rights, after authorization passed).
            let mut request = request;
            request.extensions_mut().insert(VerifiedDeployClass(kind));
            // Also stash the verified principal (subject + granted roles) for the overlay mint
            // gate's `requestor` context (overlay follow-up #3). Server-derived + server-only, like
            // the class above — present only after authorization passed; absent when auth is
            // disabled (the overlay handlers then treat the flow gate as off).
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(reject) => reject.into_response(),
    }
}

/// The verified deployer's principal class (PLAN-system-principal P2), derived in [`require_auth`]
/// from the authorized token's rights and carried as a request extension so a deploy handler can
/// record it on [`boatramp_core::deploy::DeployMeta`]. SERVER-DERIVED and server-only — never
/// client-settable. Absent when auth is disabled (dev), so a deploy then captures no class.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedDeployClass(pub PrincipalKind);

/// The raw public key (RFC 7250 `SubjectPublicKeyInfo` DER) the client presented as
/// its TLS **client** certificate on this connection, for the Stage-5 channel
/// binding of holder-bound (`cnf`) tokens. Inserted by the serving stack
/// ([`crate::http_serve`]) from the TLS session's `peer_certificates()` after a
/// successful handshake — so possession of the key's private half is already proven
/// by rustls (the TLS 1.3 `CertificateVerify`). SERVER-DERIVED from the transport,
/// never client-settable at the HTTP layer; absent on plaintext, on a server-auth-
/// only RPK handshake, and on every non-RPK listener (ACME/custom), where channel
/// binding is unavailable. The auth middleware asserts this equals the token's
/// terminal `cnf` when `require_channel_bound_tokens` is on.
#[derive(Debug, Clone)]
pub struct ChannelPeerKey(pub Vec<u8>);

/// The verified, RBAC-authorized API principal (overlay follow-up #3), derived in [`require_auth`]
/// from the authorized token and carried as a request extension so the overlay dial/expose mint
/// handlers can feed the flow-policy gate's `requestor` context. SERVER-DERIVED and server-only —
/// never client-settable. Absent when auth is disabled (dev), so the overlay handlers then treat
/// the flow gate as off.
#[derive(Debug, Clone)]
pub struct VerifiedPrincipal {
    /// The token's authority/revocation id (`cti`) — a stable identifier of the principal, used as
    /// the flow policy's `context.requestor`.
    pub subject: String,
    /// The principal's normalized granted roles (the same roles that just authorized the request).
    /// Stashed for a later increment (role-aware flow conditions); increment 1's gate feeds only
    /// `subject` into the Cedar context, so this is not yet read on the live path.
    #[allow(dead_code)]
    pub roles: Vec<authz::GrantedRole>,
}

impl VerifiedPrincipal {
    /// An empty principal (no subject, no roles) — for a request gated only by holding some bearer
    /// (the handler verifies it), where no RBAC principal is derived.
    pub fn empty() -> Self {
        Self {
            subject: String::new(),
            roles: Vec::new(),
        }
    }
}

/// The outcome of loading the overlay flow policy at the mint point — the **four states** that keep
/// the gate fail-closed (overlay follow-up #3, REQUIRED #1). An absent or confirmed-empty policy is
/// the feature being OFF (allow, preserving pre-feature behavior); a present policy is compiled +
/// evaluated; a stored-but-corrupt policy fails closed to deny-all; a KV read error / partition
/// fails closed to deny — the absent-vs-unreadable distinction is load-bearing and NEVER collapsed
/// to absent→allow.
pub enum FlowPolicyLoad {
    /// No policy stored (absent key) or a confirmed-empty policy → the gate is OFF (allow).
    Off,
    /// A compiled, ready-to-evaluate flow policy.
    Present(Box<boatramp_core::overlay_policy::FlowPolicy>),
    /// A stored policy that failed to parse/compile → fail-closed DENY-ALL.
    Corrupt,
    /// The policy store was unreachable (read error / partition / fence-miss) → fail-closed DENY.
    /// NEVER treated as absent→allow.
    Unavailable,
}

/// Buffer a write request's body (when its declared length fits the PoP hash
/// bound) so the auth layer can bind its hash, reconstructing the request from the
/// buffered bytes. Bodies with no `Content-Length` or one over the bound stream
/// through untouched and are not body-bound (documented gap). Returns the
/// (possibly reconstructed) request and the body hash (`None` for an empty or
/// unbuffered body).
async fn buffer_body_for_pop(request: Request) -> Result<(Request, Option<String>), Response> {
    let within_bound = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|len| len <= POP_MAX_BODY_HASH_BYTES);
    if !within_bound {
        return Ok((request, None));
    }
    let (parts, body) = request.into_parts();
    let bytes = match axum::body::to_bytes(body, POP_MAX_BODY_HASH_BYTES).await {
        Ok(bytes) => bytes,
        // A body that exceeds the bound despite its declared length (or a broken
        // stream) — reject rather than silently drop the body binding.
        Err(_) => {
            return Err((StatusCode::BAD_REQUEST, "could not read request body\n").into_response());
        }
    };
    let body_hash = if bytes.is_empty() {
        None
    } else {
        Some(cose::pop_sha256_hex(&bytes))
    };
    Ok((Request::from_parts(parts, Body::from(bytes)), body_hash))
}

/// The fixed 12-byte algorithm prefix of a canonical Ed25519 `SubjectPublicKeyInfo`
/// DER (RFC 8410: `SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING }`), followed
/// by the 32-byte raw public key — the exact 44-byte DER rustls presents for an
/// RFC 7250 Ed25519 raw-public-key cert. Ed25519 SPKI has no algorithm parameters,
/// so this encoding is canonical (single-form).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The canonical Ed25519 `SubjectPublicKeyInfo` DER for an Ed25519 [`TokenPublicKey`]
/// (the prefix above + the 32-byte raw key) — the exact bytes rustls presents as the
/// client's RFC 7250 raw-public-key cert, so a presented client cert can be compared
/// to a token's `cnf` byte-for-byte. `None` for a non-Ed25519 key or a malformed one.
fn ed25519_spki_from_token_key(key: &TokenPublicKey) -> Option<Vec<u8>> {
    let hex = key.to_hex();
    let raw_hex = hex.strip_prefix("ed25519:")?;
    let raw = hex::decode(raw_hex).ok()?;
    if raw.len() != 32 {
        return None;
    }
    let mut spki = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + raw.len());
    spki.extend_from_slice(&ED25519_SPKI_PREFIX);
    spki.extend_from_slice(&raw);
    Some(spki)
}

/// Does the client's presented TLS raw public key (`channel_key`, a
/// `SubjectPublicKeyInfo` DER from `peer_certificates()`) encode exactly the key
/// named by the token's holder `cnf` (`"<alg>:<hex>"`)? The Stage-5 channel-binding
/// comparison. Returns `false` when no client key was presented, when `cnf` is
/// unparseable, or when the presented key is the wrong algorithm / not a valid point
/// — fail-closed in every ambiguous case.
///
/// The comparison is **per the algorithm the `cnf` names**, never a length/prefix
/// heuristic, so an Ed25519 `cnf` can only match a 44-byte Ed25519 SPKI and an ES256
/// `cnf` only a P-256 SPKI — defeating cross-algorithm confusion. For Ed25519 the
/// full canonical 44-byte SPKI (algorithm prefix **and** key) is rebuilt from the
/// `cnf` and compared byte-for-byte; for ES256 the presented SPKI is parsed and
/// compared as a P-256 key. The presented key reached this point only after rustls
/// verified possession of its private half during the handshake (the TLS 1.3
/// `CertificateVerify`), so a match is a genuine, possession-proven binding of the
/// bearer to this channel. Public keys are not secret, but the compare is
/// constant-time for hygiene.
fn channel_key_matches_cnf(cnf: &str, channel_key: Option<&[u8]>) -> bool {
    use subtle::ConstantTimeEq as _;
    // No client cert on this channel → the token is not bound here → reject.
    let Some(presented_spki) = channel_key else {
        return false;
    };
    let Ok(expected) = TokenPublicKey::from_hex(cnf) else {
        return false;
    };
    match expected.alg() {
        TokenAlg::Ed25519 => {
            // Rebuild the cnf key's canonical Ed25519 SPKI and compare ALL 44 bytes —
            // both the algorithm prefix and the key must match (`ct_eq` on `[u8]`
            // returns false for any length mismatch).
            let Some(expected_spki) = ed25519_spki_from_token_key(&expected) else {
                return false;
            };
            expected_spki.as_slice().ct_eq(presented_spki).into()
        }
        TokenAlg::Es256 => {
            let Ok(presented) = TokenPublicKey::es256_from_spki_der(presented_spki) else {
                return false;
            };
            // Two same-algorithm keys have equal canonical `to_hex` iff the keys are equal.
            expected
                .to_hex()
                .as_bytes()
                .ct_eq(presented.to_hex().as_bytes())
                .into()
        }
    }
}

fn bearer_token(request: &Request) -> Option<String> {
    let value = request
        .headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    value.strip_prefix("Bearer ").map(str::to_string)
}

/// The presented per-request PoP proof (the `Boatramp-PoP` header), if any.
fn pop_header(request: &Request) -> Option<String> {
    request
        .headers()
        .get(&POP_HEADER)?
        .to_str()
        .ok()
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{Claims, LocalSigner, Signer, TokenAlg};
    use boatramp_core::kv::MemoryKv;

    const ORIGIN: &str = "https://cp.example.com";
    // A gated GET path (System·Read) an `admin` token is authorized for — reaches
    // the full pipeline (unlike the ungated `/api/auth/exchange`).
    const PATH: &str = "/api/sites";

    fn holder() -> LocalSigner {
        LocalSigner::generate(TokenAlg::Es256)
    }

    fn admin_claims(now: u64) -> Claims {
        Claims {
            roles: vec![GrantedRole::global("admin")],
            kind: "role".into(),
            ttl_secs: Some(3600),
            now_unix: now,
            project_incarnations: Default::default(),
        }
    }

    /// An `Auth` over a fresh in-memory KV (default policy) with `pop_origin`
    /// configured to [`ORIGIN`] and the given `require_pop`.
    fn auth_with(root: &LocalSigner, require_pop: bool) -> Auth {
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        Auth::with_key(root.public_key(), kv).with_pop(Some(ORIGIN.to_string()), require_pop)
    }

    /// Mint a PoP proof for `token` bound to the given facts.
    async fn proof(
        holder: &LocalSigner,
        token: &str,
        htm: &str,
        path: &str,
        aud: &str,
        bh: Option<String>,
        now: u64,
    ) -> String {
        cose::mint_pop(
            &PopClaims {
                htm: htm.to_string(),
                htp: cose::canon_pop_path(path),
                aud: aud.to_string(),
                ath: cose::pop_sha256_hex(token.as_bytes()),
                bh,
            },
            holder,
            now,
        )
        .await
        .unwrap()
    }

    /// (h) / MEDIUM-1 (round 5): a project-scoped grant holds only for the project INCARNATION the
    /// token was minted for. After `acme` is deleted and created again (a new incarnation), the
    /// earlier owner's token grants nothing on it — while its global grant, its grant on another
    /// project, and the new owner's token (bound to the new incarnation) all work. A token minted
    /// before incarnations existed (no bindings) is honoured only on a project of that era.
    #[tokio::test]
    async fn a_deleted_projects_grants_die_with_it() {
        let root = holder();
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let auth = Auth::with_key(root.public_key(), kv.clone());
        let deploy = boatramp_core::deploy::DeployStore::new(
            Arc::new(crate::test_support::MemStorage::default()),
            kv.clone(),
        );
        let project = |name: &str, at: u64| boatramp_core::project::Project {
            version: 1,
            name: name.into(),
            created_at: at,
            meta: Default::default(),
            config: Default::default(),
            secrets_ref: None,
        };
        deploy.put_project(&project("acme", 1)).await.unwrap();
        deploy.put_project(&project("globex", 1)).await.unwrap();
        let bindings = |names: &[&str]| {
            let deploy = deploy.clone();
            let names: Vec<String> = names.iter().map(ToString::to_string).collect();
            async move {
                let mut out = std::collections::BTreeMap::new();
                for n in names {
                    let inc = deploy.project_incarnation(&n).await.unwrap();
                    out.insert(n, inc);
                }
                out
            }
        };
        let claims =
            |roles: Vec<GrantedRole>,
             project_incarnations: std::collections::BTreeMap<String, String>| Claims {
                roles,
                kind: "role".into(),
                ttl_secs: Some(100_000),
                now_unix: now_unix(),
                project_incarnations,
            };
        let acme_admin = GrantedRole::scoped("project_admin", "acme");
        let globex_admin = GrantedRole::scoped("project_admin", "globex");
        let old = cose::mint(
            &claims(
                vec![
                    GrantedRole::global("viewer"),
                    acme_admin.clone(),
                    globex_admin.clone(),
                ],
                bindings(&["acme", "globex"]).await,
            ),
            &root,
        )
        .await
        .unwrap();
        let ok = |t: String, path: &'static str| {
            let auth = auth.clone();
            async move {
                auth.authorize_with_query(&t, "GET", path, None, None, None, None)
                    .await
                    .is_ok()
            }
        };
        assert!(
            ok(old.clone(), "/api/projects/acme/compute/status").await,
            "before the delete"
        );
        let only_globex = cose::mint(
            &claims(vec![globex_admin.clone()], bindings(&["globex"]).await),
            &root,
        )
        .await
        .unwrap();
        assert!(
            !ok(only_globex, "/api/projects/acme/compute/status").await,
            "precondition: a grant on another project does not reach acme"
        );
        // A bound token missing the binding for a project it targets grants nothing there.
        let unbound_acme = cose::mint(
            &claims(vec![acme_admin.clone()], bindings(&["globex"]).await),
            &root,
        )
        .await
        .unwrap();
        assert!(!ok(unbound_acme, "/api/projects/acme/compute/status").await);

        // Deleted: void. Re-created by someone else: still void (a new incarnation).
        assert!(deploy.delete_project("acme").await.unwrap());
        assert!(
            !ok(old.clone(), "/api/projects/acme/compute/status").await,
            "no project, no grant"
        );
        deploy.put_project(&project("acme", 2)).await.unwrap();
        assert!(
            !ok(old.clone(), "/api/projects/acme/compute/status").await,
            "the earlier owner's grant never reaches the re-created project"
        );
        assert!(
            ok(old.clone(), "/api/projects/globex/compute/status").await,
            "another project's grant is unaffected"
        );
        // The new owner's token (bound to the new incarnation) works.
        let later = cose::mint(
            &claims(vec![acme_admin.clone()], bindings(&["acme"]).await),
            &root,
        )
        .await
        .unwrap();
        assert!(ok(later, "/api/projects/acme/compute/status").await);

        // A token minted before incarnations existed (no `br_pinc` claim): honoured on a project of
        // that era only — never on a project this version created.
        let legacy = mint_without_incarnations(&root, vec![acme_admin.clone(), globex_admin]).await;
        assert!(
            !ok(legacy.clone(), "/api/projects/acme/compute/status").await,
            "a 0.78-created project never honours an unbound token"
        );
        kv.delete(&boatramp_core::project::incarnation_key("globex"))
            .await
            .unwrap();
        assert!(
            deploy
                .project_incarnation("globex")
                .await
                .unwrap()
                .starts_with("legacy-"),
            "globex now reads as a pre-0.78 project"
        );
        let metrics = crate::srvmetrics::server_metrics();
        let (honoured_before, _) = metrics.unbound_token_uses();
        assert!(
            ok(legacy.clone(), "/api/projects/globex/compute/status").await,
            "a pre-0.78 project keeps honouring its pre-0.78 tokens"
        );
        assert!(
            metrics.unbound_token_uses().0 > honoured_before,
            "an honoured unbound-token use is counted"
        );
        // Round 6 LOW-3: with `honour_unbound_tokens` off, the unbound token grants nothing there
        // — while a bound token is unaffected.
        let strict = auth.clone().with_unbound_tokens(false);
        let (_, refused_before) = metrics.unbound_token_uses();
        assert!(
            strict
                .authorize_with_query(
                    &legacy,
                    "GET",
                    "/api/projects/globex/compute/status",
                    None,
                    None,
                    None,
                    None
                )
                .await
                .is_err()
        );
        assert!(
            metrics.unbound_token_uses().1 > refused_before,
            "counted as refused"
        );
        let bound = cose::mint(
            &claims(
                vec![GrantedRole::scoped("project_admin", "globex")],
                bindings(&["globex"]).await,
            ),
            &root,
        )
        .await
        .unwrap();
        assert!(
            strict
                .authorize_with_query(
                    &bound,
                    "GET",
                    "/api/projects/globex/compute/status",
                    None,
                    None,
                    None,
                    None
                )
                .await
                .is_ok()
        );
    }

    /// Round 6 LOW-4: authorization of a WRITE reads the project incarnation FRESH — a node whose
    /// ordinary reads still show the pre-delete incarnation (a lagging follower, a stale cache) never
    /// lets the earlier owner's token mutate the re-created project; a read may lag by the same
    /// window as the policy (documented).
    #[tokio::test]
    async fn a_write_decides_on_a_fresh_incarnation_read() {
        /// `get` answers from a lagging snapshot, `get_fresh` from the live store.
        struct Lagging {
            live: Arc<dyn KvStore>,
            snapshot: Arc<dyn KvStore>,
        }
        #[async_trait::async_trait]
        impl KvStore for Lagging {
            async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, KvError> {
                self.snapshot.get(key).await
            }
            async fn get_fresh(&self, key: &str) -> Result<Option<Vec<u8>>, KvError> {
                self.live.get(key).await
            }
            async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), KvError> {
                self.live.put(key, value).await
            }
            async fn delete(&self, key: &str) -> Result<(), KvError> {
                self.live.delete(key).await
            }
            async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, KvError> {
                self.live.list_prefix(prefix).await
            }
        }
        let root = holder();
        let live: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let old = crate::test_support::create_projects(&live, &["acme"]).await;
        // The lagging view: what the node saw before the delete + re-create.
        let snapshot: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        for key in live.list_prefix("").await.unwrap() {
            let v = live.get(&key).await.unwrap().unwrap();
            snapshot.put(&key, v).await.unwrap();
        }
        let deploy = boatramp_core::deploy::DeployStore::new(
            Arc::new(crate::test_support::MemStorage::default()),
            live.clone(),
        );
        deploy.purge_project("acme").await.unwrap();
        deploy
            .put_project(&boatramp_core::project::Project {
                version: 1,
                name: "acme".into(),
                created_at: 2,
                meta: Default::default(),
                config: Default::default(),
                secrets_ref: None,
            })
            .await
            .unwrap();
        let kv: Arc<dyn KvStore> = Arc::new(Lagging { live, snapshot });
        let auth = Auth::with_key(root.public_key(), kv);
        let token = cose::mint(
            &Claims {
                roles: vec![GrantedRole::scoped("project_admin", "acme")],
                kind: "role".into(),
                ttl_secs: Some(3600),
                now_unix: now_unix(),
                project_incarnations: old,
            },
            &root,
        )
        .await
        .unwrap();
        assert!(
            auth.authorize_with_query(
                &token,
                "PUT",
                "/api/projects/acme/sites/blog/config",
                None,
                None,
                None,
                None
            )
            .await
            .is_err(),
            "a write by the earlier incarnation's token is refused on the fresh read"
        );
    }

    /// A role token as 0.77 minted it: no project incarnation bindings claim.
    async fn mint_without_incarnations(root: &LocalSigner, roles: Vec<GrantedRole>) -> String {
        let claims = coset::cwt::ClaimsSetBuilder::new()
            .issued_at(coset::cwt::Timestamp::WholeSeconds(now_unix() as i64))
            .cwt_id(vec![7; 16])
            .text_claim(
                "br_roles".to_string(),
                cose::CborValue::Array(
                    roles
                        .iter()
                        .map(|r| {
                            let mut parts = vec![cose::CborValue::Text(r.name.clone())];
                            if let Some(t) = &r.target {
                                parts.push(cose::CborValue::Text(t.clone()));
                            }
                            cose::CborValue::Array(parts)
                        })
                        .collect(),
                ),
            )
            .text_claim("br_kind".to_string(), cose::CborValue::Text("role".into()))
            .build();
        boatramp_cwt::sign_claims(claims, root).await.unwrap()
    }

    // ---- Stage 5: mutual-RPK / channel-bound tokens ---------------------------------

    /// The pure binding comparison ([`channel_key_matches_cnf`]): an Ed25519 `cnf`
    /// matches exactly its own canonical SPKI and nothing else, and a missing or
    /// malformed channel key never matches (fail-closed).
    #[test]
    fn channel_binding_matches_only_the_exact_cnf_key() {
        let holder = LocalSigner::generate(TokenAlg::Ed25519);
        let cnf = holder.public_key().to_hex();
        let spki = ed25519_spki_from_token_key(&holder.public_key()).unwrap();
        // The holder's own presented key matches.
        assert!(channel_key_matches_cnf(&cnf, Some(&spki)));
        // A different holder's key does not.
        let other = LocalSigner::generate(TokenAlg::Ed25519);
        let other_spki = ed25519_spki_from_token_key(&other.public_key()).unwrap();
        assert!(!channel_key_matches_cnf(&cnf, Some(&other_spki)));
        // No presented key never matches (the missing-binding case, fail-closed).
        assert!(!channel_key_matches_cnf(&cnf, None));
        // A truncated / wrong-length SPKI does not match.
        assert!(!channel_key_matches_cnf(&cnf, Some(&spki[..43])));
        assert!(!channel_key_matches_cnf(&cnf, Some(&[0u8; 44])));
        // A tampered algorithm prefix (correct key tail) does not match — the full
        // canonical SPKI, prefix included, is compared.
        let mut bad_prefix = spki.clone();
        bad_prefix[0] ^= 0xff;
        assert!(!channel_key_matches_cnf(&cnf, Some(&bad_prefix)));
    }

    /// An `Auth` that requires channel binding (and has a PoP origin), plus an Ed25519
    /// holder, a `cnf`-bound admin token, and the holder's canonical SPKI (the
    /// "correct" channel key for that token). `root` signs the token; `now` is the mint
    /// time.
    async fn channel_fixture(root: &LocalSigner, now: u64) -> (Auth, LocalSigner, String, Vec<u8>) {
        let auth = auth_with(root, false).with_channel_binding(true);
        let cnf_holder = LocalSigner::generate(TokenAlg::Ed25519);
        let token = cose::mint_delegatable(&admin_claims(now), &cnf_holder.public_key(), root)
            .await
            .unwrap();
        let spki = ed25519_spki_from_token_key(&cnf_holder.public_key()).unwrap();
        (auth, cnf_holder, token, spki)
    }

    /// Happy path: a `cnf`-bound token presented over a channel whose client key
    /// equals its `cnf`, with a valid per-request PoP, authenticates when channel
    /// binding is required.
    #[tokio::test]
    async fn channel_bound_happy_path_authenticates() {
        let root = holder();
        let now = now_unix();
        let (auth, cnf_holder, token, spki) = channel_fixture(&root, now).await;
        let pop = proof(&cnf_holder, &token, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize_with_query(&token, "GET", PATH, None, Some(&pop), None, Some(&spki))
                .await
                .is_ok(),
            "a cnf token on a channel bound to its cnf (with a valid PoP) must authenticate"
        );
    }

    /// Anti-replay: the same token + a valid PoP, replayed on a DIFFERENT channel
    /// (an attacker's client key — they lack the `cnf` private half, so cannot present
    /// the bound key), is rejected. This is the core off-channel-replay defense.
    #[tokio::test]
    async fn channel_bound_rejects_replay_on_a_different_channel() {
        let root = holder();
        let now = now_unix();
        let (auth, cnf_holder, token, _spki) = channel_fixture(&root, now).await;
        let pop = proof(&cnf_holder, &token, "GET", PATH, ORIGIN, None, now).await;
        let attacker = LocalSigner::generate(TokenAlg::Ed25519);
        let wrong = ed25519_spki_from_token_key(&attacker.public_key()).unwrap();
        assert!(
            auth.authorize_with_query(&token, "GET", PATH, None, Some(&pop), None, Some(&wrong))
                .await
                .is_err(),
            "a token replayed on a channel whose key != cnf must be rejected"
        );
    }

    /// Missing binding: a `cnf` token presented with NO channel key (plaintext /
    /// server-auth-only / off-channel) is rejected when binding is required — never a
    /// downgrade to an unbound bearer, even with a valid PoP.
    #[tokio::test]
    async fn channel_bound_rejects_a_missing_binding() {
        let root = holder();
        let now = now_unix();
        let (auth, cnf_holder, token, _spki) = channel_fixture(&root, now).await;
        let pop = proof(&cnf_holder, &token, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize_with_query(&token, "GET", PATH, None, Some(&pop), None, None)
                .await
                .is_err(),
            "a cnf token with no presented channel key must be rejected when binding is required"
        );
    }

    /// Downgrade refused: a plain (non-`cnf`) bearer cannot be channel-bound, so it is
    /// rejected when binding is required — even presenting some client key (there is no
    /// `cnf` to bind it to). It still authorizes when the posture is off (unchanged).
    #[tokio::test]
    async fn channel_bound_rejects_a_plain_bearer_downgrade() {
        let root = holder();
        let now = now_unix();
        let auth = auth_with(&root, false).with_channel_binding(true);
        let token = cose::mint(&admin_claims(now), &root).await.unwrap();
        let stranger = LocalSigner::generate(TokenAlg::Ed25519);
        let spki = ed25519_spki_from_token_key(&stranger.public_key()).unwrap();
        assert!(
            auth.authorize_with_query(&token, "GET", PATH, None, None, None, Some(&spki))
                .await
                .is_err(),
            "a plain bearer must be refused when channel binding is required (no downgrade)"
        );
        // With the posture OFF, the same plain bearer still authorizes (stages 1–4).
        let off = auth_with(&root, false);
        assert!(
            off.authorize_with_query(&token, "GET", PATH, None, None, None, None)
                .await
                .is_ok(),
            "a plain bearer still authorizes when channel binding is off"
        );
    }

    /// Posture OFF (default): the presented channel key is not consulted — a `cnf`
    /// token authenticates on its PoP alone (stages 1–4 behavior preserved), whether or
    /// not a channel key is present.
    #[tokio::test]
    async fn channel_binding_off_ignores_the_channel_key() {
        let root = holder();
        let now = now_unix();
        let auth = auth_with(&root, false); // channel binding OFF (default)
        let cnf_holder = LocalSigner::generate(TokenAlg::Ed25519);
        let token = cose::mint_delegatable(&admin_claims(now), &cnf_holder.public_key(), &root)
            .await
            .unwrap();
        let pop = proof(&cnf_holder, &token, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize_with_query(&token, "GET", PATH, None, Some(&pop), None, None)
                .await
                .is_ok(),
            "with binding off, a cnf token authenticates on its PoP with no channel key"
        );
    }

    /// `verify_overlay_enroll_token` accepts a valid invitation under the trust anchor (returning the
    /// role + scope), and rejects an expired one, a wrong-kind token (a join token — domain
    /// separation), and a foreign-signer invitation (not under the anchor). Mirrors
    /// `verify_join_token`'s anchor wiring for the enrollment path.
    #[tokio::test]
    async fn verify_overlay_enroll_token_accepts_valid_rejects_expired_wrong_kind_and_forged() {
        use boatramp_core::cose::{OverlayMemberRole, mint_join, mint_overlay_enroll};
        const NOW: u64 = 1_000_000;
        let root = LocalSigner::generate(TokenAlg::Ed25519);
        let auth = auth_with(&root, false);

        // A valid invitation verifies and returns the role + scope it carries.
        let token = mint_overlay_enroll(OverlayMemberRole::Device, "svc/db", 300, NOW, &root)
            .await
            .unwrap();
        let v = auth
            .verify_overlay_enroll_token(&token, NOW + 10)
            .await
            .expect("a valid invitation verifies under the anchor");
        assert_eq!(v.role, OverlayMemberRole::Device);
        assert_eq!(v.scope, "svc/db");

        // Expired → rejected (the invitation MUST be time-bounded; control: the `exp` check).
        assert!(
            auth.verify_overlay_enroll_token(&token, NOW + 10_000)
                .await
                .is_err(),
            "an expired invitation must be rejected"
        );

        // A join token presented here → rejected (wrong kind; control: the `br_kind` check).
        let join = mint_join(300, NOW, &root).await.unwrap();
        assert!(
            auth.verify_overlay_enroll_token(&join, NOW + 10)
                .await
                .is_err(),
            "a wrong-kind token must not verify as an overlay-enroll invitation"
        );

        // A foreign signer's invitation → rejected (not under the trusted anchor).
        let stranger = LocalSigner::generate(TokenAlg::Ed25519);
        let forged = mint_overlay_enroll(OverlayMemberRole::Node, "svc/db", 300, NOW, &stranger)
            .await
            .unwrap();
        assert!(
            auth.verify_overlay_enroll_token(&forged, NOW + 10)
                .await
                .is_err(),
            "an invitation signed by an untrusted key must be rejected"
        );
    }

    /// `verify_overlay_member_token` accepts a root-signed `overlay-member` credential (returning the
    /// vouched member key/role/scope) and rejects an expired one, a wrong-kind token, and a
    /// foreign-signer credential — the anchor wiring the overlay mint gate relies on to trust a
    /// presented holder's role/scope (overlay follow-up #3).
    #[tokio::test]
    async fn verify_overlay_member_token_accepts_valid_rejects_expired_wrong_kind_and_forged() {
        use boatramp_core::cose::{OverlayMemberRole, mint_join, mint_overlay_member};
        const NOW: u64 = 1_000_000;
        let root = LocalSigner::generate(TokenAlg::Ed25519);
        let auth = auth_with(&root, false);
        let member = LocalSigner::generate(TokenAlg::Ed25519).public_key();

        let cred = mint_overlay_member(&member, OverlayMemberRole::Node, "svc/db", 300, NOW, &root)
            .await
            .unwrap();
        let v = auth
            .verify_overlay_member_token(&cred, NOW + 10)
            .await
            .expect("a valid member credential verifies under the anchor");
        assert_eq!(v.role, OverlayMemberRole::Node);
        assert_eq!(v.scope, "svc/db");
        assert_eq!(v.member_key, member.to_hex());

        // Expired, wrong-kind, and foreign-signer credentials are all rejected (fail-closed).
        assert!(
            auth.verify_overlay_member_token(&cred, NOW + 10_000)
                .await
                .is_err()
        );
        let join = mint_join(300, NOW, &root).await.unwrap();
        assert!(
            auth.verify_overlay_member_token(&join, NOW + 10)
                .await
                .is_err()
        );
        let stranger = LocalSigner::generate(TokenAlg::Ed25519);
        let forged = mint_overlay_member(
            &member,
            OverlayMemberRole::Node,
            "svc/db",
            300,
            NOW,
            &stranger,
        )
        .await
        .unwrap();
        assert!(
            auth.verify_overlay_member_token(&forged, NOW + 10)
                .await
                .is_err()
        );
    }

    /// The overlay flow-policy load is FOUR states, fail-closed (overlay follow-up #3, REQUIRED #1).
    /// The READ-ERROR case is the load-bearing, mutation-RED one: a store read error must fail
    /// CLOSED (`Unavailable` / deny), NEVER collapse to `Off` (absent→allow) — if it did, a node
    /// with a deny policy would silently flip to allow during a partition.
    #[tokio::test]
    async fn overlay_flow_policy_four_states_fail_closed() {
        use boatramp_core::authz::OVERLAY_FLOW_POLICY_KEY;
        let root = LocalSigner::generate(TokenAlg::Ed25519);

        // (1) ABSENT (empty store) → Off (feature off → allow, preserving pre-feature behavior).
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let auth = Auth::with_key(root.public_key(), kv.clone());
        assert!(
            matches!(auth.overlay_flow_policy(true).await, FlowPolicyLoad::Off),
            "an ABSENT policy must load as Off (feature off → allow)"
        );

        // (2) confirmed-EMPTY → Off (NOT deny — this is the explicit second off-state).
        kv.put(OVERLAY_FLOW_POLICY_KEY, Vec::new()).await.unwrap();
        assert!(
            matches!(auth.overlay_flow_policy(true).await, FlowPolicyLoad::Off),
            "a confirmed-EMPTY policy must load as Off, not deny"
        );

        // (3) PRESENT + valid → Present (evaluated).
        kv.put(
            OVERLAY_FLOW_POLICY_KEY,
            b"permit(principal, action, resource);".to_vec(),
        )
        .await
        .unwrap();
        assert!(
            matches!(
                auth.overlay_flow_policy(true).await,
                FlowPolicyLoad::Present(_)
            ),
            "a valid stored policy must load as Present"
        );

        // (4) PRESENT + corrupt → Corrupt (fail-closed deny-all), NEVER Off.
        kv.put(OVERLAY_FLOW_POLICY_KEY, b"this is not cedar".to_vec())
            .await
            .unwrap();
        let corrupt = auth.overlay_flow_policy(true).await;
        assert!(
            matches!(corrupt, FlowPolicyLoad::Corrupt),
            "a corrupt stored policy must fail closed (Corrupt/deny-all)"
        );
        assert!(
            !matches!(corrupt, FlowPolicyLoad::Off),
            "a corrupt policy must NEVER collapse to Off (allow)"
        );

        // (5) READ ERROR / partition → Unavailable (fail-closed DENY). MUTATION-RED: treating the
        // Err arm as absent→Off would turn this RED.
        let failing: Arc<dyn KvStore> = Arc::new(FailingKv);
        let auth_err = Auth::with_key(root.public_key(), failing);
        let load = auth_err.overlay_flow_policy(true).await;
        assert!(
            matches!(load, FlowPolicyLoad::Unavailable),
            "a KV read error MUST fail closed (Unavailable/DENY)"
        );
        assert!(
            !matches!(load, FlowPolicyLoad::Off),
            "a read error must NEVER be treated as absent→Off (the absent→allow hole this closes)"
        );
    }

    /// Make-before-break root rotation: a token signed by a **new** root verifies
    /// only once that key is trusted as a rotation anchor (`auth/root/*`), while
    /// the **primary** root's tokens keep verifying throughout — so there is no
    /// window where a valid token is rejected. Retiring the anchor reverses it.
    #[tokio::test]
    async fn rotation_anchor_is_make_before_break() {
        use boatramp_core::kv::KvStore;
        let primary = holder();
        let new_root = holder();
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let auth = Auth::with_key(primary.public_key(), kv.clone());
        let now = now_unix();

        let new_token = cose::mint(&admin_claims(now), &new_root).await.unwrap();
        // Before rotation: only the primary is trusted, so the new key's token fails.
        assert!(!auth.verify_bearer(&new_token).await);

        // Trust the new key as a rotation anchor (make-before-break).
        let anchor = authz::root_anchor_key(&new_root.public_key().to_hex());
        kv.put(&anchor, Vec::new()).await.unwrap();
        assert!(
            auth.verify_bearer(&new_token).await,
            "new-root token now verifies"
        );
        // The primary's tokens verify the whole time.
        let primary_token = cose::mint(&admin_claims(now), &primary).await.unwrap();
        assert!(auth.verify_bearer(&primary_token).await);

        // Retire the old/new anchor → its tokens stop verifying again.
        kv.delete(&anchor).await.unwrap();
        assert!(!auth.verify_bearer(&new_token).await);
        assert!(
            auth.verify_bearer(&primary_token).await,
            "primary still valid"
        );
    }

    #[tokio::test]
    async fn deploy_class_is_system_only_for_a_global_system_admin() {
        // PLAN-system-principal P2: `authorize` returns the deployer CLASS, derived from the SAME
        // verified, normalized grants. A global `admin` (⇒ the node-global System·Admin right) is the
        // System class; a project-scoped admin authorizes its own project but is NOT system.
        let root = holder();
        let auth = auth_with(&root, false);
        let now = now_unix();

        let admin = cose::mint(&admin_claims(now), &root).await.unwrap();
        assert_eq!(
            auth.authorize(&admin, "GET", PATH, None, None)
                .await
                .ok()
                .map(|(k, _)| k),
            Some(PrincipalKind::System),
            "a global System·Admin deployer is captured as the system class"
        );

        // An `operator` holds node-level System·Read (so it authorizes this gated GET) but NOT the
        // node-global System·Admin — a non-system deployer. A scoped `admin` would NOT work here: the
        // default policy's `admin` role carries an unguarded (AnyTarget) System·Admin permit, so the
        // grant's scope attribute does not restrict it — holding `admin` at all IS system.
        let operator = cose::mint(
            &Claims {
                roles: vec![GrantedRole::global("operator")],
                kind: "role".into(),
                ttl_secs: Some(3600),
                now_unix: now,
                project_incarnations: Default::default(),
            },
            &root,
        )
        .await
        .unwrap();
        assert_eq!(
            auth.authorize(&operator, "GET", PATH, None, None)
                .await
                .ok()
                .map(|(k, _)| k),
            Some(PrincipalKind::Tenant),
            "an operator (System·Read, not System·Admin) is NOT the system class"
        );
        // CI anti-hollow marker (grepped by the mutation gate): reached ONLY when the operator
        // classified as Tenant. `BOATRAMP_SYSPRINCIPAL_MUTATION=deploy_class_any_is_system` classifies
        // every authorized deployer as System → the operator assertion goes RED before this line.
        println!("SYSTEM PRINCIPAL DEPLOY-CLASS OK");
    }

    /// PLAN-project-clone §5 re-gate (owner-approved), the END-TO-END wiring: `/api/project-export`
    /// & `/api/project-import` are `Project·Admin` on the `?project=` TARGET, with the query reaching
    /// authz ONLY through `authorize_with_query`. A Project·Admin on `acme` can export/import `acme`
    /// but is REFUSED on `globex` (the cross-tenant data-move hole the scoping closes), and a
    /// target-less (malformed) request is refused fail-closed. Proves the query→required_for→allows
    /// path, not just the pure mapping.
    #[tokio::test]
    async fn project_export_import_authz_binds_to_the_query_target() {
        let root = holder();
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let project_incarnations =
            crate::test_support::create_projects(&kv, &["acme", "globex"]).await;
        let auth = Auth::with_key(root.public_key(), kv).with_pop(Some(ORIGIN.to_string()), false);
        let now = now_unix();
        let acme_admin = cose::mint(
            &Claims {
                roles: vec![GrantedRole::scoped("project_admin", "acme")],
                kind: "role".into(),
                ttl_secs: Some(3600),
                now_unix: now,
                project_incarnations,
            },
            &root,
        )
        .await
        .unwrap();

        for path in ["/api/project-export", "/api/project-import"] {
            assert!(
                auth.authorize_with_query(
                    &acme_admin,
                    "POST",
                    path,
                    Some("project=acme&data_only=true"),
                    None,
                    None,
                    None,
                )
                .await
                .is_ok(),
                "a Project·Admin on acme must be authorized to {path} acme",
            );
            assert!(
                auth.authorize_with_query(
                    &acme_admin,
                    "POST",
                    path,
                    Some("project=globex"),
                    None,
                    None,
                    None,
                )
                .await
                .is_err(),
                "a Project·Admin on acme must be REFUSED to {path} globex (cross-tenant)",
            );
            assert!(
                auth.authorize_with_query(&acme_admin, "POST", path, None, None, None, None)
                    .await
                    .is_err(),
                "a scoped project admin must be refused a target-less {path} (fail-closed)",
            );
        }
        println!("PROJECT EXPORT/IMPORT TARGET-SCOPED AUTHZ OK");
    }

    #[tokio::test]
    async fn plain_bearer_is_authorized_without_a_proof() {
        let root = holder();
        let auth = auth_with(&root, false);
        let now = now_unix();
        let token = cose::mint(&admin_claims(now), &root).await.unwrap();
        // A non-holder-bound token needs no proof when `require_pop` is off.
        assert!(
            auth.authorize(&token, "GET", PATH, None, None)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn cnf_token_requires_a_valid_proof() {
        let root = holder();
        let h = holder();
        let auth = auth_with(&root, false);
        let now = now_unix();
        let token = cose::mint_delegatable(&admin_claims(now), &h.public_key(), &root)
            .await
            .unwrap();

        // No proof → rejected (no silent bearer downgrade), with a 401.
        let rej = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .unwrap_err();
        assert_eq!(rej.status, StatusCode::UNAUTHORIZED);

        // A valid proof (bound to the request + config origin + this token) → ok.
        let p = proof(&h, &token, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize(&token, "GET", PATH, Some(&p), None)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn proof_bound_to_the_wrong_facts_is_rejected() {
        let root = holder();
        let h = holder();
        let auth = auth_with(&root, false);
        let now = now_unix();
        let token = cose::mint_delegatable(&admin_claims(now), &h.public_key(), &root)
            .await
            .unwrap();
        let body = cose::pop_sha256_hex(b"the-real-body");

        // Wrong method: proof says PUT, request is GET.
        let wrong_method = proof(&h, &token, "PUT", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize(&token, "GET", PATH, Some(&wrong_method), None)
                .await
                .is_err()
        );

        // Wrong path.
        let wrong_path = proof(&h, &token, "GET", "/api/certs", ORIGIN, None, now).await;
        assert!(
            auth.authorize(&token, "GET", PATH, Some(&wrong_path), None)
                .await
                .is_err()
        );

        // Wrong origin (a captured proof relayed to a different fleet).
        let wrong_aud = proof(
            &h,
            &token,
            "GET",
            PATH,
            "https://evil.example.com",
            None,
            now,
        )
        .await;
        assert!(
            auth.authorize(&token, "GET", PATH, Some(&wrong_aud), None)
                .await
                .is_err()
        );

        // Wrong token (proof paired with a different access token's `ath`).
        let other = cose::mint_delegatable(&admin_claims(now), &h.public_key(), &root)
            .await
            .unwrap();
        let wrong_ath = proof(&h, &other, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize(&token, "GET", PATH, Some(&wrong_ath), None)
                .await
                .is_err()
        );

        // Wrong body: proof binds one body, the request carries another.
        let bound = proof(&h, &token, "PUT", PATH, ORIGIN, Some(body.clone()), now).await;
        let tampered = cose::pop_sha256_hex(b"a-different-body");
        assert!(
            auth.authorize(&token, "PUT", PATH, Some(&bound), Some(tampered))
                .await
                .is_err()
        );
        // ...but the matching body authorizes.
        assert!(
            auth.authorize(&token, "PUT", PATH, Some(&bound), Some(body))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn require_pop_forbids_a_plain_bearer_fleetwide() {
        let root = holder();
        let h = holder();
        let auth = auth_with(&root, true); // require_pop on
        let now = now_unix();

        // A plain (non-cnf) token is rejected fleet-wide.
        let plain = cose::mint(&admin_claims(now), &root).await.unwrap();
        let rej = auth
            .authorize(&plain, "GET", PATH, None, None)
            .await
            .unwrap_err();
        assert_eq!(rej.status, StatusCode::UNAUTHORIZED);

        // A holder-bound token with a valid proof still works.
        let token = cose::mint_delegatable(&admin_claims(now), &h.public_key(), &root)
            .await
            .unwrap();
        let p = proof(&h, &token, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize(&token, "GET", PATH, Some(&p), None)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn aud_comes_from_config_never_a_request_header() {
        // The proof binds the server's *configured* origin; a proof bound to any
        // other value (what a spoofed `X-Forwarded-Host` might inject) fails —
        // `authorize` never reads a request header for `aud`, so this is structural.
        let root = holder();
        let h = holder();
        let now = now_unix();
        let token = cose::mint_delegatable(&admin_claims(now), &h.public_key(), &root)
            .await
            .unwrap();

        let auth = auth_with(&root, false); // pop_origin = ORIGIN
        let good = proof(&h, &token, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize(&token, "GET", PATH, Some(&good), None)
                .await
                .is_ok()
        );

        // With no origin configured, a `cnf` token can't be verified → fail closed.
        let unset: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let auth_unset = Auth::with_key(root.public_key(), unset).with_pop(None, false);
        assert!(
            auth_unset
                .authorize(&token, "GET", PATH, Some(&good), None)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn proof_verifies_against_the_leaf_cnf_not_the_root() {
        // root (cnf = h1) → delegation block signed by h1 (cnf = h2). The proof must
        // be signed by the *leaf* holder (h2); the intermediate/root holder (h1) is
        // rejected even though it signed a chain block.
        let root = holder();
        let h1 = holder();
        let h2 = holder();
        let now = now_unix();
        let base = cose::mint_delegatable(&admin_claims(now), &h1.public_key(), &root)
            .await
            .unwrap();
        let chain = cose::attenuate(&base, &h1, &Default::default(), Some(&h2.public_key()), now)
            .await
            .unwrap();

        let auth = auth_with(&root, false);
        // Leaf holder (h2) → authorized.
        let leaf_proof = proof(&h2, &chain, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize(&chain, "GET", PATH, Some(&leaf_proof), None)
                .await
                .is_ok()
        );
        // Intermediate holder (h1) → rejected.
        let stale_proof = proof(&h1, &chain, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize(&chain, "GET", PATH, Some(&stale_proof), None)
                .await
                .is_err()
        );
    }

    /// C1 — the production defense against chain-prefix truncation. A delegator (h1)
    /// holds root(cnf = h1), narrows it read-only delegating onward to h2, and h2
    /// uses the narrowed chain with a PoP of h2. h2 then STRIPS the narrowing block
    /// and presents the root prefix alone to recover WRITE authority. The prefix's
    /// `leaf_cnf` is h1 — a key h2 does NOT hold — so the authz path's
    /// PoP-against-leaf requirement refuses it; and the non-PoP `whoami` / preview
    /// gates refuse the unsealed prefix outright.
    #[tokio::test]
    async fn truncating_a_narrowed_chain_is_refused() {
        let root = holder();
        let h1 = holder();
        let h2 = holder();
        let now = now_unix();
        let base = cose::mint_delegatable(&admin_claims(now), &h1.public_key(), &root)
            .await
            .unwrap();
        let read_only = cose::attenuate(
            &base,
            &h1,
            &cose::Caveats::restrict(None, true, None),
            Some(&h2.public_key()),
            now,
        )
        .await
        .unwrap();
        let auth = auth_with(&root, false);

        // The legitimate narrowed chain: h2 reads with a valid PoP of h2.
        let read_proof = proof(&h2, &read_only, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize(&read_only, "GET", PATH, Some(&read_proof), None)
                .await
                .is_ok(),
            "the narrowed read is allowed for the leaf holder"
        );

        // EXPLOIT: strip the narrowing block, present the root prefix `base`. Its
        // leaf_cnf is h1; h2 can only sign a PoP with h2 → the PoP of the prefix fails
        // against h1, so the truncation is REFUSED (no WRITE recovery).
        let forged_proof = proof(&h2, &base, "GET", PATH, ORIGIN, None, now).await;
        assert!(
            auth.authorize(&base, "GET", PATH, Some(&forged_proof), None)
                .await
                .is_err(),
            "a stripped prefix ending at a key the delegate does not hold must be refused"
        );
        // The prefix carries the un-narrowed authority (the thing the gates deny).
        let v = cose::verify_credential(&base, &root.public_key(), now).unwrap();
        assert!(
            v.caveats.is_empty(),
            "the prefix is un-narrowed (engine view)"
        );
        assert!(
            !v.leaf_is_sealed(&root.public_key()),
            "the prefix is unsealed"
        );

        // The non-PoP identity/preview gates refuse the unsealed prefix outright...
        assert!(
            auth.verify_bearer_roles(&base).await.is_none(),
            "whoami must not disclose roles for an unsealed prefix"
        );
        assert!(
            !auth.verify_bearer(&base).await,
            "the preview gate must refuse an unsealed prefix"
        );
        // ...but a plain (sealed) admin token is still honored by those gates.
        let plain = admin_token(&root).await;
        assert!(auth.verify_bearer(&plain).await);
        assert!(auth.verify_bearer_roles(&plain).await.is_some());
    }

    /// M1 — a captured per-node `cluster-write` capability (kind=cluster-write,
    /// roles=[cluster-write], NO cnf ⇒ sealed, non-expiring, root-signed) must NOT
    /// pass the control-plane role gates. It is sealed, so C1 does not reject it;
    /// the chain path's root-kind check (`project_chain`) does. The preview gate and
    /// whoami refuse it, while a plain admin role token still works.
    #[tokio::test]
    async fn cluster_write_capability_is_refused_at_the_role_gates() {
        let root = holder();
        let now = now_unix();
        let auth = auth_with(&root, false);
        let cw = cose::mint(
            &Claims {
                roles: vec![GrantedRole::global("cluster-write")],
                kind: cose::KIND_CLUSTER_WRITE.to_string(),
                ttl_secs: None,
                now_unix: now,
                project_incarnations: Default::default(),
            },
            &root,
        )
        .await
        .unwrap();

        assert!(
            !auth.verify_bearer(&cw).await,
            "the preview gate must refuse a cluster-write capability"
        );
        assert!(
            auth.verify_bearer_roles(&cw).await.is_none(),
            "whoami must not disclose a cluster-write capability's role"
        );
        // A plain admin role token is still honored.
        let admin = admin_token(&root).await;
        assert!(auth.verify_bearer(&admin).await);
        assert!(auth.verify_bearer_roles(&admin).await.is_some());
    }

    #[tokio::test]
    async fn a_proof_cannot_be_replayed_on_the_same_node() {
        let root = holder();
        let h = holder();
        let auth = auth_with(&root, false);
        let now = now_unix();
        let token = cose::mint_delegatable(&admin_claims(now), &h.public_key(), &root)
            .await
            .unwrap();
        let p = proof(&h, &token, "GET", PATH, ORIGIN, None, now).await;

        // First use succeeds; the same proof (same `jti`) is then a replay → 401.
        assert!(
            auth.authorize(&token, "GET", PATH, Some(&p), None)
                .await
                .is_ok()
        );
        let rej = auth
            .authorize(&token, "GET", PATH, Some(&p), None)
            .await
            .unwrap_err();
        assert_eq!(rej.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn buffer_body_hashes_small_writes_and_streams_large_ones() {
        // A small declared body is buffered, hashed, and reconstructed intact.
        let payload = b"{\"config\":true}".to_vec();
        let req = Request::builder()
            .method("PUT")
            .uri(PATH)
            .header(header::CONTENT_LENGTH, payload.len())
            .body(Body::from(payload.clone()))
            .unwrap();
        let (rebuilt, hash) = buffer_body_for_pop(req).await.unwrap();
        assert_eq!(hash, Some(cose::pop_sha256_hex(&payload)));
        let echoed = axum::body::to_bytes(rebuilt.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(echoed.as_ref(), payload.as_slice());

        // A body whose declared length exceeds the bound is not buffered/hashed.
        let big = Request::builder()
            .method("PUT")
            .uri(PATH)
            .header(header::CONTENT_LENGTH, POP_MAX_BODY_HASH_BYTES + 1)
            .body(Body::empty())
            .unwrap();
        let (_, hash) = buffer_body_for_pop(big).await.unwrap();
        assert_eq!(hash, None);

        // An empty write body binds no hash.
        let empty = Request::builder()
            .method("DELETE")
            .uri(PATH)
            .header(header::CONTENT_LENGTH, 0)
            .body(Body::empty())
            .unwrap();
        let (_, hash) = buffer_body_for_pop(empty).await.unwrap();
        assert_eq!(hash, None);
    }

    // ===== MF-3 (stale-authz fence) + MF-4 (fail-closed) shared-mode authz gates =================
    //
    // These model the multi-writer topology backend-agnostically (node B's local cache vs the
    // authoritative shared store), exactly as the WS1–4 core gates model it over `MemoryKv`. Each
    // clean gate asserts the SECURE behavior with the mutation seam UNARMED; a paired `mutation_*`
    // test ARMS the seam (`BOATRAMP_KVSQL_MUTATION`) and asserts the INSECURE behavior — so the CI
    // mutation loop runs the clean gate with the env set and sees it go RED. The live-Postgres twins
    // (same properties over a real multi-writer `SqlKv`) are in `pg_shared_authz_gates`.

    use boatramp_core::cache_coherence::AuthzFence;
    use std::time::Duration;

    /// A `KvStore` whose every op ERRORS — a faithful stand-in for "the shared control-plane DB is
    /// unreachable" (a severed pool). The MF-4 fail-closed gate reads through it.
    struct FailingKv;
    #[async_trait::async_trait]
    impl KvStore for FailingKv {
        async fn get(&self, _k: &str) -> Result<Option<Vec<u8>>, KvError> {
            Err(KvError::backend("db unreachable (test)"))
        }
        async fn put(&self, _k: &str, _v: Vec<u8>) -> Result<(), KvError> {
            Err(KvError::backend("db unreachable (test)"))
        }
        async fn delete(&self, _k: &str) -> Result<(), KvError> {
            Err(KvError::backend("db unreachable (test)"))
        }
        async fn list_prefix(&self, _p: &str) -> Result<Vec<String>, KvError> {
            Err(KvError::backend("db unreachable (test)"))
        }
    }

    /// A `KvStore` that ERRORS only for the authz POLICY key and is empty-but-reachable otherwise —
    /// models "revocation reads fine, the policy read can't reach the DB", so the fail-closed gate
    /// can exercise the policy path distinctly from revocation.
    struct PolicyUnreachableKv;
    #[async_trait::async_trait]
    impl KvStore for PolicyUnreachableKv {
        async fn get(&self, k: &str) -> Result<Option<Vec<u8>>, KvError> {
            if k == authz::POLICY_KEY {
                Err(KvError::backend("policy db unreachable (test)"))
            } else {
                Ok(None) // not revoked; no anchors
            }
        }
        async fn put(&self, _k: &str, _v: Vec<u8>) -> Result<(), KvError> {
            Ok(())
        }
        async fn delete(&self, _k: &str) -> Result<(), KvError> {
            Ok(())
        }
        async fn list_prefix(&self, _p: &str) -> Result<Vec<String>, KvError> {
            Ok(Vec::new())
        }
    }

    /// A plain (non-`cnf`) admin token — needs no PoP proof, so the gates exercise the authz decision.
    async fn admin_token(root: &LocalSigner) -> String {
        cose::mint(&admin_claims(now_unix()), root).await.unwrap()
    }

    /// The `cti` (revocation id) of a token, for seeding a revoke marker.
    fn token_cti(root: &LocalSigner, token: &str) -> String {
        cose::verify_credential(token, &root.public_key(), now_unix())
            .unwrap()
            .cti
    }

    /// Build a shared-mode `Auth` over a local cache + an uncached backing + a fence (MF-3/MF-4).
    fn shared_auth(
        root: &LocalSigner,
        cached: Arc<dyn KvStore>,
        backing: Arc<dyn KvStore>,
        fence: Arc<AuthzFence>,
    ) -> Auth {
        Auth::with_key(root.public_key(), cached)
            .with_pop(Some(ORIGIN.to_string()), false)
            .with_shared_authz(backing, fence)
    }

    /// A VALID but empty policy (compiles, grants nobody) — the "tightened" policy that denies an
    /// `admin` token the right the permissive default grants it.
    fn tightened_policy_bytes() -> Vec<u8> {
        let mut tight = AuthzPolicy::default_policy();
        tight.roles.clear();
        serde_json::to_vec(&tight).unwrap()
    }

    fn default_policy_bytes() -> Vec<u8> {
        serde_json::to_vec(&AuthzPolicy::default_policy()).unwrap()
    }

    /// GATE (MF-3) — a tightened/revoked grant on node A with the NOTIFY publish SUPPRESSED is
    /// DENIED on node B within the fence bound `T` (via read-through), not after the 300s backstop.
    /// B's cache holds the old permissive policy; the authoritative store has the tightened one; the
    /// fence (unable to confirm currency) forces the read-through that enforces the tightening.
    /// RED under `remove_authz_fence` (B keeps serving the stale permissive policy → allows).
    #[tokio::test]
    #[serial_test::serial(shared_authz_env)]
    async fn shared_stale_authz_fence_denies_on_missed_invalidation() {
        let root = holder();
        let token = admin_token(&root).await;

        let cached: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        cached
            .put(authz::POLICY_KEY, default_policy_bytes())
            .await
            .unwrap(); // B's stale cache: admin still allowed
        let backing: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        backing
            .put(authz::POLICY_KEY, tightened_policy_bytes())
            .await
            .unwrap(); // A tightened it; publish suppressed

        let fence = Arc::new(AuthzFence::new(Duration::from_secs(30)));
        fence.trip(); // B cannot confirm currency within T → must read through
        let auth = shared_auth(&root, cached, backing, fence);

        let rej = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .unwrap_err();
        assert_eq!(
            rej.status,
            StatusCode::FORBIDDEN,
            "the fence read-through enforces the tightened policy — B denies within T"
        );
    }

    /// The `remove_authz_fence` MUTATION makes MF-3 RED: B ignores the fence, serves the stale
    /// permissive policy from cache, and ALLOWS the request the tightened policy would deny.
    #[tokio::test]
    #[serial_test::serial(shared_authz_env)]
    async fn mutation_remove_authz_fence_serves_stale() {
        // SAFETY: single-threaded within this #[serial] test; cleared before returning.
        unsafe { std::env::set_var("BOATRAMP_KVSQL_MUTATION", "remove_authz_fence") };
        let root = holder();
        let token = admin_token(&root).await;
        let cached: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        cached
            .put(authz::POLICY_KEY, default_policy_bytes())
            .await
            .unwrap();
        let backing: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        backing
            .put(authz::POLICY_KEY, tightened_policy_bytes())
            .await
            .unwrap();
        let fence = Arc::new(AuthzFence::new(Duration::from_secs(30)));
        fence.trip();
        let auth = shared_auth(&root, cached, backing, fence);
        let allowed = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .is_ok();
        unsafe { std::env::remove_var("BOATRAMP_KVSQL_MUTATION") };
        assert!(
            allowed,
            "mutation: the fence is ignored, the stale permissive policy is served → the gate is RED"
        );
    }

    /// (U11-4b) The compile cache is INVALIDATED on a policy change: the SAME `Auth`
    /// authorizes an admin token under the permissive default (allow), then — after
    /// the stored `authz/policy` is replaced with a tightened (grants-nobody) policy —
    /// DENIES the same token, and re-ALLOWS it when the default is restored. Proves the
    /// memoized Cedar compile never serves a stale authz decision after a policy
    /// update (single-writer mode: every call re-reads the store; the cache keys on the
    /// exact bytes, so a changed policy misses and recompiles).
    #[tokio::test]
    async fn policy_cache_invalidates_on_policy_change() {
        let root = holder();
        let token = admin_token(&root).await;
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        kv.put(authz::POLICY_KEY, default_policy_bytes())
            .await
            .unwrap();
        let auth = Auth::with_key(root.public_key(), kv.clone());

        // Default policy: admin is allowed (this compiles + caches the authorizer)...
        assert!(
            auth.authorize(&token, "GET", PATH, None, None)
                .await
                .is_ok(),
            "admin must be allowed under the default policy"
        );
        // ...and again (a cache HIT on the unchanged bytes) — still allowed.
        assert!(
            auth.authorize(&token, "GET", PATH, None, None)
                .await
                .is_ok(),
            "a second authorize (cache hit) must still allow"
        );

        // Replace the stored policy with a tightened (grants-nobody) one.
        kv.put(authz::POLICY_KEY, tightened_policy_bytes())
            .await
            .unwrap();
        let rej = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .unwrap_err();
        assert_eq!(
            rej.status,
            StatusCode::FORBIDDEN,
            "a tightened policy must take effect — the compile cache invalidated on the byte change"
        );

        // Restore the default → allowed again (recompiled on the restored bytes, not a one-shot).
        kv.put(authz::POLICY_KEY, default_policy_bytes())
            .await
            .unwrap();
        assert!(
            auth.authorize(&token, "GET", PATH, None, None)
                .await
                .is_ok(),
            "restoring the default policy must re-allow — the cache keyed on bytes, not a one-shot compile"
        );
    }

    /// GATE (MF-3, symmetric) — a token REVOKED on node A with the NOTIFY publish SUPPRESSED is
    /// denied on node B without NOTIFY: B's cache has a stale "not revoked" negative, the shared
    /// store has the revoke marker, and the fence forces the read-through that sees it.
    /// RED under `remove_authz_fence` (B serves the stale negative → honors the revoked token).
    #[tokio::test]
    #[serial_test::serial(shared_authz_env)]
    async fn shared_revoked_token_denied_across_nodes_without_notify() {
        let root = holder();
        let token = admin_token(&root).await;
        let cti = token_cti(&root, &token);

        let cached: Arc<dyn KvStore> = Arc::new(MemoryKv::new()); // stale: no marker
        let backing: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        backing
            .put(&authz::revoked_key(&cti), Vec::new())
            .await
            .unwrap(); // A revoked it; publish suppressed

        let fence = Arc::new(AuthzFence::new(Duration::from_secs(30)));
        fence.trip();
        let auth = shared_auth(&root, cached, backing, fence);
        let rej = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .unwrap_err();
        assert_eq!(
            rej.status,
            StatusCode::FORBIDDEN,
            "the revoke is seen via the fence read-through, without NOTIFY"
        );
    }

    #[tokio::test]
    #[serial_test::serial(shared_authz_env)]
    async fn mutation_remove_authz_fence_honors_revoked_token() {
        unsafe { std::env::set_var("BOATRAMP_KVSQL_MUTATION", "remove_authz_fence") };
        let root = holder();
        let token = admin_token(&root).await;
        let cti = token_cti(&root, &token);
        let cached: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let backing: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        backing
            .put(&authz::revoked_key(&cti), Vec::new())
            .await
            .unwrap();
        let fence = Arc::new(AuthzFence::new(Duration::from_secs(30)));
        fence.trip();
        let auth = shared_auth(&root, cached, backing, fence);
        let allowed = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .is_ok();
        unsafe { std::env::remove_var("BOATRAMP_KVSQL_MUTATION") };
        assert!(
            allowed,
            "mutation: the stale 'not revoked' negative is served → the revoked token is honored (RED)"
        );
    }

    /// GATE (MF-4) — with the shared DB unreachable, a shared-mode node FAILS CLOSED: (a) a revoked
    /// check sheds (REJECTED, not honored), (b) a policy decision sheds (DENIED, not default-allow),
    /// (c) a new control-plane WRITE sheds 503 + `Retry-After`. RED under `revert_authz_fail_open`.
    #[tokio::test]
    #[serial_test::serial(shared_authz_env)]
    async fn shared_fail_closed_on_db_unreachable() {
        let root = holder();
        let token = admin_token(&root).await;
        let fence = Arc::new(AuthzFence::new(Duration::from_secs(30)));
        fence.trip();

        // (a) the revoked-token check against an unreachable store → shed (not honored).
        let failing: Arc<dyn KvStore> = Arc::new(FailingKv);
        let auth = shared_auth(&root, failing.clone(), failing.clone(), fence.clone());
        let rej = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .unwrap_err();
        assert_eq!(
            rej.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "(a) revoked-check unreachable ⇒ SHED, never silently honor"
        );

        // (b) a policy decision when only the policy read is unreachable → shed (not default-allow).
        let polfail: Arc<dyn KvStore> = Arc::new(PolicyUnreachableKv);
        let auth_b = shared_auth(&root, polfail.clone(), polfail, fence.clone());
        let rej_b = auth_b
            .authorize(&token, "GET", PATH, None, None)
            .await
            .unwrap_err();
        assert_eq!(
            rej_b.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "(b) policy unreachable ⇒ SHED, never fall to the looser default"
        );

        // (c) a new control-plane WRITE during the partition → 503 + Retry-After.
        let rej_w = auth
            .authorize(&token, "PUT", "/api/authz/policy", None, None)
            .await
            .unwrap_err();
        assert_eq!(rej_w.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            rej_w.retry_after,
            Some(SHED_RETRY_AFTER_SECS),
            "(c) a shed write carries Retry-After (mirrors the managed-dep readiness gate)"
        );
    }

    #[tokio::test]
    #[serial_test::serial(shared_authz_env)]
    async fn mutation_revert_authz_fail_open_honors_unreachable() {
        unsafe { std::env::set_var("BOATRAMP_KVSQL_MUTATION", "revert_authz_fail_open") };
        let root = holder();
        let token = admin_token(&root).await;
        let fence = Arc::new(AuthzFence::new(Duration::from_secs(30)));
        fence.trip();
        let failing: Arc<dyn KvStore> = Arc::new(FailingKv);
        let auth = shared_auth(&root, failing.clone(), failing, fence);
        let allowed = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .is_ok();
        unsafe { std::env::remove_var("BOATRAMP_KVSQL_MUTATION") };
        assert!(
            allowed,
            "mutation: an unreachable store reads as not-revoked + default policy → honored (RED)"
        );
    }

    /// SINGLE-WRITER PRESERVED — with NO shared guard, a local read error keeps the pre-MF-4
    /// semantics: NOT a 503 shed. Revocation reads as not-revoked and policy falls to the default,
    /// so a valid admin token is still authorized (today's single-node behavior, unchanged).
    #[tokio::test]
    async fn local_mode_authz_read_error_does_not_shed() {
        let root = holder();
        let token = admin_token(&root).await;
        let failing: Arc<dyn KvStore> = Arc::new(FailingKv);
        let auth =
            Auth::with_key(root.public_key(), failing).with_pop(Some(ORIGIN.to_string()), false);
        assert!(
            auth.authorize(&token, "GET", PATH, None, None)
                .await
                .is_ok(),
            "single-writer must NOT 503 on a local read error (unchanged semantics)"
        );
    }
}

/// MF-3/MF-4 live-Postgres twins — the SAME fence + fail-closed properties over a REAL multi-writer
/// `SqlKv`, so node B's read-through / shed is exercised against a real shared primary. Env-gated on
/// `BOATRAMP_TEST_PG_URL`; skips CLEANLY when unset. Mirrors the WS2/WS4 live harness; `#[serial]`
/// because the shared `kv` tables are reset per test. Compiled only with `--features sql-postgres`.
#[cfg(all(test, feature = "sql-postgres"))]
mod pg_shared_authz_gates {
    use super::*;
    use boatramp_core::cache_coherence::AuthzFence;
    use boatramp_core::cose::{Claims, LocalSigner, Signer, TokenAlg};
    use boatramp_core::kv::MemoryKv;
    use boatramp_storage::SqlKv;
    use serial_test::serial;
    use std::time::Duration;

    const ORIGIN: &str = "https://cp.example.com";
    const PATH: &str = "/api/sites";

    async fn fresh_pg() -> Option<Arc<dyn KvStore>> {
        let Ok(url) = std::env::var("BOATRAMP_TEST_PG_URL") else {
            eprintln!("skip pg shared-authz gate: BOATRAMP_TEST_PG_URL unset");
            return None;
        };
        let kv = SqlKv::open_postgres(url, Some(8), None)
            .await
            .expect("open Postgres SqlKv");
        // Clean slate: clear the control-plane keyspace used by these gates.
        for key in kv.list_prefix("authz/").await.unwrap() {
            kv.delete(&key).await.unwrap();
        }
        Some(Arc::new(kv) as Arc<dyn KvStore>)
    }

    fn root() -> LocalSigner {
        LocalSigner::generate(TokenAlg::Es256)
    }

    async fn admin_token(root: &LocalSigner) -> String {
        let now = boatramp_core::time::now_unix();
        let claims = Claims {
            roles: vec![authz::GrantedRole::global("admin")],
            kind: "role".into(),
            ttl_secs: Some(3600),
            now_unix: now,
            project_incarnations: Default::default(),
        };
        cose::mint(&claims, root).await.unwrap()
    }

    fn shared_auth(
        root: &LocalSigner,
        cached: Arc<dyn KvStore>,
        backing: Arc<dyn KvStore>,
        fence: Arc<AuthzFence>,
    ) -> Auth {
        Auth::with_key(root.public_key(), cached)
            .with_pop(Some(ORIGIN.to_string()), false)
            .with_shared_authz(backing, fence)
    }

    fn tightened_policy_bytes() -> Vec<u8> {
        let mut tight = AuthzPolicy::default_policy();
        tight.roles.clear();
        serde_json::to_vec(&tight).unwrap()
    }

    /// LIVE MF-3 — node A tightens the policy on a REAL shared Postgres (NOTIFY suppressed); node B,
    /// whose cache holds the old permissive policy, DENIES via the fence read-through to the primary.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial(shared_authz_env)]
    async fn pg_shared_stale_authz_fence_denies_on_missed_invalidation() {
        let Some(shared) = fresh_pg().await else {
            return;
        };
        let root = root();
        let token = admin_token(&root).await;

        // A writes the tightened policy to the real shared primary.
        shared
            .put(authz::POLICY_KEY, tightened_policy_bytes())
            .await
            .unwrap();
        // B's local cache still holds the permissive default (publish suppressed → never invalidated).
        let cached: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        cached
            .put(
                authz::POLICY_KEY,
                serde_json::to_vec(&AuthzPolicy::default_policy()).unwrap(),
            )
            .await
            .unwrap();

        let fence = Arc::new(AuthzFence::new(Duration::from_secs(30)));
        fence.trip();
        let auth = shared_auth(&root, cached, shared, fence);
        let rej = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .unwrap_err();
        assert_eq!(rej.status, StatusCode::FORBIDDEN);
        println!(
            "SERVER PG STALE-AUTHZ FENCE OK [postgres]: node B denied a tightened policy via \
             read-through to the real shared primary (no NOTIFY)."
        );
    }

    /// LIVE MF-3 (symmetric) — a token revoked on the real shared primary (NOTIFY suppressed) is
    /// denied on node B via the fence read-through, despite B's stale "not revoked" cache.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial(shared_authz_env)]
    async fn pg_shared_revoked_token_denied_across_nodes_without_notify() {
        let Some(shared) = fresh_pg().await else {
            return;
        };
        let root = root();
        let token = admin_token(&root).await;
        let cti =
            cose::verify_credential(&token, &root.public_key(), boatramp_core::time::now_unix())
                .unwrap()
                .cti;
        shared
            .put(&authz::revoked_key(&cti), Vec::new())
            .await
            .unwrap();
        let cached: Arc<dyn KvStore> = Arc::new(MemoryKv::new()); // stale: no marker
        let fence = Arc::new(AuthzFence::new(Duration::from_secs(30)));
        fence.trip();
        let auth = shared_auth(&root, cached, shared, fence);
        let rej = auth
            .authorize(&token, "GET", PATH, None, None)
            .await
            .unwrap_err();
        assert_eq!(rej.status, StatusCode::FORBIDDEN);
        println!("SERVER PG REVOKED-ACROSS-NODES OK [postgres]");
    }

    // MF-4 fail-closed is backend-agnostic — "a read returns `Err` ⇒ shed 503" — so its gate runs
    // over the deterministic `FailingKv` in the parent `tests` module (a severed pool returns `Err`
    // exactly as `FailingKv` does). These live twins cover the real-PG dimension that matters most:
    // node B's fence read-through / revoke visibility against a REAL shared primary.
}
