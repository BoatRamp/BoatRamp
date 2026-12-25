//! On-demand per-SNI TLS issuance at scale (cap-req 03).
//!
//! A multi-tenant edge fronts many customer-owned hostnames. Pre-registering a cert per hostname does
//! not scale; instead, on the first TLS handshake for an **authorized** but not-yet-issued SNI, the
//! host issues (and caches) a cert, then serves the client on its retry. The authorization gate is the
//! #02 verified-domain allowlist ([`DeployGate`]): the SNI must resolve to a site AND that site must
//! hold an ownership-**verified** record for the host (not mere attachment). Issuance for an arbitrary
//! attacker-chosen — or merely-attached-but-unverified — SNI is **refused** (fail-closed), so a flood
//! of such SNIs can never become an ACME / rate-limit storm.
//!
//! This module is the security engine: the [`OnDemandResolver`] (a `rustls` cert resolver that serves
//! a cached cert, or triggers issuance and fails this handshake so the client retries), and the
//! [`OnDemandIssuer`] worker (allowlist gate → per-node single-flight → negative cache → rate limit →
//! cluster single-flight via [`ensure_cert`] → cache). The ACME-backed [`CertIssuer`] and the config
//! + serve wiring live alongside (cap-req 03 Stage 1c); this engine is abstract over the issuance
//! backend ([`CertIssuer`]) and the allowlist ([`IssuanceGate`]) so it is unit-testable offline.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::{Semaphore, mpsc};

use boatramp_core::cert::{CertStore, StoredCert, ensure_cert};

/// `acme-tls/1` — the ALPN protocol id a CA uses for a TLS-ALPN-01 challenge handshake (RFC 8737).
const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Bounded trigger queue: a resolve-miss enqueues the SNI; a full queue drops (never blocks the
/// handshake), so a new-SNI flood can't grow memory.
const TRIGGER_QUEUE: usize = 256;

/// Replicated-KV prefix for cross-node issuance requests (cap-req 03 #3).
const CERTREQ_PREFIX: &str = "certreq/";
/// How often the leader drains the certreq queue.
const CERTREQ_INTERVAL: Duration = Duration::from_secs(30);
/// Max certreq markers the leader processes per tick (bounds a flood of follower requests).
const CERTREQ_BATCH: usize = 64;

/// Fallback `notAfter` horizon for an issued cert whose real validity cannot be parsed (never the
/// case for a well-formed CA chain): 60 days ≤ a Let's Encrypt ~90-day cert, so renewal still lands
/// before true expiry. The real `notAfter` ([`leaf_validity`]) is used whenever it parses.
const ASSUMED_CERT_LIFETIME_SECS: u64 = 60 * 24 * 3600;

/// Replicated-KV marker prefix for a cert the on-demand engine OWNS (`ondemand-cert/<domain>`):
/// written whenever the engine serves a cert it issued or loaded for an authorized name. The renewal
/// sweep and the startup pre-warm walk ONLY these markers, so they never touch the static
/// control-plane certs that share the `cert/` keyspace on a cluster. Self-migrating: a cert issued
/// before markers existed gains one the first time it is served.
const OWNED_PREFIX: &str = "ondemand-cert/";
/// Ownership-marker prefix for a cert the engine ISSUED itself (a first issuance or a renewal it
/// ordered): `issued:<sha256 of the leaf, hex>`. The fingerprint binds the claim to that exact cert —
/// the engine deletes a stored cert only while it is still the one it issued, never one another tier
/// (a static control-plane refresh on a cluster) has since written over it.
const OWNED_ISSUED_PREFIX: &str = "issued:";
/// Ownership-marker value for a cert the engine found in the store and ADOPTED for renewal (one issued
/// before markers existed). It is renewed and served, but never deleted from the shared store until
/// the engine has itself renewed it (then it is `issued:<fp>`).
const OWNED_ADOPTED: &[u8] = b"adopted";

/// A stored decimal unix time.
fn parse_unix(v: &[u8]) -> Option<u64> {
    std::str::from_utf8(v).ok()?.parse().ok()
}

/// The SHA-256 fingerprint (hex) of a PEM chain's leaf certificate.
fn leaf_fingerprint(chain_pem: &str) -> Option<String> {
    use sha2::Digest as _;
    let der = rustls_pemfile::certs(&mut chain_pem.as_bytes())
        .next()?
        .ok()?;
    Some(hex::encode(sha2::Sha256::digest(der.as_ref())))
}

/// The marker value claiming `stored` as engine-issued.
fn issued_marker(stored: &StoredCert) -> Option<Vec<u8>> {
    leaf_fingerprint(&stored.chain_pem).map(|fp| format!("{OWNED_ISSUED_PREFIX}{fp}").into_bytes())
}
/// Markers read per page by the sweep and the pre-warm.
const OWNED_BATCH: usize = 64;
/// How often the renewal sweep runs by default (`renew_check_interval_secs`).
const DEFAULT_RENEW_CHECK: Duration = Duration::from_secs(3600);
/// How long a first handshake may wait at the edge for its cert by default (`handshake_wait_secs`).
const DEFAULT_HANDSHAKE_WAIT: Duration = Duration::from_secs(10);
/// Max handshakes concurrently waiting in [`OnDemandTls::prepare`]; past it a miss fails at once (the
/// pre-hook behaviour), so a burst of new names can't pin an unbounded number of connections.
const PREPARE_CONCURRENCY: usize = 64;
/// How often a waiting handshake re-checks the cache for its cert.
const PREPARE_POLL: Duration = Duration::from_millis(100);
/// Upper bound on [`OnDemandConfig::handshake_wait`] (the edge's TLS handshake deadline covers it).
pub(crate) const MAX_HANDSHAKE_WAIT: Duration = Duration::from_secs(60);
/// Default for how long a name must stay DEFINITELY unauthorized before the leader deletes its cert
/// from the shared store ([`OnDemandConfig::unauthorized_grace`]). It stops being served at once.
const DEFAULT_UNAUTHORIZED_GRACE: Duration = Duration::from_secs(24 * 3600);
/// Bound on the negative cache (refused/failed names), so a flood of random SNIs can't grow it.
const MAX_NEGATIVE_ENTRIES: usize = 65_536;

/// The leaf certificate's real validity window `(notBefore, notAfter)` as Unix seconds, read from the
/// first certificate of a PEM chain. `None` if the chain does not parse.
pub(crate) fn leaf_validity(chain_pem: &str) -> Option<(u64, u64)> {
    let der = rustls_pemfile::certs(&mut chain_pem.as_bytes())
        .next()?
        .ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    let validity = cert.validity();
    let not_before = u64::try_from(validity.not_before.timestamp()).ok()?;
    let not_after = u64::try_from(validity.not_after.timestamp()).ok()?;
    Some((not_before, not_after))
}

/// How long before `notAfter` to renew `cert`: the configured window, shortened to a third of the
/// cert's real lifetime for a short-lived cert — so a CA issuing (say) 6-day certs is renewed with a
/// third of its life left instead of on every pass (a 30-day window would always be "due").
fn renew_window(cert: &StoredCert, configured_secs: u64) -> u64 {
    match leaf_validity(&cert.chain_pem) {
        Some((not_before, not_after)) if not_after > not_before => {
            configured_secs.min((not_after - not_before) / 3)
        }
        _ => configured_secs,
    }
}

/// Anti-hollow mutation seam for the abuse gate (`BOATRAMP_ONDEMAND_MUTATION`). Armed only under
/// `cfg(test)` or the `ondemand-gate-mutation` feature (a CI gate lane) — NEVER in a shipped build,
/// where it is a `const None` the optimizer drops, so the allowlist check is always enforced.
#[cfg(any(test, feature = "ondemand-gate-mutation"))]
fn ondemand_mutation() -> Option<String> {
    std::env::var("BOATRAMP_ONDEMAND_MUTATION").ok()
}
#[cfg(not(any(test, feature = "ondemand-gate-mutation")))]
fn ondemand_mutation() -> Option<String> {
    None
}

/// Runtime knobs for the issuer (the operator-facing `[serve] on_demand_tls` figment struct maps onto
/// this in the serve wiring).
#[derive(Debug, Clone)]
pub struct OnDemandConfig {
    /// A refused or failed SNI is negatively cached this long, so a flood collapses to O(1) map hits
    /// (no repeat allowlist lookups, no repeat CA attempts).
    pub negative_ttl: Duration,
    /// Max concurrent in-flight issuances (a global `Semaphore`), so a burst of distinct authorized
    /// names can't open unbounded orders at once.
    pub max_inflight: usize,
    /// Max CA orders placed per rolling hour (the account rate-limit floor). `0` ⇒ unlimited.
    pub rate_limit_per_hour: u32,
    /// Renew a stored cert this many seconds before `notAfter` (passed to [`ensure_cert`]), shortened
    /// to a third of a short-lived cert's lifetime ([`renew_window`]).
    pub renew_before_secs: u64,
    /// How often the renewal sweep re-checks every on-demand cert.
    pub renew_check_interval: Duration,
    /// How long a first handshake may wait at the edge for its cert ([`OnDemandTls::prepare`]);
    /// zero ⇒ never wait. Capped at [`MAX_HANDSHAKE_WAIT`].
    pub handshake_wait: Duration,
    /// How long a name must stay DEFINITELY unauthorized (its domain detached or unverified —
    /// never a lookup error) before the leader deletes its cert from the shared store. Its cert stops
    /// being served the moment it is found unauthorized; the grace only protects the stored cert from
    /// a brief misconfiguration (re-issuing many certs at once would hit the CA's rate limits).
    pub unauthorized_grace: Duration,
    /// The most distinct names the engine issues certificates for under ONE DNS-verified ancestor
    /// zone (a zone covers its whole subtree, so without a cap one tenant's zone could take the whole
    /// node's CA budget). `0` ⇒ no cap. A name verified on its own is not counted.
    pub max_names_per_zone: u32,
    /// A name the edge has not served a handshake for in this long is disowned: no longer renewed
    /// (its cert serves until it expires; traffic returning re-adopts it). Zero ⇒ never.
    pub unserved_expiry: Duration,
}

impl Default for OnDemandConfig {
    fn default() -> Self {
        Self {
            negative_ttl: Duration::from_secs(300),
            max_inflight: 4,
            rate_limit_per_hour: 50,
            renew_before_secs: 30 * 24 * 3600,
            renew_check_interval: DEFAULT_RENEW_CHECK,
            handshake_wait: DEFAULT_HANDSHAKE_WAIT,
            unauthorized_grace: DEFAULT_UNAUTHORIZED_GRACE,
            max_names_per_zone: DEFAULT_MAX_NAMES_PER_ZONE,
            unserved_expiry: DEFAULT_UNSERVED_EXPIRY,
        }
    }
}

/// Why [`OnDemandIssuer::issue_one`] placed no order, when it was a budget or cap decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    /// The project's (or the node's) issuance budget is spent for now.
    Budget,
    /// The covering zone has reached its name cap.
    ZoneCap,
}

/// How long a name refused only for budget rests before it is tried again (far shorter than the
/// negative cache: it is not the name's fault).
const BUDGET_BACKOFF: Duration = Duration::from_secs(45);

/// Default for [`OnDemandConfig::max_names_per_zone`].
pub(crate) const DEFAULT_MAX_NAMES_PER_ZONE: u32 = 100;
/// Default for [`OnDemandConfig::unserved_expiry`] (30 days).
pub(crate) const DEFAULT_UNSERVED_EXPIRY: Duration = Duration::from_secs(30 * 24 * 3600);
/// KV prefix of a name's last-served time (`ondemand-served/<name>` → unix seconds).
const SERVED_PREFIX: &str = "ondemand-served/";
/// A node refreshes a name's last-served time at most this often.
const SERVED_REFRESH_SECS: u64 = 24 * 3600;

/// Decides whether an SNI is authorized for on-demand issuance (THE abuse gate). The real
/// implementation is the #02 verified-domain allowlist; a refusal is fail-closed.
#[async_trait]
pub trait IssuanceGate: Send + Sync {
    /// `true` iff `sni` is an attached, ownership-verified domain of some project/site. Fail-closed:
    /// a lookup error is `false` (never issue or serve for an unconfirmed name).
    async fn is_authorized(&self, sni: &str) -> bool;

    /// The three-way verdict a DESTRUCTIVE decision needs: a lookup error is
    /// [`GateVerdict::Unknown`], never mistaken for a revoked domain. The default derives it from
    /// [`is_authorized`](Self::is_authorized) (which cannot tell the two apart).
    async fn verdict(&self, sni: &str) -> GateVerdict {
        if self.is_authorized(sni).await {
            GateVerdict::Authorized
        } else {
            GateVerdict::Unauthorized
        }
    }

    /// Who authorizes `sni` (project + covering zone), for the per-project budgets and the per-zone
    /// cap. `None` ⇒ unknown (the name then draws on the node-wide budget only, uncapped by zone).
    async fn authority(&self, _sni: &str) -> Option<GateAuthority> {
        None
    }
}

/// Who authorizes a name ([`IssuanceGate::authority`]): its owning project and the verified zone that
/// covers it (the name itself, or a DNS-verified ancestor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateAuthority {
    /// The owning project (issuance and renewal budgets are shared per project).
    pub project: String,
    /// The covering verified zone (the per-zone name cap counts names under an ancestor zone).
    pub zone: String,
}

/// [`IssuanceGate::verdict`]: whether a name is authorized, definitely not, or unknown right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateVerdict {
    /// Attached and ownership-verified.
    Authorized,
    /// Definitely not (not routable here, or no verified record covers it).
    Unauthorized,
    /// The lookup failed: neither serve nor drop on this answer.
    Unknown,
}

/// The #02 verified-domain allowlist: an SNI is authorized iff it resolves to a site AND that site has
/// an **ownership-verified** record for the host. Resolution alone is NOT sufficient — a raw
/// `set_site_config` can write the `domain/<host>` index without any proof, whereas
/// `attach_verified_domain` requires `is_domain_verified` first. Gating on resolution alone would let a
/// tenant attach bogus/unverified hostnames to its own site and, by cycling SNIs for them, churn the
/// shared CA rate-limit + in-flight budget (a cross-tenant availability vector) — even though the ACME
/// challenge would ultimately refuse the cert. So we require verification here (defense-in-depth; it
/// also makes "authorized" match the documented invariant). Any error resolving/checking fails
/// **closed**.
pub struct DeployGate {
    pub deploy: boatramp_core::deploy::DeployStore,
}

#[async_trait]
impl IssuanceGate for DeployGate {
    async fn is_authorized(&self, sni: &str) -> bool {
        // Delegates to the core authority check: resolvable AND covered by a verified record (exact,
        // or a DNS-verified ancestor zone), fail-closed. See `DeployStore::is_host_issuance_authorized`.
        self.deploy.is_host_issuance_authorized(sni).await
    }
    async fn authority(&self, sni: &str) -> Option<GateAuthority> {
        let authority = self.deploy.host_issuance_authority(sni).await.ok()??;
        Some(GateAuthority {
            project: authority.project,
            zone: authority.zone,
        })
    }
    async fn verdict(&self, sni: &str) -> GateVerdict {
        match self.deploy.host_issuance_authorization(sni).await {
            Ok(true) => GateVerdict::Authorized,
            Ok(false) => GateVerdict::Unauthorized,
            Err(e) => {
                tracing::warn!(target: "boatramp::acme", %sni, error = %e, "on-demand: could not check a name's authorization; leaving its cert as it is");
                GateVerdict::Unknown
            }
        }
    }
}

/// Issues one certificate for one SNI (challenge-type selection + the CA round trip). Abstract so the
/// engine is testable without a live CA; the real implementation is ACME-backed (Stage 1c).
#[async_trait]
pub trait CertIssuer: Send + Sync {
    /// Issue a cert for `sni`, returning it as a [`StoredCert`] (chain + key PEM + `notAfter`).
    async fn issue(&self, sni: &str) -> Result<StoredCert, String>;
}

/// The live cert cache the resolver reads on the hot path. `exact` holds issued serving certs by SNI;
/// `challenge` holds the ephemeral TLS-ALPN-01 challenge certs a solver installs during a handshake.
#[derive(Default)]
pub struct CertCache {
    exact: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    challenge: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    /// Names the edge served a handshake for since the last sweep (see
    /// [`OnDemandConfig::unserved_expiry`]).
    served: Mutex<HashSet<String>>,
}

// A cache of signing keys is not meaningfully printable (and a `Debug` that locked the mutexes could
// deadlock under a `{:?}` on a held lock); report it opaquely, matching `OnDemandResolver`. This lets a
// composite resolver that carries an `Arc<CertCache>` (the Concept-1 control-plane challenge tier)
// `#[derive(Debug)]`.
impl std::fmt::Debug for CertCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertCache").finish_non_exhaustive()
    }
}

impl CertCache {
    /// The serving cert for `sni`, if issued + cached.
    pub fn get_issued(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        self.exact.lock().ok()?.get(sni).cloned()
    }
    /// Install an issued serving cert for `sni`.
    pub fn insert_issued(&self, sni: &str, key: Arc<CertifiedKey>) {
        if let Ok(mut m) = self.exact.lock() {
            m.insert(sni.to_string(), key);
        }
    }
    /// Record that the edge served `sni`'s issued cert to a client.
    pub fn note_served(&self, sni: &str) {
        if let Ok(mut served) = self.served.lock()
            && !served.contains(sni)
            && served.len() < MAX_NEGATIVE_ENTRIES
        {
            served.insert(sni.to_string());
        }
    }
    /// The names served since the last call.
    pub fn take_served(&self) -> HashSet<String> {
        self.served
            .lock()
            .map(|mut served| std::mem::take(&mut *served))
            .unwrap_or_default()
    }
    /// Stop serving `sni`'s issued cert (its domain is no longer authorized).
    pub fn remove_issued(&self, sni: &str) {
        if let Ok(mut m) = self.exact.lock() {
            m.remove(sni);
        }
    }
    /// The TLS-ALPN-01 challenge cert for `sni`, if a solver installed one.
    pub fn get_challenge(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        self.challenge.lock().ok()?.get(sni).cloned()
    }
    /// Install a TLS-ALPN-01 challenge cert for `sni` (served only on the `acme-tls/1` handshake).
    pub fn install_challenge(&self, sni: &str, key: Arc<CertifiedKey>) {
        if let Ok(mut m) = self.challenge.lock() {
            m.insert(sni.to_string(), key);
        }
    }
    /// Remove a challenge cert once the challenge is done.
    pub fn clear_challenge(&self, sni: &str) {
        if let Ok(mut m) = self.challenge.lock() {
            m.remove(sni);
        }
    }
}

/// A CA order budget shared fairly between projects: the node-wide rolling-hour cap
/// ([`OnDemandConfig::rate_limit_per_hour`]), of which one project may use at most a share (a quarter)
/// — and a small floor per project (a tenth) is RESERVED, granted even when the node-wide budget is
/// spent, so one tenant can never starve another's issuance or renewals. `0` ⇒ unlimited.
struct IssuanceBudget {
    cap: u32,
    global: RateLimiter,
    /// A hard ceiling on the reserved-floor orders granted once the node-wide budget is spent (one
    /// more `cap` per hour), so many projects' floors can't grow the total without bound: the
    /// node-wide total is at most twice `rate_limit_per_hour`.
    floor_pool: RateLimiter,
    per_project: Mutex<HashMap<String, (Instant, u32)>>,
}

impl IssuanceBudget {
    fn new(cap: u32) -> Self {
        Self {
            cap,
            global: RateLimiter::new(cap),
            floor_pool: RateLimiter::new(cap),
            per_project: Mutex::new(HashMap::new()),
        }
    }

    /// One project's share of the node-wide cap.
    fn share(&self) -> u32 {
        (self.cap / 4).max(1)
    }

    /// The per-project floor granted regardless of the node-wide budget.
    fn floor(&self) -> u32 {
        (self.cap / 10).max(1).min(self.share())
    }

    /// Take one order slot for `project` (`None` ⇒ unattributed: the node-wide budget only).
    fn allow(&self, project: Option<&str>) -> bool {
        if self.cap == 0 {
            return true;
        }
        let Some(project) = project else {
            return self.global.allow();
        };
        let Ok(mut map) = self.per_project.lock() else {
            return false; // poisoned ⇒ fail-closed
        };
        let now = Instant::now();
        if map.len() >= 4096 {
            map.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(3600));
        }
        let entry = map.entry(project.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(3600) {
            *entry = (now, 0);
        }
        // Within its share, an order draws on the node-wide budget; once that is spent, a project's
        // first `floor` orders of the hour still go through (the reserved floor).
        if (entry.1 < self.share() && self.global.allow())
            || (entry.1 < self.floor() && self.floor_pool.allow())
        {
            entry.1 += 1;
            return true;
        }
        false
    }
}

/// A rolling-hour order-rate limiter (the CA account floor). `allow()` consumes one slot if under the
/// hourly cap. A `0` cap means unlimited.
struct RateLimiter {
    cap: u32,
    state: Mutex<(Instant, u32)>, // (window start, count this window)
}

impl RateLimiter {
    fn new(cap: u32) -> Self {
        Self {
            cap,
            state: Mutex::new((Instant::now(), 0)),
        }
    }
    fn allow(&self) -> bool {
        if self.cap == 0 {
            return true;
        }
        let Ok(mut g) = self.state.lock() else {
            return false; // poisoned ⇒ fail-closed
        };
        let (start, count) = &mut *g;
        if start.elapsed() >= Duration::from_secs(3600) {
            *start = Instant::now();
            *count = 0;
        }
        if *count >= self.cap {
            return false;
        }
        *count += 1;
        true
    }
}

/// The allowlist-gated, single-flight, cluster-aware issuer worker.
pub struct OnDemandIssuer {
    gate: Arc<dyn IssuanceGate>,
    issuer: Arc<dyn CertIssuer>,
    cert_store: Arc<dyn CertStore>,
    is_leader: Arc<dyn Fn() -> bool + Send + Sync>,
    now_unix: Arc<dyn Fn() -> u64 + Send + Sync>,
    cache: Arc<CertCache>,
    cfg: OnDemandConfig,
    inflight: Mutex<HashSet<String>>,
    negative: Mutex<HashMap<String, Instant>>,
    sem: Arc<Semaphore>,
    /// Names whose last order was refused for BUDGET only, and until when they rest (see
    /// [`BUDGET_BACKOFF`]): a much shorter pause than the negative cache, so a legitimate name is
    /// retried soon, but not by every handshake (each re-run costs gate, store and index lookups),
    /// and a waiting first handshake returns at once instead of holding a prepare slot.
    budget_backoff: Mutex<HashMap<String, Instant>>,
    /// The CA order budget for FIRST issuance (a name with no stored cert), shared per project.
    limiter: IssuanceBudget,
    /// A separate budget for RENEWALS, so a burst of first issuances (say, a tenant cycling
    /// subdomains of a DNS-verified zone) can never starve the renewal of existing certs.
    renew_limiter: IssuanceBudget,
    /// Zones whose name cap was reached, already warned about (once per zone per process).
    zone_cap_warned: Mutex<HashSet<String>>,
    /// Names found DEFINITELY unauthorized, and since when — the leader deletes a stored cert only
    /// after [`OnDemandConfig::unauthorized_grace`].
    unauthorized_since: Mutex<HashMap<String, Instant>>,
    /// A follower's recent cross-node request writes, so a name whose issuance keeps failing on the
    /// leader doesn't cost one replicated write per handshake.
    certreq_recent: Mutex<HashMap<String, Instant>>,
    /// Name patterns another edge tier serves on this node — the static `--acme-domain` set (with its
    /// preview wildcard) and the `[serve.cert_sources]` names. The engine never issues, loads, adopts,
    /// renews or deletes a cert for them ([`OnDemandTls::exclude_names`]).
    excluded: std::sync::RwLock<Vec<String>>,
    /// The replicated control-plane KV for cross-node issuance requests (cap-req 03 #3): a FOLLOWER
    /// that sees an authorized miss records `certreq/<sni>`, and the leader's [`certreq_consumer`]
    /// drains it + issues — so a new SNI that only ever hits a follower still gets a cert.
    certreq_kv: Arc<dyn boatramp_core::kv::KvStore>,
}

impl OnDemandIssuer {
    /// Whether `sni` is currently negatively cached (refused/failed recently).
    fn budget_backed_off(&self, sni: &str) -> bool {
        self.budget_backoff
            .lock()
            .ok()
            .and_then(|m| m.get(sni).copied())
            .is_some_and(|until| until > Instant::now())
    }

    fn back_off_for_budget(&self, sni: &str) {
        if let Ok(mut m) = self.budget_backoff.lock() {
            let now = Instant::now();
            if m.len() >= MAX_NEGATIVE_ENTRIES {
                m.retain(|_, until| *until > now);
            }
            if m.len() < MAX_NEGATIVE_ENTRIES || m.contains_key(sni) {
                m.insert(sni.to_string(), now + BUDGET_BACKOFF);
            }
        }
    }

    fn negative_cached(&self, sni: &str) -> bool {
        self.negative
            .lock()
            .ok()
            .and_then(|m| m.get(sni).copied())
            .is_some_and(|until| until > Instant::now())
    }

    fn deny(&self, sni: &str) {
        if let Ok(mut m) = self.negative.lock() {
            if m.len() >= MAX_NEGATIVE_ENTRIES && !m.contains_key(sni) {
                // Bounded: drop the expired entries; if a flood of fresh ones still fills it,
                // evict the one closest to expiry.
                let now = Instant::now();
                m.retain(|_, until| *until > now);
                if m.len() >= MAX_NEGATIVE_ENTRIES
                    && let Some(oldest) = m
                        .iter()
                        .min_by_key(|(_, until)| **until)
                        .map(|(k, _)| k.clone())
                {
                    m.remove(&oldest);
                }
            }
            m.insert(sni.to_string(), Instant::now() + self.cfg.negative_ttl);
        }
    }

    /// Parse a stored cert into the serving cache. `false` (and a warning) if it does not parse.
    fn cache_stored(&self, sni: &str, stored: &StoredCert) -> bool {
        match crate::acme_dns::certified_key_from_pem(&stored.chain_pem, &stored.key_pem) {
            Ok(ck) => {
                self.cache.insert_issued(sni, Arc::new(ck));
                true
            }
            Err(e) => {
                tracing::warn!(target: "boatramp::acme", %sni, error = %e, "on-demand cert parse failed");
                false
            }
        }
    }

    /// Record that the engine owns `sni`'s cert ([`OWNED_PREFIX`]), so the sweep renews it and the
    /// pre-warm loads it after a restart. Best-effort (a missed marker only defers both until the name
    /// is next served).
    ///
    /// `issued` is the cert the engine just ordered itself: the marker is (re)written to
    /// `issued:<its fingerprint>`, whatever it said before (a renewal moves the fingerprint on; a
    /// follower's `adopted` written in between is superseded). Otherwise the cert was found in the
    /// store: it is claimed as `adopted` only if no marker exists yet (create-if-absent, so it never
    /// downgrades an `issued` claim).
    async fn mark_owned(&self, sni: &str, issued: Option<&StoredCert>) {
        let key = format!("{OWNED_PREFIX}{sni}");
        let result = match issued.and_then(issued_marker) {
            Some(value) => self.certreq_kv.put(&key, value).await,
            None if issued.is_some() => return,
            None => self
                .certreq_kv
                .compare_and_swap(&key, None, OWNED_ADOPTED.to_vec())
                .await
                .map(|_| ()),
        };
        if let Err(e) = result {
            tracing::debug!(target: "boatramp::acme", %sni, error = %e, "could not record on-demand cert ownership");
        }
    }

    /// Whether the cert stored for `sni` right now is the very one the engine issued (its leaf
    /// fingerprint matches the `issued:<fp>` marker) — the only case in which the engine may delete it
    /// from the shared store.
    async fn stored_is_engine_issued(&self, sni: &str) -> bool {
        let Ok(Some(marker)) = self.certreq_kv.get(&format!("{OWNED_PREFIX}{sni}")).await else {
            return false;
        };
        let Ok(Some(stored)) = self.cert_store.get(sni).await else {
            return false;
        };
        issued_marker(&stored).is_some_and(|expected| expected == marker)
    }

    /// Whether another edge tier serves `sni` on this node (see [`Self::excluded`]).
    fn is_excluded(&self, sni: &str) -> bool {
        self.excluded.read().is_ok_and(|patterns| {
            patterns
                .iter()
                .any(|pattern| crate::acme_dns::sni_matches(pattern, sni))
        })
    }

    /// Every name the engine owns, in key order (paged).
    async fn owned_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        let mut after = String::new();
        loop {
            let keys = match self
                .certreq_kv
                .list_from(OWNED_PREFIX, &after, OWNED_BATCH)
                .await
            {
                Ok(k) => k,
                Err(e) => {
                    tracing::warn!(target: "boatramp::acme", error = %e, "could not list on-demand certs");
                    break;
                }
            };
            let full_page = keys.len() == OWNED_BATCH;
            for key in keys {
                let name = key.strip_prefix(OWNED_PREFIX).unwrap_or(&key).to_string();
                after.clone_from(&name);
                names.push(name);
            }
            if !full_page {
                break;
            }
        }
        names
    }

    /// `sni`'s domain is DEFINITELY no longer attached + verified: stop serving its cert on this node
    /// at once. The leader (the store's single writer) deletes the cert and its ownership marker only
    /// once the name has stayed unauthorized for [`OnDemandConfig::unauthorized_grace`], so a brief
    /// misconfiguration doesn't throw away certs that would all have to be re-issued.
    async fn drop_unauthorized(&self, sni: &str) {
        self.cache.remove_issued(sni);
        let since = {
            let Ok(mut m) = self.unauthorized_since.lock() else {
                return;
            };
            *m.entry(sni.to_string()).or_insert_with(Instant::now)
        };
        if (self.is_leader)() && since.elapsed() >= self.cfg.unauthorized_grace {
            // Only the cert the engine itself issued — still the stored one (fingerprint match) — is
            // deleted; anything else (adopted, or since overwritten by another tier) is just disowned.
            if self.stored_is_engine_issued(sni).await
                && let Err(e) = self.cert_store.delete(sni).await
            {
                tracing::warn!(target: "boatramp::acme", %sni, error = %e, "could not remove an unauthorized on-demand cert");
                return;
            }
            self.forget_name(sni).await;
            if let Ok(mut m) = self.unauthorized_since.lock() {
                m.remove(sni);
            }
            tracing::info!(target: "boatramp::acme", %sni, "on-demand cert removed: its domain has stayed detached or unverified");
        } else {
            tracing::info!(target: "boatramp::acme", %sni, "on-demand cert no longer served: its domain is detached or unverified");
        }
    }

    /// `sni` checked out authorized again: forget any pending drop.
    fn clear_unauthorized(&self, sni: &str) {
        if let Ok(mut m) = self.unauthorized_since.lock() {
            m.remove(sni);
        }
    }

    /// Load every stored, still-valid cert the engine owns into the serving cache (re-checking each
    /// name's authorization first), so a restarted node serves them on the very first handshake.
    /// Issues nothing. Returns how many were loaded.
    async fn prewarm(&self) -> usize {
        let now = (self.now_unix)();
        let mut loaded = 0;
        for sni in self.owned_names().await {
            if self.is_excluded(&sni) {
                continue;
            }
            // Load only a name confirmed authorized right now; never delete here (an unanswered
            // lookup at startup must not cost the stored cert — the sweep decides that).
            if self.gate.verdict(&sni).await != GateVerdict::Authorized {
                continue;
            }
            if let Ok(Some(stored)) = self.cert_store.get(&sni).await
                && stored.not_after_unix > now
                && self.cache_stored(&sni, &stored)
            {
                loaded += 1;
            }
        }
        loaded
    }

    /// One renewal pass over every owned cert: a name no longer authorized is dropped; every other
    /// goes through the normal single-flight issuance path, where [`ensure_cert`] renews it on the
    /// leader once it is within its renew window (bounded by the in-flight cap and the hourly rate
    /// limit) and every node refreshes its cache from the shared store (a follower picks up the
    /// leader's renewal). Returns how many names were checked.
    async fn sweep_once(self: &Arc<Self>) -> usize {
        let now = (self.now_unix)();
        // Every node records when the edge last served each name (at most once a day per name).
        for sni in self.cache.take_served() {
            let key = format!("{SERVED_PREFIX}{sni}");
            let stale = match self.certreq_kv.get(&key).await {
                Ok(Some(v)) => {
                    parse_unix(&v).is_none_or(|t| now.saturating_sub(t) >= SERVED_REFRESH_SECS)
                }
                Ok(None) => true,
                Err(_) => false,
            };
            if stale {
                let _ = self
                    .certreq_kv
                    .put(&key, now.to_string().into_bytes())
                    .await;
            }
        }
        let mut names = self.owned_names().await;
        // The leader disowns a name nobody has been served for `unserved_expiry` (junk names are not
        // renewed forever); a name with no served record starts its clock now.
        if (self.is_leader)() && !self.cfg.unserved_expiry.is_zero() {
            let expiry = self.cfg.unserved_expiry.as_secs();
            let mut kept = Vec::with_capacity(names.len());
            for sni in names {
                let key = format!("{SERVED_PREFIX}{sni}");
                match self.certreq_kv.get(&key).await {
                    Ok(Some(v))
                        if parse_unix(&v).is_some_and(|t| now.saturating_sub(t) > expiry) =>
                    {
                        tracing::info!(target: "boatramp::acme", %sni, "on-demand cert disowned: not served for a long while (no longer renewed)");
                        self.forget_name(&sni).await;
                        self.cache.remove_issued(&sni);
                        continue;
                    }
                    Ok(None) => {
                        let _ = self
                            .certreq_kv
                            .put(&key, now.to_string().into_bytes())
                            .await;
                    }
                    _ => {}
                }
                kept.push(sni);
            }
            names = kept;
        }
        // Soonest expiry first: when the renewal budget is tight, the certs closest to expiring get it.
        let mut by_expiry = Vec::with_capacity(names.len());
        for sni in names {
            let not_after = match self.cert_store.get(&sni).await {
                Ok(Some(stored)) => stored.not_after_unix,
                _ => 0,
            };
            by_expiry.push((not_after, sni));
        }
        by_expiry.sort();
        let names: Vec<String> = by_expiry.into_iter().map(|(_, sni)| sni).collect();
        for sni in &names {
            // A name another tier serves here is not the engine's: never serve, renew or delete it.
            // Only the leader (the shared store's single writer) drops the claim — and says so: a claim
            // on a name the leader serves statically means the nodes' `--acme-domain` sets differ.
            if self.is_excluded(sni) {
                self.cache.remove_issued(sni);
                // Every node says so (a follower excluding it while the leader serves it on demand
                // means the leader keeps renewing over this node's static cert).
                tracing::warn!(target: "boatramp::acme", %sni, leader = (self.is_leader)(), "found an on-demand claim on a name this node serves from its static set or a cert source; keep `--acme-domain` and `[serve.cert_sources]` identical on every cluster node");
                if (self.is_leader)() {
                    self.forget_name(sni).await;
                }
                continue;
            }
            match self.gate.verdict(sni).await {
                GateVerdict::Authorized => {
                    self.clear_unauthorized(sni);
                    Arc::clone(self).issue_deduped(sni.clone()).await;
                }
                GateVerdict::Unauthorized => self.drop_unauthorized(sni).await,
                // A failed lookup decides nothing: keep serving, keep the cert, retry next pass.
                GateVerdict::Unknown => {}
            }
        }
        names.len()
    }

    /// The periodic renewal sweep.
    async fn renewal_sweep(self: Arc<Self>) {
        loop {
            tokio::time::sleep(self.cfg.renew_check_interval).await;
            let checked = self.sweep_once().await;
            tracing::debug!(target: "boatramp::acme", checked, "on-demand renewal sweep done");
        }
    }

    /// Make `sni`'s cert servable for a handshake that is waiting on it ([`OnDemandTls::prepare`]):
    /// load a stored cert for an authorized name, else start (or join) its issuance and wait for the
    /// cache to fill. The caller bounds the wait. A follower with no stored cert records the
    /// cross-node request and returns at once — only the leader can issue, so waiting is pointless.
    async fn prepare_one(self: &Arc<Self>, sni: &str) {
        if self.is_excluded(sni) || self.negative_cached(sni) || self.budget_backed_off(sni) {
            return;
        }
        if !self.gate.is_authorized(sni).await {
            self.deny(sni);
            return;
        }
        let now = (self.now_unix)();
        if let Ok(Some(stored)) = self.cert_store.get(sni).await
            && stored.not_after_unix > now
            && self.cache_stored(sni, &stored)
        {
            // Adopted, as in `issue_one`.
            self.mark_owned(sni, None).await;
            return;
        }
        // Issue on its own task, so the issuance survives this handshake giving up.
        tokio::spawn(Arc::clone(self).issue_deduped(sni.to_string()));
        if !(self.is_leader)() {
            return;
        }
        while self.cache.get_issued(sni).is_none()
            && !self.negative_cached(sni)
            && !self.budget_backed_off(sni)
        {
            tokio::time::sleep(PREPARE_POLL).await;
        }
    }

    /// Issue (or load) a cert for one SNI — the security spine. Returns without a CA call when the SNI
    /// is negatively cached, unauthorized (→ negative cache), already fresh in the store (→ cache it),
    /// or this node is not the leader (→ serve the leader's replicated cert when present). Only an
    /// authorized, stale/absent SNI on the leader, under the rate limit, reaches the CA.
    pub async fn issue_one(&self, sni: &str) {
        // A name another edge tier serves here is never the engine's (it must not issue, adopt,
        // renew or later delete that tier's cert in the shared store).
        if self.is_excluded(sni) || self.negative_cached(sni) || self.budget_backed_off(sni) {
            return;
        }
        // THE abuse gate — fail-closed, before any CA contact. Only a #02-verified domain may issue.
        // MUTATION SEAM (abuse gate): `skip_allowlist` neuters this check so an unauthorized SNI would
        // issue — the CI gate re-runs the abuse test under it and REQUIRES it to go RED (proving the
        // allowlist is load-bearing). Armed only under `cfg(test)` / the `ondemand-gate-mutation`
        // feature; a shipped build has `ondemand_mutation() == None`, so the seam is inert.
        let authorized = if ondemand_mutation().as_deref() == Some("skip_allowlist") {
            true
        } else {
            self.gate.is_authorized(sni).await
        };
        if !authorized {
            self.deny(sni);
            return;
        }
        let now = (self.now_unix)();
        let leader = (self.is_leader)();
        // Renew against the stored cert's REAL lifetime (a third of it for a short-lived cert).
        let (window, renewal) = match self.cert_store.get(sni).await {
            Ok(Some(existing)) => (renew_window(&existing, self.cfg.renew_before_secs), true),
            _ => (self.cfg.renew_before_secs, false),
        };
        // Set when THIS call placed the order (a first issuance or a renewal) — the cert it stores is
        // then claimed as engine-issued, bound to its fingerprint.
        let ordered = std::sync::atomic::AtomicBool::new(false);
        // Why an order was NOT placed, when that is a budget or cap matter (not a CA failure).
        let refused: Mutex<Option<Refusal>> = Mutex::new(None);
        let authority = self.gate.authority(sni).await;
        let project = authority.as_ref().map(|a| a.project.as_str());
        // The per-zone cap counts names under a DNS-verified ANCESTOR (a name verified on its own
        // covers only itself).
        let capped_zone = authority
            .as_ref()
            .map(|a| a.zone.as_str())
            .filter(|zone| *zone != sni);
        let result = ensure_cert(&*self.cert_store, sni, leader, now, window, || async {
            if !renewal
                && let Some(zone) = capped_zone
                && self.zone_at_cap(zone, sni).await
            {
                *refused
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Refusal::ZoneCap);
                return Err(format!(
                    "the zone {zone} has reached its on-demand name cap ({})",
                    self.cfg.max_names_per_zone
                ));
            }
            let budget = if renewal {
                &self.renew_limiter
            } else {
                &self.limiter
            };
            if !budget.allow(project) {
                *refused
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Refusal::Budget);
                return Err("on-demand issuance rate limit exceeded".to_string());
            }
            let cert = self.issuer.issue(sni).await;
            ordered.store(cert.is_ok(), std::sync::atomic::Ordering::SeqCst);
            if cert.is_ok() {
                boatramp_server::server_metrics().record_cert_renewal(
                    boatramp_server::CertSource::OnDemand,
                    if renewal {
                        boatramp_server::CertOrderKind::Renewal
                    } else {
                        boatramp_server::CertOrderKind::Issue
                    },
                );
            }
            cert
        })
        .await;
        match result {
            Ok(Some(stored)) => {
                // Claimed for the sweep: as ISSUED (bound to this cert's fingerprint) when this call
                // ordered it, else ADOPTED (a cert found in the store — say one issued before
                // ownership markers existed — is renewed, but never deleted). Excluded names never get
                // here.
                if self.cache_stored(sni, &stored) {
                    let ordered = ordered.load(std::sync::atomic::Ordering::SeqCst);
                    self.mark_owned(sni, ordered.then_some(&stored)).await;
                    if ordered
                        && !renewal
                        && let Some(zone) = capped_zone
                    {
                        self.index_zone_name(zone, sni).await;
                    }
                }
            }
            // Follower with no stored cert for an AUTHORIZED name (we passed the gate above): record a
            // replicated issuance request so the leader's `certreq_consumer` issues it — a new SNI that
            // only ever hits a follower would otherwise never get a cert. Idempotent (re-write is a
            // no-op). The client retries once the leader has issued + replicated. No CA call here.
            Ok(None) => {
                // One write per name per drain interval at most, and only if no request is pending:
                // a name whose issuance keeps failing on the leader must not cost one replicated
                // write per handshake.
                let recent = self.certreq_recent.lock().ok().is_some_and(|mut m| {
                    let now_i = Instant::now();
                    m.retain(|_, at| now_i.duration_since(*at) < CERTREQ_INTERVAL);
                    if m.contains_key(sni) {
                        true
                    } else {
                        if m.len() < MAX_NEGATIVE_ENTRIES {
                            m.insert(sni.to_string(), now_i);
                        }
                        false
                    }
                });
                let key = format!("{CERTREQ_PREFIX}{sni}");
                if !recent
                    && !matches!(self.certreq_kv.get(&key).await, Ok(Some(_)))
                    && let Err(e) = self.certreq_kv.put(&key, now.to_le_bytes().to_vec()).await
                {
                    tracing::debug!(target: "boatramp::acme", %sni, error = %e, "could not record a cross-node certreq");
                }
            }
            Err(e) => match refused
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                // Out of budget is not the NAME's fault: never negative-cache it (that would refuse a
                // legitimate name for the negative TTL). The next handshake, the next sweep, or the
                // pending cross-node request retries it once budget frees up.
                Some(Refusal::Budget) => {
                    let scope = project.unwrap_or("-");
                    tracing::debug!(target: "boatramp::acme", %sni, project = scope, "on-demand order deferred: issuance budget spent");
                    boatramp_server::server_metrics().record_ondemand_refusal("budget", scope);
                    self.back_off_for_budget(sni);
                }
                Some(Refusal::ZoneCap) => {
                    let zone = capped_zone.unwrap_or_default();
                    let first = self
                        .zone_cap_warned
                        .lock()
                        .is_ok_and(|mut warned| warned.insert(zone.to_string()));
                    if first {
                        tracing::warn!(target: "boatramp::acme", %zone, cap = self.cfg.max_names_per_zone, "on-demand TLS: the zone has reached its name cap; new names under it get no certificate. Raise [serve.on_demand_tls] max_names_per_zone, or serve the zone from a DNS-01 wildcard certificate instead");
                    }
                    boatramp_server::server_metrics().record_ondemand_refusal("zone_cap", zone);
                    self.deny(sni);
                }
                None => {
                    tracing::warn!(target: "boatramp::acme", %sni, error = %e, "on-demand issuance failed");
                    self.deny(sni);
                }
            },
        }
    }

    /// Whether `zone` already has [`OnDemandConfig::max_names_per_zone`] names indexed (and `sni` is
    /// not one of them).
    async fn zone_at_cap(&self, zone: &str, sni: &str) -> bool {
        let cap = self.cfg.max_names_per_zone as usize;
        if cap == 0 {
            return false;
        }
        let key = boatramp_core::cert::ondemand_zone_key(zone, sni);
        if matches!(self.certreq_kv.get(&key).await, Ok(Some(_))) {
            return false;
        }
        match self
            .certreq_kv
            .list_from(
                &format!("{}{zone}/", boatramp_core::cert::ONDEMAND_ZONE_PREFIX),
                "",
                cap,
            )
            .await
        {
            Ok(names) => names.len() >= cap,
            // An unanswered count refuses (fail-closed: the cap is an abuse bound).
            Err(_) => true,
        }
    }

    /// Count `sni` against `zone`'s name cap.
    async fn index_zone_name(&self, zone: &str, sni: &str) {
        let _ = self
            .certreq_kv
            .put(
                &boatramp_core::cert::ondemand_zone_key(zone, sni),
                Vec::new(),
            )
            .await;
        let _ = self
            .certreq_kv
            .put(
                &format!("{}{sni}", boatramp_core::cert::ONDEMAND_ZONE_OF_PREFIX),
                zone.as_bytes().to_vec(),
            )
            .await;
    }

    /// Forget everything the engine tracks for `sni`: its ownership marker, last-served time, and its
    /// place in its zone's name count. The stored cert is NOT touched here.
    async fn forget_name(&self, sni: &str) {
        let _ = self
            .certreq_kv
            .delete(&format!("{OWNED_PREFIX}{sni}"))
            .await;
        let _ = self
            .certreq_kv
            .delete(&format!("{SERVED_PREFIX}{sni}"))
            .await;
        let zone_of = format!("{}{sni}", boatramp_core::cert::ONDEMAND_ZONE_OF_PREFIX);
        if let Ok(Some(zone)) = self.certreq_kv.get(&zone_of).await
            && let Ok(zone) = String::from_utf8(zone)
        {
            let _ = self
                .certreq_kv
                .delete(&boatramp_core::cert::ondemand_zone_key(&zone, sni))
                .await;
        }
        let _ = self.certreq_kv.delete(&zone_of).await;
    }

    /// Per-node single-flight wrapper: coalesce concurrent/duplicate triggers for the same SNI to ONE
    /// `issue_one`, bounded by the global concurrency semaphore.
    async fn issue_deduped(self: Arc<Self>, sni: String) {
        // Atomic check-insert: a concurrent trigger for the same name returns here.
        {
            let Ok(mut g) = self.inflight.lock() else {
                return;
            };
            if g.contains(&sni) {
                return;
            }
            g.insert(sni.clone());
        }
        let permit = self.sem.clone().acquire_owned().await;
        self.issue_one(&sni).await;
        drop(permit);
        if let Ok(mut g) = self.inflight.lock() {
            g.remove(&sni);
        }
    }

    /// Drain the trigger queue, dispatching each SNI to a (deduped, concurrency-bounded) issuance.
    async fn run(self: Arc<Self>, mut rx: mpsc::Receiver<String>) {
        while let Some(sni) = rx.recv().await {
            tokio::spawn(Arc::clone(&self).issue_deduped(sni));
        }
    }

    /// Leader-gated drain of the replicated `certreq/*` queue (cap-req 03 #3). For each pending SNI:
    /// if a cert now exists (issued directly, or replicated) drop the marker; if the name is no longer
    /// authorized drop it (cleanup); else issue on the leader (`issue_one` → `ensure_cert` issues +
    /// stores) and drop the marker once stored. So exactly one node (the leader) places the order,
    /// while any node that saw the SNI can request it. Bounded per tick; a persistently-failing name
    /// backs off via the negative cache and is retried on later ticks.
    async fn certreq_consumer(self: Arc<Self>) {
        loop {
            tokio::time::sleep(CERTREQ_INTERVAL).await;
            if !(self.is_leader)() {
                continue;
            }
            self.certreq_drain_once().await;
        }
    }

    /// One bounded drain pass over `certreq/*` (the leader-gated body of [`certreq_consumer`], split
    /// out so it is unit-testable without the timer loop). Takes `&Arc<Self>` so issuance goes through
    /// the per-node [`issue_deduped`](Self::issue_deduped) single-flight — a drain tick and a
    /// concurrent resolver trigger for the same SNI then coalesce to ONE CA order instead of racing
    /// into two.
    async fn certreq_drain_once(self: &Arc<Self>) {
        let keys = match self
            .certreq_kv
            .list_from(CERTREQ_PREFIX, "", CERTREQ_BATCH)
            .await
        {
            Ok(k) => k,
            Err(e) => {
                tracing::debug!(target: "boatramp::acme", error = %e, "certreq drain: list failed");
                return;
            }
        };
        for key in keys {
            let sni = key.strip_prefix(CERTREQ_PREFIX).unwrap_or(&key).to_string();
            // Already have the cert, the name is no longer authorized, or another tier serves it here
            // (the engine never issues it) ⇒ drop the marker.
            let have_cert = matches!(self.cert_store.get(&sni).await, Ok(Some(_)));
            if have_cert || self.is_excluded(&sni) || !self.gate.is_authorized(&sni).await {
                let _ = self.certreq_kv.delete(&key).await;
                continue;
            }
            // Issue on the leader via the single-flight (coalesces with a concurrent resolver trigger
            // for the same SNI); drop the marker once the cert is stored. If the name is already
            // in-flight elsewhere, this no-ops and the marker is retried on a later tick.
            Arc::clone(self).issue_deduped(sni.clone()).await;
            if matches!(self.cert_store.get(&sni).await, Ok(Some(_))) {
                let _ = self.certreq_kv.delete(&key).await;
            }
        }
    }
}

/// The started on-demand TLS engine: owns the live [`CertCache`] and the trigger channel. Hand
/// [`resolver`](Self::resolver) to the rustls `ServerConfig`.
pub struct OnDemandTls {
    cache: Arc<CertCache>,
    trigger: mpsc::Sender<String>,
    issuer: Arc<OnDemandIssuer>,
    /// Bounds the handshakes concurrently waiting in [`prepare`](Self::prepare).
    prepare_slots: Arc<Semaphore>,
    /// The engine validates names with TLS-ALPN-01 on the edge, so the edge must advertise
    /// `acme-tls/1` (see [`OnDemandResolver::serves_alpn_challenge`]).
    alpn_challenge: bool,
}

/// How often a running engine re-publishes its per-zone cap (see [`publish_zone_cap`]).
const ZONE_CAP_REPUBLISH: Duration = Duration::from_secs(300);

/// Publish this node's per-zone name cap at [`boatramp_core::cert::ONDEMAND_ZONE_CAP_KEY`] (what
/// `GET /api/sites/{site}/domain-ondemand` and `boatramp domain ls` show), or — `None`, a node
/// that runs no on-demand engine — remove it, so turning on-demand off never leaves a stale cap
/// behind. Best-effort: a store error is logged, never fatal (the key is display-only).
pub(crate) async fn publish_zone_cap(kv: &dyn boatramp_core::kv::KvStore, cap: Option<u32>) {
    let key = boatramp_core::cert::ONDEMAND_ZONE_CAP_KEY;
    let result = match cap {
        Some(cap) => kv.put(key, cap.to_string().into_bytes()).await,
        None => kv.delete(key).await,
    };
    if let Err(err) = result {
        tracing::debug!(target: "boatramp::acme", %err, ?cap, "on-demand TLS: could not publish the per-zone cap");
    }
}

impl OnDemandTls {
    /// Start the issuer worker and return the engine handle.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        gate: Arc<dyn IssuanceGate>,
        issuer: Arc<dyn CertIssuer>,
        cert_store: Arc<dyn CertStore>,
        is_leader: Arc<dyn Fn() -> bool + Send + Sync>,
        now_unix: Arc<dyn Fn() -> u64 + Send + Sync>,
        cache: Arc<CertCache>,
        cfg: OnDemandConfig,
        certreq_kv: Arc<dyn boatramp_core::kv::KvStore>,
    ) -> Self {
        let (tx, rx) = mpsc::channel(TRIGGER_QUEUE);
        // Publish the per-zone name cap for `GET /api/sites/{site}/domain-ondemand` (`domain ls`),
        // and keep re-publishing it: a node that runs WITHOUT on-demand clears the key at startup
        // (see [`publish_zone_cap`]), so on a cluster whose nodes differ this engine restores it
        // within one [`ZONE_CAP_REPUBLISH`] interval.
        {
            let (kv, cap) = (Arc::clone(&certreq_kv), cfg.max_names_per_zone);
            tokio::spawn(async move {
                loop {
                    publish_zone_cap(kv.as_ref(), Some(cap)).await;
                    tokio::time::sleep(ZONE_CAP_REPUBLISH).await;
                }
            });
        }
        let sem = Arc::new(Semaphore::new(cfg.max_inflight.max(1)));
        let limiter = IssuanceBudget::new(cfg.rate_limit_per_hour);
        let renew_limiter = IssuanceBudget::new(cfg.rate_limit_per_hour);
        let engine = Arc::new(OnDemandIssuer {
            gate,
            issuer,
            cert_store,
            is_leader,
            now_unix,
            cache: Arc::clone(&cache),
            cfg,
            inflight: Mutex::new(HashSet::new()),
            negative: Mutex::new(HashMap::new()),
            sem,
            limiter,
            renew_limiter,
            zone_cap_warned: Mutex::new(HashSet::new()),
            budget_backoff: Mutex::new(HashMap::new()),
            unauthorized_since: Mutex::new(HashMap::new()),
            certreq_recent: Mutex::new(HashMap::new()),
            excluded: std::sync::RwLock::default(),
            certreq_kv,
        });
        tokio::spawn(Arc::clone(&engine).run(rx));
        // Leader-gated cross-node issuance-request drain (cap-req 03 #3).
        tokio::spawn(Arc::clone(&engine).certreq_consumer());
        // Renewal + authorization re-check + cache coherence for every cert the engine owns.
        tokio::spawn(Arc::clone(&engine).renewal_sweep());
        Self {
            cache,
            trigger: tx,
            issuer: engine,
            prepare_slots: Arc::new(Semaphore::new(PREPARE_CONCURRENCY)),
            alpn_challenge: false,
        }
    }

    /// Mark the engine as validating with TLS-ALPN-01 on the edge (so its resolvers ask the edge to
    /// advertise `acme-tls/1`).
    #[must_use]
    pub(crate) fn with_alpn_challenge(mut self, on: bool) -> Self {
        self.alpn_challenge = on;
        self
    }

    /// Name patterns (exact or `*.` single-label wildcards) another edge tier serves on this node —
    /// the static `--acme-domain` set and the `[serve.cert_sources]` names. The engine never issues,
    /// loads, adopts, renews or deletes a cert for them, and drops any earlier claim on one. Set this
    /// before [`prewarm`](Self::prewarm).
    pub fn exclude_names(&self, patterns: impl IntoIterator<Item = String>) {
        if let Ok(mut excluded) = self.issuer.excluded.write() {
            *excluded = patterns
                .into_iter()
                .map(|p| p.trim_end_matches('.').to_ascii_lowercase())
                .collect();
        }
    }

    /// Load every stored, still-valid, still-authorized on-demand cert into the serving cache. The
    /// serve path awaits this BEFORE the edge accepts connections, so a restart never fails the first
    /// handshake for a name that already has a cert. Returns how many were loaded.
    pub async fn prewarm(&self) -> usize {
        self.issuer.prewarm().await
    }

    /// Make a cert for `sni` servable for a handshake that is about to choose one: a stored cert for
    /// an authorized name is loaded into the cache, and a name without one starts (or joins) its
    /// issuance and waits for it — all within `handshake_wait`, with at most [`PREPARE_CONCURRENCY`]
    /// handshakes waiting at once. On a refusal, a timeout, or a full wait queue it returns and the
    /// handshake proceeds as before (a miss fails it; the client retries).
    pub async fn prepare(&self, sni: &str) {
        let wait = self.issuer.cfg.handshake_wait;
        if wait.is_zero() || self.issuer.is_excluded(sni) || self.cache.get_issued(sni).is_some() {
            return;
        }
        let Ok(_slot) = self.prepare_slots.try_acquire() else {
            return;
        };
        let _ = tokio::time::timeout(wait, self.issuer.prepare_one(sni)).await;
    }

    /// A `rustls` cert resolver that serves cached certs + triggers on-demand issuance for an
    /// authorized miss (the issuance gate runs in the worker, never on the handshake path). The public
    /// edge resolver: UNSCOPED (serves every verified domain).
    pub fn resolver(&self) -> Arc<OnDemandResolver> {
        Arc::new(OnDemandResolver {
            cache: Arc::clone(&self.cache),
            trigger: self.trigger.clone(),
            scope: None,
            alpn_challenge: self.alpn_challenge,
        })
    }

    /// A resolver for a host-owned listener bound to `project` (cap-req 03 #4 / Finding B): shares the
    /// SAME engine (one cache, one trigger, one issuance budget) but serves issued certs ONLY for
    /// domains owned by `project`, using `deploy` for the synchronous owner check. A listener thus
    /// never serves (nor routes to its guest) a cert for another project's domain.
    pub fn scoped_resolver(
        &self,
        project: String,
        deploy: boatramp_core::deploy::DeployStore,
    ) -> Arc<OnDemandResolver> {
        Arc::new(OnDemandResolver {
            cache: Arc::clone(&self.cache),
            trigger: self.trigger.clone(),
            scope: Some(ListenerScope { project, deploy }),
            // A listener never answers a TLS-ALPN-01 validation (the CA connects to the edge).
            alpn_challenge: false,
        })
    }
}

/// The edge's pre-handshake hook (see [`boatramp_server::SniPrepare`]): an authorized name's stored
/// cert — or a freshly issued one, within `handshake_wait` — is in the cache before the resolver runs,
/// so the FIRST handshake succeeds instead of failing for the client to retry. A name another edge
/// tier serves ([`OnDemandTls::exclude_names`]) is skipped at once, so its handshake is never held.
#[async_trait]
impl boatramp_server::SniPrepare for OnDemandTls {
    async fn prepare(&self, sni: &str) {
        // The inherent method (not this trait method): inherent methods win name resolution.
        Self::prepare(self, sni).await;
    }
}

/// Build the on-demand TLS engine from the node `[serve.on_demand_tls]` config, or `None` when it is
/// disabled (then the serve path uses the static resolver alone — unchanged). The `#02` allowlist is
/// the `DeployStore`; issued certs persist (and replicate) via `cert_store`; `is_leader` gates CA
/// contact. `dns_provider` is the node's ACME DNS provider, required only for the `dns-01` challenge.
#[allow(clippy::too_many_arguments)]
pub fn from_serve_config(
    cfg: &boatramp_node::config::OnDemandTlsConfig,
    deploy: boatramp_core::deploy::DeployStore,
    cert_store: Arc<dyn CertStore>,
    is_leader: Arc<dyn Fn() -> bool + Send + Sync>,
    dns_provider: Option<Arc<dyn boatramp_acme::dns::DnsProvider>>,
    account_kv: Arc<dyn boatramp_core::kv::KvStore>,
    account_envelope: Option<Arc<dyn boatramp_core::envelope::KeyEnvelope>>,
    extra_root_ca: Option<PathBuf>,
) -> Option<OnDemandTls> {
    if !cfg.enabled {
        return None;
    }
    let challenge = match cfg.challenge {
        boatramp_node::config::OnDemandChallenge::TlsAlpn01 => AcmeChallenge::TlsAlpn01,
        boatramp_node::config::OnDemandChallenge::Dns01 => match dns_provider {
            // The serve path passes the node's ACME DNS provider here (serve.rs), so `dns-01` on-demand
            // issuance works once `challenge = dns-01` is set. This is the common DNS-01 path.
            Some(p) => AcmeChallenge::Dns01(p),
            None => {
                // No DNS provider in hand (e.g. the engine was built outside the `--tls acme-dns` serve
                // arm). A `dns-01` challenge cannot proceed without one, so refuse to start on-demand
                // and log rather than silently serving nothing.
                tracing::error!(
                    target: "boatramp::acme",
                    "on_demand_tls challenge = dns-01 but no ACME DNS provider is available here; \
                     on-demand issuance NOT enabled (serve with `--tls acme-dns`, or use \
                     challenge = tls-alpn-01)"
                );
                return None;
            }
        },
    };
    let cache = Arc::new(CertCache::default());
    let now_unix: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    });
    let directory_url = cfg
        .directory_url
        .clone()
        .unwrap_or_else(|| "https://acme-v02.api.letsencrypt.org/directory".to_string());
    // The same replicated KV backs the ACME-account persistence and the cross-node certreq queue.
    let certreq_kv = Arc::clone(&account_kv);
    // LOW-3 (security review): without a `[secrets]` key envelope, issued cert private keys and the
    // persisted ACME account credentials are stored UNENCRYPTED in the replicated control-plane KV
    // (the documented fallback, same as the static cluster-cert store). Warn loudly so an operator
    // enabling on-demand TLS in production configures `[secrets]`.
    let envelope_wrapped = account_envelope.is_some();
    // DNS-01 propagation knobs (`[serve.on_demand_tls]`): a real readiness poll, max `propagation_wait`,
    // re-checked every `propagation_poll_interval`. Default to a 45s cap / 2s poll — the authoritative-NS
    // pre-check returns the moment the record is live, so the cap only bounds the slow/fallback case.
    let propagation_wait = Duration::from_secs(cfg.propagation_wait_secs.unwrap_or(45));
    let propagation_poll_interval =
        Duration::from_secs(cfg.propagation_poll_interval_secs.unwrap_or(2));
    let issuer = Arc::new(AcmeIssuer::new(
        challenge,
        directory_url,
        cfg.contact_email.clone(),
        Arc::clone(&cache),
        Arc::clone(&now_unix),
        account_kv,
        account_envelope,
        extra_root_ca,
        propagation_wait,
        propagation_poll_interval,
    ));
    let gate = Arc::new(DeployGate { deploy });
    let defaults = OnDemandConfig::default();
    let runtime = OnDemandConfig {
        negative_ttl: cfg
            .negative_ttl_secs
            .map(Duration::from_secs)
            .unwrap_or(defaults.negative_ttl),
        max_inflight: cfg.max_inflight.unwrap_or(defaults.max_inflight),
        rate_limit_per_hour: cfg
            .rate_limit_per_hour
            .unwrap_or(defaults.rate_limit_per_hour),
        renew_before_secs: defaults.renew_before_secs,
        renew_check_interval: cfg
            .renew_check_interval_secs
            .map(|s| Duration::from_secs(s.max(1)))
            .unwrap_or(defaults.renew_check_interval),
        handshake_wait: cfg
            .handshake_wait_secs
            .map(Duration::from_secs)
            .unwrap_or(defaults.handshake_wait)
            .min(MAX_HANDSHAKE_WAIT),
        unauthorized_grace: cfg
            .unauthorized_grace_secs
            .map(Duration::from_secs)
            .unwrap_or(defaults.unauthorized_grace),
        max_names_per_zone: cfg
            .max_names_per_zone
            .unwrap_or(defaults.max_names_per_zone),
        unserved_expiry: cfg
            .unserved_expiry_secs
            .map(Duration::from_secs)
            .unwrap_or(defaults.unserved_expiry),
    };
    if !envelope_wrapped {
        tracing::warn!(
            target: "boatramp::acme",
            "on-demand TLS is enabled WITHOUT a [secrets] key envelope: issued cert private keys and \
             the ACME account credentials persist UNENCRYPTED in the control-plane store; configure \
             [secrets] to wrap them at rest"
        );
    }
    tracing::info!(
        target: "boatramp::acme",
        "on-demand per-SNI TLS issuance ENABLED (allowlist = verified custom domains)"
    );
    let alpn_challenge = matches!(
        cfg.challenge,
        boatramp_node::config::OnDemandChallenge::TlsAlpn01
    );
    Some(
        OnDemandTls::start(
            gate, issuer, cert_store, is_leader, now_unix, cache, runtime, certreq_kv,
        )
        .with_alpn_challenge(alpn_challenge),
    )
}

/// Restricts a listener's on-demand resolver to the domains of ONE project (cap-req 03 #4 / Security
/// review Finding B). The public 443 edge has NO scope — it fronts every verified domain. A host-owned
/// listener is bound to exactly one project (its operator-pinned `(project, site)`), and that project
/// may front many domains (its tenants/sites). This scope makes the listener serve an issued cert ONLY
/// for an SNI whose owning project matches — so a listener bound to project P can never serve a cert
/// for another project's domain (and route that decrypted connection to P's guest), even though the
/// certs share one engine + one cache. The check is the synchronous, fail-closed
/// [`DeployStore::cached_owner`]: an SNI whose owner is not cached as this project is not served (and,
/// when the owner is a KNOWN other project, not even triggered for issuance).
#[derive(Clone)]
pub struct ListenerScope {
    project: String,
    deploy: boatramp_core::deploy::DeployStore,
}

/// A [`ResolvesServerCert`] that serves an issued cert by SNI, a TLS-ALPN-01 challenge cert on the
/// `acme-tls/1` handshake, and otherwise **triggers** on-demand issuance (non-blocking) and returns
/// `None` — failing this handshake so the client retries once the cert is warm.
pub struct OnDemandResolver {
    cache: Arc<CertCache>,
    trigger: mpsc::Sender<String>,
    /// `None` at the public edge (serves every verified domain). `Some` on a host-owned listener,
    /// restricting the issued-cert serve path to the scope's project (Finding B).
    scope: Option<ListenerScope>,
    /// Its engine validates with TLS-ALPN-01, so an edge config built around it must advertise
    /// `acme-tls/1` or the CA's validation handshake is refused.
    alpn_challenge: bool,
}

impl std::fmt::Debug for OnDemandResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnDemandResolver").finish_non_exhaustive()
    }
}

impl OnDemandResolver {
    /// The resolution for a given `sni` (+ whether the handshake is a TLS-ALPN-01 validation),
    /// factored out of [`resolve`](Self::resolve) so a composite resolver can call it after the static
    /// resolver misses — `ResolvesServerCert::resolve` consumes the `ClientHello` by value, so a
    /// composite must extract `sni`/ALPN once and dispatch via this method.
    /// Whether the edge must advertise `acme-tls/1` for this resolver's engine (it validates names
    /// with TLS-ALPN-01). Without it rustls refuses the CA's validation handshake outright.
    pub fn serves_alpn_challenge(&self) -> bool {
        self.alpn_challenge
    }

    pub fn resolve_sni(&self, sni: &str, is_acme_alpn: bool) -> Option<Arc<CertifiedKey>> {
        // A TLS-ALPN-01 validation handshake: serve the challenge cert if a solver installed one.
        // (Challenge certs are ephemeral + ALPN-gated and are validated at the 443 edge, so they are
        // not scoped here.)
        if is_acme_alpn {
            return self.cache.get_challenge(sni);
        }
        // Listener scope (Finding B): a scoped listener serves an issued cert ONLY for an SNI it can
        // synchronously confirm belongs to its project; a KNOWN other-project owner is refused outright
        // (no serve, no trigger); an UNKNOWN (uncached) owner fails closed for serving but still
        // triggers an async resolution+issuance — the retry then either confirms in-project (served) or
        // reveals another project (refused), so a wrong-project cert is never served.
        if let Some(scope) = &self.scope {
            match scope.deploy.cached_owner(sni) {
                Some(owner) if owner.project == scope.project => {
                    if let Some(key) = self.cache.get_issued(sni) {
                        self.cache.note_served(sni);
                        return Some(key);
                    }
                    // In-project but not yet issued: trigger, fail this handshake, serve on retry.
                    let _ = self.trigger.try_send(sni.to_string());
                    return None;
                }
                Some(_) => {
                    // A confirmed OTHER project's domain: never served or issued by this listener.
                    return None;
                }
                None => {
                    // Owner not (freshly) cached: can't confirm in-project, so don't serve. Trigger an
                    // async resolution (which populates the owner cache) so a legitimate in-project
                    // domain is issued + servable on the retry. A wrong-project name issued this way is
                    // still refused on the retry (owner then resolves to the other project).
                    let _ = self.trigger.try_send(sni.to_string());
                    return None;
                }
            }
        }
        // Unscoped edge: serve any issued cert, else trigger (gated + single-flighted in the worker).
        if let Some(key) = self.cache.get_issued(sni) {
            self.cache.note_served(sni);
            return Some(key);
        }
        // Miss: nudge the issuer (non-blocking; gated + single-flighted in the worker) and fail this
        // handshake. The client retries and hits the now-warm cache.
        let _ = self.trigger.try_send(sni.to_string());
        None
    }

    /// A resolver with NO issuance engine: an empty [`CertCache`] + a dead trigger channel + unscoped.
    /// A miss simply fails the handshake (it never triggers issuance). The PRODUCTION seam for a
    /// `use_node_cert` listener on a node that serves `--tls acme-dns` but has NO on-demand engine
    /// (CHANGE 1): the Concept-1 managed tier is served from `node_certs`, and this inert resolver fills
    /// the composite's Concept-2 slot so a non-managed SNI fails closed (the listener never issues
    /// on-demand). Also the `:443` edge's inert Concept-2 slot when only a control-plane TLS-ALPN-01
    /// challenge tier is wired (no on-demand engine).
    pub(crate) fn dead() -> Arc<Self> {
        let (tx, _rx) = mpsc::channel(1);
        Arc::new(Self {
            cache: Arc::new(CertCache::default()),
            trigger: tx,
            scope: None,
            alpn_challenge: false,
        })
    }

    /// Build a resolver over a pre-seeded [`CertCache`] with a dead trigger channel. Test-only seam
    /// (no engine, no issuance) for exercising the composite's handshake dispatch: a miss simply fails
    /// the handshake instead of triggering issuance. Unscoped (edge-like).
    #[cfg(test)]
    pub(crate) fn from_cache(cache: Arc<CertCache>) -> Self {
        let (tx, _rx) = mpsc::channel(1);
        Self {
            cache,
            trigger: tx,
            scope: None,
            alpn_challenge: false,
        }
    }

    /// Like [`from_cache`](Self::from_cache) but PROJECT-SCOPED (test-only seam for Finding B): serves
    /// an issued cert only for an SNI `deploy` resolves to `project`.
    #[cfg(test)]
    pub(crate) fn scoped_from_cache(
        cache: Arc<CertCache>,
        project: String,
        deploy: boatramp_core::deploy::DeployStore,
    ) -> Self {
        let (tx, _rx) = mpsc::channel(1);
        Self {
            cache,
            trigger: tx,
            scope: Some(ListenerScope { project, deploy }),
            alpn_challenge: false,
        }
    }

    /// Like [`scoped_from_cache`](Self::scoped_from_cache) but with a CALLER-OWNED trigger channel, so a
    /// test can assert whether a resolve TRIGGERED issuance (Security review F3: prove a confirmed
    /// other-project SNI is refused AND triggers NO issuance — isolating the project-scope gate).
    #[cfg(test)]
    pub(crate) fn scoped_with_trigger(
        cache: Arc<CertCache>,
        project: String,
        deploy: boatramp_core::deploy::DeployStore,
        trigger: mpsc::Sender<String>,
    ) -> Self {
        Self {
            cache,
            trigger,
            scope: Some(ListenerScope { project, deploy }),
            alpn_challenge: false,
        }
    }
}

/// How a `ClientHello` offers the `acme-tls/1` ALPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeAlpn {
    /// Not offered: an ordinary handshake.
    None,
    /// Offered as the ONLY protocol: a TLS-ALPN-01 validation handshake (RFC 8737 §3).
    Validation,
    /// Offered alongside other protocols — not a valid validation handshake, and never answered
    /// with a challenge cert (which an `h2` client would then speak HTTP over).
    Mixed,
}

/// Classify the hello's `acme-tls/1` offer (see [`AcmeAlpn`]).
pub fn acme_alpn(hello: &ClientHello<'_>) -> AcmeAlpn {
    let Some(protos) = hello.alpn() else {
        return AcmeAlpn::None;
    };
    let (mut acme, mut other) = (false, false);
    for proto in protos {
        if proto == ACME_TLS_ALPN {
            acme = true;
        } else {
            other = true;
        }
    }
    match (acme, other) {
        (false, _) => AcmeAlpn::None,
        (true, false) => AcmeAlpn::Validation,
        (true, true) => AcmeAlpn::Mixed,
    }
}

impl ResolvesServerCert for OnDemandResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = hello.server_name()?;
        match acme_alpn(&hello) {
            AcmeAlpn::Mixed => None,
            offer => self.resolve_sni(sni, offer == AcmeAlpn::Validation),
        }
    }
}

/// How an [`AcmeIssuer`] proves control of a name to the CA.
pub enum AcmeChallenge {
    /// TLS-ALPN-01 on the 443 edge — no extra port; the challenge cert is served through the shared
    /// [`CertCache`] + the [`OnDemandResolver`] on the `acme-tls/1` handshake. The default.
    TlsAlpn01,
    /// DNS-01 via a provider (an operator-controlled zone / a wildcard name).
    Dns01(Arc<dyn boatramp_acme::dns::DnsProvider>),
}

/// The ACME-backed [`CertIssuer`]: reuses ONE [`Account`](boatramp_acme::acme::Account) across orders,
/// created **lazily on first issuance** (so enabling on-demand TLS adds no CA round trip at serve
/// startup) and shared by concurrent issuances via a `OnceCell`. Issues per-SNI via the configured
/// challenge; for TLS-ALPN-01 it installs the challenge cert into the shared [`CertCache`] the
/// resolver serves. (Persisting the account across restarts to reuse it fleet-wide is a follow-up;
/// today each process creates its own on first use — the CA `newAccount` limit is generous.)
pub struct AcmeIssuer {
    account: tokio::sync::OnceCell<Arc<boatramp_acme::acme::Account>>,
    challenge: AcmeChallenge,
    directory_url: String,
    contact_email: Option<String>,
    cache: Arc<CertCache>,
    dns_ttl: u32,
    /// DNS-01 only: max wait for the `_acme-challenge` TXT to propagate before validating (a real
    /// readiness poll, not a blind sleep — see `boatramp_acme::acme::wait_for_propagation`).
    propagation_wait: Duration,
    /// DNS-01 only: how often to re-check DNS while waiting for propagation.
    propagation_poll_interval: Duration,
    timeout: Duration,
    now_unix: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Where the ACME account credentials persist (replicated control-plane KV), so the account is
    /// reused across restarts/replicas instead of re-created per process (CA `newAccount` limit).
    account_kv: Arc<dyn boatramp_core::kv::KvStore>,
    /// Wraps the stored account credentials at rest (the account key is sensitive), when `[secrets]`
    /// is configured — mirrors `KvCertStore`'s key-wrap. `None` ⇒ stored in the clear.
    account_envelope: Option<Arc<dyn boatramp_core::envelope::KeyEnvelope>>,
    /// Extra root CA (PEM file) to trust for the ACME directory's TLS (a test/staging CA, e.g.
    /// Pebble). `None` ⇒ the platform's public roots (production Let's Encrypt / Google Trust
    /// Services). Threaded into both the account-create and account-restore paths so the instant-acme
    /// HTTP client trusts it — since instant-acme 0.8 the default client's platform verifier no
    /// longer honours `SSL_CERT_FILE`, so this must be set explicitly.
    extra_root_ca: Option<PathBuf>,
}

impl AcmeIssuer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        challenge: AcmeChallenge,
        directory_url: String,
        contact_email: Option<String>,
        cache: Arc<CertCache>,
        now_unix: Arc<dyn Fn() -> u64 + Send + Sync>,
        account_kv: Arc<dyn boatramp_core::kv::KvStore>,
        account_envelope: Option<Arc<dyn boatramp_core::envelope::KeyEnvelope>>,
        extra_root_ca: Option<PathBuf>,
        propagation_wait: Duration,
        propagation_poll_interval: Duration,
    ) -> Self {
        Self {
            account: tokio::sync::OnceCell::new(),
            challenge,
            directory_url,
            contact_email,
            cache,
            dns_ttl: 60,
            propagation_wait,
            propagation_poll_interval,
            timeout: Duration::from_secs(120),
            now_unix,
            account_kv,
            account_envelope,
            extra_root_ca,
        }
    }

    /// The replicated-KV key the account credentials persist under (per ACME directory).
    fn account_key(&self) -> String {
        format!(
            "acme-account/{}",
            boatramp_core::deploy::sha256_hex(self.directory_url.as_bytes())
        )
    }

    /// Serialize + (optionally) wrap the account credentials for storage.
    async fn encode_creds(
        &self,
        creds: &boatramp_acme::acme::AccountCredentials,
    ) -> Result<Vec<u8>, String> {
        let json = serde_json::to_vec(creds).map_err(|e| e.to_string())?;
        match &self.account_envelope {
            Some(env) => env.wrap(&json).await.map_err(|e| e.to_string()),
            None => Ok(json),
        }
    }

    /// Unwrap + deserialize stored account credentials.
    async fn decode_creds(
        &self,
        raw: &[u8],
    ) -> Result<boatramp_acme::acme::AccountCredentials, String> {
        let json = match &self.account_envelope {
            Some(env) => env.unwrap(raw).await.map_err(|e| e.to_string())?,
            None => raw.to_vec(),
        };
        serde_json::from_slice(&json).map_err(|e| e.to_string())
    }

    /// The shared ACME account: created once on first demand (concurrent callers await the same init),
    /// restored from the replicated store across restarts/replicas, else created + persisted. Any
    /// load/restore failure falls through to create (never a hard failure).
    async fn account(&self) -> Result<&Arc<boatramp_acme::acme::Account>, String> {
        self.account
            .get_or_try_init(|| async {
                let key = self.account_key();
                // 1. Try to restore a previously-stored account (no CA `newAccount`).
                if let Ok(Some(raw)) = self.account_kv.get(&key).await {
                    match self.decode_creds(&raw).await {
                        Ok(creds) => match boatramp_acme::acme::restore_account(creds, self.extra_root_ca.as_deref()).await {
                            Ok(acc) => return Ok(Arc::new(acc)),
                            Err(e) => tracing::warn!(target: "boatramp::acme", error = %e, "stored ACME account failed to restore; creating a new one"),
                        },
                        Err(e) => tracing::warn!(target: "boatramp::acme", error = %e, "stored ACME account credentials were undecodable; creating a new one"),
                    }
                }
                // 2. Create + persist (best-effort; a persist failure only costs a re-create later).
                let (acc, creds) = boatramp_acme::acme::create_account(
                    &self.directory_url,
                    self.contact_email.as_deref(),
                    self.extra_root_ca.as_deref(),
                )
                .await
                .map_err(|e| e.to_string())?;
                match self.encode_creds(&creds).await {
                    Ok(stored) => {
                        if let Err(e) = self.account_kv.put(&key, stored).await {
                            tracing::warn!(target: "boatramp::acme", error = %e, "could not persist the ACME account (re-created on the next restart)");
                        }
                    }
                    Err(e) => tracing::warn!(target: "boatramp::acme", error = %e, "could not encode the ACME account for storage"),
                }
                Ok::<_, String>(Arc::new(acc))
            })
            .await
    }
}

#[async_trait]
impl CertIssuer for AcmeIssuer {
    async fn issue(&self, sni: &str) -> Result<StoredCert, String> {
        let account = self.account().await?;
        let request = boatramp_acme::acme::CertRequest {
            directory_url: self.directory_url.clone(),
            contact_email: self.contact_email.clone(),
            domains: vec![sni.to_string()],
            dns_ttl: self.dns_ttl,
            propagation_wait: self.propagation_wait,
            propagation_poll_interval: self.propagation_poll_interval,
            timeout: self.timeout,
            extra_root_ca: self.extra_root_ca.clone(),
        };
        let issued = match &self.challenge {
            AcmeChallenge::Dns01(provider) => {
                // Wire the authoritative-NS propagation pre-check so we tell the CA to validate only
                // once the `_acme-challenge` TXT is live at the zone's own nameservers (the fix for the
                // recursive-resolver negative-cache race); it falls forward to the recursive resolver
                // internally. Only if NO recursive resolver can be built do we fall back to the
                // no-pre-check solver (blind `propagation_wait`), no worse than before.
                match boatramp_acme::acme::AuthoritativeTxtResolver::system() {
                    Ok(resolver) => {
                        let solver = boatramp_acme::acme::Dns01Solver::with_resolver(
                            provider.as_ref(),
                            self.dns_ttl,
                            &resolver,
                        );
                        boatramp_acme::acme::obtain_certificate_with(account, &request, &solver)
                            .await
                    }
                    Err(e) => {
                        tracing::warn!(
                            target: "boatramp::acme", %sni, error = %e,
                            "could not build the DNS-01 propagation resolver; issuing without a \
                             readiness pre-check (blind propagation wait)"
                        );
                        let solver =
                            boatramp_acme::acme::Dns01Solver::new(provider.as_ref(), self.dns_ttl);
                        boatramp_acme::acme::obtain_certificate_with(account, &request, &solver)
                            .await
                    }
                }
            }
            AcmeChallenge::TlsAlpn01 => {
                let solver = TlsAlpn01Solver::new(Arc::clone(&self.cache));
                boatramp_acme::acme::obtain_certificate_with(account, &request, &solver).await
            }
        }
        .map_err(|e| e.to_string())?;
        // The cert's REAL `notAfter` drives renewal; the assumed horizon is only a fallback for a
        // chain that does not parse.
        let not_after = leaf_validity(&issued.certificate_pem).map_or_else(
            || (self.now_unix)().saturating_add(ASSUMED_CERT_LIFETIME_SECS),
            |(_, not_after)| not_after,
        );
        Ok(StoredCert::new(
            issued.certificate_pem,
            issued.private_key_pem,
            not_after,
        ))
    }
}

/// A `boatramp_acme` [`ChallengeSolver`](boatramp_acme::acme::ChallengeSolver) for TLS-ALPN-01: build
/// the ephemeral challenge cert for the identifier and install it in the shared [`CertCache`], which a
/// resolver serves on the `acme-tls/1` handshake; clear it on cleanup.
///
/// `pub(crate)` + [`new`](Self::new) so the Concept-1 control-plane obtention path
/// ([`crate::acme_dns::obtain_or_load_with`]) REUSES the exact same TLS-ALPN-01 solver + challenge-cache
/// machinery the Concept-2 on-demand engine uses (one mechanism, not two) — the control-plane path
/// installs into its OWN `CertCache`, which the `:443` edge serves on the `acme-tls/1` handshake.
pub(crate) struct TlsAlpn01Solver {
    cache: Arc<CertCache>,
}

impl TlsAlpn01Solver {
    /// A TLS-ALPN-01 solver that installs its ephemeral challenge cert into `cache` (served on the
    /// `acme-tls/1` handshake by whichever resolver reads `cache`'s challenge slot).
    pub(crate) fn new(cache: Arc<CertCache>) -> Self {
        Self { cache }
    }
}

#[async_trait]
impl boatramp_acme::acme::ChallengeSolver for TlsAlpn01Solver {
    fn challenge_type(&self) -> boatramp_acme::acme::ChallengeType {
        boatramp_acme::acme::ChallengeType::TlsAlpn01
    }
    async fn present(
        &self,
        identifier: &str,
        key_auth: &boatramp_acme::acme::KeyAuthorization,
    ) -> Result<(), boatramp_acme::acme::AcmeError> {
        let (cert_pem, key_pem) =
            boatramp_acme::acme::tls_alpn01_challenge_cert(identifier, key_auth)?;
        let ck = crate::acme_dns::certified_key_from_pem(&cert_pem, &key_pem)
            .map_err(|e| boatramp_acme::acme::AcmeError::Solver(e.to_string()))?;
        self.cache.install_challenge(identifier, Arc::new(ck));
        Ok(())
    }
    async fn cleanup(&self, identifier: &str) -> Result<(), boatramp_acme::acme::AcmeError> {
        self.cache.clear_challenge(identifier);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A node with on-demand publishes its per-zone cap; a node without it (on-demand turned off)
    /// clears it, so `domain-ondemand` / `domain ls` report no cap instead of a stale one.
    #[tokio::test]
    async fn zone_cap_is_published_and_cleared_when_on_demand_is_off() {
        use boatramp_core::kv::KvStore as _;
        let kv = boatramp_core::kv::MemoryKv::new();
        kv.put(
            &boatramp_core::cert::ondemand_zone_key("z.example", "a.z.example"),
            Vec::new(),
        )
        .await
        .unwrap();
        publish_zone_cap(&kv, Some(250)).await;
        let usage = boatramp_core::cert::ondemand_zone_usage(&kv, "z.example", 100)
            .await
            .unwrap();
        assert_eq!((usage.issued, usage.cap), (1, Some(250)));
        publish_zone_cap(&kv, None).await;
        let usage = boatramp_core::cert::ondemand_zone_usage(&kv, "z.example", 100)
            .await
            .unwrap();
        assert_eq!(
            (usage.issued, usage.cap),
            (1, None),
            "on-demand off: the stale cap is gone, the issued count is still reported"
        );
    }

    /// A stub allowlist: authorizes exactly the SNIs it was given, and counts lookups (to prove the
    /// negative cache avoids re-querying).
    struct StubGate {
        allowed: std::collections::HashSet<String>,
        lookups: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl IssuanceGate for StubGate {
        async fn is_authorized(&self, sni: &str) -> bool {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            self.allowed.contains(sni)
        }
    }

    /// A stub issuer: counts orders and returns a real self-signed cert so the cache populates.
    struct StubIssuer {
        orders: Arc<AtomicUsize>,
    }
    #[async_trait]
    impl CertIssuer for StubIssuer {
        async fn issue(&self, sni: &str) -> Result<StoredCert, String> {
            self.orders.fetch_add(1, Ordering::SeqCst);
            let (chain_pem, key_pem) = self_signed(sni);
            Ok(StoredCert {
                version: 1,
                chain_pem,
                key_pem,
                not_after_unix: u64::MAX, // always fresh in the store for the test
            })
        }
    }

    fn self_signed(sni: &str) -> (String, String) {
        let kp = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![sni.to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        (cert.pem(), kp.serialize_pem())
    }

    /// A no-op blob [`Storage`] — `DeployStore`'s domain operations are KV-only, so this is never
    /// touched; it only satisfies the `DeployStore::new` constructor for the gate test below.
    struct NullStorage;
    #[async_trait]
    impl boatramp_core::Storage for NullStorage {
        async fn get(
            &self,
            _: &str,
        ) -> std::result::Result<boatramp_core::GetObject, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn get_range(
            &self,
            _: &str,
            _: u64,
            _: Option<u64>,
        ) -> std::result::Result<boatramp_core::GetObject, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn put(
            &self,
            _: &str,
            _: boatramp_core::ByteStream,
            _: boatramp_core::PutMeta,
        ) -> std::result::Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::unsupported("null"))
        }
        async fn head(
            &self,
            _: &str,
        ) -> std::result::Result<boatramp_core::ObjectMeta, boatramp_core::StorageError> {
            Err(boatramp_core::StorageError::NotFound(String::new()))
        }
        async fn delete(&self, _: &str) -> std::result::Result<(), boatramp_core::StorageError> {
            Ok(())
        }
        async fn list(
            &self,
            _: &str,
        ) -> std::result::Result<Vec<boatramp_core::ObjectMeta>, boatramp_core::StorageError>
        {
            Ok(Vec::new())
        }
    }

    // Finding-A gate: on-demand issuance authorizes an attached + ownership-VERIFIED domain, and
    // REFUSES a domain that is merely attached/resolvable but not verified (which a raw
    // `set_site_config` can write without proof) — so a tenant can't churn the shared CA budget by
    // cycling bogus self-attached names. Resolution alone is not authorization.
    #[tokio::test]
    async fn deploy_gate_requires_verification_not_mere_attachment() {
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::project::ProjectRef;
        use boatramp_core::site::SiteName;

        let store = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        let proj = ProjectRef::new("shop");
        let site = SiteName::new("storefront");

        // (1) A merely-ATTACHED, unverified domain: written into the site config (so it resolves) but
        // never verified.
        let cfg = boatramp_core::config::SiteConfig {
            domains: boatramp_core::config::DomainConfig {
                primary: Some("attached.example.test".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .set_site_config(proj, "storefront", &cfg)
            .await
            .unwrap();

        // (2) A properly VERIFIED + attached domain.
        store
            .start_domain_verification(
                proj,
                &site,
                "verified.example.test",
                boatramp_core::domain_verify::VerificationMethod::Dns,
                100,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(proj, &site, "verified.example.test")
            .await
            .unwrap();
        store
            .attach_verified_domain(proj, &site, "verified.example.test")
            .await
            .unwrap();

        // (3) A DNS-verified WILDCARD: proves control of the zone ⇒ covers the whole subtree.
        store
            .start_domain_verification(
                proj,
                &site,
                "*.wild.example.test",
                boatramp_core::domain_verify::VerificationMethod::Dns,
                100,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(proj, &site, "*.wild.example.test")
            .await
            .unwrap();
        store
            .attach_verified_domain(proj, &site, "*.wild.example.test")
            .await
            .unwrap();

        let gate = DeployGate {
            deploy: store.clone(),
        };

        // Both resolve to a site (the loose, pre-fix condition would authorize BOTH)…
        assert!(
            matches!(
                store.resolve_site_by_host("attached.example.test").await,
                Ok(Some(_))
            ),
            "the unverified domain still resolves — resolution is not verification"
        );
        // …but only the verified one is AUTHORIZED for issuance.
        assert!(
            gate.is_authorized("verified.example.test").await,
            "a verified attached domain is authorized for on-demand issuance"
        );
        assert!(
            !gate.is_authorized("attached.example.test").await,
            "a merely-attached, UNVERIFIED domain must NOT be authorized (Finding A)"
        );
        // An unknown SNI resolves to nothing ⇒ refused (fail-closed), unchanged.
        assert!(
            !gate.is_authorized("stranger.example.test").await,
            "an unresolvable SNI is refused"
        );
        // A subdomain under the DNS-verified wildcard is authorized — zone control covers the subtree
        // (single- AND multi-label; the ACME challenge is the hard backstop for the specific name).
        assert!(
            gate.is_authorized("x.wild.example.test").await,
            "a single-label subdomain under a DNS-verified wildcard is authorized"
        );
        assert!(
            gate.is_authorized("a.b.wild.example.test").await,
            "a multi-label subdomain under a DNS-verified wildcard is authorized (zone control)"
        );
        // But a subdomain of a merely-attached (unverified) name is NOT authorized.
        assert!(
            !gate.is_authorized("deep.attached.example.test").await,
            "a subdomain of an unverified domain is refused"
        );
        println!(
            "ON-DEMAND GATE VERIFIED-ONLY OK: verified + DNS-wildcard-subtree authorized, merely-attached refused"
        );
    }

    // Finding-B scope: a host-owned listener's resolver serves an issued cert ONLY for an SNI owned by
    // its own project — never another project's domain, even though both certs sit in the ONE shared
    // cache. (Closes the cross-tenant plaintext-capture vector: a listener pinned to project P can't be
    // induced to serve V's cert and route V's connection to P's guest.)
    #[tokio::test]
    async fn listener_scope_serves_only_its_own_projects_domains() {
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::project::ProjectRef;

        let store = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        // Two projects, one domain each, both written into the domain index.
        let mine = boatramp_core::config::SiteConfig {
            domains: boatramp_core::config::DomainConfig {
                primary: Some("mine.example.test".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        let other = boatramp_core::config::SiteConfig {
            domains: boatramp_core::config::DomainConfig {
                primary: Some("other.example.test".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .set_site_config(ProjectRef::new("mailroom"), "s", &mine)
            .await
            .unwrap();
        store
            .set_site_config(ProjectRef::new("storefront"), "s", &other)
            .await
            .unwrap();
        // Warm the synchronous owner cache the scope check reads.
        assert!(matches!(
            store.resolve_site_by_host("mine.example.test").await,
            Ok(Some(_))
        ));
        assert!(matches!(
            store.resolve_site_by_host("other.example.test").await,
            Ok(Some(_))
        ));

        // Both certs live in the ONE shared cache (as if the edge issued both).
        let cache = Arc::new(CertCache::default());
        for sni in ["mine.example.test", "other.example.test"] {
            let (cert, key) = self_signed(sni);
            cache.insert_issued(
                sni,
                Arc::new(crate::acme_dns::certified_key_from_pem(&cert, &key).unwrap()),
            );
        }

        // A resolver scoped to the `mailroom` project (what a mailroom-pinned listener gets).
        let scoped = OnDemandResolver::scoped_from_cache(
            Arc::clone(&cache),
            "mailroom".to_string(),
            store.clone(),
        );
        assert!(
            scoped.resolve_sni("mine.example.test", false).is_some(),
            "serves its OWN project's verified domain"
        );
        assert!(
            scoped.resolve_sni("other.example.test", false).is_none(),
            "must NOT serve another project's domain, even though its cert is cached (Finding B)"
        );
        assert!(
            scoped.resolve_sni("stranger.example.test", false).is_none(),
            "an unknown SNI is not served"
        );

        // The UNSCOPED edge resolver over the same cache serves both (the edge fronts every domain).
        let edge = OnDemandResolver::from_cache(Arc::clone(&cache));
        assert!(edge.resolve_sni("mine.example.test", false).is_some());
        assert!(
            edge.resolve_sni("other.example.test", false).is_some(),
            "the edge is unscoped and serves every verified domain"
        );
        println!(
            "LISTENER PROJECT-SCOPE OK: own-project served, other-project refused, edge unscoped"
        );
    }

    fn mem_store() -> Arc<dyn CertStore> {
        Arc::new(boatramp_core::cert::KvCertStore::new(Arc::new(
            boatramp_core::kv::MemoryKv::new(),
        )))
    }

    fn engine(
        allowed: &[&str],
        orders: Arc<AtomicUsize>,
        lookups: Arc<AtomicUsize>,
    ) -> Arc<OnDemandIssuer> {
        engine_as(allowed, orders, lookups, true)
    }

    fn engine_as(
        allowed: &[&str],
        orders: Arc<AtomicUsize>,
        lookups: Arc<AtomicUsize>,
        is_leader: bool,
    ) -> Arc<OnDemandIssuer> {
        engine_full(
            allowed,
            orders,
            lookups,
            is_leader,
            mem_store(),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        )
    }

    /// Like [`engine_as`] but with an explicit (shareable) cert store + certreq KV, for the cross-node
    /// certreq test where a follower + a leader share the replicated stores.
    fn engine_full(
        allowed: &[&str],
        orders: Arc<AtomicUsize>,
        lookups: Arc<AtomicUsize>,
        is_leader: bool,
        cert_store: Arc<dyn CertStore>,
        certreq_kv: Arc<dyn boatramp_core::kv::KvStore>,
    ) -> Arc<OnDemandIssuer> {
        engine_parts(
            Arc::new(StubGate {
                allowed: allowed.iter().copied().map(String::from).collect(),
                lookups,
            }),
            orders,
            is_leader,
            cert_store,
            certreq_kv,
            OnDemandConfig::default(),
        )
    }

    /// The most general test engine: any gate, any config.
    fn engine_parts(
        gate: Arc<dyn IssuanceGate>,
        orders: Arc<AtomicUsize>,
        is_leader: bool,
        cert_store: Arc<dyn CertStore>,
        certreq_kv: Arc<dyn boatramp_core::kv::KvStore>,
        cfg: OnDemandConfig,
    ) -> Arc<OnDemandIssuer> {
        Arc::new(OnDemandIssuer {
            gate,
            issuer: Arc::new(StubIssuer { orders }),
            cert_store,
            is_leader: Arc::new(move || is_leader),
            now_unix: Arc::new(|| 1_000_000),
            cache: Arc::new(CertCache::default()),
            cfg,
            inflight: Mutex::new(HashSet::new()),
            negative: Mutex::new(HashMap::new()),
            sem: Arc::new(Semaphore::new(4)),
            limiter: IssuanceBudget::new(0),
            renew_limiter: IssuanceBudget::new(0),
            zone_cap_warned: Mutex::new(HashSet::new()),
            budget_backoff: Mutex::new(HashMap::new()),
            unauthorized_since: Mutex::new(HashMap::new()),
            certreq_recent: Mutex::new(HashMap::new()),
            excluded: std::sync::RwLock::default(),
            certreq_kv,
        })
    }

    // ---- v0.79.0: renewal sweep, pre-warm, first-handshake prepare, real validity --------------

    /// A self-signed cert for `sni` valid over `[from, to]` (rcgen dates), as a PEM chain + key.
    fn self_signed_valid(sni: &str, from: (i32, u8, u8), to: (i32, u8, u8)) -> (String, String) {
        let kp = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![sni.to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
        params.not_after = rcgen::date_time_ymd(to.0, to.1, to.2);
        let cert = params.self_signed(&kp).unwrap();
        (cert.pem(), kp.serialize_pem())
    }

    /// Seed `sni` as an owned on-demand cert: stored with `not_after_unix`, a 90-day leaf, plus the
    /// ownership marker.
    async fn seed_owned(eng: &OnDemandIssuer, sni: &str, not_after_unix: u64) {
        let (chain_pem, key_pem) = self_signed_valid(sni, (2026, 1, 1), (2026, 4, 1));
        eng.cert_store
            .put(sni, &StoredCert::new(chain_pem, key_pem, not_after_unix))
            .await
            .unwrap();
        eng.certreq_kv
            .put(
                &format!("{OWNED_PREFIX}{sni}"),
                issued_marker(&eng.cert_store.get(sni).await.unwrap().unwrap()).unwrap(),
            )
            .await
            .unwrap();
    }

    async fn owned(eng: &OnDemandIssuer, sni: &str) -> bool {
        matches!(
            eng.certreq_kv.get(&format!("{OWNED_PREFIX}{sni}")).await,
            Ok(Some(_))
        )
    }

    /// The REAL validity is read from the leaf, and a short-lived cert renews with a third of its
    /// life left rather than on every pass.
    #[test]
    fn leaf_validity_reads_the_real_window_and_short_certs_renew_at_a_third() {
        let (chain, key) = self_signed_valid("short.example.test", (2026, 1, 1), (2026, 1, 7));
        let (nb, na) = leaf_validity(&chain).expect("a well-formed chain parses");
        assert_eq!(nb, 1_767_225_600, "2026-01-01T00:00:00Z");
        assert_eq!(na, 1_767_744_000, "2026-01-07T00:00:00Z");
        let short = StoredCert::new(chain, key, na);
        assert_eq!(
            renew_window(&short, 30 * 86_400),
            2 * 86_400,
            "a 6-day cert renews with 2 days (a third) left, not 30"
        );
        let (chain, key) = self_signed_valid("long.example.test", (2026, 1, 1), (2026, 4, 1));
        let long = StoredCert::new(chain, key, 0);
        assert_eq!(
            renew_window(&long, 30 * 86_400),
            30 * 86_400,
            "a 90-day cert keeps the configured 30-day window"
        );
        assert!(leaf_validity("not a pem").is_none());
    }

    /// Serving a cert records ownership, so the sweep and the pre-warm find it.
    #[tokio::test]
    async fn issuing_records_ownership() {
        let eng = engine(
            &["app.example.com"],
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        eng.issue_one("app.example.com").await;
        assert!(owned(&eng, "app.example.com").await);
    }

    /// A cert found in the store for an authorized name no other tier serves is ADOPTED (claimed for
    /// the sweep) — how a cert issued before ownership markers existed keeps being renewed after an
    /// upgrade — by the issue path and by the pre-handshake hook, without a new order.
    #[tokio::test]
    async fn a_legacy_on_demand_cert_is_adopted_for_renewal() {
        let orders = Arc::new(AtomicUsize::new(0));
        let store = mem_store();
        let (c, k) = self_signed("legacy.example.com");
        store
            .put(
                "legacy.example.com",
                &StoredCert::new(c, k, 1_000_000 + 60 * 86_400),
            )
            .await
            .unwrap();
        let eng = engine_full(
            &["legacy.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
            true,
            Arc::clone(&store),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        eng.prepare_one("legacy.example.com").await;
        assert_eq!(orders.load(Ordering::SeqCst), 0, "fresh: not re-issued");
        assert!(eng.cache.get_issued("legacy.example.com").is_some());
        assert!(
            owned(&eng, "legacy.example.com").await,
            "adopted by the hook"
        );
    }

    /// M1/N2: a name another edge tier serves (the static set, a cert source) is never the engine's —
    /// not even before that tier has a cert (first boot): the hook doesn't hold its handshake or order
    /// it, the issue path neither issues nor adopts it, and the sweep drops an earlier claim on it
    /// without touching the stored cert. Other names still go through.
    #[tokio::test]
    async fn names_another_tier_serves_are_never_the_engines() {
        let orders = Arc::new(AtomicUsize::new(0));
        let store = mem_store();
        let tls = started(
            &[
                "static.example.test",
                "x.preview.example.test",
                "od.example.test",
            ],
            orders.clone(),
            true,
            Arc::clone(&store),
            Duration::from_secs(10),
        );
        tls.exclude_names([
            "Static.Example.Test".to_string(),
            "*.preview.example.test".to_string(),
        ]);
        // First boot: the static tier has no cert yet.
        boatramp_server::SniPrepare::prepare(&tls, "static.example.test").await;
        tls.issuer.issue_one("x.preview.example.test").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            0,
            "a static name is never ordered"
        );
        assert!(tls.cache.get_issued("static.example.test").is_none());
        // The static tier's cert lands in the shared store; the engine still never adopts it.
        let (sc, sk) = self_signed("static.example.test");
        store
            .put(
                "static.example.test",
                &StoredCert::new(sc, sk, 1_000_000 + 60 * 86_400),
            )
            .await
            .unwrap();
        tls.issuer.issue_one("static.example.test").await;
        assert!(
            !owned(&tls.issuer, "static.example.test").await,
            "not adopted"
        );
        // An earlier claim (a node that served it on demand before) is dropped by the sweep, and the
        // cert itself is left alone.
        tls.issuer
            .certreq_kv
            .put(
                &format!("{OWNED_PREFIX}static.example.test"),
                issued_marker(&store.get("static.example.test").await.unwrap().unwrap()).unwrap(),
            )
            .await
            .unwrap();
        tls.issuer.sweep_once().await;
        assert!(
            !owned(&tls.issuer, "static.example.test").await,
            "claim dropped"
        );
        assert!(
            store.get("static.example.test").await.unwrap().is_some(),
            "cert kept"
        );
        assert_eq!(orders.load(Ordering::SeqCst), 0, "and never renewed");
        // An ordinary on-demand name still works.
        boatramp_server::SniPrepare::prepare(&tls, "od.example.test").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            1,
            "an on-demand name is ordered"
        );
        assert!(owned(&tls.issuer, "od.example.test").await);
    }

    /// N2: only a cert the engine ISSUED is ever deleted from the shared store. An adopted one (found
    /// in the store) whose domain lost authorization is disowned and no longer served, but kept.
    #[tokio::test]
    async fn an_adopted_cert_is_never_deleted() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine_no_grace(&["kept.example.com"], orders.clone(), true);
        let (c, k) = self_signed("kept.example.com");
        eng.cert_store
            .put(
                "kept.example.com",
                &StoredCert::new(c, k, 1_000_000 + 60 * 86_400),
            )
            .await
            .unwrap();
        eng.issue_one("kept.example.com").await;
        assert_eq!(orders.load(Ordering::SeqCst), 0);
        assert_eq!(
            eng.certreq_kv
                .get(&format!("{OWNED_PREFIX}kept.example.com"))
                .await
                .unwrap()
                .as_deref(),
            Some(OWNED_ADOPTED),
            "found in the store: adopted"
        );
        // Its domain is gone now.
        let gone = engine_parts(
            Arc::new(StubGate {
                allowed: HashSet::new(),
                lookups: Arc::new(AtomicUsize::new(0)),
            }),
            orders.clone(),
            true,
            Arc::clone(&eng.cert_store),
            Arc::clone(&eng.certreq_kv),
            OnDemandConfig {
                unauthorized_grace: Duration::ZERO,
                ..OnDemandConfig::default()
            },
        );
        gone.sweep_once().await;
        assert!(!owned(&gone, "kept.example.com").await, "disowned");
        assert!(
            gone.cert_store
                .get("kept.example.com")
                .await
                .unwrap()
                .is_some(),
            "but never deleted"
        );
        // A cert the engine issued itself is marked as such, bound to its fingerprint.
        let fresh = engine(
            &["new.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        fresh.issue_one("new.example.com").await;
        let stored = fresh
            .cert_store
            .get("new.example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            fresh
                .certreq_kv
                .get(&format!("{OWNED_PREFIX}new.example.com"))
                .await
                .unwrap(),
            issued_marker(&stored)
        );
    }

    /// R1: the engine deletes a stored cert only while it is still the very cert it issued. One that
    /// another tier has since written over (a static refresh on a cluster) is kept, even though the
    /// marker still says `issued`.
    #[tokio::test]
    async fn a_cert_overwritten_by_another_tier_is_never_deleted() {
        let orders = Arc::new(AtomicUsize::new(0));
        let issuer = engine(
            &["x.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        issuer.issue_one("x.example.com").await;
        assert_eq!(orders.load(Ordering::SeqCst), 1);
        // Another tier writes its own cert over it.
        let (c, k) = self_signed("x.example.com");
        issuer
            .cert_store
            .put(
                "x.example.com",
                &StoredCert::new(c, k, 1_000_000 + 60 * 86_400),
            )
            .await
            .unwrap();
        let gone = engine_parts(
            Arc::new(StubGate {
                allowed: HashSet::new(),
                lookups: Arc::new(AtomicUsize::new(0)),
            }),
            orders.clone(),
            true,
            Arc::clone(&issuer.cert_store),
            Arc::clone(&issuer.certreq_kv),
            OnDemandConfig {
                unauthorized_grace: Duration::ZERO,
                ..OnDemandConfig::default()
            },
        );
        gone.sweep_once().await;
        assert!(
            gone.cert_store
                .get("x.example.com")
                .await
                .unwrap()
                .is_some(),
            "not the cert the engine issued: kept"
        );
        // A follower's `adopted` written over the leader's claim never downgrades a later issuance:
        // the next order the engine places re-binds the marker to its cert.
        let (c2, k2) = self_signed("y.example.com");
        let eng = engine(
            &["y.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        eng.certreq_kv
            .put(
                &format!("{OWNED_PREFIX}y.example.com"),
                OWNED_ADOPTED.to_vec(),
            )
            .await
            .unwrap();
        eng.cert_store
            .put(
                "y.example.com",
                &StoredCert::new(c2, k2, 1_000_000 + 86_400),
            )
            .await
            .unwrap();
        eng.issue_one("y.example.com").await; // inside the renew window: the engine renews it
        let renewed = eng.cert_store.get("y.example.com").await.unwrap().unwrap();
        assert_eq!(
            eng.certreq_kv
                .get(&format!("{OWNED_PREFIX}y.example.com"))
                .await
                .unwrap(),
            issued_marker(&renewed),
            "re-bound to the cert the engine ordered"
        );
    }

    /// R2: on a follower the sweep never drops a claim on an excluded name (only the leader writes
    /// the shared store), and the leader drains an excluded name's cross-node request instead of
    /// retrying it forever.
    #[tokio::test]
    async fn excluded_names_are_handled_by_the_leader_only() {
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        let store = mem_store();
        let follower = engine_full(
            &["s.example.com"],
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            false,
            Arc::clone(&store),
            Arc::clone(&kv),
        );
        follower
            .excluded
            .write()
            .unwrap()
            .push("s.example.com".into());
        kv.put(
            &format!("{OWNED_PREFIX}s.example.com"),
            OWNED_ADOPTED.to_vec(),
        )
        .await
        .unwrap();
        follower.sweep_once().await;
        assert!(
            owned(&follower, "s.example.com").await,
            "a follower leaves the claim alone"
        );
        let leader = engine_full(
            &["s.example.com"],
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            true,
            store,
            Arc::clone(&kv),
        );
        leader
            .excluded
            .write()
            .unwrap()
            .push("s.example.com".into());
        kv.put(&format!("{CERTREQ_PREFIX}s.example.com"), vec![1])
            .await
            .unwrap();
        leader.certreq_drain_once().await;
        assert!(
            kv.get(&format!("{CERTREQ_PREFIX}s.example.com"))
                .await
                .unwrap()
                .is_none(),
            "the excluded request is drained"
        );
        leader.sweep_once().await;
        assert!(
            !owned(&leader, "s.example.com").await,
            "the leader drops the claim"
        );
    }

    /// L3: a follower records a cross-node issuance request at most once per drain interval — a
    /// name whose issuance keeps failing on the leader doesn't cost a replicated write per handshake.
    #[tokio::test]
    async fn a_follower_writes_a_certreq_at_most_once_per_interval() {
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        let follower = engine_full(
            &["new.example.com"],
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            false,
            mem_store(),
            Arc::clone(&kv),
        );
        let key = format!("{CERTREQ_PREFIX}new.example.com");
        follower.issue_one("new.example.com").await;
        assert!(
            kv.get(&key).await.unwrap().is_some(),
            "the first handshake records it"
        );
        // The leader drains (deletes) it, its issuance fails; the next handshakes must not rewrite.
        kv.delete(&key).await.unwrap();
        follower.issue_one("new.example.com").await;
        assert!(
            kv.get(&key).await.unwrap().is_none(),
            "not rewritten within the interval"
        );
    }

    /// L4: renewals have their own CA budget — first issuances exhausting theirs never block the
    /// renewal of an existing cert.
    #[tokio::test]
    async fn renewals_are_not_starved_by_first_issuances() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = Arc::new(OnDemandIssuer {
            limiter: IssuanceBudget::new(1),
            renew_limiter: IssuanceBudget::new(1),
            ..Arc::into_inner(engine(
                &["a.example.com", "b.example.com", "old.example.com"],
                orders.clone(),
                Arc::new(AtomicUsize::new(0)),
            ))
            .unwrap()
        });
        eng.issue_one("a.example.com").await;
        eng.issue_one("b.example.com").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            1,
            "the first-issuance budget is spent"
        );
        seed_owned(&eng, "old.example.com", 1_000_000 + 86_400).await;
        eng.issue_one("old.example.com").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            2,
            "the renewal still goes through"
        );
    }

    /// A gate that authorizes `allowed` names, all owned by project `p` under `zone` (a DNS-verified
    /// ancestor, unless the name IS the zone).
    struct ZoneGate {
        allowed: HashSet<String>,
        zone: String,
    }
    #[async_trait]
    impl IssuanceGate for ZoneGate {
        async fn is_authorized(&self, sni: &str) -> bool {
            self.allowed.contains(sni)
        }
        async fn authority(&self, sni: &str) -> Option<GateAuthority> {
            self.allowed.contains(sni).then(|| GateAuthority {
                project: "p".into(),
                zone: self.zone.clone(),
            })
        }
    }

    fn zone_engine(
        names: &[&str],
        zone: &str,
        cap: u32,
        orders: Arc<AtomicUsize>,
    ) -> Arc<OnDemandIssuer> {
        engine_parts(
            Arc::new(ZoneGate {
                allowed: names.iter().copied().map(String::from).collect(),
                zone: zone.into(),
            }),
            orders,
            true,
            mem_store(),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
            OnDemandConfig {
                max_names_per_zone: cap,
                ..OnDemandConfig::default()
            },
        )
    }

    /// M1(1): the CA budget is shared fairly — one project gets at most a quarter of the node-wide
    /// cap, and a floor (a tenth) stays reserved for every project even once the node-wide budget is
    /// spent.
    #[test]
    fn the_issuance_budget_is_shared_fairly_between_projects() {
        let budget = IssuanceBudget::new(40); // share 10, floor 4
        assert_eq!((budget.share(), budget.floor()), (10, 4));
        for _ in 0..10 {
            assert!(budget.allow(Some("hog")));
        }
        assert!(
            !budget.allow(Some("hog")),
            "one project's share is a quarter of the node's"
        );
        for p in ["b", "c", "d"] {
            for _ in 0..10 {
                assert!(budget.allow(Some(p)));
            }
        }
        // The node-wide 40 is spent; a fresh project still gets its reserved floor.
        for _ in 0..4 {
            assert!(budget.allow(Some("late")), "the reserved floor");
        }
        assert!(!budget.allow(Some("late")));
        assert!(
            !budget.allow(None),
            "unattributed orders draw on the spent node budget"
        );
        // The floors share a hard ceiling (one more `cap` per hour): many projects cannot grow the
        // node-wide total past twice `rate_limit_per_hour`.
        let mut granted = 0;
        for p in 0..100 {
            for _ in 0..4 {
                if budget.allow(Some(&format!("many{p}"))) {
                    granted += 1;
                }
            }
        }
        assert_eq!(
            granted,
            40 - 4,
            "the floor pool (40) less the 4 `late` already took"
        );
        assert!(IssuanceBudget::new(0).allow(Some("any")), "0 = unlimited");
    }

    /// M1(3): a name refused only because the budget is spent is NOT negative-cached — it is retried
    /// as soon as budget frees up (the next handshake, sweep or cross-node request).
    #[tokio::test]
    async fn a_budget_refusal_never_negative_caches_the_name() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = Arc::new(OnDemandIssuer {
            limiter: IssuanceBudget::new(1),
            ..Arc::into_inner(engine(
                &["a.example.com", "b.example.com"],
                orders.clone(),
                Arc::new(AtomicUsize::new(0)),
            ))
            .unwrap()
        });
        eng.issue_one("a.example.com").await;
        eng.issue_one("b.example.com").await;
        assert_eq!(orders.load(Ordering::SeqCst), 1, "the budget is spent");
        assert!(
            !eng.negative_cached("b.example.com"),
            "but b is not refused for the TTL"
        );
        // It rests briefly instead: a handshake storm does not re-run the whole issue path.
        assert!(eng.budget_backed_off("b.example.com"));
        let lookups_before = eng.cert_store.get("b.example.com").await.unwrap();
        assert!(lookups_before.is_none());
        eng.issue_one("b.example.com").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            1,
            "no retry inside the backoff"
        );
    }

    /// The budget backoff is short-circuited before the gate (no per-handshake lookups), and a
    /// waiting first handshake for a budget-refused name returns at once instead of holding a
    /// prepare slot for the whole `handshake_wait`.
    #[tokio::test]
    async fn a_budget_refused_name_neither_reruns_nor_holds_a_handshake() {
        let lookups = Arc::new(AtomicUsize::new(0));
        let eng = Arc::new(OnDemandIssuer {
            limiter: IssuanceBudget::new(1),
            ..Arc::into_inner(engine(
                &["a.example.com", "b.example.com"],
                Arc::new(AtomicUsize::new(0)),
                lookups.clone(),
            ))
            .unwrap()
        });
        eng.issue_one("a.example.com").await;
        eng.issue_one("b.example.com").await; // budget-refused
        let before = lookups.load(Ordering::SeqCst);
        for _ in 0..50 {
            eng.issue_one("b.example.com").await;
        }
        assert_eq!(
            lookups.load(Ordering::SeqCst),
            before,
            "no gate lookup per handshake"
        );
        let t0 = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), eng.prepare_one("b.example.com"))
            .await
            .expect("prepare returns at once");
        assert!(t0.elapsed() < Duration::from_secs(1));
    }

    /// A first handshake whose name is refused for budget DURING its wait stops waiting at once
    /// (the refusal is signalled through the backoff), instead of holding its slot for the whole
    /// `handshake_wait`.
    #[tokio::test]
    async fn a_waiting_handshake_stops_when_its_name_is_budget_refused() {
        let eng = Arc::new(OnDemandIssuer {
            limiter: IssuanceBudget::new(1),
            ..Arc::into_inner(engine(
                &["a.example.com", "c.example.com"],
                Arc::new(AtomicUsize::new(0)),
                Arc::new(AtomicUsize::new(0)),
            ))
            .unwrap()
        });
        eng.issue_one("a.example.com").await; // spends the budget
        let t0 = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), eng.prepare_one("c.example.com"))
            .await
            .expect("the wait ends on the budget refusal");
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert!(eng.budget_backed_off("c.example.com"));
    }

    /// M1(2): one DNS-verified zone gets certificates for at most `max_names_per_zone` distinct names;
    /// the next is refused (no order) until a name leaves the zone's count. A name verified on its
    /// own is not counted.
    #[tokio::test]
    async fn a_zone_gets_at_most_its_name_cap() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = zone_engine(
            &["a.z.example", "b.z.example", "c.z.example"],
            "z.example",
            2,
            orders.clone(),
        );
        eng.issue_one("a.z.example").await;
        eng.issue_one("b.z.example").await;
        assert_eq!(orders.load(Ordering::SeqCst), 2);
        eng.issue_one("c.z.example").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            2,
            "the third name is over the cap"
        );
        assert!(
            eng.zone_cap_warned.lock().unwrap().contains("z.example"),
            "warned once"
        );
        // A name leaving the zone's count frees a slot.
        eng.forget_name("a.z.example").await;
        eng.negative.lock().unwrap().clear();
        eng.issue_one("c.z.example").await;
        assert_eq!(orders.load(Ordering::SeqCst), 3, "a freed slot is used");
        // A name verified on its own (zone == name) is never capped.
        let own = zone_engine(&["solo.example"], "solo.example", 1, orders.clone());
        own.index_zone_name("solo.example", "other.solo.example")
            .await;
        own.issue_one("solo.example").await;
        assert_eq!(orders.load(Ordering::SeqCst), 4);
    }

    /// M1(4): the sweep renews the certs closest to expiry first, so a tight renewal budget goes
    /// where it matters.
    #[tokio::test]
    async fn the_sweep_renews_the_soonest_expiry_first() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = Arc::new(OnDemandIssuer {
            renew_limiter: IssuanceBudget::new(1),
            ..Arc::into_inner(engine(
                &["later.example.com", "sooner.example.com"],
                orders.clone(),
                Arc::new(AtomicUsize::new(0)),
            ))
            .unwrap()
        });
        // `later` sorts first by name; `sooner` expires first.
        seed_owned(&eng, "later.example.com", 1_000_000 + 2 * 86_400).await;
        seed_owned(&eng, "sooner.example.com", 1_000_000 + 86_400).await;
        eng.sweep_once().await;
        assert_eq!(orders.load(Ordering::SeqCst), 1, "one renewal in budget");
        let sooner = eng
            .cert_store
            .get("sooner.example.com")
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            sooner.not_after_unix,
            1_000_000 + 86_400,
            "the soonest expiry was renewed"
        );
    }

    /// M1(4): a name the edge has not served for `unserved_expiry` is disowned by the leader's sweep
    /// (no longer renewed); serving a name keeps its clock fresh.
    #[tokio::test]
    async fn an_unserved_name_is_disowned() {
        let eng = engine_parts(
            Arc::new(StubGate {
                allowed: ["idle.example.com", "busy.example.com"]
                    .into_iter()
                    .map(String::from)
                    .collect(),
                lookups: Arc::new(AtomicUsize::new(0)),
            }),
            Arc::new(AtomicUsize::new(0)),
            true,
            mem_store(),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
            OnDemandConfig {
                unserved_expiry: Duration::from_secs(3600),
                ..OnDemandConfig::default()
            },
        );
        seed_owned(&eng, "idle.example.com", 1_000_000 + 60 * 86_400).await;
        seed_owned(&eng, "busy.example.com", 1_000_000 + 60 * 86_400).await;
        // idle: last served long ago; busy: served just now (through the resolver's record).
        eng.certreq_kv
            .put(&format!("{SERVED_PREFIX}idle.example.com"), b"1".to_vec())
            .await
            .unwrap();
        eng.cache.note_served("busy.example.com");
        eng.sweep_once().await;
        assert!(
            !owned(&eng, "idle.example.com").await,
            "the idle name is disowned"
        );
        assert!(
            owned(&eng, "busy.example.com").await,
            "the served one is kept"
        );
        assert!(
            eng.cert_store
                .get("idle.example.com")
                .await
                .unwrap()
                .is_some(),
            "disowning never deletes the cert"
        );
        assert_eq!(
            eng.certreq_kv
                .get(&format!("{SERVED_PREFIX}busy.example.com"))
                .await
                .unwrap()
                .and_then(|v| parse_unix(&v)),
            Some(1_000_000),
            "the served time was recorded"
        );
    }

    /// The edge records a served handshake (what keeps a name's unserved clock fresh); a miss or an
    /// `acme-tls/1` validation does not.
    #[test]
    fn serving_a_cert_is_recorded() {
        let cache = Arc::new(CertCache::default());
        let (c, k) = self_signed("app.example.com");
        cache.insert_issued(
            "app.example.com",
            Arc::new(crate::acme_dns::certified_key_from_pem(&c, &k).unwrap()),
        );
        let edge = OnDemandResolver::from_cache(Arc::clone(&cache));
        assert!(edge.resolve_sni("app.example.com", true).is_none());
        assert!(
            cache.take_served().is_empty(),
            "a validation handshake is not a serve"
        );
        assert!(edge.resolve_sni("app.example.com", false).is_some());
        assert_eq!(
            cache.take_served().into_iter().collect::<Vec<_>>(),
            vec!["app.example.com".to_string()]
        );
        assert!(cache.take_served().is_empty(), "taken");
    }

    /// M5: the negative cache is bounded — a flood of distinct refused names can't grow it forever.
    #[tokio::test]
    async fn the_negative_cache_is_bounded() {
        let eng = engine(
            &[],
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        for i in 0..(MAX_NEGATIVE_ENTRIES + 100) {
            eng.deny(&format!("n{i}.example.com"));
        }
        let negative = eng.negative.lock().unwrap();
        assert!(negative.len() <= MAX_NEGATIVE_ENTRIES);
        assert!(
            negative.contains_key(&format!("n{}.example.com", MAX_NEGATIVE_ENTRIES + 99)),
            "the newest refusal is remembered"
        );
    }

    /// Item 1: a cached on-demand cert nearing expiry is RENEWED by the sweep on the leader (it was
    /// never re-checked once cached), and the fresh cert replaces the cached one.
    #[tokio::test]
    async fn sweep_renews_a_cert_nearing_expiry_on_the_leader() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine(
            &["app.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        // Expires in a day: inside the 30-day window.
        seed_owned(&eng, "app.example.com", 1_000_000 + 86_400).await;
        assert_eq!(eng.sweep_once().await, 1);
        assert_eq!(orders.load(Ordering::SeqCst), 1, "the leader renews it");
        let stored = eng
            .cert_store
            .get("app.example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            stored.not_after_unix,
            u64::MAX,
            "the renewed cert is stored"
        );
        assert!(eng.cache.get_issued("app.example.com").is_some());
        // Fresh now: a second sweep places no order.
        eng.sweep_once().await;
        assert_eq!(orders.load(Ordering::SeqCst), 1);
    }

    /// A follower never renews (no CA contact), but its sweep refreshes its cache from the shared
    /// store, so it picks up the leader's renewal.
    #[tokio::test]
    async fn sweep_on_a_follower_refreshes_the_cache_and_places_no_order() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine_as(
            &["app.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
            false,
        );
        seed_owned(&eng, "app.example.com", 1_000_000 + 86_400).await;
        eng.sweep_once().await;
        assert_eq!(orders.load(Ordering::SeqCst), 0, "a follower never orders");
        assert!(
            eng.cache.get_issued("app.example.com").is_some(),
            "the follower serves the stored (replicated) cert"
        );
    }

    /// The engine of [`engine_as`] with a zero unauthorized grace (a definite refusal drops at once).
    fn engine_no_grace(
        allowed: &[&str],
        orders: Arc<AtomicUsize>,
        is_leader: bool,
    ) -> Arc<OnDemandIssuer> {
        engine_parts(
            Arc::new(StubGate {
                allowed: allowed.iter().copied().map(String::from).collect(),
                lookups: Arc::new(AtomicUsize::new(0)),
            }),
            orders,
            is_leader,
            mem_store(),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
            OnDemandConfig {
                unauthorized_grace: Duration::ZERO,
                ..OnDemandConfig::default()
            },
        )
    }

    /// A gate whose store lookups fail: `is_authorized` fails closed, `verdict` is `Unknown`.
    struct FailingGate;
    #[async_trait]
    impl IssuanceGate for FailingGate {
        async fn is_authorized(&self, _sni: &str) -> bool {
            false
        }
        async fn verdict(&self, _sni: &str) -> GateVerdict {
            GateVerdict::Unknown
        }
    }

    /// H1: a FAILED authorization lookup (a store hiccup) decides nothing — the sweep keeps serving
    /// the cert and the store keeps it, and the pre-warm never deletes. Only a definite refusal drops.
    #[tokio::test]
    async fn a_failed_authorization_lookup_never_drops_a_cert() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine_parts(
            Arc::new(FailingGate),
            orders.clone(),
            true,
            mem_store(),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
            OnDemandConfig {
                unauthorized_grace: Duration::ZERO,
                ..OnDemandConfig::default()
            },
        );
        seed_owned(&eng, "app.example.com", 1_000_000 + 86_400).await;
        let (c, k) = self_signed("app.example.com");
        eng.cache.insert_issued(
            "app.example.com",
            Arc::new(crate::acme_dns::certified_key_from_pem(&c, &k).unwrap()),
        );
        eng.sweep_once().await;
        assert!(
            eng.cache.get_issued("app.example.com").is_some(),
            "still served"
        );
        assert!(
            eng.cert_store
                .get("app.example.com")
                .await
                .unwrap()
                .is_some(),
            "still stored"
        );
        assert!(owned(&eng, "app.example.com").await, "still owned");
        assert_eq!(orders.load(Ordering::SeqCst), 0, "and nothing ordered");
        assert_eq!(eng.prewarm().await, 0, "an unconfirmed name is not loaded");
        assert!(
            eng.cert_store
                .get("app.example.com")
                .await
                .unwrap()
                .is_some(),
            "and the pre-warm never deletes"
        );
    }

    /// The pre-warm never deletes, even for a DEFINITELY unauthorized name (that is the sweep's call,
    /// after the grace).
    #[tokio::test]
    async fn prewarm_never_deletes() {
        let eng = engine_no_grace(&[], Arc::new(AtomicUsize::new(0)), true);
        seed_owned(&eng, "gone.example.com", 1_000_000 + 40 * 86_400).await;
        assert_eq!(eng.prewarm().await, 0);
        assert!(
            eng.cert_store
                .get("gone.example.com")
                .await
                .unwrap()
                .is_some()
        );
        assert!(owned(&eng, "gone.example.com").await);
    }

    /// Within the unauthorized grace, a definitely-unauthorized name stops being served but its
    /// stored cert survives (a brief misconfiguration costs no re-issuance); it is dropped only once
    /// the grace has passed, and an authorization that comes back resets the clock.
    #[tokio::test]
    async fn a_refused_name_keeps_its_stored_cert_within_the_grace() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine(&[], orders.clone(), Arc::new(AtomicUsize::new(0)));
        seed_owned(&eng, "gone.example.com", 1_000_000 + 86_400).await;
        let (c, k) = self_signed("gone.example.com");
        eng.cache.insert_issued(
            "gone.example.com",
            Arc::new(crate::acme_dns::certified_key_from_pem(&c, &k).unwrap()),
        );
        eng.sweep_once().await;
        assert!(
            eng.cache.get_issued("gone.example.com").is_none(),
            "no longer served"
        );
        assert!(
            eng.cert_store
                .get("gone.example.com")
                .await
                .unwrap()
                .is_some(),
            "kept in the store within the grace"
        );
        assert!(owned(&eng, "gone.example.com").await);
        assert_eq!(orders.load(Ordering::SeqCst), 0, "and not renewed");
    }

    /// A cert whose domain is no longer attached + verified stops being served on every node; past
    /// the grace the leader also removes it and its marker, so it is neither renewed nor loaded again.
    #[tokio::test]
    async fn sweep_drops_a_cert_whose_domain_lost_authorization() {
        let orders = Arc::new(AtomicUsize::new(0));
        // The gate allows nothing any more.
        let eng = engine_no_grace(&[], orders.clone(), true);
        seed_owned(&eng, "gone.example.com", 1_000_000 + 86_400).await;
        let (c, k) = self_signed("gone.example.com");
        eng.cache.insert_issued(
            "gone.example.com",
            Arc::new(crate::acme_dns::certified_key_from_pem(&c, &k).unwrap()),
        );
        eng.sweep_once().await;
        assert!(
            eng.cache.get_issued("gone.example.com").is_none(),
            "no longer served"
        );
        assert!(
            eng.cert_store
                .get("gone.example.com")
                .await
                .unwrap()
                .is_none(),
            "the leader removes the cert"
        );
        assert!(!owned(&eng, "gone.example.com").await, "and its marker");
        assert_eq!(orders.load(Ordering::SeqCst), 0, "and never renews it");

        // A follower stops serving it but leaves the shared store to the leader.
        let follower = engine_no_grace(&[], orders.clone(), false);
        seed_owned(&follower, "gone.example.com", 1_000_000 + 86_400).await;
        follower.cache.insert_issued(
            "gone.example.com",
            Arc::new(crate::acme_dns::certified_key_from_pem(&c, &k).unwrap()),
        );
        follower.sweep_once().await;
        assert!(follower.cache.get_issued("gone.example.com").is_none());
        assert!(
            follower
                .cert_store
                .get("gone.example.com")
                .await
                .unwrap()
                .is_some(),
            "only the leader writes the shared store"
        );
    }

    /// Item 2: after a restart the pre-warm loads every stored, still-valid, still-authorized
    /// on-demand cert BEFORE the first handshake; it skips an expired one and drops an unauthorized
    /// one, and issues nothing.
    #[tokio::test]
    async fn prewarm_loads_stored_authorized_certs_and_nothing_else() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine(
            &["live.example.com", "stale.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        seed_owned(&eng, "live.example.com", 1_000_000 + 40 * 86_400).await;
        seed_owned(&eng, "stale.example.com", 1_000_000 - 1).await;
        seed_owned(&eng, "gone.example.com", 1_000_000 + 40 * 86_400).await;
        assert_eq!(eng.prewarm().await, 1);
        assert!(eng.cache.get_issued("live.example.com").is_some());
        assert!(
            eng.cache.get_issued("stale.example.com").is_none(),
            "an expired cert is not served"
        );
        assert!(
            eng.cache.get_issued("gone.example.com").is_none(),
            "an unauthorized name is not served"
        );
        assert_eq!(
            orders.load(Ordering::SeqCst),
            0,
            "the pre-warm issues nothing"
        );
    }

    /// A started engine over the stubs (for the edge-facing [`OnDemandTls`] API).
    fn started(
        allowed: &[&str],
        orders: Arc<AtomicUsize>,
        is_leader: bool,
        cert_store: Arc<dyn CertStore>,
        handshake_wait: Duration,
    ) -> OnDemandTls {
        OnDemandTls::start(
            Arc::new(StubGate {
                allowed: allowed.iter().copied().map(String::from).collect(),
                lookups: Arc::new(AtomicUsize::new(0)),
            }),
            Arc::new(StubIssuer { orders }),
            cert_store,
            Arc::new(move || is_leader),
            Arc::new(|| 1_000_000),
            Arc::new(CertCache::default()),
            OnDemandConfig {
                handshake_wait,
                ..OnDemandConfig::default()
            },
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        )
    }

    /// Item 2: the edge's pre-handshake hook makes the FIRST handshake succeed — a stored cert is
    /// loaded (no order), and a new authorized name is issued — while an unauthorized name gets
    /// nothing and returns at once.
    #[tokio::test]
    async fn prepare_makes_the_first_handshake_succeed() {
        let orders = Arc::new(AtomicUsize::new(0));
        let store = mem_store();
        let (c, k) = self_signed("stored.example.com");
        store
            .put(
                "stored.example.com",
                &StoredCert::new(c, k, 1_000_000 + 40 * 86_400),
            )
            .await
            .unwrap();
        let tls = started(
            &["stored.example.com", "new.example.com"],
            orders.clone(),
            true,
            store,
            Duration::from_secs(10),
        );
        let edge = tls.resolver();
        tls.prepare("stored.example.com").await;
        assert!(
            edge.resolve_sni("stored.example.com", false).is_some(),
            "a stored cert serves on the first handshake"
        );
        assert_eq!(orders.load(Ordering::SeqCst), 0, "loaded, not re-issued");
        tls.prepare("new.example.com").await;
        assert!(
            edge.resolve_sni("new.example.com", false).is_some(),
            "a new authorized name is issued within the wait and serves on the first handshake"
        );
        assert_eq!(orders.load(Ordering::SeqCst), 1);
        let t0 = Instant::now();
        tls.prepare("evil.example.com").await;
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "a refusal returns at once"
        );
        assert_eq!(orders.load(Ordering::SeqCst), 1, "and orders nothing");
    }

    /// `handshake_wait_secs = 0` keeps the old behaviour: the hook does nothing.
    #[tokio::test]
    async fn prepare_with_a_zero_wait_does_nothing() {
        let orders = Arc::new(AtomicUsize::new(0));
        let tls = started(
            &["new.example.com"],
            orders.clone(),
            true,
            mem_store(),
            Duration::ZERO,
        );
        tls.prepare("new.example.com").await;
        assert!(
            tls.resolver()
                .resolve_sni("new.example.com", false)
                .is_none()
        );
    }

    /// Item 3: an `acme-tls/1` handshake is answered ONLY with an in-flight challenge cert, never a
    /// serving cert — even for a name whose real cert is cached — and refused when no challenge is
    /// in flight.
    #[test]
    fn an_acme_alpn_handshake_never_gets_a_serving_cert() {
        let cache = Arc::new(CertCache::default());
        let (c, k) = self_signed("app.example.com");
        cache.insert_issued(
            "app.example.com",
            Arc::new(crate::acme_dns::certified_key_from_pem(&c, &k).unwrap()),
        );
        let edge = OnDemandResolver::from_cache(Arc::clone(&cache));
        assert!(edge.resolve_sni("app.example.com", false).is_some());
        assert!(
            edge.resolve_sni("app.example.com", true).is_none(),
            "no challenge in flight ⇒ the validation handshake is refused, not served the real cert"
        );
        let (cc, ck) = self_signed("app.example.com");
        let challenge = Arc::new(crate::acme_dns::certified_key_from_pem(&cc, &ck).unwrap());
        cache.install_challenge("app.example.com", challenge.clone());
        let got = edge
            .resolve_sni("app.example.com", true)
            .expect("challenge served");
        assert!(
            Arc::ptr_eq(&got, &challenge),
            "the challenge cert, not the serving cert"
        );
    }

    /// A client handshake against `config` for `sni` offering `alpn`; the served leaf DER, or `None`
    /// if the handshake fails.
    fn handshake_leaf(
        config: Arc<rustls::ServerConfig>,
        sni: &str,
        alpn: &[&[u8]],
    ) -> Option<Vec<u8>> {
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use rustls::{ClientConnection, DigitallySignedStruct, ServerConnection, SignatureScheme};
        #[derive(Debug)]
        struct AcceptAny;
        impl ServerCertVerifier for AcceptAny {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> std::result::Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
        let mut client_config = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny))
            .with_no_client_auth();
        client_config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let name = ServerName::try_from(sni.to_string()).ok()?;
        let mut client = ClientConnection::new(Arc::new(client_config), name).ok()?;
        let mut server = ServerConnection::new(config).ok()?;
        for _ in 0..32 {
            let mut c2s = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut c2s).ok()?;
            }
            let mut rd: &[u8] = &c2s;
            while !rd.is_empty() {
                server.read_tls(&mut rd).ok()?;
            }
            server.process_new_packets().ok()?;
            let mut s2c = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut s2c).ok()?;
            }
            let mut rd: &[u8] = &s2c;
            while !rd.is_empty() {
                client.read_tls(&mut rd).ok()?;
            }
            client.process_new_packets().ok()?;
            if !client.is_handshaking() && !server.is_handshaking() {
                return client
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| c.as_ref().to_vec());
            }
        }
        None
    }

    fn leaf_der_of(pem: &str) -> Vec<u8> {
        rustls_pemfile::certs(&mut pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .as_ref()
            .to_vec()
    }

    /// Item 3 at the EDGE: with an on-demand engine using TLS-ALPN-01, the edge config advertises
    /// `acme-tls/1` (without it rustls refuses the CA's validation handshake, so every on-demand
    /// issuance failed); the CA's handshake gets the in-flight challenge cert; and an `acme-tls/1`
    /// client is never served a serving cert — not even a STATIC one. A DNS-01 engine's edge does not
    /// advertise it.
    #[tokio::test]
    async fn the_edge_answers_on_demand_tls_alpn_01_and_only_with_challenge_certs() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (sc, sk) = self_signed("static.example.test");
        let static_entry = || {
            (
                "static.example.test".to_string(),
                boatramp_acme::acme::IssuedCert {
                    certificate_pem: sc.clone(),
                    private_key_pem: sk.clone(),
                },
            )
        };
        let alpn = started(
            &["od.example.test"],
            Arc::new(AtomicUsize::new(0)),
            true,
            mem_store(),
            Duration::ZERO,
        )
        .with_alpn_challenge(true);
        let config = Arc::new(crate::acme_dns::build_server_config_maybe_from_resolver(
            crate::acme_dns::sni_resolver(vec![static_entry()]).unwrap(),
            Some(alpn.resolver()),
            None,
            None,
        ));
        assert!(
            config.alpn_protocols.iter().any(|p| p == b"acme-tls/1"),
            "an on-demand TLS-ALPN-01 edge advertises acme-tls/1"
        );
        // No challenge in flight: the validation handshake is refused, for the on-demand name and
        // for a static one (which a normal client is served).
        assert!(handshake_leaf(config.clone(), "od.example.test", &[b"acme-tls/1"]).is_none());
        assert!(
            handshake_leaf(config.clone(), "static.example.test", &[b"acme-tls/1"]).is_none(),
            "an acme-tls/1 client is never served a serving (static) cert"
        );
        assert_eq!(
            handshake_leaf(config.clone(), "static.example.test", &[b"h2"]),
            Some(leaf_der_of(&sc)),
            "a normal client is served the static cert"
        );
        // The solver installs a challenge cert: the CA's handshake now completes with it.
        let (cc, ck) = self_signed("od.example.test");
        alpn.cache.install_challenge(
            "od.example.test",
            Arc::new(crate::acme_dns::certified_key_from_pem(&cc, &ck).unwrap()),
        );
        assert_eq!(
            handshake_leaf(config.clone(), "od.example.test", &[b"acme-tls/1"]),
            Some(leaf_der_of(&cc)),
            "the CA's acme-tls/1 handshake completes with the challenge cert"
        );
        // L1: `acme-tls/1` offered ALONGSIDE `h2` is no validation (RFC 8737): never the challenge
        // cert (an h2 client would speak HTTP over it), nor a serving cert.
        assert!(
            handshake_leaf(config.clone(), "od.example.test", &[b"h2", b"acme-tls/1"]).is_none(),
            "a mixed offer never gets the challenge cert"
        );
        assert!(
            handshake_leaf(config, "static.example.test", &[b"acme-tls/1", b"h2"]).is_none(),
            "nor a serving cert"
        );

        // A DNS-01 on-demand engine: the edge ALPN is unchanged.
        let dns = started(
            &["od.example.test"],
            Arc::new(AtomicUsize::new(0)),
            true,
            mem_store(),
            Duration::ZERO,
        );
        let dns_config = crate::acme_dns::build_server_config_maybe_from_resolver(
            crate::acme_dns::sni_resolver(vec![static_entry()]).unwrap(),
            Some(dns.resolver()),
            None,
            None,
        );
        assert!(!dns_config.alpn_protocols.iter().any(|p| p == b"acme-tls/1"));
    }

    #[tokio::test]
    async fn on_demand_orders_count_on_cert_renewals_total() {
        use boatramp_server::{CertOrderKind, CertSource};
        // The counter is process-global and other tests order too, so assert it GREW (this engine
        // is the only on-demand recorder, so without the count neither cell would move).
        let m = boatramp_server::server_metrics();
        let issues = m.cert_renewals(CertSource::OnDemand, CertOrderKind::Issue);
        let renewals = m.cert_renewals(CertSource::OnDemand, CertOrderKind::Renewal);
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine(
            &["new.example.com", "old.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        eng.issue_one("new.example.com").await;
        seed_owned(&eng, "old.example.com", 1_000_000 + 86_400).await;
        eng.sweep_once().await;
        assert_eq!(orders.load(Ordering::SeqCst), 2, "one issue, one renewal");
        assert!(
            m.cert_renewals(CertSource::OnDemand, CertOrderKind::Issue) > issues,
            "a first on-demand issuance counts as source=on_demand,kind=issue"
        );
        assert!(
            m.cert_renewals(CertSource::OnDemand, CertOrderKind::Renewal) > renewals,
            "an on-demand renewal counts as source=on_demand,kind=renewal"
        );
    }

    #[tokio::test]
    async fn authorized_unknown_sni_issues_once_and_caches() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine(
            &["app.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        eng.issue_one("app.example.com").await;
        assert_eq!(orders.load(Ordering::SeqCst), 1, "exactly one order");
        assert!(
            eng.cache.get_issued("app.example.com").is_some(),
            "the issued cert is cached for the retry"
        );
        // A second call serves from the store (fresh) — no new order.
        eng.issue_one("app.example.com").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            1,
            "a fresh stored cert ⇒ no re-issue"
        );
    }

    #[tokio::test]
    async fn unauthorized_sni_places_no_order_and_is_negative_cached() {
        // THE abuse gate (mutation canary): neutering `is_authorized` to return true would flip this.
        let orders = Arc::new(AtomicUsize::new(0));
        let lookups = Arc::new(AtomicUsize::new(0));
        let eng = engine(&["app.example.com"], orders.clone(), lookups.clone());
        eng.issue_one("evil.attacker.test").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            0,
            "an unauthorized SNI must place NO order"
        );
        assert!(eng.cache.get_issued("evil.attacker.test").is_none());
        // A second attempt within the negative TTL does not even re-query the allowlist.
        eng.issue_one("evil.attacker.test").await;
        assert_eq!(orders.load(Ordering::SeqCst), 0);
        assert_eq!(
            lookups.load(Ordering::SeqCst),
            1,
            "the negative cache short-circuits a repeat allowlist lookup"
        );
    }

    #[tokio::test]
    async fn burst_for_the_same_name_single_flights_to_one_order() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine(
            &["app.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        let mut handles = Vec::new();
        for _ in 0..16 {
            handles.push(tokio::spawn(
                Arc::clone(&eng).issue_deduped("app.example.com".to_string()),
            ));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(
            orders.load(Ordering::SeqCst),
            1,
            "a burst for one new name must coalesce to ONE order"
        );
    }

    #[tokio::test]
    async fn follower_places_no_order() {
        // A non-leader never calls the CA; it serves the leader's replicated cert (none here ⇒ miss).
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine_as(
            &["app.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
            false,
        );
        eng.issue_one("app.example.com").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            0,
            "a follower must not place an order"
        );
    }

    /// The CI abuse-gate: an unverified SNI must place ZERO ACME orders. Run normally it PASSES; the
    /// CI re-runs it under `BOATRAMP_ONDEMAND_MUTATION=skip_allowlist`, which neuters the #02 allowlist
    /// check — it MUST then FAIL (the unauthorized SNI issues), proving the gate is load-bearing (the
    /// #503 anti-hollow convention). Prints a marker the CI greps so a silent skip/rename fails the job.
    #[tokio::test]
    async fn on_demand_abuse_gate() {
        let orders = Arc::new(AtomicUsize::new(0));
        let eng = engine(
            &["app.example.com"],
            orders.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        eng.issue_one("evil.attacker.test").await;
        assert_eq!(
            orders.load(Ordering::SeqCst),
            0,
            "an unverified SNI must place NO ACME order (the abuse gate)"
        );
        println!("ON-DEMAND ABUSE GATE OK: an unverified SNI placed no ACME order");
    }

    /// cap-req 03 #3: a new SNI that only ever hits a FOLLOWER still gets a cert — the follower records
    /// a replicated `certreq` marker, and the leader's drain issues it (exactly once) + clears the
    /// marker; a bogus/unauthorized marker is cleaned up without issuing.
    #[tokio::test]
    async fn certreq_queue_lets_a_follower_trigger_leader_issuance() {
        let certreq_kv: Arc<dyn boatramp_core::kv::KvStore> =
            Arc::new(boatramp_core::kv::MemoryKv::new());
        let cert_store = mem_store();

        // A FOLLOWER sees an authorized miss: NO order, but records a certreq marker.
        let follower_orders = Arc::new(AtomicUsize::new(0));
        let follower = engine_full(
            &["mail.example.com"],
            follower_orders.clone(),
            Arc::new(AtomicUsize::new(0)),
            false,
            cert_store.clone(),
            certreq_kv.clone(),
        );
        follower.issue_one("mail.example.com").await;
        assert_eq!(
            follower_orders.load(Ordering::SeqCst),
            0,
            "a follower places no order"
        );
        assert!(
            certreq_kv
                .get("certreq/mail.example.com")
                .await
                .unwrap()
                .is_some(),
            "the follower recorded a cross-node certreq marker"
        );

        // The LEADER drains: issues once, stores (replicates), and clears the marker.
        let leader_orders = Arc::new(AtomicUsize::new(0));
        let leader = engine_full(
            &["mail.example.com"],
            leader_orders.clone(),
            Arc::new(AtomicUsize::new(0)),
            true,
            cert_store.clone(),
            certreq_kv.clone(),
        );
        leader.certreq_drain_once().await;
        assert_eq!(
            leader_orders.load(Ordering::SeqCst),
            1,
            "the leader issued exactly once"
        );
        assert!(
            cert_store.get("mail.example.com").await.unwrap().is_some(),
            "the issued cert is stored (replicates to followers)"
        );
        assert!(
            certreq_kv
                .get("certreq/mail.example.com")
                .await
                .unwrap()
                .is_none(),
            "the marker is cleared after issuance"
        );

        // A bogus/unauthorized certreq marker is cleaned up without issuing.
        certreq_kv
            .put("certreq/evil.attacker.test", Vec::new())
            .await
            .unwrap();
        leader.certreq_drain_once().await;
        assert_eq!(
            leader_orders.load(Ordering::SeqCst),
            1,
            "no order for an unauthorized certreq"
        );
        assert!(
            certreq_kv
                .get("certreq/evil.attacker.test")
                .await
                .unwrap()
                .is_none(),
            "the bogus marker is cleaned up"
        );
    }

    /// End-to-end on-demand issuance against a local [Pebble](https://github.com/letsencrypt/pebble)
    /// CA via **DNS-01** (challtestsrv), driving the REAL `OnDemandIssuer` → `AcmeIssuer` →
    /// `obtain_certificate_with` path: an authorized SNI gets a Pebble-signed cert into the store +
    /// cache; an unauthorized SNI issues nothing. `#[ignore]`d — needs `pebble` + `pebble-challtestsrv`
    /// on `PATH` (nix dev shell) + binds local ports. Run:
    /// `cargo test -p boatramp --features acme-dns,cluster on_demand_issuance_against_pebble -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs pebble + pebble-challtestsrv on PATH (nix dev shell); binds local ports"]
    async fn on_demand_issuance_against_pebble() {
        use boatramp_acme::dns::{DnsError, DnsProvider, DnsRecord};
        use std::time::Duration;

        const CHALLTESTSRV_MGMT: &str = "http://127.0.0.1:8055";
        const DIRECTORY_URL: &str = "https://localhost:14000/dir";

        /// A `DnsProvider` backed by challtestsrv's management API (set/clear the `_acme-challenge` TXT).
        struct ChallTestSrv {
            client: reqwest::Client,
        }
        #[async_trait]
        impl DnsProvider for ChallTestSrv {
            async fn upsert(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/set-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name), "value": record.kind.flat_value() }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
            async fn delete(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/clear-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name) }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
        }
        /// A child process killed on drop (so a failed test leaks no pebble processes).
        struct Child(tokio::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.start_kill();
            }
        }
        fn on_path(bin: &str) -> bool {
            std::process::Command::new(bin)
                .arg("-help")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok()
        }
        fn mint_certs(dir: &std::path::Path) -> std::path::PathBuf {
            use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
            let ca_path = dir.join("ca.pem");
            std::fs::write(&ca_path, ca_cert.pem()).unwrap();
            std::fs::write(dir.join("cert.pem"), leaf_cert.pem()).unwrap();
            std::fs::write(dir.join("key.pem"), leaf_key.serialize_pem()).unwrap();
            ca_path
        }

        if !on_path("pebble") || !on_path("pebble-challtestsrv") {
            eprintln!(
                "skipping: pebble / pebble-challtestsrv not on PATH (run inside `nix develop`)"
            );
            return;
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("br-ondemand-pebble-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = mint_certs(&dir);
        // Bind the IPv6 wildcard so `localhost` (IPv6-first on macOS / IPv6-enabled runners) reaches
        // Pebble; the cert names `localhost` and Pebble rejects bare-IP `Host` headers with 400.
        let config = serde_json::json!({ "pebble": {
            "listenAddress": "[::]:14000", "managementListenAddress": "[::]:15000",
            "certificate": dir.join("cert.pem"), "privateKey": dir.join("key.pem"),
            "httpPort": 5002, "tlsPort": 5001, "ocspResponderURL": "" } });
        let config_path = dir.join("pebble.json");
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        // challtestsrv >= 2.10: DNS flag is `-dnsserver` (was `-dns01`) and a DoH responder (`-doh`)
        // must be disabled too; bound to the IPv4 loopback the management POSTs / Pebble resolver use.
        let _challtestsrv = Child(
            tokio::process::Command::new("pebble-challtestsrv")
                .args([
                    "-dnsserver",
                    "127.0.0.1:8053",
                    "-management",
                    "127.0.0.1:8055",
                ])
                .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble-challtestsrv"),
        );
        let _pebble = Child(
            tokio::process::Command::new("pebble")
                .args(["-config", config_path.to_str().unwrap()])
                .args(["-dnsserver", "127.0.0.1:8053"])
                .env("PEBBLE_VA_NOSLEEP", "1")
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble"),
        );
        // Pebble >= 2.10 rejects any request without a `User-Agent` (HTTP 400); set one for the probe.
        let probe = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .user_agent("boatramp-ondemand-pebble-test")
            .build()
            .unwrap();
        let mut ready = false;
        for _ in 0..50 {
            if probe
                .get(DIRECTORY_URL)
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!(ready, "Pebble directory did not become ready");
        // Wait for challtestsrv's management API too (any HTTP response means the port is bound),
        // so the first `set-txt` during issuance doesn't race a slow-to-bind challtestsrv.
        let mut challtestsrv_ready = false;
        for _ in 0..50 {
            if probe.get(CHALLTESTSRV_MGMT).send().await.is_ok() {
                challtestsrv_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            challtestsrv_ready,
            "pebble-challtestsrv management API did not come up"
        );
        // Trust the throwaway CA for instant-acme by passing it to the issuer (`extra_root_ca`).
        // Since instant-acme 0.8 the default client uses the platform verifier, which does NOT
        // honour `SSL_CERT_FILE`, so the CA must be configured explicitly on the account builder.

        // A real on-demand engine: DNS-01 via challtestsrv, an in-memory store, one authorized SNI.
        let cache = Arc::new(CertCache::default());
        let now_unix: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
        let issuer: Arc<dyn CertIssuer> = Arc::new(AcmeIssuer::new(
            AcmeChallenge::Dns01(Arc::new(ChallTestSrv {
                client: reqwest::Client::new(),
            })),
            DIRECTORY_URL.to_string(),
            Some("ops@example.test".to_string()),
            Arc::clone(&cache),
            Arc::clone(&now_unix),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
            None,
            Some(ca_path.clone()),
            // Short propagation wait: the system resolver can't see challtestsrv, so the pre-check
            // falls through quickly and Pebble's own VA (which does read challtestsrv) validates. The
            // propagation happy-path itself is exercised by `boatramp-acme`'s `pebble_dns01` test.
            Duration::from_secs(2),
            Duration::from_millis(500),
        ));
        let cert_store = mem_store();
        let eng = Arc::new(OnDemandIssuer {
            gate: Arc::new(StubGate {
                allowed: ["www.deploy.test".to_string()].into_iter().collect(),
                lookups: Arc::new(AtomicUsize::new(0)),
            }),
            issuer,
            cert_store: Arc::clone(&cert_store),
            is_leader: Arc::new(|| true),
            now_unix,
            cache: Arc::clone(&cache),
            cfg: OnDemandConfig::default(),
            inflight: Mutex::new(HashSet::new()),
            negative: Mutex::new(HashMap::new()),
            sem: Arc::new(Semaphore::new(4)),
            limiter: IssuanceBudget::new(0),
            renew_limiter: IssuanceBudget::new(0),
            zone_cap_warned: Mutex::new(HashSet::new()),
            budget_backoff: Mutex::new(HashMap::new()),
            unauthorized_since: Mutex::new(HashMap::new()),
            certreq_recent: Mutex::new(HashMap::new()),
            excluded: std::sync::RwLock::default(),
            certreq_kv: Arc::new(boatramp_core::kv::MemoryKv::new()),
        });

        // Authorized SNI ⇒ a real Pebble-signed cert lands in the store + the resolver cache.
        eng.issue_one("www.deploy.test").await;
        assert!(
            matches!(cert_store.get("www.deploy.test").await, Ok(Some(_))),
            "an authorized SNI issues + stores a real cert"
        );
        assert!(
            cache.get_issued("www.deploy.test").is_some(),
            "the issued cert is cached for the resolver"
        );
        // Unauthorized SNI ⇒ nothing issued (the #02 gate, end to end).
        eng.issue_one("evil.deploy.test").await;
        assert!(
            matches!(cert_store.get("evil.deploy.test").await, Ok(None)),
            "an unauthorized SNI issues nothing, even against a live CA"
        );
        let _ = std::fs::remove_dir_all(&dir);
        println!("ON-DEMAND PEBBLE E2E OK: authorized SNI issued via DNS-01, unauthorized refused");
    }

    /// SINGLE-NODE serve-level on-demand issuance against Pebble (forward serve-path consolidation
    /// live gate): build the engine through the SINGLE-NODE production seam [`from_serve_config`] — a
    /// `KvCertStore` over an in-memory control-plane kv, an always-`|| true` leader, DNS-01 via
    /// challtestsrv — behind the REAL [`DeployGate`] #02 allowlist, then drive the EDGE resolver. A
    /// seeded attached+VERIFIED domain issues on the first handshake (served on the retry); a merely-
    /// attached UNVERIFIED SNI is refused fail-closed. Reuses the `on_demand_issuance_against_pebble`
    /// harness (pebble + challtestsrv bring-up). `#[ignore]`d — needs `pebble` + `pebble-challtestsrv`
    /// on PATH (nix dev shell) + binds local ports. Run on lighthouse:
    /// `cargo test -p boatramp --features acme-dns single_node_on_demand_against_pebble -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs pebble + pebble-challtestsrv on PATH (nix dev shell); binds local ports"]
    async fn single_node_on_demand_against_pebble() {
        use boatramp_acme::dns::{DnsError, DnsProvider, DnsRecord};
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::project::ProjectRef;
        use boatramp_core::site::SiteName;
        use std::time::Duration;

        const CHALLTESTSRV_MGMT: &str = "http://127.0.0.1:8055";
        const DIRECTORY_URL: &str = "https://localhost:14000/dir";

        struct ChallTestSrv {
            client: reqwest::Client,
        }
        #[async_trait]
        impl DnsProvider for ChallTestSrv {
            async fn upsert(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/set-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name), "value": record.kind.flat_value() }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
            async fn delete(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/clear-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name) }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
        }
        struct Child(tokio::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.start_kill();
            }
        }
        fn on_path(bin: &str) -> bool {
            std::process::Command::new(bin)
                .arg("-help")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok()
        }
        fn mint_certs(dir: &std::path::Path) -> std::path::PathBuf {
            use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
            let ca_path = dir.join("ca.pem");
            std::fs::write(&ca_path, ca_cert.pem()).unwrap();
            std::fs::write(dir.join("cert.pem"), leaf_cert.pem()).unwrap();
            std::fs::write(dir.join("key.pem"), leaf_key.serialize_pem()).unwrap();
            ca_path
        }

        if !on_path("pebble") || !on_path("pebble-challtestsrv") {
            eprintln!(
                "skipping: pebble / pebble-challtestsrv not on PATH (run inside `nix develop`)"
            );
            return;
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir =
            std::env::temp_dir().join(format!("br-sn-ondemand-pebble-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = mint_certs(&dir);
        let config = serde_json::json!({ "pebble": {
            "listenAddress": "[::]:14000", "managementListenAddress": "[::]:15000",
            "certificate": dir.join("cert.pem"), "privateKey": dir.join("key.pem"),
            "httpPort": 5002, "tlsPort": 5001, "ocspResponderURL": "" } });
        let config_path = dir.join("pebble.json");
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let _challtestsrv = Child(
            tokio::process::Command::new("pebble-challtestsrv")
                .args([
                    "-dnsserver",
                    "127.0.0.1:8053",
                    "-management",
                    "127.0.0.1:8055",
                ])
                .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble-challtestsrv"),
        );
        let _pebble = Child(
            tokio::process::Command::new("pebble")
                .args(["-config", config_path.to_str().unwrap()])
                .args(["-dnsserver", "127.0.0.1:8053"])
                .env("PEBBLE_VA_NOSLEEP", "1")
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble"),
        );
        let probe = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .user_agent("boatramp-sn-ondemand-pebble-test")
            .build()
            .unwrap();
        let mut ready = false;
        for _ in 0..50 {
            if probe
                .get(DIRECTORY_URL)
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!(ready, "Pebble directory did not become ready");
        for _ in 0..50 {
            if probe.get(CHALLTESTSRV_MGMT).send().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Seed the #02 allowlist on ONE single-node DeployStore: an attached + ownership-VERIFIED
        // domain (authorized) and a merely-attached, UNVERIFIED domain (must be refused fail-closed).
        let deploy = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        let proj = ProjectRef::new("shop");
        let site = SiteName::new("storefront");
        // Seed order mirrors the PASSING offline gate test `deploy_gate_requires_verification_not_mere_attachment`:
        // (1) write the merely-ATTACHED, UNVERIFIED name FIRST via a plain whole-config PUT (so it
        // resolves but is never verified), THEN (2) verify+attach the VERIFIED domain additively.
        // Order matters: a plain `set_site_config` prunes stale `domain/<host>` index keys, so it must
        // NOT run AFTER the verified domain is attached (that self-clobbered `www.deploy.test` — the
        // bug this gate first caught). `attach_verified_domain` is additive and leaves the earlier
        // `evil.deploy.test` resolvable-but-unverified. (A cooperative PUT does NOT rescue a displaced
        // verified PRIMARY — it preserves verified ALIASES only — so reordering, not cooperation, is
        // the fix.)
        let cfg = boatramp_core::config::SiteConfig {
            domains: boatramp_core::config::DomainConfig {
                primary: Some("evil.deploy.test".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        deploy
            .set_site_config(proj, "storefront", &cfg)
            .await
            .unwrap();
        deploy
            .start_domain_verification(
                proj,
                &site,
                "www.deploy.test",
                boatramp_core::domain_verify::VerificationMethod::Dns,
                100,
            )
            .await
            .unwrap();
        deploy
            .mark_domain_verified(proj, &site, "www.deploy.test")
            .await
            .unwrap();
        deploy
            .attach_verified_domain(proj, &site, "www.deploy.test")
            .await
            .unwrap();

        // Build the on-demand engine through the SINGLE-NODE production seam — the SAME call `run`
        // makes for `--tls acme-dns` + an enabled `[serve.on_demand_tls]`.
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        let cert_store: Arc<dyn CertStore> =
            Arc::new(boatramp_core::cert::KvCertStore::new(kv.clone()));
        let provider: Arc<dyn DnsProvider> = Arc::new(ChallTestSrv {
            client: reqwest::Client::new(),
        });
        let od_cfg = boatramp_node::config::OnDemandTlsConfig {
            enabled: true,
            challenge: boatramp_node::config::OnDemandChallenge::Dns01,
            directory_url: Some(DIRECTORY_URL.to_string()),
            contact_email: Some("ops@example.test".to_string()),
            // Short propagation wait (the system resolver can't see challtestsrv; Pebble's own VA does).
            propagation_wait_secs: Some(2),
            propagation_poll_interval_secs: Some(1),
            // Unlimited (the gate, not the limiter, is under test).
            rate_limit_per_hour: Some(0),
            ..Default::default()
        };
        let engine = from_serve_config(
            &od_cfg,
            deploy.clone(),
            cert_store.clone(),
            Arc::new(|| true),
            Some(provider),
            kv.clone(),
            None,
            Some(ca_path),
        )
        .expect("single-node on-demand engine MUST build when enabled (anti-inert)");
        let resolver = engine.resolver();

        // First handshake for the VERIFIED SNI: the resolver returns None (triggers issuance in the
        // worker); poll until the cert is issued + cached, which is what the client's retry serves.
        let _ = resolver.resolve_sni("www.deploy.test", false);
        let mut issued = false;
        for _ in 0..80 {
            if resolver.resolve_sni("www.deploy.test", false).is_some() {
                issued = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(
            issued,
            "a seeded attached+VERIFIED domain must issue on the first handshake (single-node)"
        );
        assert!(
            matches!(cert_store.get("www.deploy.test").await, Ok(Some(_))),
            "the issued cert is persisted in the single-node cert store"
        );

        // The UNVERIFIED SNI must be refused fail-closed: trigger it, give the worker time, then
        // assert nothing was issued (no cert cached, none stored) — the #02 gate, end to end.
        let _ = resolver.resolve_sni("evil.deploy.test", false);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            resolver.resolve_sni("evil.deploy.test", false).is_none(),
            "an UNVERIFIED SNI is never served (fail-closed)"
        );
        assert!(
            matches!(cert_store.get("evil.deploy.test").await, Ok(None)),
            "an UNVERIFIED SNI issues nothing, even against a live CA"
        );

        let _ = std::fs::remove_dir_all(&dir);
        println!("SINGLE-NODE ON-DEMAND TLS OK");
    }

    /// FIX B LIVE GATE: `challenge = dns-01` SET FROM A CONFIG FILE (parsed, not a struct literal)
    /// drives real DNS-01 on-demand issuance end to end. It parses `[serve.on_demand_tls]` from a RON
    /// document (the exact shape an operator writes), asserts the challenge decoded to `Dns01`, builds
    /// the engine through the production seam [`from_serve_config`] WITH the node's ACME DNS provider,
    /// and drives the edge resolver: a seeded attached+VERIFIED domain issues on the first handshake via
    /// DNS-01 against Pebble. This pins the config→challenge→DNS-01 wiring the stale comment denied.
    ///
    /// MUTATION SENSE: before the `try_from = "String"` change `challenge` was UNSETTABLE from a RON
    /// file, so this document could not be authored at all; the engine then only ever ran TLS-ALPN-01.
    ///
    /// `#[ignore]`d — needs `pebble` + `pebble-challtestsrv` on PATH (nix dev shell) + binds local
    /// ports. Run on lighthouse:
    /// `cargo test -p boatramp --features acme-dns on_demand_dns01_from_config_against_pebble -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs pebble + pebble-challtestsrv on PATH (nix dev shell); binds local ports"]
    async fn on_demand_dns01_from_config_against_pebble() {
        use boatramp_acme::dns::{DnsError, DnsProvider, DnsRecord};
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::project::ProjectRef;
        use boatramp_core::site::SiteName;
        use boatramp_node::config::{ConfigFormat, OnDemandChallenge, ServerConfig};
        use std::time::Duration;

        // Distinct ports from the other Pebble gates (so a name-filtered `--ignored` run never collides).
        const CHALLTESTSRV_MGMT: &str = "http://127.0.0.1:8255";
        const DIRECTORY_URL: &str = "https://localhost:14200/dir";

        struct ChallTestSrv {
            client: reqwest::Client,
        }
        #[async_trait]
        impl DnsProvider for ChallTestSrv {
            async fn upsert(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/set-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name), "value": record.kind.flat_value() }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
            async fn delete(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/clear-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name) }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
        }
        struct Child(tokio::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.start_kill();
            }
        }
        fn on_path(bin: &str) -> bool {
            std::process::Command::new(bin)
                .arg("-help")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok()
        }
        fn mint_certs(dir: &std::path::Path) -> std::path::PathBuf {
            use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
            let ca_path = dir.join("ca.pem");
            std::fs::write(&ca_path, ca_cert.pem()).unwrap();
            std::fs::write(dir.join("cert.pem"), leaf_cert.pem()).unwrap();
            std::fs::write(dir.join("key.pem"), leaf_key.serialize_pem()).unwrap();
            ca_path
        }

        if !on_path("pebble") || !on_path("pebble-challtestsrv") {
            eprintln!(
                "skipping: pebble / pebble-challtestsrv not on PATH (run inside `nix develop`)"
            );
            return;
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("br-dns01-cfg-pebble-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = mint_certs(&dir);
        let config = serde_json::json!({ "pebble": {
            "listenAddress": "[::]:14200", "managementListenAddress": "[::]:15200",
            "certificate": dir.join("cert.pem"), "privateKey": dir.join("key.pem"),
            "httpPort": 5202, "tlsPort": 5201, "ocspResponderURL": "" } });
        let config_path = dir.join("pebble.json");
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let _challtestsrv = Child(
            tokio::process::Command::new("pebble-challtestsrv")
                .args([
                    "-dnsserver",
                    "127.0.0.1:8253",
                    "-management",
                    "127.0.0.1:8255",
                ])
                .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble-challtestsrv"),
        );
        let _pebble = Child(
            tokio::process::Command::new("pebble")
                .args(["-config", config_path.to_str().unwrap()])
                .args(["-dnsserver", "127.0.0.1:8253"])
                .env("PEBBLE_VA_NOSLEEP", "1")
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble"),
        );
        let probe = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .user_agent("boatramp-dns01-cfg-pebble-test")
            .build()
            .unwrap();
        let mut ready = false;
        for _ in 0..50 {
            if probe
                .get(DIRECTORY_URL)
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!(ready, "Pebble directory did not become ready");
        for _ in 0..50 {
            if probe.get(CHALLTESTSRV_MGMT).send().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // THE FIX B CRUX: author `[serve.on_demand_tls]` in RON with `challenge: "dns-01"` and parse it.
        // Before the `try_from = "String"` change this document was a RON parse error (hyphenated token).
        let ron = format!(
            r#"( serve: ( on_demand_tls: (
                enabled: true,
                challenge: "dns-01",
                directory_url: "{DIRECTORY_URL}",
                contact_email: "ops@example.test",
                propagation_wait_secs: 2,
                propagation_poll_interval_secs: 1,
                rate_limit_per_hour: 0,
            ) ) )"#
        );
        let parsed = ServerConfig::parse_with_format(&ron, ConfigFormat::Ron)
            .expect("the RON config with challenge = \"dns-01\" parses");
        let od_cfg = parsed
            .serve
            .expect("serve section")
            .on_demand_tls
            .expect("on_demand_tls section");
        assert_eq!(
            od_cfg.challenge,
            OnDemandChallenge::Dns01,
            "the config-authored challenge decoded to DNS-01"
        );

        // Seed the #02 allowlist: one attached + ownership-VERIFIED domain (order per the sibling gate).
        let deploy = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        let proj = ProjectRef::new("shop");
        let site = SiteName::new("storefront");
        deploy
            .start_domain_verification(
                proj,
                &site,
                "www.cfg.test",
                boatramp_core::domain_verify::VerificationMethod::Dns,
                100,
            )
            .await
            .unwrap();
        deploy
            .mark_domain_verified(proj, &site, "www.cfg.test")
            .await
            .unwrap();
        deploy
            .attach_verified_domain(proj, &site, "www.cfg.test")
            .await
            .unwrap();

        // Build the engine through the production seam from the CONFIG-PARSED `od_cfg` + the DNS provider.
        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        let cert_store: Arc<dyn CertStore> =
            Arc::new(boatramp_core::cert::KvCertStore::new(kv.clone()));
        let provider: Arc<dyn DnsProvider> = Arc::new(ChallTestSrv {
            client: reqwest::Client::new(),
        });
        let engine = from_serve_config(
            &od_cfg,
            deploy.clone(),
            cert_store.clone(),
            Arc::new(|| true),
            Some(provider),
            kv.clone(),
            None,
            Some(ca_path),
        )
        .expect("engine builds from the config-parsed DNS-01 on_demand_tls (DNS provider present)");
        let resolver = engine.resolver();

        // The VERIFIED SNI issues on the first handshake via DNS-01 (challenge came from the config).
        let _ = resolver.resolve_sni("www.cfg.test", false);
        let mut issued = false;
        for _ in 0..80 {
            if resolver.resolve_sni("www.cfg.test", false).is_some() {
                issued = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(
            issued,
            "a verified domain must issue via DNS-01 driven by the config-authored challenge = dns-01"
        );
        assert!(
            matches!(cert_store.get("www.cfg.test").await, Ok(Some(_))),
            "the DNS-01-issued cert is persisted"
        );

        let _ = std::fs::remove_dir_all(&dir);
        println!(
            "ON-DEMAND DNS-01 FROM CONFIG OK: challenge = \"dns-01\" (RON) drove DNS-01 issuance"
        );
    }

    /// cap-req #29 LIVE GATE (post-decouple): a host-owned TCP **listener** with `use_node_cert = true`,
    /// a `server_names` domain that is a PURE CONTROL-PLANE FQDN (NOT tenant `attach_verified_domain`'d),
    /// and NO static `cert_file` serves the node's CONTROL-PLANE cert for that domain — the SAME cert the
    /// `:443` edge serves — over a REAL rustls handshake.
    ///
    /// It issues the node's control-plane cert for the domain via DNS-01 against a throwaway local Pebble
    /// CA ([`crate::acme_dns::obtain_or_load`], exactly how the `--acme-domain` renewal loop obtains it),
    /// wraps it in a [`crate::acme_dns::NodeCertSource`] (the shared handle the edge + listeners read),
    /// and builds the listener TLS config through the exact `serve.rs` call
    /// ([`crate::acme_dns::build_listener_server_config_composite`] with a `None` static cert + the
    /// `server_names` managed allowlist + `catch_all_on_demand = false` + `Some(node_certs)`), then drives
    /// an in-memory handshake and asserts the served leaf is that Pebble-issued control-plane cert.
    ///
    /// MUTATION SENSE (what the decouple fix changes): the domain is NEVER `attach_verified_domain`'d, so
    /// the Concept-2 tenant-verification gate (`is_host_issuance_authorized`) would REFUSE it — the
    /// pre-fix code (which routed the managed tier through the on-demand engine) could not serve this at
    /// all. Here the managed tier serves it from `node_certs` directly. Two bound assertions pin the
    /// envelope: an SNI OUTSIDE `server_names` is refused (bounded to the allowlist), and an SNI-less
    /// handshake refuses cleanly (no static fallback → fail-closed).
    ///
    /// `#[ignore]`d — needs `pebble` + `pebble-challtestsrv` on PATH (nix dev shell) + binds local
    /// ports. Run on lighthouse:
    /// `cargo test -p boatramp --features acme-dns listener_use_node_cert_against_pebble -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs pebble + pebble-challtestsrv on PATH (nix dev shell); binds local ports"]
    async fn listener_use_node_cert_against_pebble() {
        use boatramp_acme::dns::{DnsError, DnsProvider, DnsRecord};
        use rustls::client::danger::{
            HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
        };
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use rustls::{ClientConnection, DigitallySignedStruct, ServerConnection, SignatureScheme};
        use std::time::Duration;

        // Distinct ports from the other Pebble gates in this module (so a name-filtered `--ignored`
        // run of this gate never collides with theirs).
        const CHALLTESTSRV_MGMT: &str = "http://127.0.0.1:8155";
        const DIRECTORY_URL: &str = "https://localhost:14100/dir";

        struct ChallTestSrv {
            client: reqwest::Client,
        }
        #[async_trait]
        impl DnsProvider for ChallTestSrv {
            async fn upsert(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/set-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name), "value": record.kind.flat_value() }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
            async fn delete(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/clear-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name) }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
        }
        struct Child(tokio::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.start_kill();
            }
        }
        fn on_path(bin: &str) -> bool {
            std::process::Command::new(bin)
                .arg("-help")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok()
        }
        fn mint_certs(dir: &std::path::Path) -> std::path::PathBuf {
            use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
            let ca_path = dir.join("ca.pem");
            std::fs::write(&ca_path, ca_cert.pem()).unwrap();
            std::fs::write(dir.join("cert.pem"), leaf_cert.pem()).unwrap();
            std::fs::write(dir.join("key.pem"), leaf_key.serialize_pem()).unwrap();
            ca_path
        }

        // ---- a minimal in-memory rustls handshake harness (no sockets; the cert RESOLUTION path is
        // identical to a real listener accept — `ServerConnection` drives the composite resolver). ----
        #[derive(Debug)]
        struct AcceptAny;
        impl ServerCertVerifier for AcceptAny {
            fn verify_server_cert(
                &self,
                _: &CertificateDer<'_>,
                _: &[CertificateDer<'_>],
                _: &ServerName<'_>,
                _: &[u8],
                _: UnixTime,
            ) -> std::result::Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &CertificateDer<'_>,
                _: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                rustls::crypto::aws_lc_rs::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
        fn served_leaf(
            config: &Arc<rustls::ServerConfig>,
            name: ServerName<'static>,
        ) -> Option<Vec<u8>> {
            let client_config = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAny))
                .with_no_client_auth();
            let mut client = ClientConnection::new(Arc::new(client_config), name).ok()?;
            let mut server = ServerConnection::new(config.clone()).ok()?;
            for _ in 0..32 {
                let mut c2s = Vec::new();
                while client.wants_write() {
                    client.write_tls(&mut c2s).ok()?;
                }
                if !c2s.is_empty() {
                    let mut rd: &[u8] = &c2s;
                    while !rd.is_empty() {
                        server.read_tls(&mut rd).ok()?;
                    }
                    server.process_new_packets().ok()?;
                }
                let mut s2c = Vec::new();
                while server.wants_write() {
                    server.write_tls(&mut s2c).ok()?;
                }
                if !s2c.is_empty() {
                    let mut rd: &[u8] = &s2c;
                    while !rd.is_empty() {
                        client.read_tls(&mut rd).ok()?;
                    }
                    client.process_new_packets().ok()?;
                }
                if !client.is_handshaking() && !server.is_handshaking() {
                    return client
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .map(|c| c.as_ref().to_vec());
                }
            }
            None
        }
        /// The leaf DER of a PEM chain.
        fn leaf_der(cert_pem: &str) -> Vec<u8> {
            rustls_pemfile::certs(&mut cert_pem.as_bytes())
                .next()
                .unwrap()
                .unwrap()
                .to_vec()
        }

        if !on_path("pebble") || !on_path("pebble-challtestsrv") {
            eprintln!(
                "skipping: pebble / pebble-challtestsrv not on PATH (run inside `nix develop`)"
            );
            return;
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!(
            "br-listener-nodecert-pebble-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = mint_certs(&dir);
        let config = serde_json::json!({ "pebble": {
            "listenAddress": "[::]:14100", "managementListenAddress": "[::]:15100",
            "certificate": dir.join("cert.pem"), "privateKey": dir.join("key.pem"),
            "httpPort": 5102, "tlsPort": 5101, "ocspResponderURL": "" } });
        let config_path = dir.join("pebble.json");
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let _challtestsrv = Child(
            tokio::process::Command::new("pebble-challtestsrv")
                .args([
                    "-dnsserver",
                    "127.0.0.1:8153",
                    "-management",
                    "127.0.0.1:8155",
                ])
                .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble-challtestsrv"),
        );
        let _pebble = Child(
            tokio::process::Command::new("pebble")
                .args(["-config", config_path.to_str().unwrap()])
                .args(["-dnsserver", "127.0.0.1:8153"])
                .env("PEBBLE_VA_NOSLEEP", "1")
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble"),
        );
        let probe = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .user_agent("boatramp-listener-nodecert-pebble-test")
            .build()
            .unwrap();
        let mut ready = false;
        for _ in 0..50 {
            if probe
                .get(DIRECTORY_URL)
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!(ready, "Pebble directory did not become ready");
        for _ in 0..50 {
            if probe.get(CHALLTESTSRV_MGMT).send().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // The domain the listener serves the node's CONTROL-PLANE cert for. It is a PURE control-plane
        // FQDN — NEVER tenant `attach_verified_domain`'d — so the Concept-2 tenant-verification gate
        // would REFUSE it; the decouple fix serves it from the node control-plane source regardless.
        const DOMAIN: &str = "mail.listener.test";

        // Obtain the node's control-plane cert for DOMAIN via DNS-01 against Pebble — EXACTLY how the
        // `--acme-domain` renewal loop (`cert_refresh.run` → `obtain_or_load`) gets the cert the `:443`
        // edge serves. No DeployStore, no verify/attach: this is Concept 1, not tenant issuance.
        let provider: Arc<dyn DnsProvider> = Arc::new(ChallTestSrv {
            client: reqwest::Client::new(),
        });
        let base = boatramp_acme::acme::CertRequest {
            directory_url: DIRECTORY_URL.to_string(),
            contact_email: Some("ops@example.test".to_string()),
            domains: Vec::new(), // `obtain_or_load` overrides with [DOMAIN]
            dns_ttl: 60,
            propagation_wait: Duration::from_secs(2),
            propagation_poll_interval: Duration::from_secs(1),
            timeout: Duration::from_secs(120),
            extra_root_ca: Some(ca_path.clone()),
        };
        let issued = crate::acme_dns::obtain_or_load(DOMAIN, &base, &*provider, &dir)
            .await
            .expect("obtain the node control-plane cert via DNS-01 (Concept 1)");
        // Keep the leaf chain for the assertion before `issued` is moved into the resolver.
        let control_plane_chain = issued.certificate_pem.clone();
        let node_resolver = crate::acme_dns::sni_resolver(vec![(DOMAIN.to_string(), issued)])
            .expect("build the node control-plane SNI resolver");
        let node_certs = crate::acme_dns::NodeCertSource::new(node_resolver);

        // The listener TLS config EXACTLY as `serve.rs` builds it for `use_node_cert = true`: NO static
        // cert, `server_names` = the managed allowlist, `catch_all_on_demand = false`, and the shared
        // `node_certs` source. The on-demand resolver is carried (tier-2 slot) but NEVER consulted for a
        // managed name — here it is a dead/empty resolver to prove the managed tier doesn't touch it.
        let dead_on_demand = Arc::new(OnDemandResolver::from_cache(Arc::new(CertCache::default())));
        let server_names = vec![DOMAIN.to_string()];
        let listener_config = Arc::new(
            crate::acme_dns::build_listener_server_config_composite(
                None, // NO static cert_file — pure node-cert listener (impossible to build before #29)
                &server_names,
                &server_names, // managed_names
                false,         // catch_all_on_demand OFF — bounded to server_names
                dead_on_demand,
                Some(node_certs),
            )
            .expect("listener composite builds with no static cert (#29)"),
        );

        // THE decouple assertion: a REAL handshake on the listener config for its server_name is served
        // the node CONTROL-PLANE cert (the SAME leaf the renewal loop obtained == what `:443` serves) —
        // over a listener with NO static cert AND a domain that was NEVER tenant-verified/attached.
        let sni = ServerName::try_from(DOMAIN).unwrap();
        let served =
            served_leaf(&listener_config, sni).expect("the listener completes the handshake");
        assert_eq!(
            served,
            leaf_der(&control_plane_chain),
            "the listener serves the node CONTROL-PLANE cert (the exact leaf the node obtained == :443)"
        );
        // It is genuinely CA-ISSUED (a Pebble round-trip), not self-signed: issuer DN != subject DN.
        let (_, parsed) =
            x509_parser::parse_x509_certificate(&served).expect("the served leaf parses as X.509");
        assert_ne!(
            parsed.issuer().to_string(),
            parsed.subject().to_string(),
            "the served cert is CA-issued (issuer != subject), not a self-signed static cert"
        );

        // BOUND 1: an SNI OUTSIDE `server_names` is REFUSED — the listener never serves a cert for a
        // domain it did not declare (catch-all OFF, and `node_certs` holds no cert for it either).
        assert_eq!(
            served_leaf(
                &listener_config,
                ServerName::try_from("other.listener.test").unwrap()
            ),
            None,
            "an SNI outside server_names is refused (bounded to the allowlist)"
        );
        // BOUND 2: an SNI-less handshake refuses cleanly (no static fallback → fail-closed).
        assert_eq!(
            served_leaf(&listener_config, ServerName::try_from("127.0.0.1").unwrap()),
            None,
            "an SNI-less handshake on a no-static-cert listener refuses cleanly (fail-closed)"
        );

        let _ = std::fs::remove_dir_all(&dir);
        println!(
            "LISTENER NODE-CERT LIVE GATE OK: use_node_cert listener (no static cert) served the \
             Pebble-issued node CONTROL-PLANE cert for a PURE control-plane server_name (NOT \
             tenant-verified/attached), out-of-allowlist + SNI-less refused fail-closed"
        );
    }

    /// v0.79.0 LIVE GATE — the on-demand cert LIFECYCLE through a REAL edge listener against a local
    /// Pebble CA, with ZERO static names and the default TLS-ALPN-01 challenge:
    ///
    /// 1. Item 3 + item 2: a client's FIRST handshake for a verified name succeeds. The edge advertises
    ///    `acme-tls/1`, so Pebble's TLS-ALPN-01 validation — which connects back to this same edge —
    ///    is answered with the challenge cert, while the client's handshake waits in the pre-handshake
    ///    hook for the issuance (before, the edge refused `acme-tls/1` and every on-demand TLS-ALPN-01
    ///    issuance failed; and a first handshake always failed).
    /// 2. Item 1: the stored `notAfter` is the cert's REAL expiry (Pebble issues 90-second certs here),
    ///    and the sweep RENEWS the cert before it expires, the edge then serving the renewed cert.
    /// 3. Item 2: a restarted engine (fresh cache, same store) serves the stored cert straight after
    ///    its pre-warm, with no issuance.
    /// 4. A domain detached from its site is dropped: no longer served, its cert removed.
    ///
    /// `#[ignore]`d — needs `pebble` + `pebble-challtestsrv` on PATH (nix dev shell) + binds local
    /// ports: `cargo test -p boatramp --features acme-dns on_demand_lifecycle_against_pebble -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "needs pebble + pebble-challtestsrv on PATH (nix dev shell); binds local ports"]
    async fn on_demand_lifecycle_against_pebble() {
        use boatramp_core::deploy::DeployStore;
        use boatramp_core::project::ProjectRef;
        use boatramp_core::site::SiteName;

        const CHALLTESTSRV_MGMT: &str = "http://127.0.0.1:8455";
        const DIRECTORY_URL: &str = "https://localhost:14400/dir";
        const TLS_ALPN_PORT: u16 = 5401;
        const NAME: &str = "app.od.test";

        struct Child(tokio::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.start_kill();
            }
        }
        fn on_path(bin: &str) -> bool {
            std::process::Command::new(bin)
                .arg("-help")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok()
        }
        if !on_path("pebble") || !on_path("pebble-challtestsrv") {
            eprintln!(
                "skipping: pebble / pebble-challtestsrv not on PATH (run inside `nix develop`)"
            );
            return;
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("br-od-lifecycle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Pebble's own HTTPS cert (localhost) under a local CA the ACME client trusts.
        let ca_path = {
            use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let leaf_key = KeyPair::generate().unwrap();
            let leaf = CertificateParams::new(vec!["localhost".to_string()])
                .unwrap()
                .signed_by(&leaf_key, &ca_cert, &ca_key)
                .unwrap();
            std::fs::write(dir.join("cert.pem"), leaf.pem()).unwrap();
            std::fs::write(dir.join("key.pem"), leaf_key.serialize_pem()).unwrap();
            let p = dir.join("ca.pem");
            std::fs::write(&p, ca_cert.pem()).unwrap();
            p
        };
        let config = serde_json::json!({ "pebble": {
            "listenAddress": "[::]:14400", "managementListenAddress": "[::]:15400",
            "certificate": dir.join("cert.pem"), "privateKey": dir.join("key.pem"),
            "httpPort": 5402, "tlsPort": TLS_ALPN_PORT, "ocspResponderURL": "",
            // 90-second certs: renewal is due a third of the way from expiry (~30 s left).
            "profiles": { "default": { "description": "short-lived", "validityPeriod": 90 } } } });
        let config_path = dir.join("pebble.json");
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let _challtestsrv = Child(
            tokio::process::Command::new("pebble-challtestsrv")
                .args([
                    "-dnsserver",
                    "127.0.0.1:8453",
                    "-management",
                    "127.0.0.1:8455",
                ])
                // The edge answers TLS-ALPN-01; challtestsrv only resolves the name to the loopback.
                .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
                .args(["-defaultIPv4", "127.0.0.1", "-defaultIPv6", ""])
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble-challtestsrv"),
        );
        let _pebble = Child(
            tokio::process::Command::new("pebble")
                .args(["-config", config_path.to_str().unwrap()])
                .args(["-dnsserver", "127.0.0.1:8453"])
                .env("PEBBLE_VA_NOSLEEP", "1")
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble"),
        );
        let probe = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .user_agent("boatramp-od-lifecycle-test")
            .build()
            .unwrap();
        let mut last = String::new();
        let mut ready = false;
        for _ in 0..100 {
            match probe.get(DIRECTORY_URL).send().await {
                Ok(r) if r.status().is_success() => {
                    if probe.get(CHALLTESTSRV_MGMT).send().await.is_ok() {
                        ready = true;
                        break;
                    }
                    last = "challtestsrv management not answering".into();
                }
                Ok(r) => last = format!("directory status {}", r.status()),
                Err(e) => last = format!("directory: {e:?}"),
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!(ready, "Pebble + challtestsrv did not become ready: {last}");

        // The #02 allowlist: NAME attached + ownership-VERIFIED.
        let deploy = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        let proj = ProjectRef::new("shop");
        let site = SiteName::new("storefront");
        deploy
            .set_site_config(
                proj,
                "storefront",
                &boatramp_core::config::SiteConfig::default(),
            )
            .await
            .unwrap();
        deploy
            .start_domain_verification(
                proj,
                &site,
                NAME,
                boatramp_core::domain_verify::VerificationMethod::Dns,
                100,
            )
            .await
            .unwrap();
        deploy
            .mark_domain_verified(proj, &site, NAME)
            .await
            .unwrap();
        deploy
            .attach_verified_domain(proj, &site, NAME)
            .await
            .unwrap();

        let kv: Arc<dyn boatramp_core::kv::KvStore> = Arc::new(boatramp_core::kv::MemoryKv::new());
        let cert_store: Arc<dyn CertStore> =
            Arc::new(boatramp_core::cert::KvCertStore::new(kv.clone()));
        let od_cfg = |wait: u64, sweep: u64| boatramp_node::config::OnDemandTlsConfig {
            enabled: true,
            // The DEFAULT challenge: TLS-ALPN-01 on the edge.
            directory_url: Some(DIRECTORY_URL.to_string()),
            rate_limit_per_hour: Some(0),
            renew_check_interval_secs: Some(sweep),
            handshake_wait_secs: Some(wait),
            // Drop a detached name's cert on the first sweep (the default keeps it for a day).
            unauthorized_grace_secs: Some(0),
            ..Default::default()
        };
        let engine = Arc::new(
            from_serve_config(
                &od_cfg(60, 1),
                deploy.clone(),
                cert_store.clone(),
                Arc::new(|| true),
                None,
                kv.clone(),
                None,
                Some(ca_path.clone()),
            )
            .expect("on-demand engine builds"),
        );
        assert_eq!(engine.prewarm().await, 0, "nothing stored yet");

        // The edge: ZERO static names, the on-demand resolver, the pre-handshake hook — served by the
        // production accept loop on Pebble's tlsPort (where the VA validates TLS-ALPN-01).
        let edge_config = crate::acme_dns::build_server_config_maybe_from_resolver(
            crate::acme_dns::sni_resolver(Vec::new()).unwrap(),
            Some(engine.resolver()),
            None,
            None,
        );
        assert!(
            edge_config
                .alpn_protocols
                .iter()
                .any(|p| p == b"acme-tls/1")
        );
        let tls = boatramp_server::ReloadableTls::new(edge_config).with_sni_prepare(engine.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", TLS_ALPN_PORT))
            .await
            .expect("bind the edge on the Pebble tlsPort");
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "edge ok" }));
        tokio::spawn(boatramp_server::serve_tls_listener(
            listener,
            tls,
            app,
            std::future::pending::<()>(),
        ));

        // One client handshake + `GET /`; the served leaf DER on success. A blocking rustls client on
        // a std socket (run off the runtime), with a generous timeout for a first handshake that waits
        // on issuance.
        async fn fetch(sni: &str) -> Option<Vec<u8>> {
            let sni = sni.to_string();
            tokio::task::spawn_blocking(move || fetch_blocking(&sni))
                .await
                .ok()
                .flatten()
        }
        fn fetch_blocking(sni: &str) -> Option<Vec<u8>> {
            use rustls::client::danger::{
                HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
            };
            use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
            use rustls::{DigitallySignedStruct, SignatureScheme};
            use std::io::{Read, Write};
            #[derive(Debug)]
            struct AcceptAny;
            impl ServerCertVerifier for AcceptAny {
                fn verify_server_cert(
                    &self,
                    _: &CertificateDer<'_>,
                    _: &[CertificateDer<'_>],
                    _: &ServerName<'_>,
                    _: &[u8],
                    _: UnixTime,
                ) -> std::result::Result<ServerCertVerified, rustls::Error> {
                    Ok(ServerCertVerified::assertion())
                }
                fn verify_tls12_signature(
                    &self,
                    _: &[u8],
                    _: &CertificateDer<'_>,
                    _: &DigitallySignedStruct,
                ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                    Ok(HandshakeSignatureValid::assertion())
                }
                fn verify_tls13_signature(
                    &self,
                    _: &[u8],
                    _: &CertificateDer<'_>,
                    _: &DigitallySignedStruct,
                ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
                    Ok(HandshakeSignatureValid::assertion())
                }
                fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                    rustls::crypto::aws_lc_rs::default_provider()
                        .signature_verification_algorithms
                        .supported_schemes()
                }
            }
            let mut client = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAny))
                .with_no_client_auth();
            client.alpn_protocols = vec![b"http/1.1".to_vec()];
            let tcp = std::net::TcpStream::connect(("127.0.0.1", TLS_ALPN_PORT)).ok()?;
            tcp.set_read_timeout(Some(Duration::from_secs(120))).ok()?;
            let conn = rustls::ClientConnection::new(
                Arc::new(client),
                ServerName::try_from(sni.to_string()).ok()?,
            )
            .ok()?;
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            stream
                .write_all(
                    format!("GET / HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .ok()?;
            let mut body = Vec::new();
            let _ = stream.read_to_end(&mut body);
            let leaf = stream
                .conn
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|c| c.as_ref().to_vec())?;
            String::from_utf8_lossy(&body)
                .contains("edge ok")
                .then_some(leaf)
        }
        fn is_ca_issued(der: &[u8]) -> bool {
            let (_, cert) = x509_parser::parse_x509_certificate(der).unwrap();
            cert.issuer() != cert.subject()
        }

        // 1. The FIRST handshake succeeds, served a CA-issued cert obtained via TLS-ALPN-01 on this
        //    very edge.
        let first = fetch(NAME)
            .await
            .expect("the first handshake for a verified name succeeds (item 2 + item 3)");
        assert!(
            is_ca_issued(&first),
            "served the Pebble-issued cert, not a challenge cert"
        );

        // 2. The REAL notAfter is stored (a 90 s cert, not a stamped 60-day guess)...
        let stored = cert_store.get(NAME).await.unwrap().expect("stored");
        let (_, real_not_after) = leaf_validity(&stored.chain_pem).unwrap();
        assert_eq!(
            stored.not_after_unix, real_not_after,
            "the stored expiry is the cert's own"
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            stored.not_after_unix <= now + 120,
            "a 90-second cert: {}",
            stored.not_after_unix - now
        );
        // ...and the sweep renews it before it expires; the edge then serves the renewed cert.
        let mut renewed = None;
        for _ in 0..240 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if let Ok(Some(c)) = cert_store.get(NAME).await
                && c.chain_pem != stored.chain_pem
            {
                renewed = Some(c);
                break;
            }
        }
        let renewed =
            renewed.expect("the sweep renewed the on-demand cert before it expired (item 1)");
        assert!(renewed.not_after_unix > stored.not_after_unix);
        let renewed_leaf = rustls_pemfile::certs(&mut renewed.chain_pem.as_bytes())
            .next()
            .unwrap()
            .unwrap()
            .as_ref()
            .to_vec();
        assert_eq!(
            fetch(NAME).await,
            Some(renewed_leaf.clone()),
            "the edge serves the renewed cert"
        );

        // 3. A restarted engine (fresh cache, same store) serves the stored cert right after its
        //    pre-warm — no issuance, no failed first handshake.
        let restarted = from_serve_config(
            &od_cfg(0, 3600),
            deploy.clone(),
            cert_store.clone(),
            Arc::new(|| true),
            None,
            kv.clone(),
            None,
            Some(ca_path),
        )
        .unwrap();
        let fresh = restarted.resolver();
        assert!(
            fresh.resolve_sni(NAME, false).is_none(),
            "a fresh cache starts empty"
        );
        assert_eq!(restarted.prewarm().await, 1);
        assert!(
            fresh.resolve_sni(NAME, false).is_some(),
            "the restarted engine serves the stored cert straight after the pre-warm (item 2)"
        );

        // 4. Detach the domain: the sweep drops it — not served, its cert removed.
        deploy.detach_domain(proj, &site, NAME).await.unwrap();
        let mut dropped = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if matches!(cert_store.get(NAME).await, Ok(None)) {
                dropped = true;
                break;
            }
        }
        assert!(
            dropped,
            "the leader's sweep removes a detached domain's cert"
        );
        assert!(
            fetch(NAME).await.is_none(),
            "a detached domain is no longer served"
        );

        let _ = std::fs::remove_dir_all(&dir);
        println!(
            "ON-DEMAND LIFECYCLE OK: first handshake served via TLS-ALPN-01 on the edge (zero static \
             names), real notAfter stored, renewed by the sweep and served, pre-warmed after a \
             restart, dropped when detached"
        );
    }

    /// CHANGE 2 LIVE GATE (Concept 1): obtain TWO control-plane (`--acme-domain`) certs via DIFFERENT
    /// challenges against a local Pebble CA — one DNS-01, one TLS-ALPN-01 — through the per-domain
    /// routing (`ControlPlaneTls::solver_for` → `obtain_or_load_with`). The DNS-01 domain validates via
    /// challtestsrv's `_acme-challenge` TXT; the TLS-ALPN-01 domain validates on the node's OWN `:443`
    /// edge, which is bound here on Pebble's `tlsPort` serving the edge composite's `node_challenge` tier
    /// (the SAME `CertCache` the control-plane TLS-ALPN-01 solver installs its challenge cert into). This
    /// is the mechanism CHANGE 2 adds, end to end against a real CA.
    ///
    /// `#[ignore]`d — needs `pebble` + `pebble-challtestsrv` on PATH (nix dev shell) + binds local
    /// ports; CANNOT run on darwin — run on lighthouse / the mailroom DNS-01 gate:
    /// `cargo test -p boatramp --features acme-dns control_plane_dual_challenge_against_pebble -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs pebble + pebble-challtestsrv on PATH (nix dev shell); binds local ports"]
    async fn control_plane_dual_challenge_against_pebble() {
        use boatramp_acme::dns::{DnsError, DnsProvider, DnsRecord};
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const CHALLTESTSRV_MGMT: &str = "http://127.0.0.1:8355";
        const DIRECTORY_URL: &str = "https://localhost:14300/dir";
        // Pebble's VA connects to this port for the TLS-ALPN-01 validation (the edge binds it below).
        const TLS_ALPN_PORT: u16 = 5301;
        const DNS_DOMAIN: &str = "dns.cp.test";
        const ALPN_DOMAIN: &str = "alpn.cp.test";

        /// A `DnsProvider` backed by challtestsrv's management API (the `_acme-challenge` TXT for DNS-01).
        struct ChallTestSrv {
            client: reqwest::Client,
        }
        #[async_trait]
        impl DnsProvider for ChallTestSrv {
            async fn upsert(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/set-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name), "value": record.kind.flat_value() }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
            async fn delete(&self, record: &DnsRecord) -> Result<(), DnsError> {
                self.client
                    .post(format!("{CHALLTESTSRV_MGMT}/clear-txt"))
                    .json(&serde_json::json!({ "host": format!("{}.", record.name) }))
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| DnsError::Backend(e.to_string()))?;
                Ok(())
            }
        }
        struct Child(tokio::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.start_kill();
            }
        }
        fn on_path(bin: &str) -> bool {
            std::process::Command::new(bin)
                .arg("-help")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok()
        }
        fn mint_certs(dir: &std::path::Path) -> std::path::PathBuf {
            use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
            let ca_key = KeyPair::generate().unwrap();
            let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
            let ca_path = dir.join("ca.pem");
            std::fs::write(&ca_path, ca_cert.pem()).unwrap();
            std::fs::write(dir.join("cert.pem"), leaf_cert.pem()).unwrap();
            std::fs::write(dir.join("key.pem"), leaf_key.serialize_pem()).unwrap();
            ca_path
        }
        /// Complete ONE `acme-tls/1` validation handshake over a real socket, then drop it (the CA's
        /// successful handshake is the proof — the connection carries no request). A minimal manual
        /// rustls server loop (no tokio-rustls dep).
        async fn serve_one(mut stream: tokio::net::TcpStream, cfg: Arc<rustls::ServerConfig>) {
            let mut conn = match rustls::ServerConnection::new(cfg) {
                Ok(c) => c,
                Err(_) => return,
            };
            let mut buf = [0u8; 8192];
            loop {
                while conn.wants_write() {
                    let mut out = Vec::new();
                    if conn.write_tls(&mut out).is_err() || out.is_empty() {
                        break;
                    }
                    if stream.write_all(&out).await.is_err() {
                        return;
                    }
                }
                if !conn.is_handshaking() {
                    return; // handshake complete (challenge satisfied)
                }
                let n = match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                let mut rd: &[u8] = &buf[..n];
                while !rd.is_empty() {
                    if conn.read_tls(&mut rd).is_err() || conn.process_new_packets().is_err() {
                        return;
                    }
                }
            }
        }

        if !on_path("pebble") || !on_path("pebble-challtestsrv") {
            eprintln!(
                "skipping: pebble / pebble-challtestsrv not on PATH (run inside `nix develop`)"
            );
            return;
        }
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("br-cp-dual-pebble-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = mint_certs(&dir);
        let config = serde_json::json!({ "pebble": {
            "listenAddress": "[::]:14300", "managementListenAddress": "[::]:15300",
            "certificate": dir.join("cert.pem"), "privateKey": dir.join("key.pem"),
            "httpPort": 5302, "tlsPort": TLS_ALPN_PORT, "ocspResponderURL": "" } });
        let config_path = dir.join("pebble.json");
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let _challtestsrv = Child(
            tokio::process::Command::new("pebble-challtestsrv")
                .args([
                    "-dnsserver",
                    "127.0.0.1:8353",
                    "-management",
                    "127.0.0.1:8355",
                ])
                // DNS-01 only is served by TXT; the VA resolves A records via challtestsrv's DNS.
                // Disable challtestsrv's OWN http/tls-alpn responders — the node's edge answers
                // TLS-ALPN-01. `-defaultIPv4` answers A queries (both domains resolve to the loopback
                // the edge + Pebble run on); `-defaultIPv6 ""` disables the default AAAA=::1 answer so
                // the TLS-ALPN-01 VA dials the IPv4 edge (bound on 127.0.0.1) instead of an unbound
                // [::1] (which would refuse → authz INVALID — a harness artifact, not a product fault).
                .args(["-http01", "", "-https01", "", "-tlsalpn01", "", "-doh", ""])
                .args(["-defaultIPv4", "127.0.0.1", "-defaultIPv6", ""])
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble-challtestsrv"),
        );
        let _pebble = Child(
            tokio::process::Command::new("pebble")
                .args(["-config", config_path.to_str().unwrap()])
                .args(["-dnsserver", "127.0.0.1:8353"])
                .env("PEBBLE_VA_NOSLEEP", "1")
                .kill_on_drop(true)
                .spawn()
                .expect("spawn pebble"),
        );
        let probe = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .user_agent("boatramp-cp-dual-pebble-test")
            .build()
            .unwrap();
        let mut ready = false;
        for _ in 0..50 {
            if probe
                .get(DIRECTORY_URL)
                .send()
                .await
                .map(|r| r.status().is_success())
                .unwrap_or(false)
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert!(ready, "Pebble directory did not become ready");
        for _ in 0..50 {
            if probe.get(CHALLTESTSRV_MGMT).send().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let provider: Arc<dyn DnsProvider> = Arc::new(ChallTestSrv {
            client: reqwest::Client::new(),
        });
        let base = boatramp_acme::acme::CertRequest {
            directory_url: DIRECTORY_URL.to_string(),
            contact_email: Some("ops@example.test".to_string()),
            domains: Vec::new(),
            dns_ttl: 60,
            propagation_wait: Duration::from_secs(2),
            propagation_poll_interval: Duration::from_secs(1),
            timeout: Duration::from_secs(120),
            extra_root_ca: Some(ca_path.clone()),
        };

        // Per-domain routing: DNS_DOMAIN → DNS-01 (default); ALPN_DOMAIN → TLS-ALPN-01 (override).
        let control_plane = crate::acme_dns::ControlPlaneTls::from_overrides(&[
            boatramp_node::config::ControlPlaneDomainTls {
                domain: ALPN_DOMAIN.to_string(),
                challenge: boatramp_node::config::ControlPlaneChallenge::TlsAlpn01,
            },
        ]);

        // Bind the node's `:443` edge on Pebble's tlsPort, serving the composite's `node_challenge` tier
        // (the control-plane TLS-ALPN-01 challenge cache) so the CA's validation handshake is answered.
        let edge_cfg = Arc::new(crate::acme_dns::build_server_config_maybe_from_resolver(
            crate::acme_dns::sni_resolver(Vec::new()).unwrap(),
            None,
            Some(control_plane.challenge_cache().clone()),
            None,
        ));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", TLS_ALPN_PORT))
            .await
            .expect("bind the control-plane TLS-ALPN-01 edge on the Pebble tlsPort");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve_one(stream, edge_cfg.clone()));
            }
        });

        // Obtain the DNS-01 control-plane domain (default solver).
        let dns_cert = crate::acme_dns::obtain_or_load_with(
            DNS_DOMAIN,
            &base,
            provider.as_ref(),
            &dir,
            control_plane.solver_for(DNS_DOMAIN),
            crate::acme_dns::ObtainLimits::default(),
        )
        .await
        .expect("obtain the DNS-01 control-plane cert against Pebble");
        assert!(
            dns_cert.certificate_pem.contains("BEGIN CERTIFICATE"),
            "a real Pebble-issued chain for the DNS-01 control-plane domain"
        );

        // Obtain the TLS-ALPN-01 control-plane domain (override solver): the solver installs the
        // challenge cert into the shared cache, Pebble's VA validates on the bound edge above.
        let alpn_cert = crate::acme_dns::obtain_or_load_with(
            ALPN_DOMAIN,
            &base,
            provider.as_ref(),
            &dir,
            control_plane.solver_for(ALPN_DOMAIN),
            crate::acme_dns::ObtainLimits::default(),
        )
        .await
        .expect("obtain the TLS-ALPN-01 control-plane cert against Pebble (validated on the edge)");
        assert!(
            alpn_cert.certificate_pem.contains("BEGIN CERTIFICATE"),
            "a real Pebble-issued chain for the TLS-ALPN-01 control-plane domain"
        );

        // cert-acquisition P1 — ISOLATION through the REAL `obtain_or_load_with` against Pebble: a
        // good domain (its DNS-01 challenge CAN be presented) alongside a doomed domain (its
        // challenge CANNOT — the provider refuses to publish the TXT, so Pebble validation fails).
        // Driven exactly as the serve refresh loop drives it (continue-on-failure); the good cert
        // must still be issued and the doomed domain merely skipped — one bad name never poisons the
        // batch. This is the pebble-backed counterpart to the unit `collect_obtained` isolation test.
        struct FailingProvider;
        #[async_trait]
        impl DnsProvider for FailingProvider {
            async fn upsert(&self, _record: &DnsRecord) -> Result<(), DnsError> {
                Err(DnsError::Backend(
                    "isolation test: this domain's challenge cannot be presented".to_string(),
                ))
            }
            async fn delete(&self, _record: &DnsRecord) -> Result<(), DnsError> {
                Ok(())
            }
        }
        let good_provider: Arc<dyn DnsProvider> = Arc::new(ChallTestSrv {
            client: reqwest::Client::new(),
        });
        let bad_provider: Arc<dyn DnsProvider> = Arc::new(FailingProvider);
        const ISO_GOOD: &str = "iso-good.cp.test";
        const ISO_DOOMED: &str = "iso-doomed.cp.test";
        let mut served = Vec::new();
        for (name, prov) in [(ISO_GOOD, &good_provider), (ISO_DOOMED, &bad_provider)] {
            // Continue-on-failure — mirrors `serve::collect_obtained`.
            if let Ok(cert) = crate::acme_dns::obtain_or_load_with(
                name,
                &base,
                prov.as_ref(),
                &dir,
                control_plane.solver_for(name),
                crate::acme_dns::ObtainLimits::default(),
            )
            .await
            {
                served.push((name, cert));
            }
        }
        let served_names: Vec<&str> = served.iter().map(|(n, _)| *n).collect();
        assert_eq!(
            served_names,
            vec![ISO_GOOD],
            "ISOLATION: a domain whose challenge can't be presented must NOT drop the good \
             domain's cert (one bad name never poisons the batch)"
        );

        // cert-acquisition P2: an explicit DNS-01 `cert_source` obtains its cert via the SAME pebble
        // provider (independent of the --acme-domain batch), alongside a BYOCert source — both served
        // from the one `ExplicitCertSources` handle. Proves the real DNS-01 source path end-to-end and
        // that a BYOCert source serves its static cert; one failing never drops the other.
        {
            use boatramp_node::config::CertSourceConfig;
            let byo_kp =
                rcgen::generate_simple_self_signed(vec!["byo.cp.test".to_string()]).unwrap();
            let byo_cert = dir.join("byo.pem");
            let byo_key = dir.join("byo.key");
            std::fs::write(&byo_cert, byo_kp.cert.pem()).unwrap();
            std::fs::write(&byo_key, byo_kp.key_pair.serialize_pem()).unwrap();
            let mut sources_cfg = std::collections::BTreeMap::new();
            sources_cfg.insert("src-dns.cp.test".to_string(), CertSourceConfig::Dns01);
            sources_cfg.insert(
                "byo.cp.test".to_string(),
                CertSourceConfig::Byocert {
                    cert_file: byo_cert,
                    key_file: byo_key,
                },
            );
            let sources = crate::acme_dns::ExplicitCertSources::from_config(&sources_cfg).unwrap();
            let p2_provider: Arc<dyn DnsProvider> = Arc::new(ChallTestSrv {
                client: reqwest::Client::new(),
            });
            sources
                .refresh(
                    p2_provider.as_ref(),
                    &base,
                    &dir,
                    crate::acme_dns::ObtainLimits::default(),
                )
                .await;
            let node = sources.node_source();
            assert!(
                node.resolve_sni("src-dns.cp.test").is_some(),
                "the DNS-01 cert_source obtained a real cert via its provider (independent of the batch)"
            );
            assert!(
                node.resolve_sni("byo.cp.test").is_some(),
                "the BYOCert cert_source serves its static cert"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
        println!(
            "CONTROL-PLANE DUAL-CHALLENGE + ISOLATION LIVE GATE OK: `{DNS_DOMAIN}` issued via \
             DNS-01 and `{ALPN_DOMAIN}` via TLS-ALPN-01 (validated on the node's own :443 edge); \
             and `{ISO_GOOD}` was still issued while `{ISO_DOOMED}` (un-presentable challenge) was \
             isolated and skipped"
        );
    }
}
