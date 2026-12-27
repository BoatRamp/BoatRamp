//! Content-addressed deployments with atomic activation.
//!
//! A **deployment** is an immutable [`Manifest`] mapping site paths to content
//! hashes. File contents ("blobs") are stored once, keyed by their SHA-256, in
//! a [`Storage`] backend; the manifest and the per-site "current" pointer live
//! in a [`KvStore`].
//!
//! Publishing is therefore:
//! 1. upload any blobs the server is missing (dedup is automatic — identical
//!    bytes share a key),
//! 2. store the manifest, and
//! 3. atomically point the site at it.
//!
//! Because the pointer write is a single atomic KV operation, a reader always
//! sees either the previous deployment or the new one in full — never a
//! half-published mix. Rollback is just pointing the site at an older manifest.

use crate::time::now_unix;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use futures::StreamExt;
use sha2::{Digest, Sha256};

use crate::config::SiteConfig;
use crate::domain_verify::{DomainVerification, VerificationMethod};
use crate::error::DeployError;
use crate::kv::{Guard, KvStore, WriteOp};
use crate::project::{DomainOwner, ProjectRef};
use crate::site::SiteName;
use crate::{ByteStream, GetObject, PutMeta, Storage, StorageError};

// The per-file descriptor, its precompressed variants, the immutable
// content-addressed `Manifest`, and `sha256_hex` are wasm-clean wire types in
// `boatramp-types` (so the edge Worker + web console share one definition);
// re-exported so `boatramp_core::deploy::{FileEntry, Variant, Manifest,
// sha256_hex}` are unchanged. `Manifest`'s methods now return `ConfigError`,
// which converts to `DeployError` via the existing `From` at `?` sites.
pub use boatramp_types::file::{FileEntry, Variant};
pub use boatramp_types::manifest::{Manifest, sha256_hex};

// The deployment **wire structs** — provenance metadata, activation history,
// and the GC/scrub reports — are pure serde wire types in `boatramp-types` (so
// the server, CLI, and web console share one definition); re-exported so
// `boatramp_core::deploy::{DeployMeta, …, ScrubReport}` are unchanged. The
// `DeployStore` plumbing below that produces them stays here.
pub use boatramp_types::deploy::{
    ACTIVATION_WARNING_HEADER, BlobMismatch, BlobReadError, DeployMeta, DeployMetaInput,
    DeploymentList, GcReport, HistoryEntry, ScrubReport,
};

/// Tuning for a garbage-collection pass: a safety grace window plus a retention
/// policy. The defaults are conservative — no retention pressure (all history is
/// kept) and no grace window — so callers opt into pruning aggressiveness.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GcOptions {
    /// Never collect a manifest first-seen within this many seconds, even if it
    /// is unreferenced. This protects an in-flight deploy whose blobs/manifest
    /// are uploaded but not yet activated (so not yet reachable from history).
    pub grace_secs: u64,
    /// Keep at most this many most-recent history entries per site as
    /// retention-protected (beyond `current` and aliases, which are always
    /// kept). `None` keeps the entire history.
    pub keep_last: Option<usize>,
    /// Also keep any history entry activated within this many seconds, even
    /// beyond `keep_last`. `None` applies no age-based retention.
    pub keep_age_secs: Option<u64>,
}

/// A referenced-but-MISSING content-addressed blob — a dead reference found by
/// [`DeployStore::verify_blobs`]. The referenced component/file is pointed at by a live site
/// deployment or function but is absent from the blob backend (e.g. deleted by the pre-fix GC bug, or
/// lost in a backend migration) — so an invoke/serve of it would 404.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeadBlobReference {
    /// The missing blob's content hash (its CAS key is `{hash[..2]}/{hash}`).
    pub hash: String,
    /// A human hint at what references it (e.g. `"function default/identity"`).
    pub referrer: String,
}

/// A referenced blob whose DECLARED size (in a live manifest's file entry / variant) disagrees with
/// the size the backend actually STORES — an index↔object drift (`boatramp blob verify`,
/// PLAN-clone-robustness #3). The serve path emits the declared size as `Content-Length`, so a
/// stored object shorter than its declared size streams a truncated/hung response; such a blob is
/// also exactly what makes a streaming clone of this project fail-closed. Read-only detection.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlobSizeMismatch {
    /// The blob's content hash (its CAS key is `{hash[..2]}/{hash}`).
    pub hash: String,
    /// A human hint at what references it.
    pub referrer: String,
    /// The size the manifest declares for this blob (the `Content-Length` the serve path emits).
    pub declared: u64,
    /// The size the backend actually stores (`head().size`); `None` when the backend reports no
    /// size (so a bare presence check could not compare — surfaced so it is not silently ignored).
    pub stored: Option<u64>,
}

/// Most recent activations retained per site.
const MAX_HISTORY: usize = 100;

/// Canonicalize a routing host: trimmed, no trailing dot, lower-cased. Host names
/// are case-insensitive and a trailing dot is a legal FQDN form, so the routing
/// index — and the host-uniqueness guard that protects it — must key on one
/// canonical form. Otherwise a case- or dot-variant (`Example.com`, `example.com.`)
/// would write a *second* `domain/<host>` entry and slip past the hijack guard,
/// then route real traffic when a client sends that exact `Host`.
fn canon_host(host: &str) -> String {
    crate::host::Host::new(host).routing_key()
}

/// Backfill an observed replica record's owning `project` from the scoping key
/// when a pre-v0.3.12 record left it empty (the `#[serde(default)]` blank). Stamps
/// both the handle and, when parked (Zero), its snapshot, so the backend derives
/// the *real* project's identity/IPAM key — never `""` — on adoption/reconcile. A
/// record that already carries a project is left untouched (idempotent).
fn backfill_replica_project(state: &mut crate::compute::ObservedInstance, project: &str) {
    if state.handle.project.is_empty() {
        state.handle.project = project.to_string();
    }
    if let Some(snap) = state.snapshot.as_mut()
        && snap.project.is_empty()
    {
        snap.project = project.to_string();
    }
}

/// Whether `key` is a sharded blob key (`ab/<64 hex>`). Used so GC never
/// touches objects it did not write, even in a shared bucket.
///
/// Also the immutable, content-addressed half of the `FallbackStorage` read-through
/// allowlist ([`boatramp_storage::FallbackStorage`]) — a composite read-fallback falls
/// through to its secondary ONLY for a boatramp-owned key (`is_blob_key`, or the mutable
/// `hblob/`/`mqgp/` guest/messaging prefixes), so a stray non-boatramp key can never
/// silently resurrect off a secondary during a transition. `pub` so that generic
/// storage-crate predicate can reuse this ONE definition.
pub fn is_blob_key(key: &str) -> bool {
    match key.split_once('/') {
        Some((shard, hash)) => {
            shard.len() == 2
                && hash.len() == 64
                && shard.bytes().all(|b| b.is_ascii_hexdigit())
                && hash.bytes().all(|b| b.is_ascii_hexdigit())
        }
        None => false,
    }
}

/// A compute workload whose stored record this build cannot decode (e.g. written by a newer
/// version). Its desired state is unknown, so it is HELD: its replicas are left running (never
/// stopped, never reaped), its IPs and volumes kept, and it is never (re)scheduled — while every
/// other workload reconciles normally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldWorkload {
    /// The owning project.
    pub project: String,
    /// The workload name (from the record's key).
    pub name: String,
    /// The stored record's KV key.
    pub key: String,
    /// The active spec id, when it could still be read from the raw record.
    pub active: Option<String>,
    /// Every reference the raw record could hold ([`possible_references`]) — `None` when it is
    /// not even JSON, so nothing it references can be named.
    pub references: Option<BTreeSet<String>>,
    /// An operator acknowledged this record ([`ACK_UNDECODABLE_PREFIX`]): the volume reaper and a
    /// project force-delete no longer hold anything for it.
    pub acknowledged: bool,
}

/// [`DeployStore::list_compute_workloads_all`]: every decodable workload with its project, plus
/// every [`HeldWorkload`].
#[derive(Debug, Clone, Default)]
pub struct ComputeWorkloadsAll {
    /// `(project, workload)` for every decodable record.
    pub rows: Vec<(String, crate::compute::ComputeWorkload)>,
    /// Every record this build cannot decode.
    pub held: Vec<HeldWorkload>,
}

impl ComputeWorkloadsAll {
    /// No workload at all (decodable or held).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty() && self.held.is_empty()
    }
    /// Whether `(project, name)` is a held workload.
    #[must_use]
    pub fn is_held(&self, project: &str, name: &str) -> bool {
        self.held
            .iter()
            .any(|h| h.project == project && h.name == name)
    }
}

/// Ties a blob [`Storage`] to a metadata [`KvStore`] to provide
/// content-addressed deployments and atomic activation.
/// A cheaply-cloneable handle to the deploy store. Held per Axum request as
/// `State<DeployStore>`, so it is **cloned on every request** — a single `Arc`
/// makes that one atomic bump rather than one per field (the multi-`Arc` clone/drop
/// was a measurable per-request cost under proxy load). All state lives in
/// [`DeployStoreInner`]; `Deref` exposes its fields, so methods read `self.kv`
/// etc. unchanged.
#[derive(Clone)]
pub struct DeployStore(Arc<DeployStoreInner>);

/// Whether an invocation in `status` is settled for good (it leaves the pending index).
fn invocation_terminal(status: crate::function::InvocationStatus) -> bool {
    matches!(
        status,
        crate::function::InvocationStatus::Succeeded | crate::function::InvocationStatus::Failed
    )
}

/// The decoded-manifest cache's starting capacity (an LRU, grown on demand — see
/// [`DeployStore::reserve_manifest_cache`]).
const MANIFEST_CACHE_MIN: usize = 256;

/// The control-plane KV key holding the envelope-sealed cluster AOT root (cold-start cap-req
/// 09). A public wrapper over the `pub(crate)` `keys` module so the serve layer can
/// get-or-create the sealed root against the raw KV it already holds.
pub fn aot_mac_key_kv_key() -> String {
    keys::aot_mac_key()
}

impl std::ops::Deref for DeployStore {
    type Target = DeployStoreInner;
    fn deref(&self) -> &DeployStoreInner {
        &self.0
    }
}

/// The shared inner state behind [`DeployStore`] (one `Arc`, cloned per request).
pub struct DeployStoreInner {
    storage: Arc<dyn Storage>,
    kv: Arc<dyn KvStore>,
    /// Serializes host-claim read-modify-writes on the domain routing index
    /// (`set_site_config` / `attach_verified_domain`), so a `domain/<host>`
    /// mapping can't be checked-then-overwritten across an `await` and one site
    /// can't race in to hijack another's domain. Process-local: airtight on a
    /// single node; a Raft cluster needs the same as a consensus-level
    /// conditional (noted on [`set_site_config`](Self::set_site_config)).
    domain_claim_lock: Arc<futures::lock::Mutex<()>>,
    /// Hot-path cache of parsed site configs, keyed by the immutable
    /// `siteconfig/<hash>` content hash (a config body never changes under its
    /// key). The serve path resolves a config on every request; without this it
    /// re-reads and re-parses the whole `SiteConfig` JSON each time — the dominant
    /// per-request allocation under load (profiled). Read-mostly `RwLock` (a write
    /// only on a cache miss / new deploy) so it doesn't add the per-request mutex
    /// contention a plain `Mutex` would.
    site_config_cache: Arc<std::sync::RwLock<std::collections::HashMap<String, Arc<SiteConfig>>>>,
    /// Decoded manifests keyed by deployment id (a manifest never changes under its id — the id is
    /// its content hash), for readers that look at the same active deployments over and over: the
    /// scheduler's maintenance walk re-decoded every active manifest (thousands of file entries
    /// each) on every 500 ms tick. An LRU whose capacity a reader that cycles through a known set
    /// raises to fit it ([`DeployStore::reserve_manifest_cache`]) — a cyclic walk over more entries
    /// than an LRU holds would otherwise miss on every read.
    manifest_cache: Arc<std::sync::Mutex<lru::LruCache<String, Arc<Manifest>>>>,
    /// Hot-path cache of small, content-addressed blob *bodies* (the static serve
    /// path), keyed by the immutable content hash. A hit serves a single refcounted
    /// `Bytes` frame — no `open`, no `ReaderStream` per-chunk allocation, no disk
    /// read — which the profile flagged as the dominant static-path allocation.
    /// Bounded by total bytes; large blobs are never cached (they stream). Same
    /// read-mostly `RwLock` rationale as [`site_config_cache`].
    blob_body_cache: Arc<std::sync::RwLock<BlobBodyCache>>,
    /// Hot-path cache of `Host` → resolved `(project, site)` domain routing, so the
    /// serve path skips the per-request `domain/<host>` (+ wildcard-suffix walk) KV
    /// gets. Crucially it caches **misses** too: [`CachedKv`](crate::kv::CachedKv)
    /// does not negative-cache a `domain/<host>` lookup (its tombstones are scoped to the
    /// secret keyspace — [`CachedKv::negative_cacheable`](crate::kv::CachedKv) — so an
    /// "absent ⇒ default site" domain miss stays read-through there), and the common case —
    /// a `Host` with no custom domain that falls through to the default site — is all misses,
    /// so without THIS cache every request re-hits the KV up the label chain (profiled as the
    /// single dominant per-request read under proxy load). Invalidated by `domain_epoch`.
    domain_cache: Arc<std::sync::RwLock<DomainResolveCache>>,
    /// Monotonic generation for `domain_cache`, bumped on every domain-index write
    /// (`set_site_config` / `delete_site`). A resolution cached under an older
    /// generation is discarded, so a re-pointed or removed host is never served from
    /// a stale entry — keeping the host-hijack guard exact. Domain changes are rare,
    /// so a coarse whole-cache epoch beats per-key tracking.
    domain_epoch: Arc<std::sync::atomic::AtomicU64>,
    /// Boot-time control-plane KV degraded-state breadcrumb (v0.9.0 KV-recovery, C6; the same
    /// `DEGRADED.json` snapshot surfaced on `GET /api/kv-status`). `Some` ⇒ a self-heal-on-open
    /// quarantined a torn WAL tail (or rolled a manifest back) THIS boot, so the control-plane view
    /// may be missing acked writes beyond the durable frontier. A DESTRUCTIVE `prune_project` apply
    /// REFUSES in this state (Security review Finding C): a live site whose `current/`/`site/`
    /// pointer is transiently absent in the quarantined view would be misclassified `DeadSite` and
    /// its records deleted. A dry-run report still runs (read-only, advisory). `None` ⇒ clean (the
    /// default for every `new()`-built store; set once at node boot via [`with_kv_degraded`]).
    ///
    /// [`with_kv_degraded`]: DeployStore::with_kv_degraded
    kv_degraded: Option<crate::kv::DegradedMarker>,
    /// The node's purge of a project's data held outside the control-plane KV (blob objects,
    /// per-site SQL files) — set once the node has built its handler backends
    /// ([`DeployStore::set_project_data_purger`]); shared by every clone of the store.
    data_purger: Arc<std::sync::RwLock<Option<Arc<dyn ProjectDataPurger>>>>,
}

/// Backing store for [`DeployStore::domain_cache`]: the generation the map was built
/// under, plus the memoized `Host` → owner resolutions (hits *and* misses).
#[derive(Default)]
struct DomainResolveCache {
    epoch: u64,
    map: std::collections::HashMap<String, Option<DomainOwner>>,
}

/// A blob body to serve: a cached, in-memory buffer (small hot assets) or a
/// streaming handle straight from storage (everything else).
pub enum BlobBody {
    /// A small blob served from the in-memory cache as one refcounted frame.
    Cached(bytes::Bytes),
    /// A large blob served as one borrowed frame backed by a memory-mapped local
    /// file — no `tokio::fs` double-buffer copy, and a single content-length body
    /// instead of a chunked stream. Only local-file backends produce this.
    Mapped(bytes::Bytes),
    /// A blob streamed from storage (too large to cache, or Range/large path).
    Stream(GetObject),
}

/// Bounded in-memory cache of small blob bodies. Keyed by content hash (immutable,
/// so a cached body is never stale); bounded by `bytes` total with a
/// clear-on-overflow policy (no per-entry LRU bookkeeping — the live hot set is
/// small, and the content-hash keyspace only grows with deploy history).
#[derive(Default)]
struct BlobBodyCache {
    map: std::collections::HashMap<String, bytes::Bytes>,
    bytes: usize,
}

/// Blobs at or under this size are eligible for the in-memory body cache; larger
/// blobs always stream from storage.
const SMALL_BLOB_CACHE_MAX: u64 = 256 * 1024;
/// Total byte ceiling for the small-blob body cache.
const BLOB_BODY_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// An opaque optimistic-concurrency version (an ETag) for the stored RBAC policy, derived from the
/// EXACT stored bytes — `sha256` hex for a stored policy, or the sentinel [`ABSENT`](Self::ABSENT)
/// when none is stored (the built-in default is in effect). The HTTP surface returns it as `ETag`
/// on `GET /api/authz/policy` and requires it as `If-Match` on `PUT`; a stale version → `409`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyVersion(String);

impl PolicyVersion {
    /// The version when no policy is stored (the built-in default is active).
    pub const ABSENT: &'static str = "none";

    /// The version of the EXACT stored bytes (`None` ⇒ no policy stored).
    fn of(raw: Option<&[u8]>) -> Self {
        match raw {
            None => Self(Self::ABSENT.to_string()),
            Some(bytes) => Self(hex::encode(Sha256::digest(bytes))),
        }
    }

    /// The version as a bare token (no quotes), for an `ETag`/`If-Match` header value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Parse an `If-Match`/`ETag` header value — strips the optional weak `W/` prefix and the
    /// surrounding quotes, so both `"abc"` and `abc` resolve to the same version.
    #[must_use]
    pub fn from_header(value: &str) -> Self {
        let value = value.trim();
        let value = value.strip_prefix("W/").unwrap_or(value);
        Self(value.trim_matches('"').to_string())
    }
}

impl std::fmt::Display for PolicyVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Read the stored RBAC policy and its [`PolicyVersion`] from `kv` (the optimistic-concurrency read
/// path shared by [`DeployStore::get_authz_policy_versioned`] and the MF-1 gates).
pub async fn policy_read_versioned(
    kv: &dyn KvStore,
) -> Result<(Option<crate::authz::AuthzPolicy>, PolicyVersion), DeployError> {
    let raw = kv.get(crate::authz::POLICY_KEY).await?;
    let version = PolicyVersion::of(raw.as_deref());
    let policy = match &raw {
        Some(bytes) => Some(serde_json::from_slice(bytes)?),
        None => None,
    };
    Ok((policy, version))
}

/// Store the RBAC policy on `kv` IFF the stored policy still matches `expected` — a value-CAS on the
/// prior policy bytes (optimistic concurrency / `If-Match`). A stale `expected`, or a concurrent
/// edit landing in the read→CAS window, returns [`DeployError::Conflict`]. Shared by
/// [`DeployStore::set_authz_policy_if_match`] and the MF-1 gates.
pub async fn policy_set_if_match(
    kv: &dyn KvStore,
    expected: &PolicyVersion,
    policy: &crate::authz::AuthzPolicy,
) -> Result<PolicyVersion, DeployError> {
    let new_bytes = serde_json::to_vec(policy)?;

    // MF-1 mutation (gate only): drop the version guard AND the CAS — a blind whole-doc put, the
    // pre-MF-1 behavior. Two concurrent edits then both "win" and one is silently lost.
    if crate::crownjewel::cas_mutation_active() {
        kv.put_durable_checkpointed(crate::authz::POLICY_KEY, new_bytes.clone())
            .await?;
        return Ok(PolicyVersion::of(Some(&new_bytes)));
    }

    let current_raw = kv.get(crate::authz::POLICY_KEY).await?;
    let current_version = PolicyVersion::of(current_raw.as_deref());
    if current_version != *expected {
        return Err(DeployError::Conflict(format!(
            "authz/policy was modified concurrently (current version {current_version}); GET the \
             current policy and retry the PUT with its If-Match"
        )));
    }
    // Crown-jewel (C2): a successful CAS through `CheckpointKv` advances the durable frontier
    // before returning, so the grant/revoke cannot be dropped by a self-heal trailing-tail
    // quarantine — the same durability the old `put_durable_checkpointed` gave.
    let swapped = kv
        .compare_and_swap(
            crate::authz::POLICY_KEY,
            current_raw.as_deref(),
            new_bytes.clone(),
        )
        .await?;
    if !swapped {
        let now = PolicyVersion::of(kv.get(crate::authz::POLICY_KEY).await?.as_deref());
        return Err(DeployError::Conflict(format!(
            "authz/policy was modified concurrently (current version {now}); GET the current \
             policy and retry the PUT with its If-Match"
        )));
    }
    Ok(PolicyVersion::of(Some(&new_bytes)))
}

/// Read the stored **overlay flow policy** (Cedar TEXT) and its [`PolicyVersion`] (ETag) from
/// `kv`, at [`OVERLAY_FLOW_POLICY_KEY`](crate::authz::OVERLAY_FLOW_POLICY_KEY). `None` ⇒ no policy
/// stored (the gate's feature is off). The bytes are returned RAW (the policy is Cedar text, not a
/// serialized struct); the caller compiles them. The optimistic-concurrency version is the hash of
/// the exact stored bytes — the `GET /api/overlay/policy` surface returns it as an `ETag`, and a
/// subsequent `PUT` supplies it as `If-Match` (identical shape to the RBAC [`policy_read_versioned`]).
pub async fn overlay_flow_policy_read_versioned(
    kv: &dyn KvStore,
) -> Result<(Option<Vec<u8>>, PolicyVersion), DeployError> {
    let raw = kv.get(crate::authz::OVERLAY_FLOW_POLICY_KEY).await?;
    let version = PolicyVersion::of(raw.as_deref());
    Ok((raw, version))
}

/// Store the overlay flow policy (RAW Cedar text bytes) on `kv` IFF the stored policy still matches
/// `expected` — a value-CAS on the prior bytes (optimistic concurrency / `If-Match`). A stale
/// `expected`, or a concurrent edit landing in the read→CAS window, returns [`DeployError::Conflict`]
/// so the caller re-reads and retries — closing the lost-edit race when two operators edit on
/// different nodes. The caller validates the policy first (the route compiles it before storing).
/// Returns the new version. Mirrors [`policy_set_if_match`] (minus the RBAC-only MF-1 seam).
pub async fn overlay_flow_policy_set_if_match(
    kv: &dyn KvStore,
    expected: &PolicyVersion,
    new_bytes: &[u8],
) -> Result<PolicyVersion, DeployError> {
    let current_raw = kv.get(crate::authz::OVERLAY_FLOW_POLICY_KEY).await?;
    let current_version = PolicyVersion::of(current_raw.as_deref());
    if current_version != *expected {
        return Err(DeployError::Conflict(format!(
            "overlay/flow-policy was modified concurrently (current version {current_version}); \
             GET the current policy and retry the PUT with its If-Match"
        )));
    }
    // A successful CAS through `CheckpointKv` advances the durable frontier before returning (the
    // same durability the RBAC policy write gets), so a flow-gate tightening cannot be dropped by a
    // self-heal trailing-tail quarantine.
    let swapped = kv
        .compare_and_swap(
            crate::authz::OVERLAY_FLOW_POLICY_KEY,
            current_raw.as_deref(),
            new_bytes.to_vec(),
        )
        .await?;
    if !swapped {
        let now = PolicyVersion::of(
            kv.get(crate::authz::OVERLAY_FLOW_POLICY_KEY)
                .await?
                .as_deref(),
        );
        return Err(DeployError::Conflict(format!(
            "overlay/flow-policy was modified concurrently (current version {now}); GET the \
             current policy and retry the PUT with its If-Match"
        )));
    }
    Ok(PolicyVersion::of(Some(new_bytes)))
}

pub(crate) mod keys {
    //! The KV keyspace, collected in one place (mirrors [`boatramp_types::function::keys`]),
    //! so the persisted layout is legible at a glance instead of scattered through
    //! [`DeployStore`]'s methods. The strings are the on-disk keyspace — changing one is
    //! a migration, not a refactor.
    //!
    //! Two classes, split by the 0.2.0 **project** re-keying:
    //!
    //! - **Project-scoped** (mutable, per-name): a [`ProjectRef`] first arg puts the
    //!   record under `project/<proj>/…`. The compiler enforces the project is
    //!   supplied — a site name can't be passed where a project is meant.
    //! - **Global** (unchanged): content-addressed dedup-shared bodies (`manifests/`,
    //!   `meta/`, blobs, `siteconfig/`, `daemonconfig/`) — a content hash is a
    //!   self-authenticating capability, so bodies dedup across projects — and the
    //!   global-uniqueness domain-routing index (`domain/`, `wildcard/`,
    //!   `httpchallenge/`), whose **value** now carries the owning `(project, site)`.

    use crate::project::ProjectRef;

    /// A content-addressed manifest: `manifests/<id>` (global CAS).
    pub fn manifest(id: &str) -> String {
        format!("manifests/{id}")
    }

    /// A deployment's [`DeployMeta`](super::DeployMeta): `meta/<id>` (global CAS).
    pub fn meta(id: &str) -> String {
        format!("meta/{id}")
    }

    /// A site's active deployment pointer: `project/<proj>/current/<site>`.
    pub fn current(project: ProjectRef<'_>, site: &str) -> String {
        format!("project/{project}/current/{site}")
    }

    /// The **class of the verified actor who ACTIVATED** this site's current production deployment
    /// (PLAN-system-principal P2): `project/<proj>/current-principal/<site>`. Per-(project, site) and
    /// written ONLY by [`DeployStore::activate`] from the activator's server-derived class, so a
    /// `run_as: deployer` cron's system authority is bound to WHO made THIS site live — never to the
    /// (global, content-addressed) [`DeployMeta`]. Present (⇒ `System`) only when a System·Admin
    /// activated; absent otherwise (fail closed). Atomic with [`current`](Self::current).
    pub fn current_principal(project: ProjectRef<'_>, site: &str) -> String {
        format!("project/{project}/current-principal/{site}")
    }

    /// The prefix listing a project's active-deployment pointers.
    pub fn current_prefix(project: ProjectRef<'_>) -> String {
        format!("project/{project}/current/")
    }

    /// A named alias → deployment id: `project/<proj>/alias/<site>/<name>`.
    pub fn alias(project: ProjectRef<'_>, site: &str, name: &str) -> String {
        format!("project/{project}/alias/{site}/{name}")
    }

    /// The prefix listing a site's aliases: `project/<proj>/alias/<site>/`.
    pub fn alias_prefix(project: ProjectRef<'_>, site: &str) -> String {
        format!("project/{project}/alias/{site}/")
    }

    /// The prefix listing **every** alias in a project (all sites).
    pub fn alias_project_prefix(project: ProjectRef<'_>) -> String {
        format!("project/{project}/alias/")
    }

    /// A project-scoped internal secret: `project/<proj>/secret/<name>` → an
    /// envelope-sealed value plus small clear metadata. Project-scoped so a
    /// `boatramp:<name>` ref resolves only within its own project — never another
    /// tenant's secrets or the host env. The value is sealed at rest and unsealed
    /// only at handler/function instantiation; it never leaves over the API.
    pub fn secret(project: ProjectRef<'_>, name: &str) -> String {
        format!("project/{project}/secret/{name}")
    }

    /// The prefix listing a project's internal secrets (for `secrets ls`).
    pub fn secret_prefix(project: ProjectRef<'_>) -> String {
        format!("project/{project}/secret/")
    }

    /// A per-tenant sealed secret: `project/<proj>/tenant-secret/<tenant>/<name>` → an
    /// envelope-sealed value plus small clear metadata. The `tenant-secret/` infix is a
    /// DISTINCT keyspace from the project-scoped `secret/` (a `boatramp:` env ref) above,
    /// so the runtime tenant store and the project env store can never collide even for the
    /// same `<name>`. The `<tenant>` segment is
    /// [`validate_key_segment`](crate::project::validate_key_segment)-screened and the `<name>`
    /// segment `validate_name`-screened (both fail-closed) by
    /// [`TenantSecretStore`](crate::secret_store::TenantSecretStore) BEFORE they reach here, so
    /// neither can carry a `/` and reshape the key to a sibling tenant's — the guest read and the
    /// control-plane write compose the SAME byte-identical segments. (The tenant uses key-safety,
    /// not the strict slug, so an email/dotted signed `tid` is preserved.)
    pub fn tenant_secret(project: ProjectRef<'_>, tenant: &str, name: &str) -> String {
        format!("project/{project}/tenant-secret/{tenant}/{name}")
    }

    /// The prefix listing ONE tenant's secrets within a project
    /// (`project/<proj>/tenant-secret/<tenant>/`) — keyed on the TENANT, never project-wide, so a
    /// `list` can only ever enumerate the resolved tenant's own names (no cross-tenant name oracle).
    /// The `strip_prefix` tail is a single `<name>` segment.
    pub fn tenant_secret_prefix(project: ProjectRef<'_>, tenant: &str) -> String {
        format!("project/{project}/tenant-secret/{tenant}/")
    }

    /// The per-`(project, tenant)` secret-NAME index
    /// (`project/<proj>/tenant-secret-index/<tenant>`): a CAS'd record holding this tenant's live
    /// secret names, so the per-tenant name-count cap is enforced ATOMICALLY (a compare-and-swap
    /// admission) rather than the old list-then-write TOCTOU. A DISTINCT infix
    /// (`tenant-secret-index/`, not `tenant-secret/<tenant>/`), so the index never appears in a
    /// `list`'s tenant-prefix scan.
    pub fn tenant_secret_index(project: ProjectRef<'_>, tenant: &str) -> String {
        format!("project/{project}/tenant-secret-index/{tenant}")
    }

    /// A per-tenant sealed **DNS-zone write credential** (cap-req #31, the runtime/dynamic analogue of
    /// the operator serve-static `[serve.dns_providers]` registry):
    /// `project/<proj>/dns-zone-cred/<tenant>/<zone-root>` → an envelope-sealed provider API token plus
    /// small clear metadata (the provider kind + an optional opaque provider zone-id). The
    /// `dns-zone-cred/` infix is a DISTINCT keyspace from BOTH the project `secret/` and the per-tenant
    /// `tenant-secret/` stores — the guest-facing `tenant-secrets` binding can never address it (so the
    /// sealed zone-write token is never readable back by the guest). The `<tenant>` segment is
    /// [`validate_key_segment`](crate::project::validate_key_segment)-screened and the `<zone-root>`
    /// segment screened to a canonical DNS name (both fail-closed) by
    /// [`TenantDnsCredStore`](crate::secret_store::TenantDnsCredStore) BEFORE they reach here, so neither
    /// can carry a `/` and reshape the key to a sibling tenant's — the register, route, and unregister
    /// paths compose the SAME byte-identical segments.
    pub fn dns_zone_cred(project: ProjectRef<'_>, tenant: &str, zone_root: &str) -> String {
        format!("project/{project}/dns-zone-cred/{tenant}/{zone_root}")
    }

    /// The prefix listing ONE tenant's registered DNS-zone credentials within a project
    /// (`project/<proj>/dns-zone-cred/<tenant>/`) — keyed on the TENANT, never project-wide, so a
    /// `list` can only ever enumerate the resolved tenant's own registered zone-roots (no cross-tenant
    /// oracle). The `strip_prefix` tail is a single `<zone-root>` segment.
    pub fn dns_zone_cred_prefix(project: ProjectRef<'_>, tenant: &str) -> String {
        format!("project/{project}/dns-zone-cred/{tenant}/")
    }

    /// A project-scoped SMTP email profile: `project/<proj>/email/<name>` → the
    /// clear connection config plus an envelope-sealed password. Project-scoped so
    /// the `email` guest capability resolves only within its own project's
    /// profiles — never another tenant's. The password is sealed at rest and
    /// unsealed only host-side at handler/function instantiation; it never leaves
    /// over the API (the admin surface returns a password-redacted view).
    pub fn email_profile(project: ProjectRef<'_>, name: &str) -> String {
        format!("project/{project}/email/{name}")
    }

    /// The prefix listing a project's SMTP email profiles (for `email ls`).
    pub fn email_profile_prefix(project: ProjectRef<'_>) -> String {
        format!("project/{project}/email/")
    }

    /// A project-scoped **webhook sink** registration (PLAN-messaging-consumer-delivery, increment
    /// d): `project/<proj>/bus-webhook-sink/<name>` → the JSON `WebhookSink` record. The
    /// RUNTIME-registered half of the sink's two registration paths (the other is the
    /// config-declared `routing.webhook_sinks` block folded into the manifest). Project-scoped so a
    /// `Messaging·Admin`-on-`<proj>` grant reaches ONLY its own project's sinks, and so
    /// `purge_project`'s residual sweep clears them when the project is torn down. The sink's URL +
    /// HMAC secrets are NOT here — they are sealed `boatramp:<name>` references into the project
    /// secret store, resolved host-side at delivery time.
    pub fn bus_webhook_sink(project: ProjectRef<'_>, name: &str) -> String {
        format!("project/{project}/bus-webhook-sink/{name}")
    }

    /// The prefix listing a project's runtime-registered webhook sinks; the `strip_prefix` tail is a
    /// single `<name>`.
    pub fn bus_webhook_sink_prefix(project: ProjectRef<'_>) -> String {
        format!("project/{project}/bus-webhook-sink/")
    }

    /// A project-scoped config object: `project/<proj>/config/<key>` → JSON body. Project-scoped
    /// (not per-site) host-held config; the first `key` is `tenancy` (the [`TenancySchema`] — the
    /// per-table tenant-key map the scope injector consults, PLAN-tenancy-principal D2).
    pub fn project_config(project: ProjectRef<'_>, key: &str) -> String {
        format!("project/{project}/config/{key}")
    }

    /// A project-scoped **declarative managed-database binding**:
    /// `project/<proj>/database/<name>` → the typed `ApplyDatabase` (v0.6.0, #501
    /// Stage B). The project-scoped DECLARATIVE front door onto the daemon-level
    /// managed-DB provisioning stack: a manifest `databases:` entry is persisted here
    /// (control-plane, cluster-replicated), then merged with the node-static
    /// `[handlers].bindings.sql.databases` at the live merge point (daemon-static
    /// config WINS on a same-name conflict — enforced there, not here). Unlike the
    /// credential (`managed-sql-cred/…`) and the data volume, this record is JUST the
    /// declaration; removing it never drops the DB/volume/credential (teardown is an
    /// explicit imperative verb). Under `project/<proj>/…`, so `purge_project`'s
    /// residual sweep clears the declaration when the whole project is torn down.
    pub fn project_database(project: ProjectRef<'_>, name: &str) -> String {
        format!("project/{project}/database/{name}")
    }

    /// The prefix listing a project's declared managed databases
    /// (`project/<proj>/database/`); the `strip_prefix` tail is a single `<name>`.
    pub fn project_database_prefix(project: ProjectRef<'_>) -> String {
        format!("project/{project}/database/")
    }

    /// The prefix under which a project's GraphQL **safelist** (persisted trusted
    /// operations, `hapq/<proj>/<hash>`) lives. Note it is **not** under the
    /// `project/<proj>/…` resource prefix — the residual sweep in
    /// [`purge_project`](super::DeployStore::purge_project) does not reach it, so the
    /// teardown clears it explicitly.
    pub fn graphql_safelist_prefix(project: ProjectRef<'_>) -> String {
        format!("hapq/{project}/")
    }

    /// The prefix under which a project's whole GraphQL registry state lives
    /// (`graphql/<proj>/…`): subgraph SDLs, per-subgraph backend records, and the
    /// composition-version counter. Like the safelist, this is **not** under
    /// `project/<proj>/…`, so the teardown clears it explicitly.
    pub fn graphql_registry_prefix(project: ProjectRef<'_>) -> String {
        format!("graphql/{project}/")
    }

    /// The prefix listing a project's registered GraphQL subgraph SDLs
    /// (`graphql/<proj>/subgraph/<name>`) — the enumerable, named members of the
    /// registry (backend records + version key are swept by
    /// [`graphql_registry_prefix`]).
    pub fn graphql_subgraph_prefix(project: ProjectRef<'_>) -> String {
        format!("graphql/{project}/subgraph/")
    }

    /// Sharded blob key, e.g. `ab/abcdef...`, to avoid one huge directory (global CAS).
    pub fn blob(hash: &str) -> String {
        if hash.len() >= 2 {
            format!("{}/{}", &hash[..2], hash)
        } else {
            hash.to_string()
        }
    }

    /// Portable AOT component artifact (cold-start cap-req 09):
    /// `aot/<engine-fingerprint-hex>/<component-wasm-hash>`. A GLOBAL, host-written control
    /// key (the same family as `manifests/`/`siteconfig/`/`blob`), partitioned by the
    /// engine fingerprint so an incompatible node never fetches it. NOT the tenant `hblob/`
    /// namespace — a guest's `wasi:blobstore` binding (confined to `hblob/<project>/…`)
    /// cannot read or write it. Its bytes are MAC-authenticated at the serve layer, not CAS
    /// self-verified (they are native code, not the wasm hash).
    pub fn aot_artifact(fingerprint_hex: &str, wasm_hash: &str) -> String {
        format!("aot/{fingerprint_hex}/{wasm_hash}")
    }

    /// The single, node/cluster-global key holding the ENVELOPE-SEALED 32-byte cluster AOT
    /// root secret (cold-start cap-req 09). Every node unseals the same replicated value, so
    /// the derived AOT MAC key is identical fleet-wide; a node without the `[secrets]`
    /// envelope cannot unseal it and so simply never shares AOT artifacts. Get-or-created
    /// once via a create-if-absent CAS.
    pub fn aot_mac_key() -> String {
        "system/aot/sealed-root".to_string()
    }

    /// The **mutable pointer** for a site: `project/<proj>/site/<site>` → the content
    /// hash of its current `SiteConfig`. Tiny; the only key that changes on a config
    /// edit, so it's the only thing the shared-mode invalidation feed must carry.
    pub fn site_pointer(project: ProjectRef<'_>, site: &str) -> String {
        format!("project/{project}/site/{site}")
    }

    /// A site config's **revision**: `project/<proj>/siterev/<site>` → a decimal counter every
    /// site-config write advances with a compare-and-swap. It is what makes an `If-Match` write
    /// atomic across control-plane nodes (the claim lock is per process): the conditional write
    /// commits by swapping the exact revision its tag was read at, so of two writers holding the
    /// same tag only one can win.
    pub fn site_revision(project: ProjectRef<'_>, site: &str) -> String {
        format!("project/{project}/siterev/{site}")
    }

    /// The prefix listing a project's site-config pointers.
    pub fn site_prefix(project: ProjectRef<'_>) -> String {
        format!("project/{project}/site/")
    }

    /// The **authoritative per-host tenant context map** for a site (v0.4.23): a JSON
    /// `BTreeMap<host, tag>` stored OUTSIDE the content-addressed `SiteConfig` blob, so this
    /// imperatively-written runtime state (a domain→tenant binding, added/removed at runtime as
    /// tenants onboard/offboard) is not embedded in the declaratively-`apply`-managed config and a
    /// whole-config PUT can never clobber it. Merged into the returned config on read and into the
    /// domain-routing index on write. `project/<proj>/sitecontexts/<site>`.
    pub fn site_contexts(project: ProjectRef<'_>, site: &str) -> String {
        format!("project/{project}/sitecontexts/{site}")
    }

    /// The **immutable, content-addressed** config body:
    /// `siteconfig/<hash>` → the `SiteConfig` JSON. Keyed by its own hash, so it
    /// never changes under a key and is safe to cache forever; identical configs
    /// across sites (and projects) dedup to one blob. Global CAS.
    pub fn site_config_blob(hash: &str) -> String {
        format!("siteconfig/{hash}")
    }

    /// A registered exact host → owner: `domain/<canon-host>`. The **key** is global
    /// (hosts are globally unique); the stored **value** is the owning
    /// `(project, site)` (see [`DomainOwner`](crate::project::DomainOwner)).
    pub fn domain(host: &str) -> String {
        format!("domain/{}", super::canon_host(host))
    }

    /// A registered wildcard suffix → owner: `wildcard/<canon-suffix>` (global key,
    /// owner in the value).
    pub fn wildcard(suffix: &str) -> String {
        format!("wildcard/{}", super::canon_host(suffix))
    }

    /// A pending domain-ownership challenge:
    /// `project/<proj>/domainverify/<site>/<verify-host>`.
    pub fn domain_verification(project: ProjectRef<'_>, site: &str, host: &str) -> String {
        format!(
            "project/{project}/domainverify/{site}/{}",
            crate::domain_verify::normalize_host(host)
        )
    }

    /// The prefix listing a site's pending domain challenges.
    pub fn domain_verification_prefix(project: ProjectRef<'_>, site: &str) -> String {
        format!("project/{project}/domainverify/{site}/")
    }

    /// The prefix listing **every** pending domain challenge in a project.
    pub fn domain_verification_project_prefix(project: ProjectRef<'_>) -> String {
        format!("project/{project}/domainverify/")
    }

    /// Index key mapping an **HTTP challenge** `(host, token)` → its owner, so the
    /// unauthenticated self-serve edge route is an O(1) lookup rather than an O(N)
    /// scan of every site's challenges (a flood-amplification vector). The token
    /// is a 128-bit random, so carrying it in the key is safe. Global key; the value
    /// carries the owning `(project, site)`.
    pub fn http_challenge_index(host: &str, token: &str) -> String {
        format!(
            "httpchallenge/{}/{token}",
            crate::domain_verify::normalize_host(host)
        )
    }

    /// The immutable, content-addressed daemon-config body: `daemonconfig/<hash>`
    /// (global CAS + a control-plane singleton).
    pub fn daemon_config_blob(hash: &str) -> String {
        format!("daemonconfig/{hash}")
    }

    /// A site's activation history list: `project/<proj>/history/<site>`.
    pub fn history(project: ProjectRef<'_>, site: &str) -> String {
        format!("project/{project}/history/{site}")
    }

    /// The prefix listing a project's activation-history lists.
    pub fn history_prefix(project: ProjectRef<'_>) -> String {
        format!("project/{project}/history/")
    }

    /// The root prefix under which **all** project-scoped records live. A cross-
    /// project fan-out (`_all` list variants, GC) discovers the project set by
    /// scanning this and splitting out the segment after it.
    pub const PROJECT_ROOT: &str = "project/";

    /// The project name owning a project-scoped `key` (the segment right after
    /// [`PROJECT_ROOT`]), or `None` if `key` is not project-scoped.
    pub fn project_of_key(key: &str) -> Option<&str> {
        key.strip_prefix(PROJECT_ROOT)
            .and_then(|rest| rest.split('/').next())
            .filter(|p| !p.is_empty())
    }
}

/// A structured, serializable enumeration of everything a project owns —
/// [`DeployStore::enumerate_project_resources`]'s output. It is the single source of
/// truth shared by the `project rm --force` **dry-run preview** (rendered to the
/// operator, nothing deleted) and the **cascade loop** (which walks it in order to
/// tear the project down), so the preview and the executed teardown can never drift.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProjectTeardownPlan {
    /// The project this plan is for.
    pub project: String,
    /// The project's site names (each `delete_site` also frees the site's global
    /// `domain/*`/`wildcard/*` routing claims).
    pub sites: Vec<String>,
    /// The project's function names (each `delete_function` sweeps its whole subtree).
    pub functions: Vec<String>,
    /// The project's compute workloads, each with the persistent volume names its
    /// active spec mounts (captured before teardown drops the spec pointer).
    pub compute: Vec<ComputeTeardown>,
    /// The project's internal secret names.
    pub secrets: Vec<String>,
    /// The number of GraphQL safelist (persisted-operation) entries.
    pub safelist: usize,
    /// The project's registered GraphQL subgraph names.
    pub subgraphs: Vec<String>,
    /// Any remaining `project/<proj>/<family>/…` key families not surfaced as a
    /// dedicated field above, counted per family — a forward-compatible catch-all so a
    /// newly-added resource family is still previewed and swept.
    pub other_families: std::collections::BTreeMap<String, usize>,
    /// The project's declared managed databases (each is deprovisioned — database, roles and
    /// sealed credentials dropped — before its declaration is purged).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<String>,
    /// Records this build cannot decode (e.g. written by a newer version): a compute workload
    /// (its volumes are unknown) or a managed-database declaration (its database could not be
    /// deprovisioned). The plan is INCOMPLETE while any exist, so the cascade REFUSES — it never
    /// purges a declaration whose database was not torn down (that would orphan the database, its
    /// roles and its data).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undecodable_records: Vec<String>,
}

impl ProjectTeardownPlan {
    /// Whether the project owns nothing at all (every family empty) — used to decide
    /// the `404` for a force-delete of a project that never existed and owns nothing.
    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
            && self.functions.is_empty()
            && self.compute.is_empty()
            && self.secrets.is_empty()
            && self.safelist == 0
            && self.subgraphs.is_empty()
            && self.other_families.is_empty()
            && self.databases.is_empty()
            && self.undecodable_records.is_empty()
    }

    /// Every persistent-volume name referenced across the plan's compute workloads
    /// (de-duplicated, sorted) — the volumes the cascade reclaims once the workloads
    /// that mounted them are gone.
    pub fn all_volumes(&self) -> Vec<String> {
        let mut vols: std::collections::BTreeSet<String> = Default::default();
        for c in &self.compute {
            for v in &c.volumes {
                vols.insert(v.clone());
            }
        }
        vols.into_iter().collect()
    }
}

/// One compute workload in a [`ProjectTeardownPlan`]: its name plus the persistent
/// volume names its active spec mounts (reclaimed after the workload is deleted).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ComputeTeardown {
    /// The workload name.
    pub name: String,
    /// The persistent volume names the workload's active spec mounts.
    pub volumes: Vec<String>,
}

/// Load a project's [`TenancySchema`](crate::tenancy::TenancySchema) directly from a KV handle —
/// for the bind hot path, where the caller holds `&dyn KvStore` (a `HandlerRuntimeInner`) but not a
/// [`DeployStore`]. Returns `Ok(None)` when **absent** (⇒ legacy `Uniform` scoping) and — crucially
/// — `Err` when the body is **present but unreadable/unparsable**, so the bind path can tell "no
/// schema declared" apart from "a schema exists but I can't read it" and **fail closed** on the
/// latter (a silent fallback to `Uniform` would re-admit an undeclared table that a corrupt read
/// should keep denying). Mirrors [`DeployStore::get_project_tenancy`].
pub async fn load_project_tenancy(
    kv: &dyn KvStore,
    project: ProjectRef<'_>,
) -> Result<Option<crate::tenancy::TenancySchema>, DeployError> {
    match kv.get(&keys::project_config(project, "tenancy")).await? {
        Some(bytes) => Ok(Some(
            serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
        )),
        None => Ok(None),
    }
}

/// Whether `site` currently exists in `project` — a direct KV probe of the tiny mutable
/// `project/<proj>/site/<site>` pointer ([`keys::site_pointer`]) from a `&dyn KvStore` handle, for the
/// bind hot path (a `HandlerRuntimeInner` holds `&dyn KvStore` but not a [`DeployStore`]). This is the
/// cluster-uniform "does this site belong to this project?" check the standalone-function blob-upload
/// mint binding uses to validate its config-declared [`blob_upload_site`](crate::function::FunctionConfig::blob_upload_site)
/// against the host-forced project (the KV pointer is the single source of truth, so every node agrees
/// and a fresh deploy/delete is reflected immediately). Cheaper than [`DeployStore::get_site_config`] —
/// it reads only the pointer, never the config body. Mirrors [`load_project_tenancy`].
pub async fn site_pointer_exists(
    kv: &dyn KvStore,
    project: ProjectRef<'_>,
    site: &str,
) -> Result<bool, DeployError> {
    Ok(kv.get(&keys::site_pointer(project, site)).await?.is_some())
}

/// Load a site's [`SiteConfig`] from the control-plane KV alone — the site pointer
/// ([`keys::site_pointer`]) → the config blob ([`keys::site_config_blob`]) — WITHOUT a
/// [`DeployStore`], for a bind hot path that holds only a `&dyn KvStore` (a `HandlerRuntimeInner`,
/// e.g. the function runtime validating a `blob_site` grant against the named site's
/// `[handlers].allow_imports` ceiling). Unlike [`DeployStore::get_site_config`] it does NOT overlay
/// the authoritative per-host context store (irrelevant to the import ceiling); use the method when
/// the contexts are needed. `None` = no such site in `project` (unset pointer / GC'd body) ⇒ the
/// caller fails closed. Mirrors [`site_pointer_exists`] (same project-scoped KV source of truth, so
/// every node agrees and a fresh deploy/delete is reflected immediately).
pub async fn load_site_config(
    kv: &dyn KvStore,
    project: ProjectRef<'_>,
    site: &str,
) -> Result<Option<SiteConfig>, DeployError> {
    let Some(hash) = kv.get(&keys::site_pointer(project, site)).await? else {
        return Ok(None);
    };
    let hash = String::from_utf8_lossy(&hash).into_owned();
    match kv.get(&keys::site_config_blob(&hash)).await? {
        Some(bytes) => Ok(Some(SiteConfig::from_json(&bytes)?)),
        None => Ok(None),
    }
}

/// The instance-id claim index (`compute-stem/<stem>` → `<project>\n<workload>`): see
/// [`DeployStore::set_compute_workload`].
pub const STEM_INDEX_PREFIX: &str = "compute-stem/";

/// How long a fresh instance-id claim counts as live even before its workload is written.
const STEM_CLAIM_GRACE_SECS: u64 = 60;

/// `((project, workload), claimed-at unix seconds)` of a claim index value (`0` when absent: a
/// claim written before the timestamp existed is never "recent").
fn claim_owner(v: &[u8]) -> ((&str, &str), u64) {
    let s = std::str::from_utf8(v).unwrap_or("");
    let mut it = s.splitn(3, '\n');
    let p = it.next().unwrap_or("");
    let w = it.next().unwrap_or("");
    let at = it.next().and_then(|t| t.parse().ok()).unwrap_or(0);
    ((p, w), at)
}

/// The refusal for a workload whose replica ids another workload already has. Generic on purpose:
/// it never names the other workload or its project (a tenant learns nothing about others).
fn stem_taken(name: &str) -> DeployError {
    DeployError::Conflict(format!(
        "compute workload `{name}` cannot be created: its replica ids would equal another \
         workload's (a `-` join of project, workload and replica collides); pick another name"
    ))
}

impl DeployStore {
    /// Build a deploy store over a blob `storage` and a metadata `kv`.
    pub fn new(storage: Arc<dyn Storage>, kv: Arc<dyn KvStore>) -> Self {
        Self(Arc::new(DeployStoreInner {
            storage,
            kv,
            domain_claim_lock: Arc::new(futures::lock::Mutex::new(())),
            site_config_cache: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            manifest_cache: Arc::new(std::sync::Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(MANIFEST_CACHE_MIN).expect("non-zero"),
            ))),
            blob_body_cache: Arc::new(std::sync::RwLock::new(BlobBodyCache::default())),
            domain_cache: Arc::new(std::sync::RwLock::new(DomainResolveCache::default())),
            domain_epoch: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            // Healthy by default; the node boot sets the real breadcrumb via `with_kv_degraded`.
            kv_degraded: None,
            data_purger: Arc::new(std::sync::RwLock::new(None)),
        }))
    }

    /// Record the boot-time control-plane KV degraded-state breadcrumb (the `DEGRADED.json` snapshot
    /// read once after the store opened; `None` ⇒ clean). Chained once at node boot right after
    /// [`new`](Self::new), before the store is shared, so a destructive `project prune --apply` can
    /// fail closed when the KV self-healed a torn WAL tail this boot (Security review Finding C).
    /// Cheap — it re-wraps the same `Arc`'d sub-stores/locks/caches, only swapping the breadcrumb.
    #[must_use]
    pub fn with_kv_degraded(self, marker: Option<crate::kv::DegradedMarker>) -> Self {
        let inner = &*self.0;
        Self(Arc::new(DeployStoreInner {
            storage: inner.storage.clone(),
            kv: inner.kv.clone(),
            domain_claim_lock: inner.domain_claim_lock.clone(),
            site_config_cache: inner.site_config_cache.clone(),
            manifest_cache: inner.manifest_cache.clone(),
            blob_body_cache: inner.blob_body_cache.clone(),
            domain_cache: inner.domain_cache.clone(),
            domain_epoch: inner.domain_epoch.clone(),
            kv_degraded: marker,
            data_purger: inner.data_purger.clone(),
        }))
    }

    /// Install the node's [`ProjectDataPurger`] (every clone of this store sees it): a project
    /// delete then also purges the project's blob objects and per-site SQL databases, and a project
    /// cannot be created over what an earlier project of the name left there.
    pub fn set_project_data_purger(&self, purger: Arc<dyn ProjectDataPurger>) {
        *self
            .data_purger
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(purger);
    }

    fn data_purger(&self) -> Option<Arc<dyn ProjectDataPurger>> {
        self.data_purger
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The underlying metadata store, for control-plane features that keep their own
    /// key namespace (e.g. the GraphQL subgraph registry) rather than a deploy record.
    pub fn kv(&self) -> &Arc<dyn KvStore> {
        &self.kv
    }

    /// The underlying blob `storage`, for surfaces that write/read objects at their
    /// own storage-key layout (e.g. the S3-ingress face, which lands objects at
    /// `hblob/{project-qualified-site}/{container}/{key}` so the guest `compat::blob`
    /// binding reads them unchanged).
    pub fn storage(&self) -> &Arc<dyn Storage> {
        &self.storage
    }

    /// Readiness probe: confirm the metadata backend is reachable with a cheap
    /// read (a missing key is fine — it still proves the backend answered). The
    /// blob backend is exercised per-request rather than probed here.
    pub async fn ready(&self) -> Result<(), DeployError> {
        self.kv.get("__readyz_probe__").await?;
        Ok(())
    }

    /// Advance the control-plane store's durable frontier NOW without stopping the writer (v0.9.0
    /// KV-recovery, #3): freeze WAL→L0 so the on-disk state is a consistent, bootable snapshot point.
    /// Backs the on-demand `POST /api/kv-checkpoint` (the LIVE counterpart to the offline
    /// `boatramp kv checkpoint` + the automatic `[serve.kv] checkpoint_interval` cadence). A no-op on
    /// a backend with no separate durable frontier (in-memory / consensus-replicated).
    pub async fn checkpoint(&self) -> Result<(), DeployError> {
        self.kv.checkpoint().await?;
        Ok(())
    }

    /// Store a manifest (idempotent) and return its deployment id.
    pub async fn put_manifest(&self, manifest: &Manifest) -> Result<String, DeployError> {
        self.put_manifest_with(manifest, DeployMetaInput::default())
            .await
    }

    /// Store a manifest (idempotent) and record/refresh its [`DeployMeta`].
    ///
    /// `created_at` is set on first store and preserved across re-deploys of the
    /// same content (so the GC grace window measures true age); sizes are
    /// recomputed from the manifest, and the client-supplied provenance fields
    /// are merged in (a later deploy of identical content can update its source/
    /// message without resetting `created_at`).
    pub async fn put_manifest_with(
        &self,
        manifest: &Manifest,
        input: DeployMetaInput,
    ) -> Result<String, DeployError> {
        let id = manifest.id()?;

        // Compute the metadata first (it merges with any prior record), then
        // commit the manifest and its metadata together: one durable flush,
        // and a reader never sees the manifest without its companion meta.
        let existing = self.get_meta(&id).await?;
        let created_at = existing
            .as_ref()
            .map(|m| m.created_at)
            .unwrap_or_else(now_unix);
        let meta = DeployMeta {
            version: crate::SCHEMA_VERSION,
            created_at,
            file_count: manifest.files.len() as u64,
            total_size: manifest.files.values().map(|entry| entry.size).sum(),
            source: input
                .source
                .or_else(|| existing.as_ref().and_then(|m| m.source.clone())),
            branch: input
                .branch
                .or_else(|| existing.as_ref().and_then(|m| m.branch.clone())),
            author: input
                .author
                .or_else(|| existing.as_ref().and_then(|m| m.author.clone())),
            message: input
                .message
                .or_else(|| existing.as_ref().and_then(|m| m.message.clone())),
            tag: input
                .tag
                .or_else(|| existing.as_ref().and_then(|m| m.tag.clone())),
            // Tags replace wholesale when supplied (so a re-deploy can retag);
            // an empty input preserves the prior set, mirroring the fields above.
            tags: if input.tags.is_empty() {
                existing.map(|m| m.tags).unwrap_or_default()
            } else {
                input.tags
            },
        };
        self.kv
            .write_batch(vec![
                WriteOp::Put(keys::manifest(&id), manifest.to_bytes()?),
                WriteOp::Put(keys::meta(&id), serde_json::to_vec(&meta)?),
            ])
            .await?;
        Ok(id)
    }

    /// Fetch a deployment's [`DeployMeta`], if recorded.
    pub async fn get_meta(&self, id: &str) -> Result<Option<DeployMeta>, DeployError> {
        match self.kv.get(&keys::meta(id)).await? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Fetch a manifest by deployment id.
    pub async fn get_manifest(&self, id: &str) -> Result<Option<Manifest>, DeployError> {
        match self.kv.get(&keys::manifest(id)).await? {
            Some(bytes) => Ok(Some(Manifest::from_bytes(&bytes)?)),
            None => Ok(None),
        }
    }

    /// [`get_manifest`](Self::get_manifest), served from a decoded cache keyed by the deployment id
    /// (a manifest is immutable under its id), so a reader that revisits the same deployments — the
    /// scheduler — neither re-reads nor re-decodes them. An absent manifest is not cached.
    pub async fn get_manifest_cached(
        &self,
        id: &str,
    ) -> Result<Option<Arc<Manifest>>, DeployError> {
        if let Some(m) = self
            .manifest_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
        {
            return Ok(Some(m.clone()));
        }
        let Some(manifest) = self.get_manifest(id).await? else {
            return Ok(None);
        };
        let manifest = Arc::new(manifest);
        let mut cache = self
            .manifest_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.put(id.to_string(), manifest.clone());
        Ok(Some(manifest))
    }

    /// Make the decoded-manifest cache hold at least twice `in_use` entries (never shrinks), so a
    /// reader that revisits `in_use` deployments every pass (the scheduler: every active deployment
    /// plus background aliases) keeps them all cached, however many there are.
    pub fn reserve_manifest_cache(&self, in_use: usize) {
        let want = in_use.saturating_mul(2).max(MANIFEST_CACHE_MIN);
        let mut cache = self
            .manifest_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(want) = std::num::NonZeroUsize::new(want)
            && want > cache.cap()
        {
            cache.resize(want);
        }
    }

    /// The decoded-manifest cache's (entries, capacity) — for tests and diagnostics.
    pub fn manifest_cache_usage(&self) -> (usize, usize) {
        let cache = self
            .manifest_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (cache.len(), cache.cap().get())
    }

    /// Resolve a deployment-id **prefix** to the one full id it uniquely names
    /// (an exact id resolves to itself). Used for the wildcard preview host form
    /// `<id>.deploy.<host>`, where the id rides as a DNS label — capped at 63
    /// chars, shorter than a full 64-hex content hash — so operators use a
    /// prefix. Returns `None` if nothing matches; `Err(Ambiguous)` if the prefix
    /// is not unique (the caller should treat that as not-found).
    pub async fn resolve_manifest_id(&self, prefix: &str) -> Result<Option<String>, DeployError> {
        // Exact hit first (the common case; avoids a scan).
        if self.kv.get(&keys::manifest(prefix)).await?.is_some() {
            return Ok(Some(prefix.to_string()));
        }
        let key_prefix = keys::manifest(prefix);
        let strip = "manifests/".len();
        let keys = self.kv.list_prefix(&key_prefix).await?;
        let mut ids = keys.iter().map(|key| &key[strip..]);
        match (ids.next(), ids.next()) {
            (Some(only), None) => Ok(Some(only.to_string())),
            (Some(_), Some(_)) => Err(DeployError::Ambiguous(prefix.to_string())),
            _ => Ok(None),
        }
    }

    /// Whether a blob with `hash` is already stored.
    pub async fn has_blob(&self, hash: &str) -> Result<bool, DeployError> {
        match self.storage.head(&keys::blob(hash)).await {
            Ok(_) => Ok(true),
            Err(StorageError::NotFound(_)) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// The blob hashes from `manifest` that the store is missing.
    pub async fn missing_blobs(&self, manifest: &Manifest) -> Result<Vec<String>, DeployError> {
        let mut missing = Vec::new();
        for hash in manifest.blob_hashes() {
            if !self.has_blob(&hash).await? {
                missing.push(hash);
            }
        }
        Ok(missing)
    }

    /// Stream a blob into storage, verifying it hashes to `hash`.
    ///
    /// The bytes are hashed as they pass through to the backend (never fully
    /// buffered). A mismatch deletes the partial blob and errors.
    pub async fn put_blob(&self, hash: &str, body: ByteStream) -> Result<(), DeployError> {
        let hasher = Arc::new(Mutex::new(Sha256::new()));
        let tap = hasher.clone();
        let verified: ByteStream = body
            .map(move |chunk| {
                if let Ok(bytes) = &chunk {
                    tap.lock().unwrap().update(bytes);
                }
                chunk
            })
            .boxed();

        let key = keys::blob(hash);
        self.storage.put(&key, verified, PutMeta::default()).await?;

        let actual = hex::encode(hasher.lock().unwrap().clone().finalize());
        if actual != hash {
            let _ = self.storage.delete(&key).await;
            return Err(DeployError::HashMismatch {
                expected: hash.to_string(),
                actual,
            });
        }
        Ok(())
    }

    /// Open a blob for streaming reads.
    pub async fn open_blob(&self, hash: &str) -> Result<GetObject, DeployError> {
        Ok(self.storage.get(&keys::blob(hash)).await?)
    }

    /// Store a portable AOT artifact (cold-start cap-req 09) under
    /// `aot/<fingerprint>/<wasm-hash>`. Unlike [`put_blob`](DeployStore::put_blob) this does
    /// NOT verify the bytes hash to a content address — an AOT artifact is native code, not
    /// the component wasm, so its hash is unknown to a fetching node; its integrity is the
    /// cluster-keyed MAC the serve layer frames it with, verified before `deserialize`.
    pub async fn put_aot_artifact(
        &self,
        fingerprint_hex: &str,
        wasm_hash: &str,
        body: ByteStream,
    ) -> Result<(), DeployError> {
        let key = keys::aot_artifact(fingerprint_hex, wasm_hash);
        self.storage.put(&key, body, PutMeta::default()).await?;
        Ok(())
    }

    /// Open a portable AOT artifact for streaming reads (`NotFound` ⇒ the caller compiles
    /// from source — a cache miss, never an error that fails a request).
    pub async fn open_aot_artifact(
        &self,
        fingerprint_hex: &str,
        wasm_hash: &str,
    ) -> Result<GetObject, DeployError> {
        Ok(self
            .storage
            .get(&keys::aot_artifact(fingerprint_hex, wasm_hash))
            .await?)
    }

    /// Whether a portable AOT artifact is already stored for this `(fingerprint, wasm-hash)`.
    pub async fn has_aot_artifact(
        &self,
        fingerprint_hex: &str,
        wasm_hash: &str,
    ) -> Result<bool, DeployError> {
        match self
            .storage
            .head(&keys::aot_artifact(fingerprint_hex, wasm_hash))
            .await
        {
            Ok(_) => Ok(true),
            Err(StorageError::NotFound(_)) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    /// The open local file backing a content-addressed blob, for the zero-copy
    /// `sendfile` static path — `None` on remote/opaque backends (the caller then
    /// uses [`open_blob_cached`](DeployStore::open_blob_cached)). The blob keyspace
    /// is content-addressed and immutable, so the handle never sees a rewrite.
    pub fn blob_file(&self, hash: &str) -> Option<std::fs::File> {
        self.storage.local_file(&keys::blob(hash))
    }

    /// Serve a blob body, using the in-memory small-blob cache for the static hot
    /// path. Blobs over [`SMALL_BLOB_CACHE_MAX`] always stream
    /// ([`BlobBody::Stream`]); small blobs are served from the content-hash cache
    /// ([`BlobBody::Cached`]), read + cached only on a miss. A hit is a refcounted
    /// `Bytes` clone — no `open`, no `ReaderStream` per-chunk allocation, no disk
    /// read. The content hash is immutable, so a cached body never goes stale.
    pub async fn open_blob_cached(&self, hash: &str, size: u64) -> Result<BlobBody, DeployError> {
        use futures::TryStreamExt;
        if size > SMALL_BLOB_CACHE_MAX {
            // Too big to cache in memory. On a local-file backend, memory-map it and
            // serve one borrowed frame — skips `tokio::fs`'s double-buffer copy and
            // sends a content-length body, not a chunked stream. Remote/opaque
            // backends (S3/GCS/Azure) return `None` here and stream instead.
            if let Some(bytes) = self.storage.mapped(&keys::blob(hash)) {
                return Ok(BlobBody::Mapped(bytes));
            }
            return Ok(BlobBody::Stream(self.open_blob(hash).await?));
        }
        if let Some(bytes) = self.blob_body_cache.read().unwrap().map.get(hash).cloned() {
            return Ok(BlobBody::Cached(bytes));
        }
        // Miss: read the whole (small) blob once into an owned, refcounted buffer —
        // one allocation, versus `ReaderStream`'s per-chunk churn on every request.
        let object = self.storage.get(&keys::blob(hash)).await?;
        let mut buf = bytes::BytesMut::with_capacity(size as usize);
        let mut body = object.body;
        while let Some(chunk) = body.try_next().await? {
            buf.extend_from_slice(&chunk);
        }
        let bytes = buf.freeze();
        {
            let mut cache = self.blob_body_cache.write().unwrap();
            // Clear-on-overflow keeps the byte bound without per-entry LRU bookkeeping.
            if cache.bytes.saturating_add(bytes.len()) > BLOB_BODY_CACHE_MAX_BYTES {
                cache.map.clear();
                cache.bytes = 0;
            }
            if cache.map.insert(hash.to_string(), bytes.clone()).is_none() {
                cache.bytes = cache.bytes.saturating_add(bytes.len());
            }
        }
        Ok(BlobBody::Cached(bytes))
    }

    /// Open a byte range of a blob for streaming reads (HTTP `Range`).
    pub async fn open_blob_range(
        &self,
        hash: &str,
        offset: u64,
        len: Option<u64>,
    ) -> Result<GetObject, DeployError> {
        Ok(self
            .storage
            .get_range(&keys::blob(hash), offset, len)
            .await?)
    }

    /// A site's [`SiteConfig`], if it has been set. Reads the `site/<site>`
    /// pointer, then the immutable `siteconfig/<hash>` body it names.
    pub async fn get_site_config(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<Option<SiteConfig>, DeployError> {
        let Some(mut cfg) = self.get_site_config_body(project, site).await? else {
            return Ok(None);
        };
        // Overlay the authoritative context store (v0.4.23): contexts live outside the blob,
        // so a fresh read reflects the store, and this is the round-trip seam (a guest that
        // writes contexts via `site-config-put` reads them back here). A pre-v0.4.23 blob
        // with no store yet keeps its own embedded contexts (migrated to the store on the
        // next write). Only the non-cached read overlays — `get_site_config_cached` is the
        // hot path, keyed by blob hash, and no consumer reads `.domains.contexts` off it.
        // An undecodable store is an error (never an empty overlay): see `get_site_contexts`.
        if let Some(ctx) = self.get_site_contexts(project, site).await? {
            cfg.domains.contexts = ctx;
        }
        Ok(Some(cfg))
    }

    /// The site's stored config body WITHOUT the context-store overlay (the GC's pass 1, which
    /// judges a corrupt context store separately and keeps that site's records).
    async fn get_site_config_body(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<Option<SiteConfig>, DeployError> {
        let Some(hash) = self.kv.get(&keys::site_pointer(project, site)).await? else {
            return Ok(None);
        };
        let hash = String::from_utf8_lossy(&hash).into_owned();
        match self.kv.get(&keys::site_config_blob(&hash)).await? {
            Some(bytes) => Ok(Some(SiteConfig::from_json(&bytes)?)),
            // A dangling pointer (body GC'd out from under it) reads as unset.
            None => Ok(None),
        }
    }

    /// The authoritative per-host tenant context map for a site (v0.4.23), or `None` if the site
    /// has never had one written (a pre-v0.4.23 site whose contexts still live in the blob).
    pub(crate) async fn get_site_contexts(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<Option<BTreeMap<String, String>>, DeployError> {
        match self.kv.get(&keys::site_contexts(project, site)).await? {
            // A present-but-undecodable map is an ERROR, never an empty map: the per-host tenant
            // contexts feed the `domain` tenant source (an authz decision), so every consumer must
            // fail closed rather than see the bindings silently vanish.
            Some(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|_| {
                DeployError::UndecodableRecords {
                    what: format!("site {site:?} tenant contexts"),
                    keys: vec![keys::site_contexts(project, site)],
                }
            }),
            None => Ok(None),
        }
    }

    /// The project's [`TenancySchema`](crate::tenancy::TenancySchema) — the host-held per-table
    /// tenant-key map the scope injector consults (R2 / D2). `None` ⇒ the project declared no schema
    /// (legacy single-column `Uniform` scoping). Stored as a small JSON singleton at
    /// `project/<proj>/config/tenancy` (direct, like a function config — no dedup/pointer indirection
    /// needed for a per-project singleton; a cached read is a later hot-path optimization).
    pub async fn get_project_tenancy(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Option<crate::tenancy::TenancySchema>, DeployError> {
        match self
            .kv
            .get(&keys::project_config(project, "tenancy"))
            .await?
        {
            Some(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    /// Store the project's [`TenancySchema`](crate::tenancy::TenancySchema) (replaces any prior one).
    /// Deny-by-default is enforced downstream at scope injection; the one thing enforced **here** is
    /// [`TenancySchema::validate`] — refusing a schema whose public subset would defeat the
    /// target-read confinement (an empty predicate) rather than storing a match-all subset. The
    /// write path is the single choke point where this is caught.
    pub async fn set_project_tenancy(
        &self,
        project: ProjectRef<'_>,
        schema: &crate::tenancy::TenancySchema,
    ) -> Result<(), DeployError> {
        schema.validate().map_err(DeployError::Invalid)?;
        let bytes = serde_json::to_vec(schema).map_err(|e| DeployError::Serde(e.to_string()))?;
        // Crown-jewel (C2): the tenancy schema is security-load-bearing (the scope injector uses it);
        // losing it reverts to permissive scoping — advance the frontier synchronously before ack.
        self.kv
            .put_durable_checkpointed(&keys::project_config(project, "tenancy"), bytes)
            .await?;
        Ok(())
    }

    /// Clear the project's [`TenancySchema`](crate::tenancy::TenancySchema), reverting to
    /// legacy single-column `Uniform` scoping (no per-table key map). Idempotent — clearing
    /// an absent schema is a no-op that still returns `Ok`.
    pub async fn clear_project_tenancy(&self, project: ProjectRef<'_>) -> Result<(), DeployError> {
        // Crown-jewel (C2): a tenancy posture CHANGE must be durable-past-frontier so it cannot
        // silently revert to the prior (possibly more-permissive) schema after a crash.
        self.kv
            .delete_checkpointed(&keys::project_config(project, "tenancy"))
            .await?;
        Ok(())
    }

    /// The project's **per-project operator backend policy**
    /// ([`ProjectBackendPolicy`](crate::compute::ProjectBackendPolicy)) — the operator/
    /// System·Admin-set allow/forbid/prefer triple composed (operator-first) with the node
    /// `[compute.policy]` at placement (v0.67.0). `None` ⇒ the project declared none (the
    /// back-compat shape; placement uses the node bound alone). Stored as a small JSON
    /// singleton at `project/<proj>/config/backend_policy`, exactly like
    /// [`get_project_tenancy`](Self::get_project_tenancy). A record that fails to deserialize
    /// (e.g. written by a newer version) is an ERROR, never `None`: the policy NARROWS the node
    /// bound (forbidden backends, the priority ceiling), so reading it as absent would widen what
    /// the project may use. Every caller already fails safe on `Err` (placement held, preemption
    /// skipped, the ceiling falls back to the node default).
    pub async fn get_project_backend_policy(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Option<crate::compute::ProjectBackendPolicy>, DeployError> {
        let key = keys::project_config(project, "backend_policy");
        match self.kv.get(&key).await? {
            Some(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|_| {
                DeployError::UndecodableRecords {
                    what: format!("project {project:?} backend policy"),
                    keys: vec![key],
                }
            }),
            None => Ok(None),
        }
    }

    /// Store the project's per-project operator backend policy (replaces any prior one).
    /// Security-load-bearing (it NARROWS placement — intersect allow / union forbid — within
    /// the node bound), so frontier-sync it before ack, like the tenancy schema: a lost write
    /// must never silently revert to a more-permissive (absent) policy.
    pub async fn set_project_backend_policy(
        &self,
        project: ProjectRef<'_>,
        policy: &crate::compute::ProjectBackendPolicy,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(policy).map_err(|e| DeployError::Serde(e.to_string()))?;
        self.kv
            .put_durable_checkpointed(&keys::project_config(project, "backend_policy"), bytes)
            .await?;
        Ok(())
    }

    /// Clear the project's per-project operator backend policy, reverting to the node bound
    /// alone. Idempotent; durable-past-frontier (a posture change must not silently revert).
    pub async fn clear_project_backend_policy(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<(), DeployError> {
        self.kv
            .delete_checkpointed(&keys::project_config(project, "backend_policy"))
            .await?;
        Ok(())
    }

    /// The project's **per-project guest-log redaction** setting
    /// ([`ProjectLogRedaction`](crate::compute::ProjectLogRedaction)) — the System·Admin-set
    /// per-project opt-out tier of the v0.70.0 two-tier redaction posture, honored by a
    /// backend only under the node-global admission gate. `None` ⇒ the project set none (the
    /// back-compat shape; `opt_out = false`, redaction follows the node default). Stored as a
    /// small JSON singleton at `project/<proj>/config/log_redaction`, exactly like
    /// [`get_project_backend_policy`](Self::get_project_backend_policy). A record that fails
    /// to deserialize degrades to `None` (never fatal to a reconcile pass — the caller then
    /// treats it as not-opted-out, the secure default).
    pub async fn get_project_log_redaction(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Option<crate::compute::ProjectLogRedaction>, DeployError> {
        match self
            .kv
            .get(&keys::project_config(project, "log_redaction"))
            .await?
        {
            Some(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
            None => Ok(None),
        }
    }

    /// Store the project's per-project guest-log redaction setting (replaces any prior one).
    /// Security-load-bearing in the RE-ENABLING direction (clearing an opt-out restores a
    /// security control), so frontier-sync it before ack like the backend policy / tenancy
    /// schema: a lost write must never silently leave redaction DISABLED when the operator
    /// meant to re-enable it.
    pub async fn set_project_log_redaction(
        &self,
        project: ProjectRef<'_>,
        setting: &crate::compute::ProjectLogRedaction,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(setting).map_err(|e| DeployError::Serde(e.to_string()))?;
        self.kv
            .put_durable_checkpointed(&keys::project_config(project, "log_redaction"), bytes)
            .await?;
        Ok(())
    }

    /// Clear the project's per-project guest-log redaction setting, reverting to the node
    /// default (redaction follows `[compute].redact_guest_log_secrets`). Idempotent;
    /// durable-past-frontier (re-enabling a security control must not silently revert).
    pub async fn clear_project_log_redaction(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<(), DeployError> {
        self.kv
            .delete_checkpointed(&keys::project_config(project, "log_redaction"))
            .await?;
        Ok(())
    }

    /// Store the latest per-workload [`PlacementExplain`](crate::compute::PlacementExplain)
    /// the reconcile computed (v0.67.0 placement-explain), at
    /// `project/<proj>/compute_placement/<workload>`. Pure status — regenerated every
    /// reconcile pass — so it is a plain `put` (a lost write self-heals next tick), never
    /// frontier-synced.
    pub async fn set_placement_explain(
        &self,
        project: ProjectRef<'_>,
        workload: &str,
        explain: &crate::compute::PlacementExplain,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(explain).map_err(|e| DeployError::Serde(e.to_string()))?;
        self.kv
            .put(
                &crate::compute::placement_explain_key(project.as_str(), workload),
                bytes,
            )
            .await?;
        Ok(())
    }

    /// Read a workload's latest [`PlacementExplain`](crate::compute::PlacementExplain), or
    /// `None` if none has been computed yet (a workload the reconcile has not reached, or a
    /// node with no compute plane). A record that fails to deserialize degrades to `None`.
    pub async fn get_placement_explain(
        &self,
        project: ProjectRef<'_>,
        workload: &str,
    ) -> Result<Option<crate::compute::PlacementExplain>, DeployError> {
        match self
            .kv
            .get(&crate::compute::placement_explain_key(
                project.as_str(),
                workload,
            ))
            .await?
        {
            Some(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
            None => Ok(None),
        }
    }

    /// The typed declarative managed-DB binding stored for `(project, name)`, or
    /// `None` if the project has declared no database by that name (v0.6.0, #501
    /// Stage B). Stored as a small JSON singleton at `project/<proj>/database/<name>`,
    /// exactly like [`get_project_tenancy`](Self::get_project_tenancy).
    pub async fn get_project_database(
        &self,
        project: ProjectRef<'_>,
        name: &str,
    ) -> Result<Option<crate::compute::ApplyDatabase>, DeployError> {
        match self.kv.get(&keys::project_database(project, name)).await? {
            Some(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    /// Store a project's declarative managed-DB binding (create-or-replace) at
    /// `project/<proj>/database/<name>`. The write is the DECLARATION only — it never
    /// touches the credential/volume/DB. Daemon-config-wins conflict + destructive-
    /// change refusal are enforced by the caller BEFORE this write (the merge point +
    /// the declare capability), never here.
    pub async fn set_project_database(
        &self,
        project: ProjectRef<'_>,
        db: &crate::compute::ApplyDatabase,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(db).map_err(|e| DeployError::Serde(e.to_string()))?;
        // Crown-jewel (C2): a managed-DB identity/binding create — pairs with the sealed credential
        // (in `secrets_kv`); advance the frontier synchronously so the binding cannot be dropped.
        self.kv
            .put_durable_checkpointed(&keys::project_database(project, &db.name), bytes)
            .await?;
        Ok(())
    }

    /// List a project's declared managed databases (for `boatramp db ls`). Each is the
    /// stored typed [`ApplyDatabase`](crate::compute::ApplyDatabase). A record that fails to
    /// deserialize (e.g. written by a newer version) is an ERROR naming its key, never skipped:
    /// the list feeds the declaration quota, the drain-dependents decision and the project-delete
    /// deprovision, each of which would decide wrongly on a partial set.
    pub async fn list_project_databases(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Vec<crate::compute::ApplyDatabase>, DeployError> {
        let prefix = keys::project_database_prefix(project);
        let mut out = Vec::new();
        let mut undecodable = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await? {
                match serde_json::from_slice::<crate::compute::ApplyDatabase>(&bytes) {
                    Ok(db) => out.push(db),
                    Err(_) => undecodable.push(key),
                }
            }
        }
        if !undecodable.is_empty() {
            return Err(DeployError::UndecodableRecords {
                what: format!("project {project:?} managed databases"),
                keys: undecodable,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Like [`get_site_config`](Self::get_site_config) but returns a shared,
    /// **cached** parse for the hot serve path. Reads the mutable `site/<site>`
    /// pointer (small) to learn the current content hash, then serves the parsed
    /// `Arc<SiteConfig>` from the content-hash cache — reading + parsing the body
    /// only on a miss (a first request or a fresh deploy). The owned
    /// [`get_site_config`](Self::get_site_config) stays for mutations/admin/tests.
    pub async fn get_site_config_cached(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<Option<Arc<SiteConfig>>, DeployError> {
        let Some(hash) = self.kv.get(&keys::site_pointer(project, site)).await? else {
            return Ok(None);
        };
        let hash = String::from_utf8_lossy(&hash).into_owned();
        if let Some(cfg) = self.site_config_cache.read().unwrap().get(&hash).cloned() {
            return Ok(Some(cfg));
        }
        let Some(bytes) = self.kv.get(&keys::site_config_blob(&hash)).await? else {
            return Ok(None); // dangling pointer (body GC'd) — treat as unset
        };
        let cfg = Arc::new(SiteConfig::from_json(&bytes)?);
        {
            let mut cache = self.site_config_cache.write().unwrap();
            // The content-hash keyspace grows with deploy history; the live working
            // set is tiny (one hash per served site), so a simple cap + clear bounds
            // memory without an LRU's per-request bookkeeping.
            if cache.len() >= 512 {
                cache.clear();
            }
            cache.insert(hash, Arc::clone(&cfg));
        }
        Ok(Some(cfg))
    }

    /// Store a site's [`SiteConfig`] and rebuild its host → site index entries
    /// (so `resolve_site_by_host` can route by `Host`).
    ///
    /// Content-addressed: the config body is written
    /// once under `siteconfig/<hash>` (immutable, dedup'd) and the mutable
    /// `site/<site>` pointer is flipped to it. Only the tiny pointer changes, so
    /// the shared-mode invalidation surface is the pointer, not the body. The
    /// whole change (drop old index, write body, flip pointer, write new index)
    /// commits as one atomic batch.
    ///
    /// **Host uniqueness (hijack guard):** a host — or wildcard suffix — already
    /// mapped to a *different* site is refused with [`DeployError::Conflict`]
    /// rather than silently overwritten. Without this, any site-writer could
    /// point another site's live domain at their own site (last-writer-wins
    /// takeover). Each claimed key is in the write's commit guard at the value the
    /// check read, so the check and the write are one atomic step — across cluster
    /// nodes too (see [`write_site_config_locked`](Self::write_site_config_locked)).
    pub async fn set_site_config(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        config: &SiteConfig,
    ) -> Result<(), DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        let desired = |_: Option<&SiteConfig>| Ok(Some(config.clone()));
        self.write_site_config_locked(project, site, SiteWrite::new(&desired))
            .await
    }

    /// [`set_site_config`](Self::set_site_config), but **cooperative** for the runtime-managed
    /// domain aliases (apply-merge-contexts, generalized in v0.4.23): on a whole-config PUT —
    /// `apply`, the operator API, or the guest `admin` `site-config-put` — a stored alias that is a
    /// **verified** (attached) domain survives even when the incoming config omits it, while a
    /// merely-*declared* alias the incoming config drops is pruned (manifest-authoritative). The
    /// verification store is the ownership oracle: apply owns declared aliases, the domain-attach
    /// lifecycle owns verified ones. Per-host `contexts` are runtime state in their **own** store
    /// (see [`write_site_config_locked`](Self::write_site_config_locked)) and are preserved
    /// regardless of this flag — this flag governs ONLY the alias oracle. Removal stays explicit
    /// (`domain rm`).
    pub async fn set_site_config_cooperative(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        config: &SiteConfig,
    ) -> Result<(), DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        let desired = |_: Option<&SiteConfig>| Ok(Some(config.clone()));
        self.write_site_config_locked(project, site, SiteWrite::new(&desired).cooperative())
            .await
    }

    /// [`set_site_config_cooperative`](Self::set_site_config_cooperative) with an egress-overlay
    /// PRECONDITION (PLAN-egress-runtime-authz #12, review LOW-3): the whole-config write lands ONLY if
    /// the stored `handlers.egress_allow` still equals `expected` — checked against the same read the
    /// write's commit guard covers, so there is no read→write TOCTOU, across nodes too. The
    /// control-plane `put_site_config` makes its egress change-detect + facet-authz decision against
    /// the overlay it read, then passes that overlay here; a concurrent edit that changed the stored
    /// overlay makes this return [`DeployError::Conflict`] (the caller re-reads + retries) instead of
    /// silently clobbering the concurrent edit or writing under a stale authz decision. A non-egress
    /// concurrent edit does not change `egress_allow`, so it never conflicts here.
    pub async fn set_site_config_cooperative_if_egress_unchanged(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        config: &SiteConfig,
        expected: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> Result<(), DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        let desired = |_: Option<&SiteConfig>| Ok(Some(config.clone()));
        self.write_site_config_locked(
            project,
            site,
            SiteWrite::new(&desired)
                .cooperative()
                .expect_egress(expected),
        )
        .await
    }

    /// [`set_site_config_cooperative_if_egress_unchanged`](Self::set_site_config_cooperative_if_egress_unchanged)
    /// with an optimistic-concurrency precondition: the write lands only if the stored site config
    /// still has the [`site_config_etag`] `expected_etag` (the one a `GET` returned). The tag is
    /// checked against the read the write's commit guard covers, and the guard (the site's revision,
    /// pointer, contexts and domain keys) makes the check and the commit one atomic step — across
    /// nodes too. A mismatch, or a write that lands in between, is
    /// [`DeployError::PreconditionFailed`]; the caller re-reads, re-merges and retries.
    pub async fn set_site_config_cooperative_if_match(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        config: &SiteConfig,
        expected_egress: &std::collections::BTreeMap<String, Vec<String>>,
        expected_etag: &str,
    ) -> Result<(), DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        let desired = |_: Option<&SiteConfig>| Ok(Some(config.clone()));
        self.write_site_config_locked(
            project,
            site,
            SiteWrite::new(&desired)
                .cooperative()
                .expect_egress(expected_egress)
                .expect_etag(expected_etag),
        )
        .await
    }

    /// A site's stored config (with its contexts overlay) and its revision tag (see
    /// [`site_config_etag`]), read revision FIRST — so a write landing in between yields a tag that
    /// no longer matches (a spurious retry, never a lost update).
    pub async fn site_config_and_revision(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<(Option<SiteConfig>, String), DeployError> {
        let revision = self.kv.get(&keys::site_revision(project, site)).await?;
        let config = self.get_site_config(project, site).await?;
        Ok((config, revision_tag(revision.as_deref())))
    }

    /// The REPAIR path for a stored per-host tenant-context record this build cannot decode — every
    /// other site-config write refuses on it (its tenant bindings are unknown): the incoming
    /// `domains.contexts` REPLACES the whole map without the old one ever being decoded.
    ///
    /// Only for that case: when the stored record is absent or decodes, it is REFUSED with
    /// [`DeployError::Conflict`] — a normal (merging) write is the way to change a readable map, and
    /// a wholesale replace would silently drop host bindings the caller did not mention. Checked
    /// under the same lock as the write.
    pub async fn set_site_config_replacing_contexts(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        config: &SiteConfig,
        expected: &std::collections::BTreeMap<String, Vec<String>>,
    ) -> Result<(), DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        match self.get_site_contexts(project, site).await {
            Err(DeployError::UndecodableRecords { .. }) => {}
            Ok(_) => {
                return Err(DeployError::Conflict(format!(
                    "site {site:?}: its tenant-context record is readable — use a normal config \
                     write (`replace_contexts` only repairs a record this server cannot decode)"
                )));
            }
            Err(e) => return Err(e),
        }
        let desired = |_: Option<&SiteConfig>| Ok(Some(config.clone()));
        self.write_site_config_locked(
            project,
            site,
            SiteWrite::new(&desired)
                .cooperative()
                .expect_egress(expected)
                .replace_contexts()
                .repair_undecodable_contexts(),
        )
        .await
    }

    /// The site's stored config body WITHOUT the per-host context overlay (`None` when unset) — for
    /// the context-replacing write path, which must not fail on an undecodable contexts record.
    pub async fn get_site_config_without_contexts(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<Option<SiteConfig>, DeployError> {
        self.get_site_config_body(project, site).await
    }

    /// Atomically REPLACE-SET one workload's runtime egress overlay
    /// (`handlers.egress_allow[workload]`) — PLAN-egress-runtime-authz #12 Surface 2, the guest
    /// `egress-register` persist path (and the control-plane analog for a targeted edit). The whole
    /// read-modify-write runs UNDER the domain-claim lock (the SAME lock every site-config write
    /// takes), so concurrent self-registers for DIFFERENT workloads each observe the prior's result and
    /// BOTH land — convergent, with no last-writer-wins clobber of a sibling key (stronger than a
    /// retry-on-conflict loop: the lock makes the RMW a single critical section, so no update is lost
    /// and no retry is needed). `hosts` empty ⇒ **de-register** (clear this workload's entry); an empty
    /// change (nothing to clear) is a no-op that writes nothing. The write is cooperative (preserves
    /// runtime-managed domain aliases/contexts), exactly like [`set_site_config_cooperative`].
    pub async fn update_handlers_egress_overlay(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        workload: &str,
        hosts: Vec<String>,
    ) -> Result<(), DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        // The edit is computed from the config the write itself reads (and its commit guard covers),
        // so a concurrent write — from this node or another — is never clobbered: a lost guard
        // recomputes the edit from the newer config.
        let desired = |old: Option<&SiteConfig>| {
            let mut config = old.cloned().unwrap_or_default();
            if hosts.is_empty() {
                // De-register. Only write if there was actually an entry to remove (else no-op —
                // never materialize a handlers block just to clear nothing).
                let removed = config
                    .handlers
                    .as_mut()
                    .is_some_and(|h| h.egress_allow.remove(workload).is_some());
                if !removed {
                    return Ok(None);
                }
            } else {
                config
                    .handlers
                    .get_or_insert_with(Default::default)
                    .egress_allow
                    .insert(workload.to_string(), hosts.clone());
            }
            Ok(Some(config))
        };
        self.write_site_config_locked(project, site, SiteWrite::new(&desired).cooperative())
            .await
    }

    /// The one site-config write path (every `set_site_config*` variant, domain attach/detach, the
    /// egress overlay, context removal), with the domain-claim lock **already held** (it serializes
    /// writers on this node; the lock is not reentrant).
    ///
    /// Each attempt reads the site's state — its revision FIRST, then its pointer, contexts and the
    /// domain keys it claims or releases — computes the whole write from that read (`desired`, the
    /// contexts merge, the cooperative alias re-add, the claim checks, the stale-domain deletes), and
    /// commits it as ONE conditional batch ([`KvStore::write_batch_if`]) guarded on every key it
    /// read at the exact value read. The batch also advances the revision. So a concurrent write —
    /// on this node or another — either lands before the read (and is built on) or fails this
    /// commit, which then recomputes from a fresh read; nothing is lost. After
    /// [`SITE_WRITE_ATTEMPTS`] lost commits the write gives up with [`DeployError::Conflict`] (HTTP
    /// `409` — retry). An `If-Match` write never retries: a lost commit is
    /// [`DeployError::PreconditionFailed`] (`412`).
    ///
    /// Atomic where the store's conditional batch is ([`KvStore::atomic_batch_if`]): single-node
    /// stores, and a cluster once its wire protocol supports it (see `boatramp cluster status`).
    async fn write_site_config_locked(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        write: SiteWrite<'_>,
    ) -> Result<(), DeployError> {
        for attempt in 0..SITE_WRITE_ATTEMPTS {
            // Retries read through to the authoritative store (a cached or lagging read would just
            // lose the guard again).
            let Some(plan) = self
                .plan_site_write(project, site, &write, attempt > 0)
                .await?
            else {
                return Ok(());
            };
            if self.commit_site_write(plan).await? {
                // The domain index changed — drop cached `Host` resolutions built against the
                // old generation so the new/removed mappings take effect on the next request.
                self.bump_domain_epoch();
                return Ok(());
            }
            if write.expected_etag.is_some() {
                return Err(site_config_changed(site));
            }
        }
        Err(DeployError::Conflict(format!(
            "site {site:?}: its config kept changing under concurrent writes; retry the write"
        )))
    }

    /// Read `key` for a write's commit guard: a plain read first, a fresh (linearizable) one on a
    /// retry.
    async fn read_for_write(&self, key: &str, fresh: bool) -> Result<Option<Vec<u8>>, DeployError> {
        Ok(if fresh {
            self.kv.get_fresh(key).await?
        } else {
            self.kv.get(key).await?
        })
    }

    /// The config body a site pointer value names (`None` for a dangling pointer).
    async fn site_config_body_at(&self, pointer: &[u8]) -> Result<Option<SiteConfig>, DeployError> {
        let hash = String::from_utf8_lossy(pointer).into_owned();
        match self.kv.get(&keys::site_config_blob(&hash)).await? {
            Some(bytes) => Ok(Some(SiteConfig::from_json(&bytes)?)),
            None => Ok(None),
        }
    }

    /// One attempt's plan for [`write_site_config_locked`](Self::write_site_config_locked): the
    /// guarded batch, or `None` when `desired` has nothing to write.
    async fn plan_site_write(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        write: &SiteWrite<'_>,
        fresh: bool,
    ) -> Result<Option<SiteWritePlan>, DeployError> {
        let rev_key = keys::site_revision(project, site);
        let pointer_key = keys::site_pointer(project, site);
        let contexts_key = keys::site_contexts(project, site);
        // The revision first: a write landing between these reads fails the guard below (a retry,
        // never a lost update).
        let rev_raw = self.read_for_write(&rev_key, fresh).await?;
        let pointer_raw = self.read_for_write(&pointer_key, fresh).await?;
        let contexts_raw = self.read_for_write(&contexts_key, fresh).await?;
        let body = match &pointer_raw {
            Some(pointer) => self.site_config_body_at(pointer).await?,
            None => None,
        };
        let stored_contexts: Result<Option<BTreeMap<String, String>>, DeployError> = contexts_raw
            .as_deref()
            .map(|raw| {
                serde_json::from_slice(raw).map_err(|_| DeployError::UndecodableRecords {
                    what: format!("site {site:?} tenant contexts"),
                    keys: vec![contexts_key.clone()],
                })
            })
            .transpose();
        // The current config ONCE (its `domains.contexts` overlaid from the context store). Reused
        // for the context base, the alias oracle, and the stale-domain-key deletes below.
        let old = match (body, stored_contexts) {
            (Some(mut body), Ok(Some(ctx))) => {
                body.domains.contexts = ctx;
                Some(body)
            }
            // No config (a context map without one contributes nothing to a new config's base,
            // like the read path), or no context map.
            (None, Ok(Some(_))) => None,
            (body, Ok(None)) => body,
            // Repair path: an undecodable context record is discarded (the write replaces it).
            (body, Err(DeployError::UndecodableRecords { .. }))
                if write.repair_undecodable_contexts =>
            {
                body
            }
            (_, Err(e)) => return Err(e),
        };
        if let Some(expected) = write.expected_etag
            && site_config_etag(
                &old.clone().unwrap_or_default(),
                &revision_tag(rev_raw.as_deref()),
            ) != expected
        {
            return Err(site_config_changed(site));
        }
        let Some(config) = (write.desired)(old.as_ref())? else {
            return Ok(None);
        };
        // Validate the gateway on EVERY write, not just the CLI `gateway`/`apply` paths: a raw
        // operator-API PUT or a guest `admin:site` write must not persist a gateway a `gateway apply`
        // would reject (a malformed reserved-path glob, a route referencing a missing upstream, a
        // project upstream marked `shared`, …). Defense in depth atop the serve-time structural guards.
        if let Some(gw) = config.gateway.as_ref() {
            crate::gateway::validate_site_gateway(gw)
                .map_err(|e| DeployError::Invalid(format!("gateway: {e}")))?;
        }
        let config = &config;
        self.ensure_default_scope_name_free(project, site, pointer_raw.is_some())
            .await?;
        let owner = DomainOwner::new(project.as_str(), site);
        let cooperative = write.cooperative;
        let replace_contexts = write.replace_contexts;
        let expected_egress = write.expected_egress;

        // LOW-3 egress precondition: fail-closed CONFLICT if the stored egress overlay changed since the
        // caller read it (under THIS lock, so the check + the write are one critical section). Only the
        // control-plane `put_site_config` passes `Some` (with the overlay its authz decision used).
        if let Some(expected) = expected_egress {
            let empty = BTreeMap::new();
            let stored = old
                .as_ref()
                .and_then(|o| o.handlers.as_ref())
                .map_or(&empty, |h| &h.egress_allow);
            if stored != expected {
                return Err(DeployError::Conflict(
                    "the site's runtime egress overlay (handlers.egress_allow) changed since it was \
                     read; re-read the site config and retry the write"
                        .to_string(),
                ));
            }
        }

        // --- contexts: authoritative in their OWN store, never clobbered by a whole-config PUT
        // (v0.4.23). A domain→tenant binding is imperatively-written runtime state (tenants
        // onboard/offboard at runtime), so it does NOT live in the declaratively-`apply`-managed
        // blob. Effective map = the current stored/overlaid contexts merged by union with any the incoming
        // config names (incoming wins per host); an entry is never removed by a PUT — removal is an
        // explicit `domain rm`. `apply` names no contexts, so for `apply` this is a no-op: it
        // structurally cannot wipe a runtime tenant tag. (Migration: a pre-v0.4.23 site's contexts
        // arrive here via `old` — overlaid from the still-embedded blob field — and get seeded into
        // the store on this write; the blob is stripped below.)
        let mut effective_ctx: BTreeMap<String, String> = if replace_contexts {
            BTreeMap::new()
        } else {
            old.as_ref()
                .map(|o| o.domains.contexts.clone())
                .unwrap_or_default()
        };
        for (host, tag) in &config.domains.contexts {
            effective_ctx.insert(host.clone(), tag.clone());
        }

        // --- effective config: the persisted blob is declarative-only. On the cooperative path
        // (apply / operator / guest whole-config PUT), re-add any stored host that is a VERIFIED
        // (attached) domain the incoming config drops — the PRIMARY, an alias, OR a wildcard — so a
        // whole-config `apply` that omits (or changes) an out-of-band-attached live domain can NEVER
        // strand it. A stranded host loses its routing-index entry in the delete/rewrite below and
        // then serves the verification placeholder — the apply-outage this guards (a rejected apply
        // must never take a live domain down). A merely-*declared* host the incoming config drops is
        // still pruned (manifest-authoritative). The verification store is the ownership oracle. A
        // dropped verified exact host is restored as the PRIMARY when the incoming config declares
        // none (preserving its canonical-redirect / tenant-tag role), else as an ALIAS (which routes
        // identically — only the apex↔www canonical role differs, which serving does not need); a
        // dropped verified wildcard is restored as a wildcard. Raw callers (attach / domain writers,
        // `cooperative = false`) use their computed domains verbatim. Contexts are STRIPPED from the
        // blob (they live in the store); routing sources them from `effective_ctx` below.
        let mut effective = config.clone();
        if cooperative && let Some(o) = &old {
            let site_name = SiteName::new(site);
            // Exact hosts the incoming config already serves (primary + aliases), snapshotted as
            // owned strings so the re-add below can mutate `effective` without a borrow tangle.
            let incoming_exact: Vec<String> = effective
                .domains
                .exact_hosts()
                .map(str::to_string)
                .collect();
            for host in o.domains.exact_hosts() {
                if incoming_exact.iter().any(|h| h == host) {
                    continue;
                }
                if self.is_domain_verified(project, &site_name, host).await? {
                    // Keep a dropped verified host serving. Prefer restoring the old primary AS
                    // primary (only when the incoming config left primary unset), else as an alias.
                    if effective.domains.primary.is_none()
                        && o.domains.primary.as_deref() == Some(host)
                    {
                        effective.domains.primary = Some(host.to_string());
                    } else {
                        effective.domains.aliases.push(host.to_string());
                    }
                }
            }
            for wildcard in &o.domains.wildcards {
                if effective.domains.wildcards.contains(wildcard) {
                    continue;
                }
                if self
                    .is_domain_verified(project, &site_name, wildcard)
                    .await?
                {
                    effective.domains.wildcards.push(wildcard.clone());
                }
            }
        }
        effective.domains.contexts = BTreeMap::new();
        let config = &effective;

        // Refuse any host/wildcard already claimed by another (project, site) before
        // writing anything (the hijack guard). A host this site already owns, or one
        // that is unclaimed, passes.
        // Each claimed key joins the commit guard at the exact value read, so a cross-node claim
        // race can't end with two sites holding one host: the second commit's guard fails.
        let mut guards: BTreeMap<String, Guard> = BTreeMap::new();
        for host in config.domains.exact_hosts() {
            let key = keys::domain(host);
            let held = self.claimable_host(&key, host, &owner, fresh).await?;
            guards.insert(key.clone(), Guard::new(key, held));
        }
        for wildcard in &config.domains.wildcards {
            if let Some(suffix) = wildcard.strip_prefix("*.") {
                let key = keys::wildcard(suffix);
                let held = self.claimable_host(&key, wildcard, &owner, fresh).await?;
                guards.insert(key.clone(), Guard::new(key, held));
            }
        }

        let body = config.to_json()?;
        let hash = sha256_hex(&body);

        let mut ops = Vec::new();
        if let Some(old) = &old {
            let mut released = Vec::new();
            for host in old.domains.exact_hosts() {
                released.push(keys::domain(host));
            }
            for wildcard in &old.domains.wildcards {
                if let Some(suffix) = wildcard.strip_prefix("*.") {
                    released.push(keys::wildcard(suffix));
                }
            }
            for key in released {
                if !guards.contains_key(&key) {
                    let held = self.read_for_write(&key, fresh).await?;
                    // Release only an entry this site holds: one another site holds now (a stale
                    // config, or a repaired index) is left alone.
                    if let Some(bytes) = &held
                        && !DomainOwner::from_bytes(bytes).same_owner(&owner)
                    {
                        tracing::warn!(
                            %key,
                            site,
                            "site config names a domain held by another site; leaving its index \
                             entry alone"
                        );
                        continue;
                    }
                    guards.insert(key.clone(), Guard::new(key.clone(), held));
                }
                ops.push(WriteOp::Delete(key));
            }
        }

        // Immutable body (idempotent put) + the mutable pointer flip.
        ops.push(WriteOp::Put(keys::site_config_blob(&hash), body));
        ops.push(WriteOp::Put(
            keys::site_pointer(project, site),
            hash.into_bytes(),
        ));
        // The authoritative context store, written in the SAME atomic batch as the blob, pointer,
        // and routing index (all under the claim lock) — so a crash can't leave the store, the
        // config, and the index disagreeing. Deleted when empty so a context-free site leaves no
        // stale map.
        if effective_ctx.is_empty() {
            ops.push(WriteOp::Delete(keys::site_contexts(project, site)));
        } else {
            ops.push(WriteOp::Put(
                keys::site_contexts(project, site),
                serde_json::to_vec(&effective_ctx)?,
            ));
        }

        // The domain-routing index value carries the owning `(project, site)` so a request `Host`
        // resolves to both (the key stays global — hosts are unique), plus the per-host **tenant
        // context tag** (Stage 0), sourced from the context STORE (`effective_ctx`), not the
        // stripped blob: a host's own entry, else the primary's (apex↔www share a tenant), else
        // none. A wildcard carries its own pattern's tag; matching subdomains inherit it via
        // resolution. This is the declarative domain tenant source.
        let contexts = &effective_ctx;
        let primary_ctx = config
            .domains
            .primary
            .as_deref()
            .and_then(|p| contexts.get(p));
        let owner_for = |key: &str| -> Vec<u8> {
            let ctx = contexts.get(key).or(primary_ctx);
            match ctx {
                Some(tag) => owner.clone().with_context(tag.clone()).to_bytes(),
                None => owner.to_bytes(),
            }
        };
        for host in config.domains.exact_hosts() {
            ops.push(WriteOp::Put(keys::domain(host), owner_for(host)));
        }
        for wildcard in &config.domains.wildcards {
            if let Some(suffix) = wildcard.strip_prefix("*.") {
                // The wildcard's own tag only (a wildcard is not an "alias" of the primary).
                let bytes = match contexts.get(wildcard) {
                    Some(tag) => owner.clone().with_context(tag.clone()).to_bytes(),
                    None => owner.to_bytes(),
                };
                ops.push(WriteOp::Put(keys::wildcard(suffix), bytes));
            }
        }
        // The revision advances with every write: a fresh epoch when the site has none (so a
        // deleted-and-recreated site never reuses an old tag), and a per-write nonce (so a write
        // can recognize its own commit after an ambiguous retry).
        let new_revision = next_site_revision(rev_raw.as_deref());
        ops.push(WriteOp::Put(rev_key.clone(), new_revision.clone()));
        guards.insert(rev_key.clone(), Guard::new(rev_key.clone(), rev_raw));
        guards.insert(pointer_key.clone(), Guard::new(pointer_key, pointer_raw));
        guards.insert(contexts_key.clone(), Guard::new(contexts_key, contexts_raw));
        Ok(Some(SiteWritePlan {
            guards: guards.into_values().collect(),
            ops,
            rev_key,
            new_revision,
        }))
    }

    /// Commit one site-write plan. `true` when it landed — including when the conditional batch
    /// reports a lost guard but the revision now carries THIS plan's nonce (a retried forward
    /// re-applied a write that had already committed, and the duplicate lost its own guard).
    async fn commit_site_write(&self, plan: SiteWritePlan) -> Result<bool, DeployError> {
        let landed = self.kv.write_batch_if(&plan.guards, plan.ops).await?
            || self.kv.get_fresh(&plan.rev_key).await?.as_deref()
                == Some(plan.new_revision.as_slice());
        if landed {
            // Crown-jewel (C2): this batch carries the per-host tenant→domain binding
            // (`sitecontexts/*`, NOT in the content-addressed blob) — an imperatively-written
            // security binding — alongside the site pointer + domain routing indexes. Advance the
            // frontier synchronously so an acked domain attach / context binding survives a crash.
            self.kv.checkpoint().await?;
        }
        Ok(landed)
    }

    /// The value `key` holds if `owner` may claim it (unclaimed, or already `owner`'s), else
    /// [`DeployError::Conflict`]. `label` is the host as written, for the message. The stored value
    /// is a tolerant [`DomainOwner`] (a bare-string legacy value reads as the `default` project).
    async fn claimable_host(
        &self,
        key: &str,
        label: &str,
        owner: &DomainOwner,
        fresh: bool,
    ) -> Result<Option<Vec<u8>>, DeployError> {
        let held = self.read_for_write(key, fresh).await?;
        if let Some(bytes) = &held {
            let held_by = DomainOwner::from_bytes(bytes);
            // Ownership is `(project, site)`; the per-host context tag is metadata the SAME owner
            // attaches, so compare ownership only — else a host conflicts with itself once its
            // stored index value carries a context tag (the v0.4.22 cooperative-apply 409).
            if !held_by.same_owner(owner) {
                return Err(DeployError::Conflict(format!(
                    "{label} is already attached to site `{}` in project `{}`",
                    held_by.site, held_by.project
                )));
            }
        }
        Ok(held)
    }

    /// Resolve a request `Host` to its owning `(project, site)`: exact match first,
    /// then wildcard suffixes from most specific to least (so `*.example.com`
    /// matches `a.b.example.com`). The index value is a tolerant [`DomainOwner`]
    /// (a legacy bare-string value reads as the `default` project).
    pub async fn resolve_site_by_host(
        &self,
        host: &str,
    ) -> Result<Option<DomainOwner>, DeployError> {
        // Canonicalize once so the `Host` a client sends matches the canonical
        // key written by `set_site_config` regardless of case / trailing dot.
        let host = canon_host(host);
        let host = host.as_str();
        // Fast path: a resolution cached under the current domain generation. Covers
        // both hits and misses, so a default-site host (no custom domain) is served
        // without re-walking the label chain in the KV on every request.
        let epoch = self.domain_epoch.load(std::sync::atomic::Ordering::Acquire);
        {
            let cache = self.domain_cache.read().unwrap();
            if cache.epoch == epoch
                && let Some(owner) = cache.map.get(host)
            {
                return Ok(owner.clone());
            }
        }
        let resolved = self.resolve_site_by_host_uncached(host).await?;
        // Cache the resolution — but only if no domain-index write raced our KV reads
        // (else it may be stale). Reset the map when we observe a newer generation so
        // it never serves entries built against a superseded index.
        {
            let mut cache = self.domain_cache.write().unwrap();
            let current = self.domain_epoch.load(std::sync::atomic::Ordering::Acquire);
            if cache.epoch != current {
                cache.epoch = current;
                cache.map.clear();
            }
            if current == epoch {
                // A large flood of distinct `Host` values (e.g. probing) would grow the
                // map unbounded; a simple cap + clear bounds memory without per-entry
                // LRU bookkeeping, mirroring `site_config_cache`.
                if cache.map.len() >= 4096 {
                    cache.map.clear();
                }
                cache.map.insert(host.to_string(), resolved.clone());
            }
        }
        Ok(resolved)
    }

    /// A **synchronous, non-blocking** read of the host→owner resolution cache: `Some(owner)` only
    /// when a current-generation cached entry names an owning `(project, site)`. Returns `None` when
    /// the host is not cached, is cached as a non-match, or the cache generation is stale — i.e. it
    /// never does KV I/O and never confirms an owner it isn't certain of. Used on the TLS handshake
    /// hot path (cap-req 03 #4) to decide, without `await`, whether an SNI belongs to a listener's
    /// project before serving it a cert; an uncertain answer fails closed (caller refuses to serve and
    /// triggers an async resolution that populates this cache for the retry).
    pub fn cached_owner(&self, host: &str) -> Option<DomainOwner> {
        let host = canon_host(host);
        let epoch = self.domain_epoch.load(std::sync::atomic::Ordering::Acquire);
        let cache = self.domain_cache.read().ok()?;
        if cache.epoch != epoch {
            return None; // a domain-index write superseded the cache ⇒ don't trust a stale mapping
        }
        cache.map.get(host.as_str())?.clone()
    }

    /// The uncached `Host` → owner resolution: exact `domain/<host>`, then each
    /// wildcard suffix up the label chain. The KV source of truth behind
    /// [`resolve_site_by_host`](Self::resolve_site_by_host)'s cache.
    async fn resolve_site_by_host_uncached(
        &self,
        host: &str,
    ) -> Result<Option<DomainOwner>, DeployError> {
        if let Some(bytes) = self.kv.get(&keys::domain(host)).await? {
            return Ok(Some(DomainOwner::from_bytes(&bytes)));
        }
        let mut rest = host;
        while let Some((_, parent)) = rest.split_once('.') {
            if let Some(bytes) = self.kv.get(&keys::wildcard(parent)).await? {
                return Ok(Some(DomainOwner::from_bytes(&bytes)));
            }
            rest = parent;
        }
        Ok(None)
    }

    /// Invalidate [`Self::domain_cache`] after a domain-index mutation by advancing
    /// the generation. The next resolve sees the bump and rebuilds from the KV.
    fn bump_domain_epoch(&self) {
        self.domain_epoch
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }

    /// Every known site name in `project`, sorted and de-duplicated. A site is
    /// "known" if it has a current deployment, a config, or activation history —
    /// so a configured-but-not-yet-deployed site (or vice versa) still appears.
    /// Backs `GET /api/sites`. (Broader than [`list_sites`](Self::list_sites),
    /// which is just the currently-deployed sites the scheduler runs.)
    pub async fn all_sites(&self, project: ProjectRef<'_>) -> Result<Vec<String>, DeployError> {
        let mut sites = BTreeSet::new();
        for prefix in [
            keys::current_prefix(project),
            keys::site_prefix(project),
            keys::history_prefix(project),
        ] {
            for key in self.kv.list_prefix(&prefix).await? {
                if let Some(name) = key.strip_prefix(&prefix)
                    && !name.is_empty()
                {
                    sites.insert(name.to_string());
                }
            }
        }
        Ok(sites.into_iter().collect())
    }

    /// Every `(project, site)` known across **all** projects — the cross-project
    /// fan-out backing the scheduler and admin surfaces. Discovers the project set
    /// by scanning [`keys::PROJECT_ROOT`], then unions each project's `all_sites`.
    pub async fn all_sites_all(&self) -> Result<Vec<(String, String)>, DeployError> {
        let mut out = Vec::new();
        for project in self.discover_projects().await? {
            for site in self.all_sites(ProjectRef::new(&project)).await? {
                out.push((project.clone(), site));
            }
        }
        Ok(out)
    }

    /// The distinct project names with any record in the store (the segment after
    /// [`keys::PROJECT_ROOT`]). Independent of whether a `projectmeta/<name>`
    /// pointer exists, so a fan-out reaches projects created only implicitly (e.g.
    /// pre-migration data re-keyed under `default`).
    pub async fn discover_projects(&self) -> Result<Vec<String>, DeployError> {
        // Seek from project to project instead of listing every project-scoped key: the old full
        // `project/` scan was O(every record of every project, invocation history included) and
        // ran several times per scheduler tick.
        self.child_segments(keys::PROJECT_ROOT).await
    }

    /// The projects named like a reserved internal-DNS label
    /// ([`RESERVED_DNS_LABELS`](crate::project::RESERVED_DNS_LABELS): `shared`) that exist in this
    /// store — as a project entity, or only as records under its name (created before the
    /// reservation, or by an old import). Their workloads' internal names would be taken over by
    /// the database relay's.
    pub async fn reserved_label_projects(&self) -> Result<Vec<String>, DeployError> {
        let keyed = self.discover_projects().await?;
        let mut out = Vec::new();
        for name in crate::project::RESERVED_DNS_LABELS {
            if keyed.iter().any(|k| k == name) || self.get_project(name).await?.is_some() {
                out.push((*name).to_string());
            }
        }
        Ok(out)
    }

    /// The distinct non-empty first path segments of the keys under `prefix` (which ends in `/`),
    /// in order — found by seeking past each one with [`KvStore::list_from`], so it costs a few
    /// seeks per segment on an ordered backend, not a scan of every key under `prefix`.
    ///
    /// Exact: a key `{prefix}{seg}` or `{prefix}{seg}/…` names `seg`. After a segment is first
    /// seen the next seek starts right after `{prefix}{seg}` (so a sibling like `{seg}-x`, which
    /// sorts between `{seg}` and `{seg}/…`, is not skipped); landing on an already-seen segment's
    /// sub-key jumps past its whole subtree.
    pub async fn child_segments(&self, prefix: &str) -> Result<Vec<String>, DeployError> {
        // A backend whose `list_from` is itself a full listing gains nothing from seeking (each
        // seek would cost a whole scan): list once instead.
        if !self.kv.seeks_natively() {
            return self.child_segments_by_listing(prefix).await;
        }
        // Sorts after any character a key segment can contain, so `{seg}/{PAST}` is past `{seg}/…`.
        const PAST: char = char::MAX;
        let mut seen = BTreeSet::new();
        let mut after = String::new();
        while let Some(key) = self
            .kv
            .list_from(prefix, &after, 1)
            .await?
            .into_iter()
            .next()
        {
            // No-progress guard: a seek must return a key past its cursor. One that does not (a
            // backend or wrapper whose ordering disagrees with ours) would loop or skip — fall back
            // to the plain listing, which is always exact.
            let cursor = format!("{prefix}{after}");
            if key.as_str() <= cursor.as_str() || !key.starts_with(prefix) {
                tracing::debug!(%prefix, %key, %cursor, "child_segments: a seek did not advance; listing instead");
                return self.child_segments_by_listing(prefix).await;
            }
            let seg = key[prefix.len()..]
                .split('/')
                .next()
                .unwrap_or_default()
                .to_string();
            if seen.contains(&seg) {
                after = format!("{seg}/{PAST}");
            } else {
                after.clone_from(&seg);
                seen.insert(seg);
            }
        }
        seen.remove("");
        Ok(seen.into_iter().collect())
    }

    /// [`child_segments`](Self::child_segments) from one full listing of `prefix` — the exact
    /// fallback for a backend without a native seek.
    async fn child_segments_by_listing(&self, prefix: &str) -> Result<Vec<String>, DeployError> {
        let mut seen = BTreeSet::new();
        for key in self.kv.list_prefix(prefix).await? {
            if let Some(seg) = key
                .strip_prefix(prefix)
                .and_then(|rest| rest.split('/').next())
                .filter(|seg| !seg.is_empty())
            {
                seen.insert(seg.to_string());
            }
        }
        Ok(seen.into_iter().collect())
    }

    // ---- Top-level functions (PLAN-faas FA-2) --------------------------------
    // Independently-versioned functions stored as one JSON record per name under
    // `project/<proj>/functions/<name>`, referencing content-addressed component
    // blobs. Reuses the blob store + KV; the deploy/alias immutability model applies
    // (a version id is its component's content hash).

    /// Store a top-level function's record (its versions, active, aliases).
    pub async fn put_function(
        &self,
        project: ProjectRef<'_>,
        f: &crate::function::Function,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(f).map_err(|e| DeployError::Serde(e.to_string()))?;
        // Crown-jewel (C2): the function IDENTITY record — advance the frontier synchronously.
        self.kv
            .put_durable_checkpointed(
                &crate::function::keys::meta(project.as_str(), &f.name),
                bytes,
            )
            .await?;
        Ok(())
    }

    /// Load a stored function record, if any.
    pub async fn get_function(
        &self,
        project: ProjectRef<'_>,
        name: &str,
    ) -> Result<Option<crate::function::Function>, DeployError> {
        match self
            .kv
            .get(&crate::function::keys::meta(project.as_str(), name))
            .await?
        {
            Some(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    /// List all stored (top-level) functions in `project`.
    ///
    /// Only the `…/functions/<name>` *meta* keys are function records; the
    /// `…/functions/<name>/{versions,alias,triggers,invocations,idem}/…` sub-keys
    /// are skipped by requiring the suffix to hold no further `/`.
    pub async fn list_stored_functions(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Vec<crate::function::Function>, DeployError> {
        let (out, undecodable) = self.list_stored_functions_lossy(project).await?;
        if !undecodable.is_empty() {
            return Err(DeployError::UndecodableRecords {
                what: format!("project {project:?} functions"),
                keys: undecodable,
            });
        }
        Ok(out)
    }

    /// Every stored function record of `project`, as `(decoded, undecodable_keys)`. A record this
    /// build cannot decode (e.g. written by a newer version) is NEVER silently dropped: it is
    /// returned by key, for a caller that can safely continue with the others (the scheduler keeps
    /// running the decodable functions and logs the rest). A caller making an authorization or
    /// deletion decision uses [`list_stored_functions`](Self::list_stored_functions), which errors.
    pub async fn list_stored_functions_lossy(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<(Vec<crate::function::Function>, Vec<String>), DeployError> {
        let prefix = crate::function::keys::functions_prefix(project.as_str());
        let mut out = Vec::new();
        let mut undecodable = Vec::new();
        // One seek per function, not a scan of every key under it (its invocation history).
        for name in self.child_segments(&prefix).await? {
            let key = format!("{prefix}{name}");
            if let Some(bytes) = self.kv.get(&key).await? {
                match serde_json::from_slice(&bytes) {
                    Ok(f) => out.push(f),
                    Err(_) => undecodable.push(key),
                }
            }
        }
        Ok((out, undecodable))
    }

    /// The names of every stored function of `project`, read from the KEYS (so a record this build
    /// cannot decode is still named — the project-delete cascade must remove it too).
    async fn stored_function_names(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Vec<String>, DeployError> {
        let prefix = crate::function::keys::functions_prefix(project.as_str());
        Ok(self
            .kv
            .list_prefix(&prefix)
            .await?
            .into_iter()
            .filter_map(|key| {
                let rest = &key[prefix.len()..];
                (!rest.is_empty() && !rest.contains('/')).then(|| rest.to_string())
            })
            .collect())
    }

    /// Delete a stored function. Returns whether it existed. The component blobs
    /// are content-addressed + shared, so they are left to `prune`.
    pub async fn delete_function(
        &self,
        project: ProjectRef<'_>,
        name: &str,
    ) -> Result<bool, DeployError> {
        let meta = crate::function::keys::meta(project.as_str(), name);
        let existed = self.kv.get(&meta).await?.is_some();
        // Sweep the function's WHOLE subtree — versions / alias / triggers /
        // invocations (which also hold idempotency replays) — plus its separate
        // metering record, not just the `meta` key. The trailing `/` scopes the prefix
        // to THIS function, so `foo/` never matches a sibling `foobar/…`. Otherwise a
        // deleted function leaves orphaned keys under `project/<proj>/` that both look
        // "still registered" and keep delete_project at 409 (see delete_project).
        for key in self.kv.list_prefix(&format!("{meta}/")).await? {
            self.kv.delete(&key).await?;
        }
        // …and its pending-invocation markers (their own family, outside the record tree).
        for key in self
            .kv
            .list_prefix(&crate::function::keys::pending_prefix(
                project.as_str(),
                name,
            ))
            .await?
        {
            self.kv.delete(&key).await?;
        }
        self.kv.delete(&meta).await?;
        // Crown-jewel (C2): destroying a function IDENTITY must be durable so it cannot resurrect
        // after a crash. One checkpoint on the LAST delete freezes the whole teardown (every prior
        // delete in this method is already in the memtable) — advancing the frontier past all of it.
        self.kv
            .delete_checkpointed(&crate::function::keys::metering(project.as_str(), name))
            .await?;
        Ok(existed)
    }

    // ---- function triggers (FA-3 scheduled / FA-5 event sources) ------------

    /// Persist (create or replace) a stored trigger on a function.
    pub async fn put_trigger(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        trigger: &crate::function::FunctionTrigger,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(trigger).map_err(|e| DeployError::Serde(e.to_string()))?;
        self.kv
            .put(
                &crate::function::keys::trigger(project.as_str(), function, &trigger.id),
                bytes,
            )
            .await?;
        Ok(())
    }

    /// Record a fire of the stored trigger `listed` (set its `last_fired_minute`) as a
    /// compare-and-swap against the stored record's RAW bytes, so a trigger unregistered meanwhile
    /// is never resurrected by the write-back (the scheduler's post-fire stamp), and a trigger
    /// rewritten into a different one (another `kind`) is left alone. The CAS compares what is
    /// actually stored — never a re-serialization of `listed`, which an older serialized shape of
    /// the same record would not match. A lost race re-reads the fresh record and retries once.
    /// `Ok(false)` when the trigger is gone, became another trigger, or kept changing.
    pub async fn stamp_trigger_fire(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        listed: &crate::function::FunctionTrigger,
        minute_stamp: i64,
    ) -> Result<bool, DeployError> {
        let key = crate::function::keys::trigger(project.as_str(), function, &listed.id);
        for _attempt in 0..2 {
            let Some(raw) = self.kv.get(&key).await? else {
                return Ok(false); // unregistered meanwhile: never resurrect it
            };
            let current: crate::function::FunctionTrigger =
                serde_json::from_slice(&raw).map_err(|e| DeployError::Serde(e.to_string()))?;
            if current.kind != listed.kind {
                return Ok(false); // rewritten into another trigger: not the one that fired
            }
            let next = crate::function::FunctionTrigger {
                last_fired_minute: Some(minute_stamp),
                ..current
            };
            let bytes = serde_json::to_vec(&next).map_err(|e| DeployError::Serde(e.to_string()))?;
            if self.kv.compare_and_swap(&key, Some(&raw), bytes).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Load one stored trigger, if any.
    pub async fn get_trigger(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        id: &str,
    ) -> Result<Option<crate::function::FunctionTrigger>, DeployError> {
        match self
            .kv
            .get(&crate::function::keys::trigger(
                project.as_str(),
                function,
                id,
            ))
            .await?
        {
            Some(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    /// List a function's stored triggers.
    pub async fn list_triggers(
        &self,
        project: ProjectRef<'_>,
        function: &str,
    ) -> Result<Vec<crate::function::FunctionTrigger>, DeployError> {
        let prefix = crate::function::keys::triggers_prefix(project.as_str(), function);
        let mut out = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(t) = serde_json::from_slice(&bytes)
            {
                out.push(t);
            }
        }
        Ok(out)
    }

    /// Delete a stored trigger. Returns whether it existed.
    pub async fn delete_trigger(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        id: &str,
    ) -> Result<bool, DeployError> {
        let key = crate::function::keys::trigger(project.as_str(), function, id);
        let existed = self.kv.get(&key).await?.is_some();
        self.kv.delete(&key).await?;
        Ok(existed)
    }

    // ---- function invocations (FA-3) ---------------------------------------

    /// Persist (create or update) an invocation record.
    pub async fn put_invocation(
        &self,
        project: ProjectRef<'_>,
        inv: &crate::function::Invocation,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(inv).map_err(|e| DeployError::Serde(e.to_string()))?;
        let pending = !invocation_terminal(inv.status);
        if pending {
            self.mark_invocation_pending(project, &inv.function, &inv.id)
                .await?;
        }
        self.kv
            .put(
                &crate::function::keys::invocation(project.as_str(), &inv.function, &inv.id),
                bytes,
            )
            .await?;
        if pending {
            // Again AFTER the write: closes the race with a concurrent prune (see
            // `prune_invocation_pending`).
            self.mark_invocation_pending(project, &inv.function, &inv.id)
                .await?;
        }
        Ok(())
    }

    /// Write `id`'s pending marker (see [`keys::pending_prefix`](crate::function::keys::pending_prefix)).
    /// Every write that can leave an invocation non-terminal writes it BEFORE and AFTER the record,
    /// so a concurrent [`prune_invocation_pending`](Self::prune_invocation_pending) can never leave
    /// a pending record unmarked.
    async fn mark_invocation_pending(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        id: &str,
    ) -> Result<(), DeployError> {
        self.kv
            .put(
                &crate::function::keys::pending(project.as_str(), function, id),
                Vec::new(),
            )
            .await?;
        Ok(())
    }

    /// Drop `id`'s pending marker, then re-read the record and restore the marker if the record is
    /// (now) pending. With writers marking before and after their write, the marker survives any
    /// interleaving with a write that leaves the record pending: either the writer's after-mark
    /// lands after this delete, or this re-read sees the write.
    pub async fn prune_invocation_pending(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        id: &str,
    ) -> Result<(), DeployError> {
        self.kv
            .delete(&crate::function::keys::pending(
                project.as_str(),
                function,
                id,
            ))
            .await?;
        // A FRESH (linearizable) read: a lagging cluster follower must not see a stale terminal
        // record and drop the marker of a record a writer just made pending.
        if let Some(bytes) = self
            .kv
            .get_fresh(&crate::function::keys::invocation(
                project.as_str(),
                function,
                id,
            ))
            .await?
            && serde_json::from_slice::<crate::function::Invocation>(&bytes)
                .is_ok_and(|inv| !invocation_terminal(inv.status))
        {
            self.mark_invocation_pending(project, function, id).await?;
        }
        Ok(())
    }

    /// A function's PENDING invocations (queued or running), read through its pending markers —
    /// O(pending), not O(history) like [`list_invocations`](Self::list_invocations). A marker whose
    /// record is gone or terminal is pruned. Exhaustive as long as every pending record is marked,
    /// which the writers maintain and
    /// [`reconcile_pending_invocations`](Self::reconcile_pending_invocations) restores (records
    /// written by an older version, or a crash between a write and its marker).
    pub async fn list_pending_invocations(
        &self,
        project: ProjectRef<'_>,
        function: &str,
    ) -> Result<Vec<crate::function::Invocation>, DeployError> {
        let prefix = crate::function::keys::pending_prefix(project.as_str(), function);
        let mut out = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            let id = &key[prefix.len()..];
            if id.is_empty() || id.contains('/') {
                continue;
            }
            match self.get_invocation(project, function, id).await {
                Ok(Some(inv)) if !invocation_terminal(inv.status) => out.push(inv),
                Ok(_) => {
                    self.prune_invocation_pending(project, function, id).await?;
                }
                // Undecodable: skipped, like the full listing does; the marker stays.
                Err(DeployError::Serde(_)) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(out)
    }

    /// The full scan behind [`list_pending_invocations`](Self::list_pending_invocations): read
    /// every invocation record of the function, restore any missing pending marker, and return the
    /// pending ones. O(history) — the drain runs it on a slow cadence as the self-heal.
    pub async fn reconcile_pending_invocations(
        &self,
        project: ProjectRef<'_>,
        function: &str,
    ) -> Result<Vec<crate::function::Invocation>, DeployError> {
        let prefix = crate::function::keys::pending_prefix(project.as_str(), function);
        let marked: BTreeSet<String> = self
            .kv
            .list_prefix(&prefix)
            .await?
            .into_iter()
            .map(|k| k[prefix.len()..].to_string())
            .collect();
        let mut out = Vec::new();
        for inv in self.list_invocations(project, function).await? {
            if invocation_terminal(inv.status) {
                continue;
            }
            if !marked.contains(&inv.id) {
                self.mark_invocation_pending(project, function, &inv.id)
                    .await?;
            }
            out.push(inv);
        }
        Ok(out)
    }

    /// Load one invocation record, if any.
    pub async fn get_invocation(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        id: &str,
    ) -> Result<Option<crate::function::Invocation>, DeployError> {
        match self
            .kv
            .get(&crate::function::keys::invocation(
                project.as_str(),
                function,
                id,
            ))
            .await?
        {
            Some(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    /// List a function's invocation records (queue scan / poll listing).
    pub async fn list_invocations(
        &self,
        project: ProjectRef<'_>,
        function: &str,
    ) -> Result<Vec<crate::function::Invocation>, DeployError> {
        let prefix = crate::function::keys::invocations_prefix(project.as_str(), function);
        let mut out = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(inv) = serde_json::from_slice(&bytes)
            {
                out.push(inv);
            }
        }
        Ok(out)
    }

    /// Whether the KV backend offers a **linearizable** compare-and-set (B10). When `true`, the
    /// async-lane drain can be sharded safely — the CAS claim ([`claim_invocation`](Self::claim_invocation))
    /// guarantees at most one node transitions an invocation to `Running` even in the double-owner
    /// window of a membership change. When `false` (a non-transactional remote KV), the drain MUST
    /// stay leader-gated (owns-all), so a plain read-then-write claim never races a second node.
    pub fn supports_invocation_cas(&self) -> bool {
        self.kv.supports_cas()
    }

    /// **Atomically claim** a queued (or lease-expired `Running`) invocation for execution (B10 — the
    /// central shard mechanism). Reads the current record, verifies it is still claimable as of that
    /// read, then compare-and-sets the claimed record (`Running` + a fresh lease + `attempts+1`) onto
    /// the EXACT bytes it observed. The CAS admits the transition for **at most one** node: a second
    /// node in the double-owner window reads the same `Queued` record, computes its own claim, and its
    /// CAS fails because the first node already changed the bytes — so it re-scans instead of
    /// double-executing (Invariant 1).
    ///
    /// `lease_expires`/`attempts`/`updated` are set by the caller on `claimed` (the drain sizes the
    /// lease to the async ceiling and counts the attempt before running, so a crash still advances
    /// toward the dead-letter cap). Returns `Ok(true)` when this node won the claim, `Ok(false)` when
    /// it lost the race (or the record moved on — settled, redeployed) and must skip it.
    ///
    /// The compare is whole-record: any concurrent mutation changes the serialized bytes, so the CAS
    /// correctly fails closed. On a best-effort-CAS backend (`supports_invocation_cas() == false`)
    /// this is still correct **only** under a single writer — which is why a non-CAS backend keeps the
    /// drain leader-gated. Idempotent redundant scans (the unsharded safety-net, B7) are made safe by
    /// exactly this CAS.
    pub async fn claim_invocation(
        &self,
        project: ProjectRef<'_>,
        observed: &crate::function::Invocation,
        claimed: &crate::function::Invocation,
    ) -> Result<bool, DeployError> {
        let key =
            crate::function::keys::invocation(project.as_str(), &observed.function, &observed.id);
        // The bytes we must still see for the claim to be valid — re-serialize the observed record so
        // the compare is against exactly what a `get`/`list` returned (the CAS is whole-record).
        let expected =
            serde_json::to_vec(observed).map_err(|e| DeployError::Serde(e.to_string()))?;
        let next = serde_json::to_vec(claimed).map_err(|e| DeployError::Serde(e.to_string()))?;
        Ok(self
            .kv
            .compare_and_swap(&key, Some(&expected), next)
            .await?)
    }

    /// **Enqueue only if no record exists** for this invocation id (B10). A create-if-absent CAS:
    /// writes `inv` iff the key is currently absent; returns whether it created the record. It NEVER
    /// overwrites an existing record of any status, so a second enqueue under the same *deterministic*
    /// id — e.g. a cron the old and new owner both fire in the double-owner window of a membership
    /// change — is a no-op and can never resurrect a claimed (`Running`) or settled record back to
    /// `Queued`. (The blind `put_invocation` it replaces could: it reset an in-flight record to
    /// `Queued`, re-arming it for a second execution.) Correct on a linearizable-CAS backend (atomic)
    /// and, under the leader-gate, on the best-effort default (single writer). Used by the cron path,
    /// whose id folds in the minute — so the *next* minute is a fresh id, not blocked by this one.
    pub async fn enqueue_invocation_if_absent(
        &self,
        project: ProjectRef<'_>,
        inv: &crate::function::Invocation,
    ) -> Result<bool, DeployError> {
        let key = crate::function::keys::invocation(project.as_str(), &inv.function, &inv.id);
        let bytes = serde_json::to_vec(inv).map_err(|e| DeployError::Serde(e.to_string()))?;
        let pending = !invocation_terminal(inv.status);
        if pending {
            self.mark_invocation_pending(project, &inv.function, &inv.id)
                .await?;
        }
        let created = self.kv.compare_and_swap(&key, None, bytes).await?;
        if created && pending {
            self.mark_invocation_pending(project, &inv.function, &inv.id)
                .await?;
        }
        // Not created: the existing record stands; a marker it does not need is pruned by the drain.
        Ok(created)
    }

    /// **Enqueue or re-fire** a change-triggered invocation (B10, blob watchers). Creates the record
    /// when absent, and overwrites only a **terminal** (`Succeeded`/`Failed`) record — a legitimate
    /// re-fire after the previous run for this id finished. It NEVER overwrites a `Queued` or
    /// `Running` record: a second observation of the same change (the double-owner window, or a
    /// duplicate watcher event) therefore *coalesces* into the in-flight invocation instead of
    /// resurrecting it into a second execution. A crashed owner's lease-expired `Running` record is
    /// left untouched here — the drain's own CAS lease-reclaim handles it (so the original event still
    /// completes exactly once). Returns whether a (re-)enqueue happened. Bounded CAS retries absorb a
    /// lost race against a concurrent claimer/enqueuer; on exhaustion it yields (a record already
    /// exists, so at-least-once holds).
    pub async fn refire_invocation(
        &self,
        project: ProjectRef<'_>,
        inv: &crate::function::Invocation,
    ) -> Result<bool, DeployError> {
        let key = crate::function::keys::invocation(project.as_str(), &inv.function, &inv.id);
        let next = serde_json::to_vec(inv).map_err(|e| DeployError::Serde(e.to_string()))?;
        let pending = !invocation_terminal(inv.status);
        if pending {
            self.mark_invocation_pending(project, &inv.function, &inv.id)
                .await?;
        }
        let refired = self.refire_invocation_record(&key, &next).await?;
        if refired && pending {
            self.mark_invocation_pending(project, &inv.function, &inv.id)
                .await?;
        }
        Ok(refired)
    }

    /// The CAS loop of [`refire_invocation`](Self::refire_invocation) (record only).
    async fn refire_invocation_record(&self, key: &str, next: &[u8]) -> Result<bool, DeployError> {
        let key = key.to_string();
        let next = next.to_vec();
        for _ in 0..4 {
            match self.kv.get(&key).await? {
                // Absent — create it. A lost create race means a concurrent enqueuer/claimer beat us;
                // re-read and re-evaluate (it may now be Queued/Running → we'll coalesce).
                None => {
                    if self.kv.compare_and_swap(&key, None, next.clone()).await? {
                        return Ok(true);
                    }
                }
                Some(current) => {
                    // Overwrite ONLY a terminal record (a real re-fire). Anything else — Queued,
                    // Running (incl. lease-expired: the drain reclaims it), or an unparsable record —
                    // is treated as in-flight and left alone, so we never resurrect it.
                    let terminal = match serde_json::from_slice::<crate::function::Invocation>(
                        &current,
                    ) {
                        Ok(rec) => matches!(
                            rec.status,
                            crate::function::InvocationStatus::Succeeded
                                | crate::function::InvocationStatus::Failed
                        ),
                        Err(e) => {
                            // Fail safe (never resurrect), but a corrupt record silently wedges
                            // re-fires for this id — surface it so an operator can clear it.
                            tracing::warn!(
                                key = %key,
                                error = %e,
                                "refire_invocation: existing invocation record is unparsable; \
                                 leaving it in place (not resurrecting), re-fires for this id are \
                                 wedged until it is cleared"
                            );
                            false
                        }
                    };
                    if !terminal {
                        return Ok(false);
                    }
                    if self
                        .kv
                        .compare_and_swap(&key, Some(&current), next.clone())
                        .await?
                    {
                        return Ok(true);
                    }
                    // Lost the race against a concurrent writer — re-read and re-evaluate.
                }
            }
        }
        Ok(false)
    }

    /// **Settle** a claimed invocation via CAS on the exact claimed bytes (B10). A drain settles the
    /// record it CAS-claimed; if a peer reclaimed an elapsed lease in the meantime (the double-owner
    /// window — now reachable by a mere lease-exceeding stall, not only a crash, once the lane is
    /// sharded), the stored bytes no longer equal `claimed`, the CAS fails, and this node **drops**
    /// its stale settle rather than blind-writing it. A blind settle here would clobber the live
    /// successor's claim — resetting a requeued outcome back to a claimable `Queued` (a second
    /// execution of a side-effecting function) or overwriting it with a stale `Succeeded`. Returns
    /// whether this node's settle won; a `false` means a peer legitimately took over and this run's
    /// result is discarded. Same whole-record CAS as [`claim_invocation`](Self::claim_invocation).
    pub async fn settle_invocation(
        &self,
        project: ProjectRef<'_>,
        claimed: &crate::function::Invocation,
        settled: &crate::function::Invocation,
    ) -> Result<bool, DeployError> {
        let key =
            crate::function::keys::invocation(project.as_str(), &claimed.function, &claimed.id);
        let expected =
            serde_json::to_vec(claimed).map_err(|e| DeployError::Serde(e.to_string()))?;
        let next = serde_json::to_vec(settled).map_err(|e| DeployError::Serde(e.to_string()))?;
        let won = self
            .kv
            .compare_and_swap(&key, Some(&expected), next)
            .await?;
        if won && invocation_terminal(settled.status) {
            // Settled for good: drop it from the pending index now rather than on the next drain.
            self.prune_invocation_pending(project, &settled.function, &settled.id)
                .await?;
        }
        Ok(won)
    }

    /// Bind an idempotency key to an invocation id (the dedup pointer). The value
    /// is the raw invocation id.
    pub async fn put_idempotency(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        key: &str,
        invocation_id: &str,
    ) -> Result<(), DeployError> {
        self.kv
            .put(
                &crate::function::keys::idempotency(project.as_str(), function, key),
                invocation_id.as_bytes().to_vec(),
            )
            .await?;
        Ok(())
    }

    /// Resolve an idempotency key to its invocation id, if one was recorded.
    pub async fn get_idempotency(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        key: &str,
    ) -> Result<Option<String>, DeployError> {
        match self
            .kv
            .get(&crate::function::keys::idempotency(
                project.as_str(),
                function,
                key,
            ))
            .await?
        {
            Some(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            None => Ok(None),
        }
    }

    // ---- function metering (FA-4) ------------------------------------------

    /// The usage aggregate for a function, if any has been recorded.
    pub async fn get_metering(
        &self,
        project: ProjectRef<'_>,
        function: &str,
    ) -> Result<Option<crate::function::Metering>, DeployError> {
        match self
            .kv
            .get(&crate::function::keys::metering(project.as_str(), function))
            .await?
        {
            Some(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    /// Persist a function's usage aggregate.
    pub async fn put_metering(
        &self,
        project: ProjectRef<'_>,
        metering: &crate::function::Metering,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(metering).map_err(|e| DeployError::Serde(e.to_string()))?;
        self.kv
            .put(
                &crate::function::keys::metering(project.as_str(), &metering.function),
                bytes,
            )
            .await?;
        Ok(())
    }

    /// List every function's usage aggregate in `project` (the `functions usage`
    /// fan-out).
    pub async fn list_metering(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Vec<crate::function::Metering>, DeployError> {
        let prefix = crate::function::keys::metering_prefix(project.as_str());
        let mut out = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(m) = serde_json::from_slice(&bytes)
            {
                out.push(m);
            }
        }
        Ok(out)
    }

    // ---- blob-change notification ledger (FA-5b2) --------------------------

    /// Record the cloud notification pipeline provisioned for a function's
    /// blob-change trigger, so it can be retracted later.
    pub async fn put_managed_notification(
        &self,
        project: ProjectRef<'_>,
        record: &crate::blob_notify::ManagedNotification,
    ) -> Result<(), DeployError> {
        let bytes = record
            .to_json()
            .map_err(|e| DeployError::Serde(e.to_string()))?;
        self.kv
            .put(
                &crate::blob_notify::blobnotify_key(
                    project.as_str(),
                    &record.function,
                    &record.prefix,
                ),
                bytes,
            )
            .await?;
        Ok(())
    }

    /// The notification ledger entry for `(function, prefix)`, if any.
    pub async fn get_managed_notification(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        prefix: &str,
    ) -> Result<Option<crate::blob_notify::ManagedNotification>, DeployError> {
        match self
            .kv
            .get(&crate::blob_notify::blobnotify_key(
                project.as_str(),
                function,
                prefix,
            ))
            .await?
        {
            Some(bytes) => Ok(Some(
                crate::blob_notify::ManagedNotification::from_json(&bytes)
                    .map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    /// All notification ledger entries for a function.
    pub async fn list_managed_notifications(
        &self,
        project: ProjectRef<'_>,
        function: &str,
    ) -> Result<Vec<crate::blob_notify::ManagedNotification>, DeployError> {
        let prefix = crate::blob_notify::blobnotify_function_prefix(project.as_str(), function);
        let mut out = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(record) = crate::blob_notify::ManagedNotification::from_json(&bytes)
            {
                out.push(record);
            }
        }
        Ok(out)
    }

    /// Drop a notification ledger entry (after its resources are retracted).
    pub async fn remove_managed_notification(
        &self,
        project: ProjectRef<'_>,
        function: &str,
        prefix: &str,
    ) -> Result<(), DeployError> {
        self.kv
            .delete(&crate::blob_notify::blobnotify_key(
                project.as_str(),
                function,
                prefix,
            ))
            .await?;
        Ok(())
    }

    // ---- workflows (FA-6) --------------------------------------------------

    /// Persist a workflow definition.
    pub async fn put_workflow(
        &self,
        project: ProjectRef<'_>,
        workflow: &crate::workflow::Workflow,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(workflow).map_err(|e| DeployError::Serde(e.to_string()))?;
        self.kv
            .put(
                &crate::workflow::keys::definition(project.as_str(), &workflow.name),
                bytes,
            )
            .await?;
        Ok(())
    }

    /// Load a workflow definition, if any.
    pub async fn get_workflow(
        &self,
        project: ProjectRef<'_>,
        name: &str,
    ) -> Result<Option<crate::workflow::Workflow>, DeployError> {
        match self
            .kv
            .get(&crate::workflow::keys::definition(project.as_str(), name))
            .await?
        {
            Some(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    /// List all workflow definitions in `project` (skips the
    /// `…/workflows/<name>/runs/…` sub-keys by requiring the suffix to hold no
    /// further `/`).
    pub async fn list_workflows(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Vec<crate::workflow::Workflow>, DeployError> {
        let prefix = crate::workflow::keys::definitions_prefix(project.as_str());
        let mut out = Vec::new();
        // One seek per workflow, not a scan of every key under it (its run history).
        for name in self.child_segments(&prefix).await? {
            let key = format!("{prefix}{name}");
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(w) = serde_json::from_slice(&bytes)
            {
                out.push(w);
            }
        }
        Ok(out)
    }

    /// Delete a workflow definition. Returns whether it existed. Runs are left in
    /// place (terminal history); `prune` removes them.
    pub async fn delete_workflow(
        &self,
        project: ProjectRef<'_>,
        name: &str,
    ) -> Result<bool, DeployError> {
        let key = crate::workflow::keys::definition(project.as_str(), name);
        let existed = self.kv.get(&key).await?.is_some();
        self.kv.delete(&key).await?;
        // Its runs stay (history); its pending markers go — a re-created workflow's executor
        // rebuilds them from the runs on its first full scan.
        for marker in self
            .kv
            .list_prefix(&crate::workflow::keys::pending_prefix(
                project.as_str(),
                name,
            ))
            .await?
        {
            self.kv.delete(&marker).await?;
        }
        Ok(existed)
    }

    /// Persist (create or update) a workflow run.
    pub async fn put_workflow_run(
        &self,
        project: ProjectRef<'_>,
        run: &crate::workflow::WorkflowRun,
    ) -> Result<(), DeployError> {
        let bytes = serde_json::to_vec(run).map_err(|e| DeployError::Serde(e.to_string()))?;
        let marker = crate::workflow::keys::pending(project.as_str(), &run.workflow, &run.id);
        let pending = !run.is_terminal();
        if pending {
            self.kv.put(&marker, Vec::new()).await?;
        }
        self.kv
            .put(
                &crate::workflow::keys::run(project.as_str(), &run.workflow, &run.id),
                bytes,
            )
            .await?;
        if pending {
            // Again AFTER the write (see `prune_invocation_pending` for why both).
            self.kv.put(&marker, Vec::new()).await?;
        } else {
            self.prune_workflow_run_pending(project, &run.workflow, &run.id)
                .await?;
        }
        Ok(())
    }

    /// Drop a run's pending marker, then restore it if the run is (now) pending — the run-side
    /// twin of [`prune_invocation_pending`](Self::prune_invocation_pending).
    async fn prune_workflow_run_pending(
        &self,
        project: ProjectRef<'_>,
        workflow: &str,
        id: &str,
    ) -> Result<(), DeployError> {
        let marker = crate::workflow::keys::pending(project.as_str(), workflow, id);
        self.kv.delete(&marker).await?;
        // A FRESH (linearizable) read — see `prune_invocation_pending`.
        if let Some(bytes) = self
            .kv
            .get_fresh(&crate::workflow::keys::run(project.as_str(), workflow, id))
            .await?
            && serde_json::from_slice::<crate::workflow::WorkflowRun>(&bytes)
                .is_ok_and(|run| !run.is_terminal())
        {
            self.kv.put(&marker, Vec::new()).await?;
        }
        Ok(())
    }

    /// A workflow's PENDING runs, read through its pending markers — O(pending), not O(history)
    /// like [`list_workflow_runs`](Self::list_workflow_runs). A marker whose run is gone or
    /// terminal is pruned. Exhaustive as long as every pending run is marked, which
    /// [`put_workflow_run`](Self::put_workflow_run) maintains and
    /// [`reconcile_pending_workflow_runs`](Self::reconcile_pending_workflow_runs) restores.
    pub async fn list_pending_workflow_runs(
        &self,
        project: ProjectRef<'_>,
        workflow: &str,
    ) -> Result<Vec<crate::workflow::WorkflowRun>, DeployError> {
        let prefix = crate::workflow::keys::pending_prefix(project.as_str(), workflow);
        let mut out = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            let id = &key[prefix.len()..];
            if id.is_empty() || id.contains('/') {
                continue;
            }
            match self.get_workflow_run(project, workflow, id).await {
                Ok(Some(run)) if !run.is_terminal() => out.push(run),
                Ok(_) => {
                    self.prune_workflow_run_pending(project, workflow, id)
                        .await?;
                }
                Err(DeployError::Serde(_)) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(out)
    }

    /// The full scan behind [`list_pending_workflow_runs`](Self::list_pending_workflow_runs): read
    /// every run, restore any missing marker, return the pending ones. O(history) — the executor
    /// runs it on a slow cadence as the self-heal.
    pub async fn reconcile_pending_workflow_runs(
        &self,
        project: ProjectRef<'_>,
        workflow: &str,
    ) -> Result<Vec<crate::workflow::WorkflowRun>, DeployError> {
        let prefix = crate::workflow::keys::pending_prefix(project.as_str(), workflow);
        let marked: BTreeSet<String> = self
            .kv
            .list_prefix(&prefix)
            .await?
            .into_iter()
            .map(|k| k[prefix.len()..].to_string())
            .collect();
        let mut out = Vec::new();
        for run in self.list_workflow_runs(project, workflow).await? {
            if run.is_terminal() {
                continue;
            }
            if !marked.contains(&run.id) {
                self.kv
                    .put(
                        &crate::workflow::keys::pending(project.as_str(), workflow, &run.id),
                        Vec::new(),
                    )
                    .await?;
            }
            out.push(run);
        }
        Ok(out)
    }

    /// Load one workflow run, if any.
    pub async fn get_workflow_run(
        &self,
        project: ProjectRef<'_>,
        workflow: &str,
        id: &str,
    ) -> Result<Option<crate::workflow::WorkflowRun>, DeployError> {
        match self
            .kv
            .get(&crate::workflow::keys::run(project.as_str(), workflow, id))
            .await?
        {
            Some(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    /// List a workflow's runs (the executor drain scan / poll listing).
    pub async fn list_workflow_runs(
        &self,
        project: ProjectRef<'_>,
        workflow: &str,
    ) -> Result<Vec<crate::workflow::WorkflowRun>, DeployError> {
        let prefix = crate::workflow::keys::runs_prefix(project.as_str(), workflow);
        let mut out = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(run) = serde_json::from_slice(&bytes)
            {
                out.push(run);
            }
        }
        Ok(out)
    }

    /// The ownership-verification challenge for `(site, host)`, if one exists.
    pub async fn get_domain_verification(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
    ) -> Result<Option<DomainVerification>, DeployError> {
        match self
            .kv
            .get(&keys::domain_verification(project, site.as_str(), host))
            .await?
        {
            Some(bytes) => Ok(Some(DomainVerification::from_json(&bytes)?)),
            None => Ok(None),
        }
    }

    /// All ownership challenges for `site` (pending and verified), by host.
    pub async fn list_domain_verifications(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
    ) -> Result<Vec<DomainVerification>, DeployError> {
        let prefix = keys::domain_verification_prefix(project, site.as_str());
        let mut out = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await? {
                out.push(DomainVerification::from_json(&bytes)?);
            }
        }
        out.sort_by(|a, b| a.host.cmp(&b.host));
        Ok(out)
    }

    /// Every ownership challenge across **all** projects, each paired with its
    /// owning `(project, site)` — the enumeration behind the auto-complete
    /// reconcile loop. Fans out over [`discover_projects`](Self::discover_projects)
    /// and scans each project's `domainverify/` keyspace, so a challenge started
    /// before a site's first publish (its site isn't in
    /// [`all_sites`](Self::all_sites) yet) is still found and can self-heal.
    pub async fn list_all_domain_verifications(
        &self,
    ) -> Result<Vec<(String, String, DomainVerification)>, DeployError> {
        let mut out = Vec::new();
        for project in self.discover_projects().await? {
            let pref = ProjectRef::new(&project);
            let scan = keys::domain_verification_project_prefix(pref);
            for key in self.kv.list_prefix(&scan).await? {
                // Key shape: `project/<proj>/domainverify/<site>/<host>`; the site
                // is the first segment after the scan prefix (no `/` in a site name).
                let Some((site, _host)) = key
                    .strip_prefix(&scan)
                    .and_then(|rest| rest.split_once('/'))
                else {
                    continue;
                };
                if let Some(bytes) = self.kv.get(&key).await? {
                    out.push((
                        project.clone(),
                        site.to_string(),
                        DomainVerification::from_json(&bytes)?,
                    ));
                }
            }
        }
        Ok(out)
    }

    /// Find a **pending HTTP** ownership challenge matching `(host, token)`
    /// across every project/site — the lookup behind the self-serve edge route
    /// `/.well-known/boatramp-domain-verification/<token>`. Matches on the
    /// normalized host, the HTTP method, an exact token match, and a non-expired
    /// challenge (`now_unix` gates the TTL), so a host pointed at this server can
    /// prove ownership before it is attached and deployed — closing the
    /// verify-before-attach chicken-and-egg. Returns the challenge so the caller
    /// can echo its token back.
    pub async fn find_pending_http_challenge(
        &self,
        host: &str,
        token: &str,
        now_unix: u64,
    ) -> Result<Option<DomainVerification>, DeployError> {
        let host = crate::domain_verify::normalize_host(host);
        // O(1): the `(host, token)` index names the owning `(project, site)`
        // directly (tolerant of the legacy bare-site value). Then load and **fully
        // re-validate** the challenge — so a stale index entry (left by a method
        // change / new token) can never serve the wrong thing.
        let Some(owner_bytes) = self
            .kv
            .get(&keys::http_challenge_index(&host, token))
            .await?
        else {
            return Ok(None);
        };
        let owner = DomainOwner::from_bytes(&owner_bytes);
        let site = SiteName::new(owner.site);
        let Some(v) = self
            .get_domain_verification(ProjectRef::new(&owner.project), &site, &host)
            .await?
        else {
            return Ok(None);
        };
        if v.method == VerificationMethod::Http
            && v.host == host
            && v.matches(token)
            && !v.is_expired(now_unix)
        {
            Ok(Some(v))
        } else {
            Ok(None)
        }
    }

    /// Persist a verification record (+ its HTTP self-serve index). The **unlocked internal** writer:
    /// its only callers ([`start_domain_verification`](Self::start_domain_verification),
    /// [`mark_domain_verified`](Self::mark_domain_verified)) hold [`domain_claim_lock`] across their
    /// read-modify-write, so this must NOT take it (`futures::lock::Mutex` is non-reentrant). Mirrors
    /// the [`set_site_config`](Self::set_site_config)/[`set_site_config_locked`](Self::set_site_config_locked)
    /// locked/unlocked split (Security review N1).
    ///
    /// [`domain_claim_lock`]: DeployStoreInner::domain_claim_lock
    async fn put_domain_verification(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        verification: &DomainVerification,
    ) -> Result<(), DeployError> {
        let mut ops = vec![WriteOp::Put(
            keys::domain_verification(project, site.as_str(), &verification.host),
            verification.to_json()?,
        )];
        // Maintain the self-serve `(host, token)` index for HTTP challenges. Its
        // value carries the owning `(project, site)` so the self-serve edge route
        // can resolve the project-scoped challenge. A stale entry left by a later
        // method/token change is harmless — the lookup re-validates the loaded
        // challenge — so no delete-on-replace is needed here.
        if verification.method == VerificationMethod::Http {
            ops.push(WriteOp::Put(
                keys::http_challenge_index(&verification.host, &verification.token),
                DomainOwner::new(project.as_str(), site.as_str()).to_bytes(),
            ));
        }
        // Crown-jewel (C2): the domain-ownership VERIFICATION/proof record — not recomputable
        // without re-running the DNS-01/HTTP-01 challenge — advance the frontier synchronously.
        // (The paired `httpchallenge/*` index in this batch is derived; one checkpoint covers both.)
        self.kv.write_batch_checkpointed(ops).await?;
        Ok(())
    }

    // ---- managed-DNS ledger (records boatramp pointed at the server) ----------

    /// The managed-DNS ledger for `(site, host)`, if boatramp has pointed it.
    pub async fn get_managed_dns(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
    ) -> Result<Option<crate::dns_managed::ManagedDns>, DeployError> {
        match self
            .kv
            .get(&crate::dns_managed::dnsmanaged_key(
                project.as_str(),
                site.as_str(),
                host,
            ))
            .await?
        {
            Some(bytes) => Ok(Some(crate::dns_managed::ManagedDns::from_json(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Record (create/replace) the managed-DNS ledger entry for a host.
    pub async fn set_managed_dns(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        ledger: &crate::dns_managed::ManagedDns,
    ) -> Result<(), DeployError> {
        self.kv
            .put(
                &crate::dns_managed::dnsmanaged_key(project.as_str(), site.as_str(), &ledger.host),
                ledger.to_json()?,
            )
            .await?;
        Ok(())
    }

    /// Drop a host's managed-DNS ledger entry (after its records are retracted).
    pub async fn remove_managed_dns(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
    ) -> Result<(), DeployError> {
        self.kv
            .delete(&crate::dns_managed::dnsmanaged_key(
                project.as_str(),
                site.as_str(),
                host,
            ))
            .await?;
        Ok(())
    }

    /// All managed-DNS ledger entries for `site` (the reconcile sweep reads these
    /// to retract records whose host is no longer attached).
    pub async fn list_managed_dns(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
    ) -> Result<Vec<crate::dns_managed::ManagedDns>, DeployError> {
        let prefix = crate::dns_managed::dnsmanaged_site_prefix(project.as_str(), site.as_str());
        let mut out = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await? {
                out.push(crate::dns_managed::ManagedDns::from_json(&bytes)?);
            }
        }
        out.sort_by(|a, b| a.host.cmp(&b.host));
        Ok(out)
    }

    /// Every managed-DNS ledger entry across **all** projects and sites, each
    /// paired with its owning `(project, site)` — the enumeration behind the
    /// DNS reconcile sweep's retract pass. Fans out over
    /// [`discover_projects`](Self::discover_projects) and scans each project's
    /// `dnsmanaged/` keyspace directly (not `all_sites_all`), so a ledger entry
    /// whose site has since been fully [`delete_site`](Self::delete_site)d —
    /// and so no longer appears among known sites — is still found and can be
    /// retracted; mirrors [`list_all_domain_verifications`](Self::list_all_domain_verifications)'s
    /// same rationale for its ledger.
    pub async fn list_all_managed_dns(
        &self,
    ) -> Result<Vec<(String, String, crate::dns_managed::ManagedDns)>, DeployError> {
        let mut out = Vec::new();
        for project in self.discover_projects().await? {
            let scan = crate::dns_managed::dnsmanaged_project_prefix(&project);
            for key in self.kv.list_prefix(&scan).await? {
                // Key shape: `project/<proj>/dnsmanaged/<site>/<host>`; the site is
                // the first segment after the scan prefix (no `/` in a site name).
                let Some((site, _host)) = key
                    .strip_prefix(&scan)
                    .and_then(|rest| rest.split_once('/'))
                else {
                    continue;
                };
                if let Some(bytes) = self.kv.get(&key).await? {
                    out.push((
                        project.clone(),
                        site.to_string(),
                        crate::dns_managed::ManagedDns::from_json(&bytes)?,
                    ));
                }
            }
        }
        Ok(out)
    }

    /// Start (or restart) an ownership challenge for `(site, host)`.
    ///
    /// Returns the existing challenge if one is already pending under the same
    /// method (so re-running `domain add` shows the same token instead of
    /// invalidating an in-progress setup); otherwise mints a fresh one. A
    /// challenge that's already `verified` is returned untouched.
    ///
    /// Holds [`domain_claim_lock`](DeployStoreInner::domain_claim_lock) across the whole
    /// read-check-mint-write (Security review N1): the domain-verification writers serialize against
    /// the destructive sweeps ([`prune_project`](Self::prune_project) / [`delete_site`](Self::delete_site)),
    /// so a challenge cannot be minted between a prune's locked scan and its batched delete and then
    /// be deleted from under this writer. Mirrors [`attach_verified_domain`](Self::attach_verified_domain).
    pub async fn start_domain_verification(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
        method: VerificationMethod,
        now_unix: u64,
    ) -> Result<DomainVerification, DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        if let Some(existing) = self.get_domain_verification(project, site, host).await?
            && (existing.verified || existing.method == method)
        {
            return Ok(existing);
        }
        // Cap the pending set per site. An unbounded number of pending challenges
        // would let a tenant seed many hosts that the auto-complete reconcile loop
        // then re-probes every tick (a low-and-slow outbound-probe amplifier to
        // arbitrary public hosts). A generous ceiling bounds both storage and the
        // per-tick fan-out without limiting real use. (Re-running `domain add` on an
        // existing host returns early above, so this only gates genuinely-new hosts.)
        const MAX_PENDING_VERIFICATIONS_PER_SITE: usize = 64;
        let pending = self
            .list_domain_verifications(project, site)
            .await?
            .into_iter()
            .filter(|v| !v.verified && !v.is_expired(now_unix))
            .count();
        if pending >= MAX_PENDING_VERIFICATIONS_PER_SITE {
            return Err(DeployError::Conflict(format!(
                "too many pending domain verifications for site {site} \
                 (max {MAX_PENDING_VERIFICATIONS_PER_SITE}); verify or remove some first"
            )));
        }
        let verification = DomainVerification::new(host, method, now_unix);
        self.put_domain_verification(project, site, &verification)
            .await?;
        Ok(verification)
    }

    /// Whether `(site, host)` has a confirmed ownership challenge.
    pub async fn is_domain_verified(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
    ) -> Result<bool, DeployError> {
        Ok(self
            .get_domain_verification(project, site, host)
            .await?
            .is_some_and(|v| v.verified))
    }

    /// Whether `host` is authorized for on-demand certificate issuance (cap-req 03): it must resolve to
    /// a site AND be covered by an ownership-**verified** record — fail-closed on any error. "Covered"
    /// means either (a) an exact verified record for the host (any method proves that one name), or
    /// (b) a **DNS**-verified ancestor: a DNS-01 proof of a parent domain demonstrates control of its
    /// DNS zone, which legitimately covers the whole subtree (the CA's own challenge for the specific
    /// name remains the hard backstop at issuance time). An HTTP-token verification proves only the
    /// single host it was issued for, so it never authorizes a subdomain. Mere resolvability does NOT
    /// authorize — a raw `set_site_config` can write the routing index without any verification record,
    /// which this refuses (Security review Finding A: otherwise a tenant could churn the shared CA
    /// rate-limit budget with bogus self-attached names).
    pub async fn is_host_issuance_authorized(&self, host: &str) -> bool {
        // Fail closed on any lookup error: issuing or serving for an unconfirmed name is refused.
        self.host_issuance_authorization(host)
            .await
            .unwrap_or(false)
    }

    /// [`is_host_issuance_authorized`](Self::is_host_issuance_authorized) with lookup errors
    /// SURFACED instead of folded into `false`: `Ok(true)` authorized, `Ok(false)` definitely not
    /// (the host is not routable, or no verified record covers it), `Err` the store could not
    /// answer. A destructive decision (dropping a cert) must act only on a definite `Ok(false)` —
    /// a transient store error must never look like a revoked domain.
    pub async fn host_issuance_authorization(&self, host: &str) -> Result<bool, DeployError> {
        Ok(self.host_issuance_authority(host).await?.is_some())
    }

    /// WHO authorizes issuance for `host`, or `None` when nothing does (see
    /// [`host_issuance_authorization`](Self::host_issuance_authorization)): the owning project + site
    /// and the verified `zone` that covers it — `host` itself for an exact verified record, else the
    /// DNS-verified ancestor. Lookup errors surface as `Err`.
    pub async fn host_issuance_authority(
        &self,
        host: &str,
    ) -> Result<Option<IssuanceAuthority>, DeployError> {
        // Not routable here ⇒ not ours.
        let Some(owner) = self.resolve_site_by_host(host).await? else {
            return Ok(None);
        };
        let project = ProjectRef::new(&owner.project);
        let site = SiteName::new(owner.site.clone());
        let host = canon_host(host);
        let authority = |zone: &str| IssuanceAuthority {
            project: owner.project.clone(),
            site: owner.site.clone(),
            zone: zone.to_string(),
        };
        // (a) exact verified record for this host.
        if self.is_domain_verified(project, &site, &host).await? {
            return Ok(Some(authority(&host)));
        }
        // (b) a DNS-verified ancestor (zone control ⇒ subtree coverage). Walk the parent suffixes.
        let mut rest = host.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            if let Some(v) = self.get_domain_verification(project, &site, parent).await?
                && v.verified
                && v.method == VerificationMethod::Dns
            {
                return Ok(Some(authority(parent)));
            }
            rest = parent;
        }
        Ok(None)
    }

    /// Mark `(site, host)`'s challenge verified and persist it. Errors if no
    /// challenge has been started. Holds [`domain_claim_lock`](DeployStoreInner::domain_claim_lock)
    /// across the read-modify-write so the proof cannot be minted/flipped between a destructive
    /// sweep's locked scan and its batched delete (Security review N1; see
    /// [`start_domain_verification`](Self::start_domain_verification)).
    pub async fn mark_domain_verified(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
    ) -> Result<DomainVerification, DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        let mut verification = self
            .get_domain_verification(project, site, host)
            .await?
            .ok_or_else(|| {
                DeployError::NotFound(format!("no verification challenge for {host}"))
            })?;
        verification.verified = true;
        self.put_domain_verification(project, site, &verification)
            .await?;
        Ok(verification)
    }

    /// Drop the verification record for `(site, host)` (when detaching a host).
    /// Returns whether one existed. Holds [`domain_claim_lock`](DeployStoreInner::domain_claim_lock)
    /// across the read-then-delete so it serializes against the destructive sweeps (Security review
    /// N1; see [`start_domain_verification`](Self::start_domain_verification)).
    pub async fn remove_domain_verification(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
    ) -> Result<bool, DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        self.remove_domain_verification_locked(project, site, host)
            .await
    }

    /// [`remove_domain_verification`](Self::remove_domain_verification) assuming the
    /// [`domain_claim_lock`](DeployStoreInner::domain_claim_lock) is **already held** — so
    /// [`detach_domain`](Self::detach_domain) can drop the proof in the SAME critical section that
    /// clears the host from routing (the lock is not reentrant).
    async fn remove_domain_verification_locked(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
    ) -> Result<bool, DeployError> {
        let Some(v) = self.get_domain_verification(project, site, host).await? else {
            return Ok(false);
        };
        let mut ops = vec![WriteOp::Delete(keys::domain_verification(
            project,
            site.as_str(),
            host,
        ))];
        if v.method == VerificationMethod::Http {
            ops.push(WriteOp::Delete(keys::http_challenge_index(
                &v.host, &v.token,
            )));
        }
        // Crown-jewel (C2): dropping the domain-ownership proof on detach is a security-relevant
        // state change — advance the frontier synchronously so it cannot silently reappear.
        self.kv.write_batch_checkpointed(ops).await?;
        Ok(true)
    }

    /// Detach `host` from the site: clear it from routing (primary / aliases / wildcards) AND drop
    /// its ownership-verification record, as ONE [`domain_claim_lock`](DeployStoreInner::domain_claim_lock)
    /// critical section — the inverse of [`attach_verified_domain`](Self::attach_verified_domain) and
    /// the server-atomic backing for `boatramp domain rm`.
    ///
    /// The config is rewritten **non-cooperatively** (the host is stripped verbatim), so — unlike a
    /// cooperative config `apply` that merely OMITS a still-verified host (which
    /// [`set_site_config_locked`](Self::set_site_config_locked) deliberately PRESERVES, the
    /// apply-outage fix) — a deliberate detach always drops it. This is the distinguisher between the
    /// two: the cooperative path keeps a verified host; this path removes it. Because the write is
    /// non-cooperative, correctness does NOT depend on the verification record already being gone —
    /// the host is removed regardless.
    ///
    /// Routing is cleared FIRST, then the verification record, so a crash between the two KV batches
    /// leaves the host already OUT of routing (never unverified-but-still-routing); a leftover
    /// verification record for a non-routing host is harmless (`is_host_issuance_authorized` fails
    /// closed on an unroutable host) and a retry clears it. Returns whether anything changed.
    pub async fn detach_domain(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
    ) -> Result<bool, DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        // 1. Clear the host from routing FIRST, non-cooperatively (the exact stripped config lands;
        //    the still-present verification record can NOT re-preserve it, unlike a cooperative apply).
        //    Computed from the config the write reads, so a concurrent write is never clobbered.
        let changed = std::sync::atomic::AtomicBool::new(false);
        let desired = |old: Option<&SiteConfig>| {
            let mut config = old.cloned().unwrap_or_default();
            let mut differs = false;
            if config.domains.primary.as_deref() == Some(host) {
                config.domains.primary = None;
                differs = true;
            }
            let before = config.domains.aliases.len();
            config.domains.aliases.retain(|alias| alias != host);
            differs |= config.domains.aliases.len() != before;
            let before = config.domains.wildcards.len();
            config.domains.wildcards.retain(|wildcard| wildcard != host);
            differs |= config.domains.wildcards.len() != before;
            changed.store(differs, std::sync::atomic::Ordering::Relaxed);
            Ok(differs.then_some(config))
        };
        self.write_site_config_locked(project, site.as_str(), SiteWrite::new(&desired))
            .await?;
        let changed = changed.into_inner();
        // 2. Drop the ownership-verification record (lock already held). Ordered AFTER the routing
        //    clear so the happy path never leaves the host unverified-but-still-routing.
        let removed = self
            .remove_domain_verification_locked(project, site, host)
            .await?;
        Ok(changed || removed)
    }

    /// Attach a verified `host` to the site's [`SiteConfig`] so it routes by
    /// `Host` and becomes eligible for ACME. The host's *kind* is inferred:
    /// a `*.`-prefixed host is a wildcard; otherwise it becomes the primary if
    /// the site has none, else an alias.
    ///
    /// Refuses an unverified host — this is the server-enforced gate that keeps
    /// unowned domains out of routing and out of cert issuance. (The wildcard /
    /// primary base name is verified; see [`normalize_host`].)
    ///
    /// [`normalize_host`]: crate::domain_verify::normalize_host
    pub async fn attach_verified_domain(
        &self,
        project: ProjectRef<'_>,
        site: &SiteName,
        host: &str,
    ) -> Result<SiteConfig, DeployError> {
        if !self.is_domain_verified(project, site, host).await? {
            return Err(DeployError::NotFound(format!(
                "{host} is not verified for {site}; run domain verification first"
            )));
        }
        // A wildcard needs the stronger DNS proof — an HTTP token at the base host
        // proves control of one name, not the whole subtree (ACME requires DNS-01
        // for a wildcard cert for the same reason).
        if host.trim_start().starts_with("*.")
            && self
                .get_domain_verification(project, site, host)
                .await?
                .map(|v| v.method)
                != Some(VerificationMethod::Dns)
        {
            return Err(DeployError::Conflict(format!(
                "wildcard {host} must be verified via DNS \
                 (an HTTP token proves only the base host, not the subtree)"
            )));
        }
        // Hold the claim lock across the whole read-modify-write so a concurrent
        // attach (to this site or another) can't interleave between our read and
        // the index write. `set_site_config_locked` runs under the same lock.
        let _claim = self.domain_claim_lock.lock().await;
        // Computed from the config the write reads (and its commit guard covers), so a concurrent
        // write is built on, never clobbered.
        let written = std::sync::Mutex::new(None);
        let desired = |old: Option<&SiteConfig>| {
            let mut config = old.cloned().unwrap_or_default();
            let domains = &mut config.domains;
            if let Some(suffix) = host.strip_prefix("*.") {
                let wildcard = format!("*.{}", suffix.trim_end_matches('.').to_ascii_lowercase());
                if !domains.wildcards.contains(&wildcard) {
                    domains.wildcards.push(wildcard);
                }
            } else {
                let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
                if domains.primary.is_none() {
                    domains.primary = Some(host);
                } else if domains.primary.as_deref() != Some(host.as_str())
                    && !domains.aliases.contains(&host)
                {
                    domains.aliases.push(host);
                }
            }
            *written.lock().unwrap() = Some(config.clone());
            Ok(Some(config))
        };
        // Entry-level write (attach a verified domain): non-cooperative — it must be able to
        // reflect the exact config it computed.
        self.write_site_config_locked(project, site.as_str(), SiteWrite::new(&desired))
            .await?;
        Ok(written.into_inner().unwrap().unwrap_or_default())
    }

    /// Remove a host's tenant **context** binding (v0.4.23) — the explicit removal path for the
    /// otherwise union-only context store (a whole-config PUT can only add/overwrite a context,
    /// never drop one, so a tenant offboarding a domain unbinds it here, via `domain rm`). Drops
    /// the host from the site's context store and re-stamps the routing index so the host's
    /// domain-index value loses its tenant tag (the host keeps routing; its domain tenant source
    /// then fails closed until re-bound). Idempotent — `Ok(false)` if the host had no context.
    pub async fn remove_site_context(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        host: &str,
    ) -> Result<bool, DeployError> {
        let _claim = self.domain_claim_lock.lock().await;
        if self
            .kv
            .get(&keys::site_pointer(project, site))
            .await?
            .is_none()
        {
            return self
                .remove_unconfigured_site_context(project, site, host)
                .await;
        }
        // Drop the host from the context map the write reads (and its commit guard covers), and
        // re-project: the effective context map is now exactly the host-free map (a full replace),
        // so the host's routing-index value is re-stamped without the tag — all in one batch.
        let removed = std::sync::atomic::AtomicBool::new(false);
        let desired = |old: Option<&SiteConfig>| {
            let Some(mut config) = old.cloned() else {
                return Ok(None);
            };
            let gone = config.domains.contexts.remove(host).is_some();
            removed.store(gone, std::sync::atomic::Ordering::Relaxed);
            Ok(gone.then_some(config))
        };
        self.write_site_config_locked(project, site, SiteWrite::new(&desired).replace_contexts())
            .await?;
        Ok(removed.into_inner())
    }

    /// [`remove_site_context`](Self::remove_site_context) for a site with a context map but no
    /// config: rewrite the map alone, guarded on the revision, pointer and map like any site write.
    async fn remove_unconfigured_site_context(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        host: &str,
    ) -> Result<bool, DeployError> {
        let rev_key = keys::site_revision(project, site);
        let pointer_key = keys::site_pointer(project, site);
        let contexts_key = keys::site_contexts(project, site);
        for attempt in 0..SITE_WRITE_ATTEMPTS {
            let fresh = attempt > 0;
            let rev_raw = self.read_for_write(&rev_key, fresh).await?;
            let pointer_raw = self.read_for_write(&pointer_key, fresh).await?;
            let contexts_raw = self.read_for_write(&contexts_key, fresh).await?;
            if pointer_raw.is_some() {
                // A config appeared: the configured path re-projects the routing index too.
                let desired = |old: Option<&SiteConfig>| {
                    Ok(old.cloned().and_then(|mut config| {
                        config.domains.contexts.remove(host).map(|_| config)
                    }))
                };
                self.write_site_config_locked(
                    project,
                    site,
                    SiteWrite::new(&desired).replace_contexts(),
                )
                .await?;
                return Ok(true);
            }
            let Some(raw) = &contexts_raw else {
                return Ok(false);
            };
            let mut ctx: BTreeMap<String, String> =
                serde_json::from_slice(raw).map_err(|_| DeployError::UndecodableRecords {
                    what: format!("site {site:?} tenant contexts"),
                    keys: vec![contexts_key.clone()],
                })?;
            if ctx.remove(host).is_none() {
                return Ok(false);
            }
            let new_revision = next_site_revision(rev_raw.as_deref());
            let ops = vec![
                if ctx.is_empty() {
                    WriteOp::Delete(contexts_key.clone())
                } else {
                    WriteOp::Put(contexts_key.clone(), serde_json::to_vec(&ctx)?)
                },
                WriteOp::Put(rev_key.clone(), new_revision.clone()),
            ];
            let plan = SiteWritePlan {
                guards: vec![
                    Guard::new(rev_key.clone(), rev_raw),
                    Guard::new(pointer_key.clone(), None),
                    Guard::new(contexts_key.clone(), contexts_raw),
                ],
                ops,
                rev_key: rev_key.clone(),
                new_revision,
            };
            if self.commit_site_write(plan).await? {
                self.bump_domain_epoch();
                return Ok(true);
            }
        }
        Err(DeployError::Conflict(format!(
            "site {site:?}: its config kept changing under concurrent writes; retry the write"
        )))
    }

    /// Point a named alias (`staging`, `preview-pr-42`, …) at a deployment id.
    ///
    /// Like [`activate`](Self::activate), this refuses a deployment whose blobs
    /// are not all present, so an alias never resolves to an incomplete deploy.
    /// Aliased deployments are retention-protected from garbage collection.
    pub async fn set_alias(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        name: &str,
        id: &str,
    ) -> Result<(), DeployError> {
        let manifest = self
            .get_manifest(id)
            .await?
            .ok_or_else(|| DeployError::NotFound(format!("deployment {id}")))?;
        let missing = self.missing_blobs(&manifest).await?;
        if !missing.is_empty() {
            return Err(DeployError::Incomplete(missing));
        }
        self.kv
            .put(&keys::alias(project, site, name), id.as_bytes().to_vec())
            .await?;
        Ok(())
    }

    /// Resolve a named alias to its deployment id, if set.
    pub async fn get_alias(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        name: &str,
    ) -> Result<Option<String>, DeployError> {
        match self.kv.get(&keys::alias(project, site, name)).await? {
            Some(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            None => Ok(None),
        }
    }

    /// Remove a named alias; returns whether one existed.
    pub async fn remove_alias(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        name: &str,
    ) -> Result<bool, DeployError> {
        let key = keys::alias(project, site, name);
        let existed = self.kv.get(&key).await?.is_some();
        if existed {
            self.kv.delete(&key).await?;
        }
        Ok(existed)
    }

    /// All of a site's named aliases as `name → deployment id`, sorted by name.
    pub async fn list_aliases(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<BTreeMap<String, String>, DeployError> {
        let prefix = keys::alias_prefix(project, site);
        let mut out = BTreeMap::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await? {
                let name = key.strip_prefix(&prefix).unwrap_or(&key).to_string();
                out.insert(name, String::from_utf8_lossy(&bytes).into_owned());
            }
        }
        Ok(out)
    }

    /// Store metadata for an issued token (`authz/tokens/<id>`). The
    /// token itself is never stored — only this record, for `token ls`.
    /// Minting needs the root private key, so it happens in the
    /// caller (the API route / CLI), which then records the metadata here.
    pub async fn put_token_meta(&self, meta: &crate::authz::TokenMeta) -> Result<(), DeployError> {
        // Crown-jewel (C2, Security L1): the revoke-by-list path (`revoke_token`) finds a token
        // THROUGH its token_meta record, so a lost token_meta hides a live token from revocation —
        // frontier-sync it, symmetric with the revoked-marker write.
        self.kv
            .put_durable_checkpointed(
                &crate::authz::token_meta_key(&meta.revocation_id),
                serde_json::to_vec(meta)?,
            )
            .await?;
        Ok(())
    }

    /// List metadata for all issued, non-revoked tokens.
    pub async fn list_token_meta(&self) -> Result<Vec<crate::authz::TokenMeta>, DeployError> {
        let mut out = Vec::new();
        for key in self.kv.list_prefix(crate::authz::TOKEN_META_PREFIX).await? {
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(meta) = serde_json::from_slice::<crate::authz::TokenMeta>(&bytes)
            {
                out.push(meta);
            }
        }
        Ok(out)
    }

    /// Revoke an issued token by its revocation id (or a unique id prefix):
    /// write the `authz/revoked/<id>` marker and drop its metadata. Returns
    /// whether a matching token was found. The marker makes every node deny the
    /// token (and its attenuations) on the next request.
    pub async fn revoke_token(&self, id_or_prefix: &str) -> Result<bool, DeployError> {
        // The revocation id is read from the KEY (`authz/tokens/<id>`), not the decoded record, so a
        // token whose metadata this build cannot decode can still be revoked (it used to be skipped,
        // reporting "no such token").
        let ids: Vec<String> = self
            .kv
            .list_prefix(crate::authz::TOKEN_META_PREFIX)
            .await?
            .into_iter()
            .filter_map(|key| {
                key.strip_prefix(crate::authz::TOKEN_META_PREFIX)
                    .filter(|id| !id.is_empty())
                    .map(str::to_string)
            })
            .collect();
        let matches: Vec<&String> = ids
            .iter()
            .filter(|id| id.starts_with(id_or_prefix))
            .collect();
        if let [id] = matches.as_slice() {
            // Crown-jewel (C2): a revocation marker MUST be durable — losing it silently un-revokes
            // a token. Frontier-sync the marker; the paired token-meta delete (derived) rides the
            // same memtable and is captured by this checkpoint.
            self.kv
                .put_durable_checkpointed(&crate::authz::revoked_key(id), Vec::new())
                .await?;
            self.kv.delete(&crate::authz::token_meta_key(id)).await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Whether a first-token bootstrap secret (identified by its SHA-256 hex) has
    /// already been redeemed. The marker persists, so a spent secret stays spent
    /// across restarts; rotating the secret yields a fresh hash that re-enables
    /// bootstrap (the recovery path).
    pub async fn bootstrap_consumed(&self, secret_hash: &str) -> Result<bool, DeployError> {
        Ok(self
            .kv
            .get(&crate::authz::bootstrap_key(secret_hash))
            .await?
            .is_some())
    }

    /// Mark a bootstrap secret (by SHA-256 hex) consumed — single-use.
    pub async fn mark_bootstrap_consumed(&self, secret_hash: &str) -> Result<(), DeployError> {
        // Crown-jewel (C2): losing the single-use marker re-enables a spent bootstrap secret
        // (security) — advance the frontier synchronously before ack.
        self.kv
            .put_durable_checkpointed(&crate::authz::bootstrap_key(secret_hash), Vec::new())
            .await?;
        Ok(())
    }

    /// Read the stored RBAC `AuthzPolicy` (`authz/policy`), or `None` when the
    /// built-in default is in effect.
    pub async fn get_authz_policy(&self) -> Result<Option<crate::authz::AuthzPolicy>, DeployError> {
        match self.kv.get(crate::authz::POLICY_KEY).await? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Read the stored RBAC policy together with its optimistic-concurrency [`PolicyVersion`]
    /// (ETag) — the HTTP `GET /api/authz/policy` surface returns the version as an `ETag`, and a
    /// subsequent `PUT` supplies it as `If-Match`. `None` when the built-in default is in effect.
    pub async fn get_authz_policy_versioned(
        &self,
    ) -> Result<(Option<crate::authz::AuthzPolicy>, PolicyVersion), DeployError> {
        policy_read_versioned(self.kv.as_ref()).await
    }

    /// Store the RBAC `AuthzPolicy` IFF the stored policy still matches `expected` (optimistic
    /// concurrency / `If-Match`) — a value-CAS on the prior policy bytes. A stale `expected`, or a
    /// concurrent edit landing in the read→CAS window, returns [`DeployError::Conflict`] (surfaced
    /// as `409`) so the caller re-reads and retries — closing the lost-grant/lost-revoke race when
    /// two operators edit the policy on different nodes. The caller validates the policy first (the
    /// route compiles it before storing). Returns the new version.
    pub async fn set_authz_policy_if_match(
        &self,
        expected: &PolicyVersion,
        policy: &crate::authz::AuthzPolicy,
    ) -> Result<PolicyVersion, DeployError> {
        policy_set_if_match(self.kv.as_ref(), expected, policy).await
    }

    /// Store the RBAC `AuthzPolicy` (compatibility path for a caller without an `If-Match`): read
    /// the current version, then CAS on it — so a concurrent edit in the read→CAS window is a
    /// [`DeployError::Conflict`] rather than a silent clobber. The caller validates it first; the
    /// write rides the existing cache invalidation so every node picks it up.
    pub async fn set_authz_policy(
        &self,
        policy: &crate::authz::AuthzPolicy,
    ) -> Result<(), DeployError> {
        let (_current, version) = self.get_authz_policy_versioned().await?;
        self.set_authz_policy_if_match(&version, policy).await?;
        Ok(())
    }

    /// Read the stored **overlay flow policy** (Cedar TEXT bytes) together with its
    /// optimistic-concurrency [`PolicyVersion`] (ETag). `None` ⇒ no policy stored (the gate's
    /// feature is off). Backs `GET /api/overlay/policy` and the `test` dry-run. Separate from the
    /// RBAC policy — a distinct KV key, a distinct Cedar namespace (see [`crate::overlay_policy`]).
    pub async fn get_overlay_flow_policy_versioned(
        &self,
    ) -> Result<(Option<Vec<u8>>, PolicyVersion), DeployError> {
        overlay_flow_policy_read_versioned(self.kv.as_ref()).await
    }

    /// Store the overlay flow policy (RAW Cedar text bytes) IFF the stored policy still matches
    /// `expected` (optimistic concurrency / `If-Match`). A stale `expected`, or a concurrent edit
    /// in the read→CAS window, returns [`DeployError::Conflict`] (surfaced `409`). The caller
    /// validates/compiles the policy first; the write rides the existing cache invalidation so
    /// every node picks it up. Returns the new version.
    pub async fn set_overlay_flow_policy_if_match(
        &self,
        expected: &PolicyVersion,
        new_bytes: &[u8],
    ) -> Result<PolicyVersion, DeployError> {
        overlay_flow_policy_set_if_match(self.kv.as_ref(), expected, new_bytes).await
    }

    /// Trust an additional **root anchor** (`auth rotate-root`): a `TokenPublicKey`
    /// (`alg:hex`) accepted alongside the configured primary root, for a
    /// make-before-break rotation. Replicated to every node through the control
    /// plane, so no per-node edit is needed.
    pub async fn add_root_anchor(&self, pubkey: &str) -> Result<(), DeployError> {
        // Crown-jewel (C2): a trusted token-signing root anchor (identity anchor) — frontier-sync it.
        self.kv
            .put_durable_checkpointed(&crate::authz::root_anchor_key(pubkey), Vec::new())
            .await?;
        Ok(())
    }

    /// Retire a previously-added root anchor (the old key, after propagation).
    pub async fn remove_root_anchor(&self, pubkey: &str) -> Result<(), DeployError> {
        // Crown-jewel (C2): retiring a trusted root anchor is a security state change — frontier-sync.
        self.kv
            .delete_checkpointed(&crate::authz::root_anchor_key(pubkey))
            .await?;
        Ok(())
    }

    /// The currently-trusted extra root anchors (the `alg:hex` public keys).
    pub async fn list_root_anchors(&self) -> Result<Vec<String>, DeployError> {
        Ok(self
            .kv
            .list_prefix(crate::authz::ROOT_ANCHOR_PREFIX)
            .await?
            .iter()
            .filter_map(|k| {
                k.strip_prefix(crate::authz::ROOT_ANCHOR_PREFIX)
                    .map(String::from)
            })
            .collect())
    }

    // ---- Dynamic daemon config --------------------------------------------

    /// The `daemon/current` pointer key → the active generation hash.
    const DAEMON_CURRENT_KEY: &'static str = "daemon/current";
    /// The `daemon/history` key → JSON array of prior generation hashes (rollback).
    const DAEMON_HISTORY_KEY: &'static str = "daemon/history";
    /// How many prior generations the rollback ring retains.
    const DAEMON_HISTORY_MAX: usize = 20;

    /// The active daemon-config **generation** (the `daemon/current` hash), if any.
    /// This is the value nodes report so an operator can confirm convergence.
    pub async fn daemon_config_generation(&self) -> Result<Option<String>, DeployError> {
        Ok(self
            .kv
            .get(Self::DAEMON_CURRENT_KEY)
            .await?
            .map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    /// The active dynamic daemon config, if any (`None` = none set ⇒ the server
    /// runs on the pure file baseline).
    pub async fn get_daemon_config(
        &self,
    ) -> Result<Option<crate::daemon_config::DaemonConfig>, DeployError> {
        let Some(hash) = self.daemon_config_generation().await? else {
            return Ok(None);
        };
        match self.kv.get(&keys::daemon_config_blob(&hash)).await? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            // Dangling pointer (body GC'd) reads as unset → baseline.
            None => Ok(None),
        }
    }

    /// The rollback history (oldest → newest prior generation hashes; excludes the
    /// current generation).
    pub async fn daemon_config_history(&self) -> Result<Vec<String>, DeployError> {
        match self.kv.get(Self::DAEMON_HISTORY_KEY).await? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(Vec::new()),
        }
    }

    /// Store a new daemon config: write the content-addressed body, push the
    /// current generation onto the bounded history, and flip the `daemon/current`
    /// pointer — all as one atomic batch. **The caller validates first** (the
    /// server route runs [`DaemonConfig::validate`](crate::daemon_config::DaemonConfig::validate)
    /// before this). Returns the new generation hash.
    pub async fn set_daemon_config(
        &self,
        config: &crate::daemon_config::DaemonConfig,
    ) -> Result<String, DeployError> {
        let body = serde_json::to_vec(config)?;
        let hash = sha256_hex(&body);
        let mut history = self.daemon_config_history().await?;
        if let Some(current) = self.daemon_config_generation().await?
            && current != hash
        {
            history.push(current);
            if history.len() > Self::DAEMON_HISTORY_MAX {
                let overflow = history.len() - Self::DAEMON_HISTORY_MAX;
                history.drain(0..overflow);
            }
        }
        let ops = vec![
            WriteOp::Put(keys::daemon_config_blob(&hash), body),
            WriteOp::Put(
                Self::DAEMON_HISTORY_KEY.to_string(),
                serde_json::to_vec(&history)?,
            ),
            WriteOp::Put(
                Self::DAEMON_CURRENT_KEY.to_string(),
                hash.clone().into_bytes(),
            ),
        ];
        // Crown-jewel-SYNC (C2, Security H1): the daemon config is an IMPERATIVE, acked,
        // SECURITY-LOAD-BEARING posture (console enable/host, `protect_previews`,
        // `oidc_require_audience`, `ratelimit_fail_open`, private-upstream/bind allowances) that
        // NOTHING re-applies after a crash — a torn-tail self-heal that dropped it would silently
        // revert posture (re-expose the console, drop preview protection). Advance the frontier
        // synchronously so an acked posture change survives a crash.
        self.kv.write_batch_checkpointed(ops).await?;
        Ok(hash)
    }

    /// Roll back to the previous generation: pop the history and flip the pointer,
    /// atomically. Returns the hash rolled back to, or `None` if there is no
    /// history. Reverting past the last dynamic config falls back to the file
    /// baseline (which already booted successfully — the known-good floor).
    pub async fn rollback_daemon_config(&self) -> Result<Option<String>, DeployError> {
        let mut history = self.daemon_config_history().await?;
        let Some(prev) = history.pop() else {
            return Ok(None);
        };
        let ops = vec![
            WriteOp::Put(
                Self::DAEMON_HISTORY_KEY.to_string(),
                serde_json::to_vec(&history)?,
            ),
            WriteOp::Put(
                Self::DAEMON_CURRENT_KEY.to_string(),
                prev.clone().into_bytes(),
            ),
        ];
        // Crown-jewel-SYNC (C2, Security H1): a rollback is also an imperative security-posture flip
        // (see `set_daemon_config`) — frontier-sync it so the reverted posture survives a crash.
        self.kv.write_batch_checkpointed(ops).await?;
        Ok(Some(prev))
    }

    // ---- Compute workloads ------------------------------------------------

    /// Store an immutable, content-addressed [`ComputeSpec`](crate::compute::ComputeSpec)
    /// at `computever/<hash>` (idempotent), returning its hash.
    pub async fn put_compute_spec(
        &self,
        spec: &crate::compute::ComputeSpec,
    ) -> Result<String, DeployError> {
        let id = spec.id();
        // Crown-jewel (C2): the content-addressed compute-workload spec (a declared workload's
        // identity body). A workload is declared rarely, so frontier-sync it — the paired pointer
        // (`set_compute_workload`) then never dangles past a crash.
        self.kv
            .put_durable_checkpointed(&crate::compute::spec_key(&id), serde_json::to_vec(spec)?)
            .await?;
        Ok(id)
    }

    /// Read a compute spec by its content hash.
    pub async fn get_compute_spec(
        &self,
        hash: &str,
    ) -> Result<Option<crate::compute::ComputeSpec>, DeployError> {
        match self.kv.get(&crate::compute::spec_key(hash)).await? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Set (replacing) a workload's desired state at
    /// `project/<proj>/compute/<name>`. Activation is this pointer write — atomic,
    /// like a deployment's `current`.
    pub async fn set_compute_workload(
        &self,
        project: ProjectRef<'_>,
        workload: &crate::compute::ComputeWorkload,
    ) -> Result<(), DeployError> {
        let exists = self
            .kv
            .get(&crate::compute::workload_key(
                project.as_str(),
                &workload.name,
            ))
            .await?
            .is_some();
        self.ensure_default_scope_name_free(project, &workload.name, exists)
            .await?;
        if !exists {
            self.ensure_instance_stem_free(project, &workload.name)
                .await?;
        }
        // Crown-jewel (C2): the compute workload's declared desired-state identity — low-frequency,
        // so frontier-sync it (parallel to a function identity) rather than treat it as a hot pointer.
        self.kv
            .put_durable_checkpointed(
                &crate::compute::workload_key(project.as_str(), &workload.name),
                serde_json::to_vec(workload)?,
            )
            .await?;
        Ok(())
    }

    /// Read a workload's desired state.
    pub async fn get_compute_workload(
        &self,
        project: ProjectRef<'_>,
        name: &str,
    ) -> Result<Option<crate::compute::ComputeWorkload>, DeployError> {
        let key = crate::compute::workload_key(project.as_str(), name);
        match self.kv.get(&key).await? {
            // Undecodable (e.g. written by a newer version) is its own error, so the reaper can
            // HOLD it (never treat the workload as absent and reap its replicas).
            Some(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|_| {
                DeployError::UndecodableRecords {
                    what: format!("project {project:?} compute workload"),
                    keys: vec![key],
                }
            }),
            None => Ok(None),
        }
    }

    /// List a project's compute workloads' desired state. STRICT: a record this build cannot decode
    /// is an error naming its key (never a partial desired-state set) — for the project-scoped
    /// callers (the project's own listing, the project-delete cascade). The cross-project fan-out
    /// uses [`list_compute_workloads_all`](Self::list_compute_workloads_all), which isolates such a
    /// record per workload instead.
    pub async fn list_compute_workloads(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Vec<crate::compute::ComputeWorkload>, DeployError> {
        let (out, held) = self.list_compute_workloads_lossy(project).await?;
        if !held.is_empty() {
            return Err(DeployError::UndecodableRecords {
                what: format!("project {project:?} compute workloads"),
                keys: held.into_iter().map(|h| h.key).collect(),
            });
        }
        Ok(out)
    }

    /// A project's compute workloads as `(decoded, held)`: a record this build cannot decode (e.g.
    /// written by a newer version during a rolling upgrade / after a rollback) is returned as a
    /// [`HeldWorkload`] by key — never silently dropped, never fatal to the others.
    pub async fn list_compute_workloads_lossy(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<(Vec<crate::compute::ComputeWorkload>, Vec<HeldWorkload>), DeployError> {
        let prefix = crate::compute::workloads_prefix(project.as_str());
        let mut out = Vec::new();
        let mut held = Vec::new();
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await? {
                match serde_json::from_slice::<crate::compute::ComputeWorkload>(&bytes) {
                    Ok(w) => out.push(w),
                    Err(_) => held.push(HeldWorkload {
                        project: project.as_str().to_string(),
                        name: key[prefix.len()..].to_string(),
                        // Best effort: the content-addressed active spec id, so the held
                        // workload's volumes stay known (and kept) while it is undecodable.
                        active: serde_json::from_slice::<serde_json::Value>(&bytes)
                            .ok()
                            .and_then(|v| v.get("active")?.as_str().map(str::to_string)),
                        references: possible_references(&bytes),
                        acknowledged: self.undecodable_acknowledged(&key).await?,
                        key,
                    }),
                }
            }
        }
        Ok((out, held))
    }

    /// Every compute workload across **all** projects (the cross-project fan-out the scheduler,
    /// the volume reaper and the health alerts run). PER-PROJECT ISOLATION: a record this build
    /// cannot decode in one project never fails (or empties) the listing for any other — it is
    /// returned in [`ComputeWorkloadsAll::held`], and every consumer must treat it as HELD (its
    /// replicas left running, its volumes kept, never rescheduled) rather than as absent.
    pub async fn list_compute_workloads_all(&self) -> Result<ComputeWorkloadsAll, DeployError> {
        let mut all = ComputeWorkloadsAll::default();
        for project in self.discover_projects().await? {
            let (rows, held) = self
                .list_compute_workloads_lossy(ProjectRef::new(&project))
                .await?;
            all.rows
                .extend(rows.into_iter().map(|w| (project.clone(), w)));
            all.held.extend(held);
        }
        Ok(all)
    }

    /// Remove a workload's desired state. Its replicas are stopped and forgotten by the
    /// reconcile's next pass (it retires every replica whose workload is no longer declared).
    /// Returns whether one existed.
    pub async fn delete_compute_workload(
        &self,
        project: ProjectRef<'_>,
        name: &str,
    ) -> Result<bool, DeployError> {
        let key = crate::compute::workload_key(project.as_str(), name);
        let existed = self.kv.get(&key).await?.is_some();
        if existed {
            // Crown-jewel (C2): destroying a declared workload identity must be durable-past-frontier.
            self.kv.delete_checkpointed(&key).await?;
            // Release its instance-id claim (only if it is still this workload's).
            let stem_key = format!(
                "{STEM_INDEX_PREFIX}{}",
                crate::compute::compute_instance_stem(project.as_str(), name)
            );
            if self
                .kv
                .get(&stem_key)
                .await?
                .is_some_and(|v| claim_owner(&v).0 == (project.as_str(), name))
            {
                self.kv.delete(&stem_key).await?;
            }
        }
        Ok(existed)
    }

    /// Persist a replica's observed state at
    /// `project/<proj>/compute_state/<workload>/<replica>` (the reconcile loop's
    /// record + the gateway's upstream source).
    pub async fn set_replica_state(
        &self,
        project: ProjectRef<'_>,
        state: &crate::compute::ObservedInstance,
    ) -> Result<(), DeployError> {
        self.kv
            .put(
                &crate::compute::replica_state_key(
                    project.as_str(),
                    &state.handle.workload,
                    state.handle.replica,
                ),
                serde_json::to_vec(state)?,
            )
            .await?;
        Ok(())
    }

    /// Atomically update one replica's stored state: read it, let `update` change it (returning
    /// `false` leaves it untouched), and write it back with a compare-and-swap on the exact bytes
    /// read — so a concurrent writer (a reconcile pass replacing or stopping the replica) wins, and
    /// this update is dropped rather than resurrecting a stale record. Returns whether it was written.
    pub async fn update_replica_state_if(
        &self,
        project: ProjectRef<'_>,
        workload: &str,
        replica: u32,
        update: impl FnOnce(&mut crate::compute::ObservedInstance) -> bool,
    ) -> Result<bool, DeployError> {
        let key = crate::compute::replica_state_key(project.as_str(), workload, replica);
        let Some(prior) = self.kv.get(&key).await? else {
            return Ok(false);
        };
        let Ok(mut state) = serde_json::from_slice::<crate::compute::ObservedInstance>(&prior)
        else {
            return Ok(false);
        };
        backfill_replica_project(&mut state, project.as_str());
        if !update(&mut state) {
            return Ok(false);
        }
        Ok(self
            .kv
            .compare_and_swap(&key, Some(&prior), serde_json::to_vec(&state)?)
            .await?)
    }

    /// List a workload's observed replica states. Backfills each record's
    /// `handle.project` (and its parked snapshot's `project`) from the scoping
    /// `project` when a pre-v0.3.12 record left it empty, so the identity/IPAM key
    /// the backend derives always reflects the real owning project — never `""`.
    pub async fn list_replica_states(
        &self,
        project: ProjectRef<'_>,
        workload: &str,
    ) -> Result<Vec<crate::compute::ObservedInstance>, DeployError> {
        let mut out = Vec::new();
        for key in self
            .kv
            .list_prefix(&crate::compute::replica_state_prefix(
                project.as_str(),
                workload,
            ))
            .await?
        {
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(mut state) =
                    serde_json::from_slice::<crate::compute::ObservedInstance>(&bytes)
            {
                backfill_replica_project(&mut state, project.as_str());
                out.push(state);
            }
        }
        Ok(out)
    }

    /// List **all** observed replica states across every project's workloads (the
    /// gateway's dynamic-pool source). Fans out over
    /// [`discover_projects`](Self::discover_projects).
    pub async fn list_all_replica_states(
        &self,
    ) -> Result<Vec<crate::compute::ObservedInstance>, DeployError> {
        let mut out = Vec::new();
        for project in self.discover_projects().await? {
            let prefix = crate::compute::replica_states_project_prefix(&project);
            for key in self.kv.list_prefix(&prefix).await? {
                if let Some(bytes) = self.kv.get(&key).await?
                    && let Ok(mut state) =
                        serde_json::from_slice::<crate::compute::ObservedInstance>(&bytes)
                {
                    // Backfill the owning project from the KV key so a legacy
                    // (pre-v0.3.12) record's identity reflects its real project —
                    // this is the adoption/reconcile backfill point.
                    backfill_replica_project(&mut state, &project);
                    out.push(state);
                }
            }
        }
        Ok(out)
    }

    /// List every observed replica state in **one** project (all its workloads) — the
    /// per-tenant slice of [`list_all_replica_states`](Self::list_all_replica_states),
    /// scoped to that project's single `project/<proj>/compute_state/` prefix so a
    /// project-scoped `compute status` read never touches another tenant's keyspace
    /// (it reads only its own bytes, not the whole node then filters).
    pub async fn list_project_replica_states(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Vec<crate::compute::ObservedInstance>, DeployError> {
        let mut out = Vec::new();
        let prefix = crate::compute::replica_states_project_prefix(project.as_str());
        for key in self.kv.list_prefix(&prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(mut state) =
                    serde_json::from_slice::<crate::compute::ObservedInstance>(&bytes)
            {
                backfill_replica_project(&mut state, project.as_str());
                out.push(state);
            }
        }
        Ok(out)
    }

    /// Remove a replica's observed state (and its launched-env record).
    pub async fn delete_replica_state(
        &self,
        project: ProjectRef<'_>,
        workload: &str,
        replica: u32,
    ) -> Result<(), DeployError> {
        self.kv
            .delete(&crate::compute::replica_state_key(
                project.as_str(),
                workload,
                replica,
            ))
            .await?;
        self.kv
            .delete(&crate::compute::replica_env_key(
                project.as_str(),
                workload,
                replica,
            ))
            .await?;
        Ok(())
    }

    /// The launched-env record of a replica (see `compute::EnvRecord`), if any.
    pub async fn replica_env_record(
        &self,
        project: ProjectRef<'_>,
        workload: &str,
        replica: u32,
    ) -> Result<Option<crate::compute::EnvRecord>, DeployError> {
        Ok(
            match self
                .kv
                .get(&crate::compute::replica_env_key(
                    project.as_str(),
                    workload,
                    replica,
                ))
                .await?
            {
                Some(bytes) => serde_json::from_slice(&bytes).ok(),
                None => None,
            },
        )
    }

    /// Store the launched-env record of a replica.
    pub async fn set_replica_env_record(
        &self,
        project: ProjectRef<'_>,
        workload: &str,
        replica: u32,
        record: &crate::compute::EnvRecord,
    ) -> Result<(), DeployError> {
        self.kv
            .put(
                &crate::compute::replica_env_key(project.as_str(), workload, replica),
                serde_json::to_vec(record)?,
            )
            .await?;
        Ok(())
    }

    // ---- Projects (the owning Workspace boundary, 0.2.0) -------------------
    // A project is content-addressed + atomically activated exactly like a site: an
    // immutable `projectver/<hash>` spec body, a mutable `projectmeta/<name>` pointer,
    // and a bounded history ring. Membership is positional — the `project/<name>/`
    // prefix is the authoritative member set (this is what `delete_project` scans).
    // `owner/<kind>/<name>` is a migration-built derived hint, not maintained here and
    // not consulted for any decision (see the `boatramp_types::project` module docs).

    /// Create or update a project: store its content-addressed spec body (idempotent)
    /// and flip the `projectmeta/<name>` pointer to it, recording the prior pointer in
    /// the history ring for rollback.
    ///
    /// Creating a project (no record yet under the name) also mints its
    /// [incarnation](crate::project::INCARNATION_PREFIX), and is REFUSED while managed-database
    /// security state from an earlier project of the same name remains (see
    /// [`managed_sql_leftovers`](Self::managed_sql_leftovers)): that state belongs to the earlier
    /// project, and its derived database and role names would collide with the new one's.
    pub async fn put_project(&self, p: &crate::project::Project) -> Result<String, DeployError> {
        let hash = p.id();
        let body = serde_json::to_vec(p).map_err(|e| DeployError::Serde(e.to_string()))?;
        let pointer = crate::project::pointer_key(&p.name);
        let current_pointer = self.kv.get_fresh(&pointer).await?;
        let creating = current_pointer.is_none();
        let mut incarnation_op = None;
        if p.name != crate::project::DEFAULT_PROJECT {
            if creating {
                // While the default-scope re-home is unfinished, a name equal to a default-project
                // site or compute shares that resource's data-plane keyspace: refuse it.
                if let Some(why) = self.default_scope_name_collision(&p.name).await? {
                    return Err(DeployError::Conflict(format!(
                        "project `{}` cannot be created yet: {why}",
                        p.name
                    )));
                }
                // The leftover check runs BEFORE any (re-)mint — including over a stale incarnation
                // a non-incarnation-aware node left behind when it deleted the name.
                let leftovers = self.managed_sql_leftovers(&p.name).await?;
                if !leftovers.is_empty() {
                    return Err(DeployError::Conflict(leftover_refusal(&p.name, &leftovers)));
                }
                // An earlier project's data plane under the name (left by a node that does not
                // purge it on delete, or written by an in-flight request after the purge): refuse
                // rather than hand it to the new project.
                let data = self.project_name_data_leftovers(&p.name, 8).await?;
                if !data.is_empty() {
                    return Err(DeployError::Conflict(format!(
                        "project `{}` cannot be created yet: an earlier project of the same name left \
                         data behind ({}{}). It is not this project's — purge it with `boatramp \
                         project rm --force {}` and create the project again.",
                        p.name,
                        data.join(", "),
                        if data.len() >= 8 { ", …" } else { "" },
                        p.name
                    )));
                }
                incarnation_op = Some(incarnation_record_op(
                    &p.name,
                    &crate::project::mint_incarnation(),
                    p.created_at,
                )?);
            } else {
                // An UPDATE keeps the incarnation and re-binds it to the new record (its name and
                // `created_at`). A pre-incarnation record freezes its derived id; a STALE
                // incarnation (the name was re-created behind our back) is refused — the operator
                // resolves it first.
                let id = load_project_incarnation(self.kv.as_ref(), &p.name).await?;
                if id == crate::project::STALE_INCARNATION {
                    return Err(DeployError::Conflict(format!(
                        "project `{}` has a stale incarnation (it was deleted and created again by \
                         a node that does not track incarnations); resolve it with `boatramp db \
                         leftovers` before updating the project",
                        p.name
                    )));
                }
                incarnation_op = Some(incarnation_record_op(&p.name, &id, p.created_at)?);
            }
        }
        // Record the currently-active version in history (most-recent first, capped),
        // so a `rollback_project` can restore it.
        let mut history: Vec<String> =
            match self.kv.get(&crate::project::history_key(&p.name)).await? {
                Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
                None => Vec::new(),
            };
        if let Some(current) = current_pointer {
            let current = String::from_utf8_lossy(&current).into_owned();
            if current != hash {
                history.retain(|h| h != &current);
                history.insert(0, current);
                history.truncate(MAX_HISTORY);
            }
        }
        // Crown-jewel (C2): first-creating the PROJECT identity (the tenant boundary) — advance the
        // frontier synchronously so an acked project create survives a crash.
        let mut ops = vec![
            WriteOp::Put(crate::project::spec_key(&hash), body),
            WriteOp::Put(pointer, hash.clone().into_bytes()),
            WriteOp::Put(
                crate::project::history_key(&p.name),
                serde_json::to_vec(&history).map_err(|e| DeployError::Serde(e.to_string()))?,
            ),
        ];
        ops.extend(incarnation_op);
        self.kv.write_batch_checkpointed(ops).await?;
        Ok(hash)
    }

    /// Whether the default-scope re-home of the data plane is UNFINISHED: the store is un-migrated
    /// (the default project's guest data still lives at the bare `{family}{site}/…` spelling) or
    /// migration 2 is in its dual soak (the bare copies still exist, and the blob read-fallback is
    /// live). Until it is finished, the default project's data shares the name-keyed `{family}{name}/…`
    /// keyspace a project named like one of its sites would use. An unreadable schema state counts
    /// as unfinished (fail closed).
    pub async fn default_scope_rehome_unfinished(&self) -> Result<bool, DeployError> {
        let backend = |e: crate::migrate::MigrateError| {
            DeployError::Kv(crate::kv::KvError::Backend(format!(
                "default-scope migration state: {e}"
            )))
        };
        if crate::migrate::default_scope_compat_needed(self.kv.as_ref())
            .await
            .map_err(backend)?
        {
            return Ok(true);
        }
        let state = crate::migrate::read_state(self.kv.as_ref())
            .await
            .map_err(backend)?;
        Ok(state
            .unfinalized
            .contains(&crate::migrate::DEFAULT_SCOPE_REHOME_VERSION))
    }

    /// The names of the default project's sites (configured or deployed) and compute workloads (both
    /// the `project/default/<kind>/<name>` and the pre-project flat `<kind>/<name>` layouts) — the
    /// bare data-plane scopes the default project uses until the default-scope re-home is finished.
    async fn default_project_scope_names(
        &self,
    ) -> Result<std::collections::BTreeSet<String>, DeployError> {
        let mut names = std::collections::BTreeSet::new();
        for kind in ["site", "current", "compute"] {
            for prefix in [
                format!("project/{}/{kind}/", crate::project::DEFAULT_PROJECT),
                format!("{kind}/"),
            ] {
                for key in self.kv.list_prefix(&prefix).await? {
                    if let Some(name) = key
                        .strip_prefix(&prefix)
                        .and_then(|rest| rest.split('/').next())
                        .filter(|n| !n.is_empty())
                    {
                        names.insert(name.to_string());
                    }
                }
            }
        }
        Ok(names)
    }

    /// Why `name` cannot be used as a name-keyed project scope right now, if it cannot. While the
    /// default-scope re-home is unfinished ([`default_scope_rehome_unfinished`](Self::default_scope_rehome_unfinished)),
    /// the default project's data plane lives at the bare `{family}{scope}/…` spelling — a site's at
    /// `{site}/…`, a function's at `fn/<function>/…`, a compute workload's blobs at `_compute/…` —
    /// which is exactly project `name`'s keyspace. The name collides when:
    /// - it is a reserved scope segment (`fn`, `bus`, or one starting with `_`, like `_compute`);
    /// - the default project has a site (configured or deployed) or compute workload of that name; or
    /// - the data actually stored under `{name}/…` — every [`DEFAULT_SCOPE_FAMILIES`](crate::migrate::DEFAULT_SCOPE_FAMILIES)
    ///   KV family, plus the blob objects and per-site SQL files the node's [`ProjectDataPurger`]
    ///   holds — has a bare marker, or a second segment that is not one of project `name`'s own
    ///   (its sites, compute workloads, and the reserved segments). For a name with no project that
    ///   is everything under it. Derived from the keys themselves (paged, stopping at the first
    ///   stranger), never from a config list alone.
    ///
    /// A project of the name is then neither created, nor deleted, nor purged, nor counted for
    /// leftovers: purging would delete the default project's data, and creating would hand it over.
    pub async fn default_scope_name_collision(
        &self,
        name: &str,
    ) -> Result<Option<String>, DeployError> {
        Ok(self.scope_verdict(name).await?.err())
    }

    /// What a purge of project `name`'s name-keyed data may delete (see [`PurgeScope`]): the
    /// whole `{family}{name}/…` keyspace once the default-scope re-home is finished, else ONLY the
    /// segments the project owns right now — computed here, BEFORE anything is torn down, and
    /// handed to [`purge_project_scoped`](Self::purge_project_scoped), so data written under any
    /// other segment between this check and the purge (it may be the default project's) is never
    /// touched. A name that collides ([`default_scope_name_collision`](Self::default_scope_name_collision))
    /// is refused (`Conflict`).
    pub async fn project_purge_scope(&self, name: &str) -> Result<PurgeScope, DeployError> {
        self.scope_verdict(name)
            .await?
            .map_err(|why| DeployError::Conflict(format!("project `{name}`: {why}")))
    }

    async fn scope_verdict(&self, name: &str) -> Result<Result<PurgeScope, String>, DeployError> {
        if name == crate::project::DEFAULT_PROJECT
            || !self.default_scope_rehome_unfinished().await?
        {
            return Ok(Ok(PurgeScope::Whole));
        }
        let finish = "Finish the migration first — `boatramp migrate`, `boatramp blob rehome \
                      --finalize`, then `boatramp migrate --finalize`.";
        if crate::project::RESERVED_SCOPE_PREFIXES.contains(&name) || name.starts_with('_') {
            return Ok(Err(format!(
                "`{name}` is a reserved data-plane scope segment, and until the default-scope \
                 migration is finished the default project's own `{name}/…` data (its functions, \
                 bus or compute namespaces) shares that keyspace. {finish}"
            )));
        }
        if self.default_project_scope_names().await?.contains(name) {
            return Ok(Err(format!(
                "the `default` project has a site or compute workload named `{name}`, and until \
                 the default-scope migration is finished its data shares the `{name}/` data-plane \
                 keyspace (guest KV, messaging, blobs, SQL databases) a project of that name uses. \
                 {finish} Or rename the default-project resource."
            )));
        }
        let own = self.project_own_segments(name).await?;
        if let Some(what) = self.first_unowned_scope_item(name, &own).await? {
            return Ok(Err(format!(
                "data under the `{name}/` data-plane keyspace ({what}) is not attributable to a \
                 project `{name}`, and until the default-scope migration is finished it may be the \
                 `default` project's. {finish}"
            )));
        }
        Ok(Ok(PurgeScope::Segments(own)))
    }

    /// The second-level scope segments project `name` owns now: its sites (configured or
    /// deployed), its compute workloads, and the reserved segments (`fn`, `bus`, `_compute`).
    async fn project_own_segments(
        &self,
        name: &str,
    ) -> Result<std::collections::BTreeSet<String>, DeployError> {
        let mut own: std::collections::BTreeSet<String> = crate::project::RESERVED_SCOPE_PREFIXES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        own.insert(COMPUTE_SCOPE_SEGMENT.to_string());
        for kind in ["site", "current", "compute"] {
            let prefix = format!("project/{name}/{kind}/");
            for key in self.kv.list_prefix(&prefix).await? {
                if let Some(seg) = key
                    .strip_prefix(&prefix)
                    .and_then(|r| r.split('/').next())
                    .filter(|s| !s.is_empty())
                {
                    own.insert(seg.to_string());
                }
            }
        }
        Ok(own)
    }

    /// The first stored item under scope `name` whose second segment is not in `own` (or a bare
    /// single-segment marker), across the default-scope KV families and the node's object / SQL
    /// stores. Paged; stops at the first hit.
    async fn first_unowned_scope_item(
        &self,
        name: &str,
        own: &std::collections::BTreeSet<String>,
    ) -> Result<Option<String>, DeployError> {
        const PAGE: usize = 256;
        for family in crate::migrate::DEFAULT_SCOPE_FAMILIES {
            let marker = format!("{family}{name}");
            if self.kv.get(&marker).await?.is_some() {
                return Ok(Some(marker));
            }
            let prefix = format!("{family}{name}/");
            let mut after = String::new();
            loop {
                let keys = self.kv.list_from(&prefix, &after, PAGE).await?;
                for key in &keys {
                    let seg = key
                        .strip_prefix(&prefix)
                        .and_then(|r| r.split('/').next())
                        .unwrap_or("");
                    if !own.contains(seg) {
                        return Ok(Some(key.clone()));
                    }
                }
                match keys.last() {
                    Some(last) if keys.len() == PAGE => {
                        after = last.strip_prefix(&prefix).unwrap_or(last).to_string();
                    }
                    _ => break,
                }
            }
        }
        if let Some(purger) = self.data_purger() {
            return purger
                .first_unowned(name, own)
                .await
                .map_err(|e| DeployError::Kv(crate::kv::KvError::Backend(e)));
        }
        Ok(None)
    }

    /// The other direction of [`default_scope_name_collision`](Self::default_scope_name_collision):
    /// while the default-scope re-home is unfinished, the `default` project gets no NEW site or
    /// compute workload named like an existing project — its bare data-plane scope would be that
    /// project's keyspace. `exists` says whether the resource already exists (an update is fine).
    /// The import/sync counterpart of the instance-id guard in
    /// [`set_compute_workload`](Self::set_compute_workload): every compute workload a KV slice
    /// writes into `target` that does not exist there yet must pass the same check, since those
    /// paths write the slice directly. Call it on the vetted slice before writing anything.
    pub async fn check_imported_compute_workloads(
        &self,
        target: ProjectRef<'_>,
        entries: &[crate::kv::KvDumpEntry],
    ) -> Result<(), DeployError> {
        let prefix = crate::compute::workloads_prefix(target.as_str());
        for e in entries {
            let Some(name) = e.key.strip_prefix(&prefix) else {
                continue;
            };
            if name.is_empty() || name.contains('/') {
                continue;
            }
            let exists = self
                .kv
                .get(&crate::compute::workload_key(target.as_str(), name))
                .await?
                .is_some();
            if !exists {
                self.ensure_instance_stem_free(target, name).await?;
            }
        }
        Ok(())
    }

    /// Refuse a NEW workload whose replica ids would equal another workload's
    /// ([`crate::compute::compute_instance_stem`]): the `-`-joined id keys the cgroup, veth/tap,
    /// hostname and per-project isolation membership, so two `(project, workload)` pairs sharing a
    /// stem (`acme`/`prod-web` vs `acme-prod`/`web`, or project `pg`/`shared` vs the `default`
    /// workload `pg-shared`) would let one tenant's launch or stop act on the other's container.
    /// Also reserves the derived managed-DB server prefix for the `default` project.
    pub(crate) async fn ensure_instance_stem_free(
        &self,
        project: ProjectRef<'_>,
        name: &str,
    ) -> Result<(), DeployError> {
        let stem = crate::compute::compute_instance_stem(project.as_str(), name);
        let is_default = project.as_str() == crate::project::DEFAULT_PROJECT;
        if !is_default && stem.starts_with(crate::compute::DERIVED_MANAGED_DB_PREFIX) {
            return Err(DeployError::Conflict(format!(
                "compute workload `{name}` in project `{}` would get instance ids starting with \
                 `{}`, which is reserved for managed-database servers; pick another name",
                project.as_str(),
                crate::compute::DERIVED_MANAGED_DB_PREFIX
            )));
        }
        let mut projects = self.discover_projects().await?;
        if !projects
            .iter()
            .any(|p| p == crate::project::DEFAULT_PROJECT)
        {
            projects.push(crate::project::DEFAULT_PROJECT.to_string());
        }
        for other in projects {
            let prefix = crate::compute::workloads_prefix(&other);
            for key in self.kv.list_prefix(&prefix).await? {
                let other_name = &key[prefix.len()..];
                if other == project.as_str() && other_name == name {
                    continue;
                }
                if crate::compute::compute_instance_stem(&other, other_name) == stem {
                    return Err(stem_taken(name));
                }
            }
        }
        self.claim_instance_stem(project, name).await
    }

    /// Claim `stem`'s index entry (`compute-stem/<stem>` → `<project>\n<workload>`) with a
    /// compare-and-swap, so two concurrent creates of colliding names cannot both pass the check.
    /// An entry whose owner no longer exists is reclaimed (a deleted workload, or a refused import
    /// that claimed but never wrote).
    async fn claim_instance_stem(
        &self,
        project: ProjectRef<'_>,
        name: &str,
    ) -> Result<(), DeployError> {
        let stem = crate::compute::compute_instance_stem(project.as_str(), name);
        let key = format!("{STEM_INDEX_PREFIX}{stem}");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let me = format!("{}\n{name}\n{now}", project.as_str()).into_bytes();
        for _ in 0..4 {
            let current = self.kv.get_fresh(&key).await?;
            match current {
                Some(ref v) if claim_owner(v).0 == (project.as_str(), name) => return Ok(()),
                Some(ref v) => {
                    let ((p, w), claimed_at) = claim_owner(v);
                    // A claim is live while its workload exists (a FRESH read) — or while it is
                    // very recent: a concurrent create that claimed but has not written its
                    // workload yet must not be taken over.
                    let recent = now.saturating_sub(claimed_at) < STEM_CLAIM_GRACE_SECS;
                    let alive = recent
                        || self
                            .kv
                            .get_fresh(&crate::compute::workload_key(p, w))
                            .await?
                            .is_some();
                    if alive {
                        return Err(stem_taken(name));
                    }
                    if self.kv.compare_and_swap(&key, Some(v), me.clone()).await? {
                        return Ok(());
                    }
                }
                None => {
                    if self.kv.compare_and_swap(&key, None, me.clone()).await? {
                        return Ok(());
                    }
                }
            }
        }
        Err(DeployError::Conflict(format!(
            "compute workload `{name}`: its instance-id claim kept changing under concurrent \
             writes; retry"
        )))
    }

    async fn ensure_default_scope_name_free(
        &self,
        project: ProjectRef<'_>,
        name: &str,
        exists: bool,
    ) -> Result<(), DeployError> {
        if project.as_str() != crate::project::DEFAULT_PROJECT || exists {
            return Ok(());
        }
        if self
            .kv
            .get(&crate::project::pointer_key(name))
            .await?
            .is_none()
        {
            return Ok(());
        }
        if !self.default_scope_rehome_unfinished().await? {
            return Ok(());
        }
        Err(DeployError::Conflict(format!(
            "the `default` project cannot get a site or compute workload named `{name}` yet: a \
             project of that name exists, and until the default-scope migration is finished the \
             default project's `{name}` would share its data-plane keyspace. Finish the migration \
             first (`boatramp migrate`, `boatramp blob rehome --finalize`, then `boatramp migrate \
             --finalize`), or pick another name."
        )))
    }

    /// The managed-database security state still recorded under `project`'s name (credentials,
    /// ownership markers, soft-deleted or failed-teardown leftovers, legacy tombstones — see
    /// [`crate::managed_sql_state`]). For a project that does not exist, every such key is a
    /// leftover of an earlier project of the same name. Keys only; nothing is unsealed.
    pub async fn managed_sql_leftovers(&self, project: &str) -> Result<Vec<String>, DeployError> {
        let mut out = Vec::new();
        for prefix in crate::managed_sql_state::project_prefixes(project) {
            out.extend(self.kv.list_prefix(&prefix).await?);
        }
        Ok(out)
    }

    /// Delete the live managed-database security state still recorded under a DELETED project's
    /// name — credentials and ownership markers (bound to the deleted incarnation, so unusable by
    /// anyone) and legacy tombstones (the node's deprovisioner has migrated those into bound
    /// leftover records by now). Leftover records under `managed-sql-orphan/` are kept: they stand
    /// for databases that still exist. Called by a plain project delete after the deprovisioner
    /// ran; [`purge_project`](Self::purge_project) does the same as part of its cascade.
    pub async fn purge_managed_sql_live_state(&self, project: &str) -> Result<usize, DeployError> {
        if project == crate::project::DEFAULT_PROJECT {
            return Ok(0);
        }
        let mut ops = Vec::new();
        for prefix in crate::managed_sql_state::purged_with_project(project) {
            for key in self.kv.list_prefix(&prefix).await? {
                ops.push(WriteOp::Delete(key));
            }
        }
        let n = ops.len();
        if !ops.is_empty() {
            self.kv.write_batch_checkpointed(ops).await?;
        }
        Ok(n)
    }

    /// Record an operator ACKNOWLEDGEMENT of the undecodable record `key` (see
    /// [`ACK_UNDECODABLE_PREFIX`]). Refused unless `key` exists and really does not decode — an
    /// acknowledgement never applies to a record this build can read.
    pub async fn acknowledge_undecodable(&self, key: &str, note: &str) -> Result<(), DeployError> {
        let Some(bytes) = self.kv.get(key).await? else {
            return Err(DeployError::NotFound(format!("no record {key:?}")));
        };
        if self.record_decodes(key, &bytes) {
            return Err(DeployError::Conflict(format!(
                "record {key:?} decodes — only an undecodable record can be acknowledged"
            )));
        }
        let ack = UndecodableAck {
            key: key.to_string(),
            at: now_unix(),
            note: note.to_string(),
        };
        self.kv
            .put(
                &format!("{ACK_UNDECODABLE_PREFIX}{key}"),
                serde_json::to_vec(&ack).map_err(|e| DeployError::Serde(e.to_string()))?,
            )
            .await?;
        Ok(())
    }

    /// Withdraw an acknowledgement. Returns whether one existed.
    pub async fn unacknowledge_undecodable(&self, key: &str) -> Result<bool, DeployError> {
        let ack_key = format!("{ACK_UNDECODABLE_PREFIX}{key}");
        let existed = self.kv.get(&ack_key).await?.is_some();
        self.kv.delete(&ack_key).await?;
        Ok(existed)
    }

    /// Every acknowledgement (an undecodable one is skipped — it acknowledges nothing).
    pub async fn list_undecodable_acks(&self) -> Result<Vec<UndecodableAck>, DeployError> {
        let mut out = Vec::new();
        for k in self.kv.list_prefix(ACK_UNDECODABLE_PREFIX).await? {
            if let Some(bytes) = self.kv.get(&k).await?
                && let Ok(ack) = serde_json::from_slice::<UndecodableAck>(&bytes)
                && k.strip_prefix(ACK_UNDECODABLE_PREFIX) == Some(ack.key.as_str())
            {
                out.push(ack);
            }
        }
        Ok(out)
    }

    /// Whether the undecodable record `key` is acknowledged. The acknowledgement covers the key
    /// until withdrawn; once the record decodes again it is no longer held, so it is moot.
    pub async fn undecodable_acknowledged(&self, key: &str) -> Result<bool, DeployError> {
        Ok(self
            .kv
            .get(&format!("{ACK_UNDECODABLE_PREFIX}{key}"))
            .await?
            .is_some())
    }

    /// Whether `bytes` decode as the record type stored under `key` (the families whose records
    /// can be HELD: compute workloads, managed-database declarations, functions, histories,
    /// manifests). An unknown family counts as decoding (it is never held, so never acknowledged).
    fn record_decodes(&self, key: &str, bytes: &[u8]) -> bool {
        let fam = keys::project_of_key(key).and_then(|p| {
            key.strip_prefix(&format!("project/{p}/"))
                .and_then(|rest| rest.split('/').next())
        });
        match fam {
            Some("compute") => {
                serde_json::from_slice::<crate::compute::ComputeWorkload>(bytes).is_ok()
            }
            Some("database") => {
                serde_json::from_slice::<crate::compute::ApplyDatabase>(bytes).is_ok()
            }
            Some("functions") => serde_json::from_slice::<crate::function::Function>(bytes).is_ok(),
            Some("history") => serde_json::from_slice::<Vec<HistoryEntry>>(bytes).is_ok(),
            _ if key.starts_with("manifests/") => Manifest::from_bytes(bytes).is_ok(),
            _ => true,
        }
    }

    /// Up to `limit` keys of `project`'s data plane still in the control-plane KV (see
    /// [`project_data_plane_prefixes`]).
    pub async fn project_data_plane_leftovers(
        &self,
        project: &str,
        limit: usize,
    ) -> Result<Vec<String>, DeployError> {
        let mut out = Vec::new();
        for prefix in project_data_plane_prefixes(project) {
            for key in self.kv.list_from(&prefix, "", limit).await? {
                out.push(key);
                if out.len() >= limit {
                    return Ok(out);
                }
            }
        }
        Ok(out)
    }

    /// What an earlier project of the name left of its data: up to `limit` control-plane keys
    /// ([`project_data_plane_leftovers`](Self::project_data_plane_leftovers)) plus what the node's
    /// [`ProjectDataPurger`] reports (blob objects, per-site SQL databases).
    pub async fn project_name_data_leftovers(
        &self,
        project: &str,
        limit: usize,
    ) -> Result<Vec<String>, DeployError> {
        // Refused (an error, never an empty answer) for a name whose keyspace the default project
        // still shares: what is there may be the default project's own data, not a leftover.
        if let Some(why) = self.default_scope_name_collision(project).await? {
            return Err(DeployError::Conflict(format!(
                "what project `{project}` left behind cannot be told apart yet: {why}"
            )));
        }
        let mut data = self.project_data_plane_leftovers(project, limit).await?;
        if let Some(purger) = self.data_purger() {
            data.extend(
                purger
                    .project_data_remains(project)
                    .await
                    .map_err(|e| DeployError::Kv(crate::kv::KvError::Backend(e)))?,
            );
        }
        Ok(data)
    }

    /// Delete `project`'s whole data plane in the control-plane KV (see
    /// [`project_data_plane_prefixes`]), plus the routing challenge index entries that name it.
    /// Batched, so a project with millions of messages is purged in bounded writes. Returns how
    /// many keys were deleted.
    pub async fn purge_project_data_plane(&self, project: &str) -> Result<usize, DeployError> {
        if project == crate::project::DEFAULT_PROJECT {
            return Err(DeployError::Conflict(
                "the `default` project's data cannot be purged".to_string(),
            ));
        }
        let scope = self.project_purge_scope(project).await?;
        self.purge_project_data_plane_unchecked(project, &scope)
            .await
    }

    async fn purge_project_data_plane_unchecked(
        &self,
        project: &str,
        scope: &PurgeScope,
    ) -> Result<usize, DeployError> {
        let mut purged = 0;
        for base in project_data_plane_prefixes(project) {
            // Only the families the default project may share are narrowed to the scope; the rest
            // are keyed by the qualified (`default/…`) scope for the default project already.
            let shared = crate::migrate::DEFAULT_SCOPE_FAMILIES
                .iter()
                .chain(["mqp/", "mqgp/"].iter())
                .any(|f| base.starts_with(f));
            let prefixes = if shared {
                scope.prefixes(&base)
            } else {
                vec![base]
            };
            for prefix in prefixes {
                loop {
                    let keys = self.kv.list_from(&prefix, "", 512).await?;
                    if keys.is_empty() {
                        break;
                    }
                    purged += keys.len();
                    let ops = keys.into_iter().map(WriteOp::Delete).collect();
                    self.kv.write_batch(ops).await?;
                }
            }
        }
        // `httpchallenge/<host>/<token>` → `{project, site}`: the entries pointing at this project.
        let mut ops = Vec::new();
        for key in self.kv.list_prefix("httpchallenge/").await? {
            if let Some(bytes) = self.kv.get(&key).await?
                && DomainOwner::from_bytes(&bytes).project == project
            {
                ops.push(WriteOp::Delete(key));
            }
        }
        purged += ops.len();
        if !ops.is_empty() {
            self.kv.write_batch(ops).await?;
        }
        self.kv.checkpoint().await?;
        Ok(purged)
    }

    /// Every project name whose stored incarnation is STALE (see [`load_project_incarnation`]) —
    /// a name deleted and possibly re-created by a node that does not track incarnations.
    pub async fn stale_incarnations(&self) -> Result<Vec<String>, DeployError> {
        let mut out = Vec::new();
        for key in self
            .kv
            .list_prefix(crate::project::INCARNATION_PREFIX)
            .await?
        {
            let Some(name) = key.strip_prefix(crate::project::INCARNATION_PREFIX) else {
                continue;
            };
            if load_project_incarnation(self.kv.as_ref(), name).await?
                == crate::project::STALE_INCARNATION
            {
                out.push(name.to_string());
            }
        }
        Ok(out)
    }

    /// RESOLVE a stale incarnation (operator, `boatramp db leftovers reap projectinc/<name>`): bind
    /// a FRESH incarnation to the live project record (or, with no record, remove the stale one).
    /// Refused unless the incarnation really is stale, and while any live managed-database
    /// credential or ownership marker remains under the name: none of it can be attributed to the
    /// project that holds the name now, so the node first MOVES it into a recoverable leftover
    /// record bound to the stale incarnation (`managed-sql-orphan/<name>/<stale id>/…`) — nothing is
    /// deleted here. The databases themselves are untouched.
    pub async fn reset_stale_incarnation(&self, name: &str) -> Result<(), DeployError> {
        if load_project_incarnation(self.kv.as_ref(), name).await?
            != crate::project::STALE_INCARNATION
        {
            return Err(DeployError::Conflict(format!(
                "project `{name}`'s incarnation is not stale; nothing to resolve"
            )));
        }
        for prefix in [
            format!("{}{name}/", crate::managed_sql_state::CRED_PREFIX),
            format!("{}{name}/", crate::managed_sql_state::OWNED_PREFIX),
        ] {
            if !self.kv.list_from(&prefix, "", 1).await?.is_empty() {
                return Err(DeployError::Conflict(format!(
                    "project `{name}` still has live managed-database state under {prefix}; move \
                     it into a leftover record first"
                )));
            }
        }
        let op = match live_project_record(self.kv.as_ref(), name, true).await? {
            Some(live) => {
                incarnation_record_op(name, &crate::project::mint_incarnation(), live.created_at)?
            }
            None => WriteOp::Delete(crate::project::incarnation_key(name)),
        };
        self.kv.write_batch_checkpointed(vec![op]).await?;
        crate::health_alert::held_records::report(
            &format!("stale-incarnation/{name}"),
            std::iter::empty(),
        );
        Ok(())
    }

    /// The incarnation record stored for `name` (fresh read), if any — e.g. the id a STALE
    /// incarnation was minted with, which its moved-aside state is filed under.
    pub async fn stored_project_incarnation(
        &self,
        name: &str,
    ) -> Result<Option<IncarnationRecord>, DeployError> {
        stored_incarnation(self.kv.as_ref(), name, true).await
    }

    /// The project incarnation bindings a role token minted NOW for `roles` carries (see
    /// [`crate::authz::retain_current_incarnation_grants`]): each project a scoped grant targets
    /// (but the reserved `default`) → its current incarnation (fresh read). Also returns the targeted
    /// projects that have no live incarnation (no such project, or a stale one) — a grant on those is
    /// minted unbound, so it grants nothing; an explicit mint refuses them instead.
    pub async fn role_incarnation_bindings(
        &self,
        roles: &[crate::authz::GrantedRole],
    ) -> Result<(std::collections::BTreeMap<String, String>, Vec<String>), DeployError> {
        // Bind what the authorizer will SEE: grants normalized with the policy in effect (a legacy
        // bare site target `publisher:blog` is the `default` project's `default/blog`, which needs
        // no binding — not a project `blog`). A stored policy that does not decode is replaced by
        // the built-in default, exactly as the authorizer does.
        let policy = self
            .get_authz_policy()
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let normalized = policy.normalize_grants(roles);
        let mut bindings = std::collections::BTreeMap::new();
        let mut missing = Vec::new();
        for project in crate::authz::bound_grant_projects(&normalized) {
            let inc = load_project_incarnation(self.kv.as_ref(), &project).await?;
            if crate::project::is_live_incarnation(&inc) {
                bindings.insert(project, inc);
            } else {
                missing.push(project);
            }
        }
        Ok((bindings, missing))
    }

    /// The project's current incarnation — see [`load_project_incarnation`].
    pub async fn project_incarnation(&self, name: &str) -> Result<String, DeployError> {
        load_project_incarnation(self.kv.as_ref(), name).await
    }

    /// The canonical record for the reserved `default` project — the single source
    /// of its shape, shared by [`Self::ensure_default_project`], the migration's
    /// `EnsureDefaultProject` step, and the reader-side backstop in
    /// [`Self::get_project`] / [`Self::list_projects`].
    pub fn default_project_record() -> crate::project::Project {
        crate::project::Project {
            version: crate::SCHEMA_VERSION,
            name: crate::project::DEFAULT_PROJECT.to_string(),
            created_at: now_unix(),
            meta: crate::project::ProjectMeta::default(),
            config: crate::project::ProjectConfig::default(),
            secrets_ref: None,
        }
    }

    /// Idempotently materialize the reserved `default` project's entity record, so
    /// `project ls` / `project show default` reflect it on a fresh install just as
    /// they do on a migrated store. Presence-checked and content-addressed, so it is
    /// safe to call on every boot; in cluster mode the write forwards to the leader
    /// and concurrent callers converge (identical body). Returns whether it created
    /// the record. The reserved name is defined to *always* exist — this makes that
    /// true in the store, not only in the reader backstop below.
    pub async fn ensure_default_project(&self) -> Result<bool, DeployError> {
        let pointer = crate::project::pointer_key(crate::project::DEFAULT_PROJECT);
        if self.kv.get(&pointer).await?.is_some() {
            return Ok(false);
        }
        let default = Self::default_project_record();
        let hash = default.id();
        let body = serde_json::to_vec(&default).map_err(|e| DeployError::Serde(e.to_string()))?;
        // Crown-jewel (C2): materializing the reserved `default` project identity — frontier-sync.
        self.kv
            .write_batch_checkpointed(vec![
                WriteOp::Put(crate::project::spec_key(&hash), body),
                WriteOp::Put(pointer, hash.into_bytes()),
            ])
            .await?;
        Ok(true)
    }

    /// Cheap existence check for a project entity — whether its `projectmeta/<name>`
    /// pointer is present. Used by the project-scope middleware to reject an
    /// operation on a project that was never created (rather than silently
    /// manufacturing a ghost). The reserved `default` always exists.
    pub async fn project_exists(&self, name: &str) -> Result<bool, DeployError> {
        if name == crate::project::DEFAULT_PROJECT {
            return Ok(true);
        }
        Ok(self
            .kv
            .get(&crate::project::pointer_key(name))
            .await?
            .is_some())
    }

    /// Load a project's active version, if it exists.
    pub async fn get_project(
        &self,
        name: &str,
    ) -> Result<Option<crate::project::Project>, DeployError> {
        let Some(hash) = self.kv.get(&crate::project::pointer_key(name)).await? else {
            // Reader-side backstop: the reserved `default` project always exists
            // conceptually, even before the boot-time ensure has run (or on a
            // read-only replica), so `project show default` never 404s.
            if name == crate::project::DEFAULT_PROJECT {
                return Ok(Some(Self::default_project_record()));
            }
            return Ok(None);
        };
        let hash = String::from_utf8_lossy(&hash).into_owned();
        match self.kv.get(&crate::project::spec_key(&hash)).await? {
            Some(bytes) => Ok(Some(
                serde_json::from_slice(&bytes).map_err(|e| DeployError::Serde(e.to_string()))?,
            )),
            // dangling pointer (body GC'd) reads as absent — except `default`, which
            // always resolves (same backstop as the missing-pointer case above).
            None if name == crate::project::DEFAULT_PROJECT => {
                Ok(Some(Self::default_project_record()))
            }
            None => Ok(None),
        }
    }

    /// Every declared project, sorted by name. (A project may also exist only
    /// *implicitly* as a `project/<name>/` key prefix without a `projectmeta`
    /// pointer — see [`discover_projects`](Self::discover_projects) for that union.)
    pub async fn list_projects(&self) -> Result<Vec<crate::project::Project>, DeployError> {
        let mut out = Vec::new();
        for key in self.kv.list_prefix(crate::project::POINTER_PREFIX).await? {
            let Some(name) = key.strip_prefix(crate::project::POINTER_PREFIX) else {
                continue;
            };
            if !name.is_empty()
                && let Some(p) = self.get_project(name).await?
            {
                out.push(p);
            }
        }
        // Reader-side backstop: the reserved `default` project always exists, even
        // before the boot-time ensure has run, so `project ls` never omits it.
        if !out
            .iter()
            .any(|p| p.name == crate::project::DEFAULT_PROJECT)
        {
            out.push(Self::default_project_record());
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Delete a project's pointer + history. Refuses (with [`DeployError::Conflict`])
    /// while the project still owns any resource — a project is deleted only once
    /// empty, so a stray site/function/compute can't be silently orphaned. The
    /// content-addressed spec bodies are shared + left to `prune`. Deleting the
    /// reserved `default` project is refused outright.
    pub async fn delete_project(&self, name: &str) -> Result<bool, DeployError> {
        let existed = self.check_project_deletable(name).await?;
        // Crown-jewel (C2): destroying a PROJECT identity must be durable-past-frontier.
        self.kv
            .write_batch_checkpointed(vec![
                WriteOp::Delete(crate::project::pointer_key(name)),
                WriteOp::Delete(crate::project::history_key(name)),
                WriteOp::Delete(crate::project::incarnation_key(name)),
            ])
            .await?;
        Ok(existed)
    }

    /// The checks of [`delete_project`](Self::delete_project), without deleting anything: refused
    /// for the reserved `default`, for a name whose name-keyed data the default project may still
    /// share, and while the project owns any resource (naming them). Returns whether a project
    /// record exists. The API's plain delete runs this, then purges the data, and removes the
    /// record LAST (via [`purge_project_scoped`](Self::purge_project_scoped)).
    pub async fn check_project_deletable(&self, name: &str) -> Result<bool, DeployError> {
        if name == crate::project::DEFAULT_PROJECT {
            return Err(DeployError::Conflict(
                "the `default` project cannot be deleted".to_string(),
            ));
        }
        // A project whose name shares the default project's unfinished-re-home keyspace is not
        // deleted: its name-keyed data cannot be told apart from the default project's.
        if let Some(why) = self.default_scope_name_collision(name).await? {
            return Err(DeployError::Conflict(format!(
                "project `{name}` cannot be deleted yet: {why}"
            )));
        }
        let existed = self
            .kv
            .get(&crate::project::pointer_key(name))
            .await?
            .is_some();
        // Refuse if any owned resource remains under `project/<name>/`, and — so the
        // operator never has to GUESS what's blocking — name exactly what's left,
        // grouped by family (functions / sites / compute / graphql / secret / …) with
        // the resource names. The failsafe stands: a project is deleted only once
        // empty; `project rm --force` cascades the teardown instead.
        let prefix = crate::project::resource_prefix(name);
        let remaining = self.kv.list_prefix(&prefix).await?;
        if !remaining.is_empty() {
            return Err(DeployError::Conflict(format!(
                "project `{name}` still owns resources — delete these first, or \
                 `project rm --force` to cascade: {}",
                Self::summarize_owned_resources(&prefix, &remaining)
            )));
        }
        Ok(existed)
    }

    /// Summarize the keys still owned under a project `prefix`, grouped by family (the
    /// first path segment after `project/<name>/`) with the distinct resource names
    /// (the second segment) — so [`delete_project`](Self::delete_project)'s refusal names
    /// exactly what to delete instead of leaving the operator to grep the KV. Bounded to
    /// 10 names per family so the message stays legible.
    fn summarize_owned_resources(prefix: &str, keys: &[String]) -> String {
        use std::collections::{BTreeMap, BTreeSet};
        // family → (distinct resource names, total key count)
        let mut fam: BTreeMap<&str, (BTreeSet<&str>, usize)> = BTreeMap::new();
        for key in keys {
            let rest = key
                .strip_prefix(prefix)
                .unwrap_or(key)
                .trim_start_matches('/');
            let mut segs = rest.split('/');
            let Some(family) = segs.next().filter(|f| !f.is_empty()) else {
                continue;
            };
            let entry = fam.entry(family).or_default();
            entry.1 += 1;
            if let Some(name) = segs.next().filter(|n| !n.is_empty()) {
                entry.0.insert(name);
            }
        }
        fam.iter()
            .map(|(family, (names, count))| {
                if names.is_empty() {
                    format!(
                        "{family} ({count} key{})",
                        if *count == 1 { "" } else { "s" }
                    )
                } else {
                    let shown: Vec<&str> = names.iter().take(10).copied().collect();
                    let more = names.len() - shown.len();
                    let suffix = if more > 0 {
                        format!(", +{more} more")
                    } else {
                        String::new()
                    };
                    format!("{family}: [{}{suffix}]", shown.join(", "))
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Enumerate everything a project owns, as a structured, serializable plan — the
    /// shared source of truth for both the `project rm --force` **dry-run preview**
    /// and the **cascade loop** that executes the teardown. Reporting is read-only:
    /// it mutates nothing.
    ///
    /// Each compute workload's active [`ComputeSpec`](crate::compute::ComputeSpec) is
    /// resolved so the plan carries the **volume names** to reclaim — captured here,
    /// *before* teardown, because deleting the workload drops the pointer to its spec.
    ///
    /// `other_families` counts any remaining `project/<proj>/<family>/…` key families
    /// not surfaced as a first-class field (same family-grouping as
    /// [`summarize_owned_resources`](Self::summarize_owned_resources)) — a
    /// forward-compatible catch-all so a newly-added resource family still shows up in
    /// the preview and is covered by [`purge_project`](Self::purge_project)'s sweep.
    pub async fn enumerate_project_resources(
        &self,
        project: &str,
    ) -> Result<ProjectTeardownPlan, DeployError> {
        let pref = ProjectRef::new(project);

        // Sites = the union of activated sites (a `current/<site>` pointer) AND
        // config-only sites (a `site/<site>` config pointer with no live deployment).
        // The cascade must `delete_site` every one — a config-only site still owns a
        // global `domain/*`/`wildcard/*` claim that only `delete_site` frees.
        let mut site_set: std::collections::BTreeSet<String> =
            self.list_sites(pref).await?.into_iter().collect();
        let site_pref = keys::site_prefix(pref);
        for key in self.kv.list_prefix(&site_pref).await? {
            if let Some(site) = key.strip_prefix(&site_pref).filter(|s| !s.is_empty()) {
                site_set.insert(site.to_string());
            }
        }
        let sites: Vec<String> = site_set.into_iter().collect();

        // By KEY, not by decoded record: an undecodable function must be torn down too.
        let functions: Vec<String> = self.stored_function_names(pref).await?;

        // Compute workloads + the volumes their active spec mounts (captured now,
        // before the workload — and thus its spec pointer — is deleted).
        let mut undecodable_records: Vec<String> = Vec::new();
        let mut compute = Vec::new();
        let (workloads, held) = self.list_compute_workloads_lossy(pref).await?;
        undecodable_records.extend(held.into_iter().map(|h| h.key));
        for w in workloads {
            let volumes = match self.get_compute_spec(&w.active).await? {
                Some(spec) => spec.volumes.into_iter().map(|v| v.name).collect(),
                None => Vec::new(),
            };
            compute.push(ComputeTeardown {
                name: w.name,
                volumes,
            });
        }

        // Secrets live under `project/<proj>/secret/<name>` in this same control-plane
        // KV, so the residual sweep would already reach them — but we surface the names
        // for the preview.
        let secret_prefix = keys::secret_prefix(pref);
        let mut secrets: Vec<String> = self
            .kv
            .list_prefix(&secret_prefix)
            .await?
            .into_iter()
            .filter_map(|k| k.strip_prefix(&secret_prefix).map(str::to_string))
            .filter(|n| !n.is_empty())
            .collect();
        secrets.sort();

        // GraphQL safelist + subgraphs live OUTSIDE `project/<proj>/…` (under `hapq/…`
        // and `graphql/…`), so the residual sweep does not reach them — the cascade
        // clears them explicitly (see purge_project).
        let safelist = self
            .kv
            .list_prefix(&keys::graphql_safelist_prefix(pref))
            .await?
            .len();

        let subgraph_prefix = keys::graphql_subgraph_prefix(pref);
        let mut subgraphs: Vec<String> = self
            .kv
            .list_prefix(&subgraph_prefix)
            .await?
            .into_iter()
            .filter_map(|k| k.strip_prefix(&subgraph_prefix).map(str::to_string))
            .filter(|n| !n.is_empty())
            .collect();
        subgraphs.sort();

        // Any residual `project/<proj>/<family>/…` families not surfaced above,
        // counted by family — the forward-compatible catch-all.
        let resource_prefix = crate::project::resource_prefix(project);
        let residual = self.kv.list_prefix(&resource_prefix).await?;
        let covered = ["site", "functions", "compute", "secret", "database"];
        let mut other_families: std::collections::BTreeMap<String, usize> = Default::default();
        for key in &residual {
            let rest = key
                .strip_prefix(&resource_prefix)
                .unwrap_or(key)
                .trim_start_matches('/');
            let Some(family) = rest.split('/').next().filter(|f| !f.is_empty()) else {
                continue;
            };
            if covered.contains(&family) {
                continue;
            }
            *other_families.entry(family.to_string()).or_default() += 1;
        }

        // Declared managed databases, read per record so an undecodable declaration is NAMED
        // (the cascade must refuse rather than purge it with its database still provisioned).
        let db_prefix = keys::project_database_prefix(pref);
        let mut databases: Vec<String> = Vec::new();
        for key in self.kv.list_prefix(&db_prefix).await? {
            if let Some(bytes) = self.kv.get(&key).await? {
                match serde_json::from_slice::<crate::compute::ApplyDatabase>(&bytes) {
                    Ok(db) => databases.push(db.name),
                    Err(_) => undecodable_records.push(key),
                }
            }
        }
        databases.sort();

        Ok(ProjectTeardownPlan {
            project: project.to_string(),
            sites,
            functions,
            compute,
            secrets,
            safelist,
            subgraphs,
            other_families,
            databases,
            undecodable_records,
        })
    }

    /// The **backstop after external teardown**: sweep every remaining key a project
    /// owns and remove the project itself. Called by the `--force` cascade *after* the
    /// explicit per-resource deletes (sites/functions/compute/secrets/graphql), it
    /// clears anything they left plus the project's own pointer/history/reverse-index —
    /// so no orphan can keep the project half-alive. Returns the count of keys purged.
    ///
    /// Scoped strictly to this project. It removes:
    /// - every `project/<project>/…` key (all owned resource state),
    /// - the whole GraphQL registry (`graphql/<project>/…`) and safelist (`hapq/<project>/…`),
    ///   which live outside the resource prefix,
    /// - the project pointer (`projectmeta/<project>`) + its history ring
    ///   (mirroring [`delete_project`](Self::delete_project)'s empty-path cleanup),
    /// - the `owner/<kind>/<name>` reverse-index entries **whose value is this project**.
    ///
    /// It never touches another project or the global content-addressed store
    /// (`projectver/`, `siteconfig/`, `computever/`, blob `{hh}/{hash}`, `manifests/`, …) —
    /// those bodies are shared and left to `prune`. Refuses the reserved `default`.
    pub async fn purge_project(&self, project: &str) -> Result<usize, DeployError> {
        if project == crate::project::DEFAULT_PROJECT {
            return Err(DeployError::Conflict(
                "the `default` project cannot be deleted".to_string(),
            ));
        }
        // Checked BEFORE anything is touched: the name-keyed data plane of a name that shares the
        // default project's unfinished-re-home keyspace may be the DEFAULT project's.
        let scope = self.project_purge_scope(project).await?;
        self.purge_project_scoped(project, &scope).await
    }

    /// [`purge_project`](Self::purge_project) within a [`PurgeScope`] the caller obtained from
    /// [`project_purge_scope`](Self::project_purge_scope) BEFORE tearing the project down (the
    /// force-delete cascade: once its sites are gone, what they left would no longer attribute to
    /// the project). The name-keyed DATA is purged first — within the scope — and the project's
    /// record and control-plane keys only after it succeeded, so a failed purge leaves the project
    /// (and its attribution) in place for a retry.
    pub async fn purge_project_scoped(
        &self,
        project: &str,
        scope: &PurgeScope,
    ) -> Result<usize, DeployError> {
        if project == crate::project::DEFAULT_PROJECT {
            return Err(DeployError::Conflict(
                "the `default` project cannot be deleted".to_string(),
            ));
        }
        // 0. The project's data plane outside `project/<p>/` (KV, messaging, sessions, caches, …),
        //    and the node's blob objects + per-site SQL databases of it — FIRST.
        self.purge_project_data_plane_unchecked(project, scope)
            .await?;
        if let Some(purger) = self.data_purger() {
            purger
                .purge_project_data(project, scope)
                .await
                .map_err(|e| DeployError::Kv(crate::kv::KvError::Backend(e)))?;
        }
        // Hold the domain-claim lock: delete_site already ran per-site under it, but a
        // residual `project/<proj>/…` routing key (if any) is swept here, so serialize
        // against concurrent domain claims for consistency.
        let _claim = self.domain_claim_lock.lock().await;

        let pref = ProjectRef::new(project);
        let mut ops: Vec<WriteOp> = Vec::new();

        // 1. Every owned resource key.
        for key in self
            .kv
            .list_prefix(&crate::project::resource_prefix(project))
            .await?
        {
            ops.push(WriteOp::Delete(key));
        }
        // 2. GraphQL registry + safelist (outside the resource prefix).
        for key in self
            .kv
            .list_prefix(&keys::graphql_registry_prefix(pref))
            .await?
        {
            ops.push(WriteOp::Delete(key));
        }
        for key in self
            .kv
            .list_prefix(&keys::graphql_safelist_prefix(pref))
            .await?
        {
            ops.push(WriteOp::Delete(key));
        }
        // 3. The project pointer + history ring + incarnation (matches delete_project's cleanup).
        ops.push(WriteOp::Delete(crate::project::pointer_key(project)));
        ops.push(WriteOp::Delete(crate::project::history_key(project)));
        ops.push(WriteOp::Delete(crate::project::incarnation_key(project)));
        // 3b. The project's live managed-database credentials + ownership markers, and any legacy
        //     tombstone. The node's deprovisioner ran first and moved whatever must outlive the
        //     project (soft-deleted databases, failed teardowns) into `managed-sql-orphan/`, bound
        //     to this incarnation; what is left here would otherwise survive the name and be found
        //     by a later project created under it.
        for prefix in crate::managed_sql_state::purged_with_project(project) {
            for key in self.kv.list_prefix(&prefix).await? {
                ops.push(WriteOp::Delete(key));
            }
        }
        // 4. The reverse-index entries this project owns (value == project name).
        for key in self.kv.list_prefix(crate::project::OWNER_PREFIX).await? {
            if let Some(bytes) = self.kv.get(&key).await?
                && bytes == project.as_bytes()
            {
                ops.push(WriteOp::Delete(key));
            }
        }

        let purged = ops.len();
        if !ops.is_empty() {
            // Crown-jewel (C2): a cascade project teardown (mass destructive over the whole tenant
            // subtree, incl. sealed secrets + reverse-index) must be durable-past-frontier.
            self.kv.write_batch_checkpointed(ops).await?;
        }
        // Any freed hosts must stop resolving — invalidate the resolve cache.
        self.bump_domain_epoch();
        Ok(purged)
    }

    /// GC a project's **provably-orphaned** control-plane state (`boatramp project prune`).
    ///
    /// The scalpel to [`purge_project`](Self::purge_project)'s guillotine: it reclaims the orphans a
    /// `clone --force` COMMINGLE (or a routine `deploy apply` that rewrote a site's domains) leaves
    /// behind, while touching NOTHING live. The whole design is **fail-closed** — a key is pruned
    /// ONLY when this store can PROVE nothing live references it; on any uncertainty the key is KEPT.
    /// See [`crate::project_prune`] for the full contract.
    ///
    /// Scope + exclusions (the security gate):
    /// - The scan is confined to `project/<project>/…` — the C1 cross-tenant-isolation boundary.
    ///   Another project's keys, the global routing/TLS keyspace (`domain/`, `wildcard/`, `cert/`),
    ///   the node `daemonconfig/`, and the project's OWN `graphql/<p>/` + `hapq/<p>/` (which live
    ///   outside `project/<p>/`) are all physically out of scope and retained.
    /// - The KEK-**sealed** / credential families
    ///   ([`sealed_secret_prefixes`](crate::project_export::sealed_secret_prefixes):
    ///   `secret/`, `tenant-secret/`, `tenant-secret-index/`, `email/`, and `managed-sql-cred/`) are
    ///   excluded STRUCTURALLY before any key is classified — never pruned.
    /// - Live project resources (`config/`, `database/`, `functions/`, `compute/`) are kept.
    /// - The `dnsmanaged/` auto-DNS ledger is NEVER classified (Security review Finding A): each
    ///   entry fronts an external provider DNS record whose retract-then-remove the reconcile sweep
    ///   owns, so a raw prune-delete would strand it. Kept for a dead site AND a live foreign host.
    ///
    /// Prunes exactly two provable-orphan classes (see [`crate::project_prune::PruneReason`]):
    /// 1. **Dead-site leftovers** — the per-site routing/config keys (`site/`, `current-principal/`,
    ///    `history/`, `sitecontexts/`, `alias/`, `domainverify/`) of a site with NO resolvable config
    ///    body AND NO `current/` deployment pointer. The `current/` pointer is the liveness anchor
    ///    and is itself never pruned. (`dnsmanaged/` is excluded — see above.)
    /// 2. **Foreign, provably-dead `domainverify/<site>/<host>` of a LIVE site** — a host NOT one the
    ///    site's CURRENT config answers to ([`host_is_answered_by`](crate::project_prune::host_is_answered_by))
    ///    AND whose stored challenge is **unverified AND expired** (Security review Finding B). A
    ///    VERIFIED ownership proof (its removal is `domain rm`, and a DNS-verified ancestor still
    ///    authorizes on-demand TLS for a subtree) and an UNEXPIRED pending challenge
    ///    (verify-before-attach in flight) are both KEPT.
    ///
    /// With `apply == false` (the default) NOTHING is written — the returned plan lists exactly what
    /// an `--apply` would remove, and runs even under a degraded KV. With `apply == true` the plan's
    /// keys are deleted in one frontier-advancing batch (so a pruned routing/verification record
    /// cannot resurrect after a crash) and `removed` is set; the apply is REFUSED (fail-closed) when
    /// the control-plane KV booted into a self-healed/quarantined degraded state (Security review
    /// Finding C). Idempotent: a second run on a clean project prunes nothing.
    pub async fn prune_project(
        &self,
        project: &str,
        apply: bool,
    ) -> Result<crate::project_prune::ProjectPrunePlan, DeployError> {
        use crate::project_prune::{
            ProjectPrunePlan, PrunableKey, PruneReason, host_is_answered_by,
        };
        let pref = ProjectRef::new(project);

        // Fail-closed under a DEGRADED control-plane KV (Security review Finding C). Pass-1 liveness
        // is derived from `list_prefix`/`get` over this store; if a self-heal-on-open quarantined a
        // torn WAL tail this boot, a LIVE site's `current/`/`site/` pointer can be transiently
        // absent in the recovered view, so the site would be misclassified `DeadSite` and its
        // records deleted. So a destructive `--apply` is REFUSED whenever a boot-time degraded
        // breadcrumb is present (the same state `GET /api/kv-status` surfaces). `self.kv_degraded`
        // is an IMMUTABLE boot snapshot read once after the store opened, so `kv status --ack` (which
        // clears the on-disk `DEGRADED.json`) does NOT lift this refusal in the RUNNING process — a
        // node RESTART is required for the node to re-read a cleared breadcrumb (Security review N2).
        // The guidance below says exactly that. The dry-run report is read-only + advisory, so it
        // still runs (the operator WANTS to see the plan while degraded).
        if apply && let Some(marker) = &self.kv_degraded {
            return Err(DeployError::Conflict(format!(
                "control-plane KV is in a degraded/quarantined state (self-heal at {stamp}; \
                 loss window: {loss}); refusing to --apply a destructive project prune — a \
                 transiently-absent site pointer in the recovered view could misclassify a live \
                 site as dead and delete its records. Review `boatramp kv status`, acknowledge with \
                 `boatramp kv status --ack`, THEN RESTART the node (this refusal is keyed on a \
                 boot-time snapshot, so `--ack` alone does not clear it in the running process), \
                 then re-run the prune. (A dry-run report still works meanwhile.)",
                stamp = marker.stamp,
                loss = marker.loss_window,
            )));
        }

        // On the DESTRUCTIVE path, serialize the whole scan+delete against concurrent
        // site-config / domain writes under the SAME claim lock those writes take (mirrors
        // `delete_site` / `purge_project`) — so a site re-created (or a domain attached) mid-scan
        // is not pruned from under the writer (the read-then-delete TOCTOU). Activation
        // (`activate_with_principal` + its `record_history`) takes the SAME lock, so a site being
        // activated at snapshot cannot lose a freshly-written `history/` entry to our delete
        // (Security review Finding D). The dry-run report is advisory + read-only, so it stays
        // lock-free. (`get_site_config` / `write_batch_*` here do not themselves take this lock, so
        // there is no re-entrancy.)
        let _claim = if apply {
            Some(self.domain_claim_lock.lock().await)
        } else {
            None
        };

        // Structural exclusion: the sealed/credential families are NEVER classified. Concrete,
        // project-qualified prefixes built from the single source of truth.
        let sealed = crate::project_export::sealed_secret_prefixes(pref);
        let is_sealed = |key: &str| sealed.iter().any(|p| key.starts_with(p.as_str()));

        // Everything this verb may consider lives under the project's resource prefix. (graphql/<p>/,
        // hapq/<p>/ and managed-sql-cred/<p>/ are OUTSIDE it, so they are never scanned — retained.)
        let resource_prefix = crate::project::resource_prefix(project); // project/<p>/
        let all_keys = self.kv.list_prefix(&resource_prefix).await?;

        // Pass 1 — discover the LIVE sites that anchor the referenced set:
        //  - a `current/<site>` deployment pointer ⇒ live (and never pruned); and
        //  - a `site/<site>` config pointer that resolves to an existing body ⇒ live (its resolved
        //    config, contexts overlaid, is what the foreign-domain test compares against).
        let current_prefix = keys::current_prefix(pref); // project/<p>/current/
        let mut current_sites: BTreeSet<String> = BTreeSet::new();
        let site_prefix = keys::site_prefix(pref); // project/<p>/site/
        let mut config_sites: std::collections::BTreeMap<String, SiteConfig> = Default::default();
        // Sites whose `sitecontexts/<site>` value is PRESENT but does not parse (e.g. a torn-WAL /
        // self-heal-quarantine state). Their answered-host set is UNCERTAIN — the runtime tenant
        // context that binds a 1-domain:1-tenant storefront is unreadable — so the foreign-domain
        // test must fail CLOSED for them (keep every domain record), never treat the site as
        // "answers nothing". (`get_site_config` overlays contexts via `unwrap_or_default`, which
        // would silently read an empty map; the destructive GC must not inherit that fail-open.)
        let mut contexts_uncertain: BTreeSet<String> = BTreeSet::new();
        for key in &all_keys {
            if let Some(site) = key
                .strip_prefix(&current_prefix)
                .filter(|s| !s.is_empty() && !s.contains('/'))
            {
                current_sites.insert(site.to_string());
            } else if let Some(site) = key
                .strip_prefix(&site_prefix)
                .filter(|s| !s.is_empty() && !s.contains('/'))
            {
                // A resolvable config (body present) makes the site live; a dangling pointer
                // (`get_site_config` → `None`) leaves it dead and the pointer itself prunable.
                if let Some(mut cfg) = self.get_site_config_body(pref, site).await? {
                    // Fail-closed guard: a present-but-corrupt contexts store ⇒ uncertain answered
                    // set (the site's records are all kept); otherwise overlay it as the serve path
                    // does.
                    match self.get_site_contexts(pref, site).await {
                        Ok(Some(ctx)) => cfg.domains.contexts = ctx,
                        Ok(None) => {}
                        Err(DeployError::UndecodableRecords { .. }) => {
                            contexts_uncertain.insert(site.to_string());
                        }
                        Err(e) => return Err(e),
                    }
                    config_sites.insert(site.to_string(), cfg);
                }
            }
        }
        let is_live = |site: &str| current_sites.contains(site) || config_sites.contains_key(site);

        // One wall-clock read for every `domainverify` expiry decision in this scan (Finding B).
        let now = crate::time::now_unix();

        // Pass 2 — classify each per-site key. Non-per-site families (config/database/functions/
        // compute), the `current/` liveness anchor, and the sealed families are kept.
        let mut prunable: Vec<PrunableKey> = Vec::new();
        for key in &all_keys {
            if is_sealed(key) {
                continue;
            }
            let Some(rest) = key.strip_prefix(&resource_prefix) else {
                continue;
            };
            let mut segs = rest.split('/');
            let Some(family) = segs.next().filter(|f| !f.is_empty()) else {
                continue;
            };
            // Only the per-site routing/config families are classifiable. `current` is the liveness
            // anchor — always kept. `dnsmanaged` is DELIBERATELY ABSENT (Security review Finding A):
            // each ledger entry fronts an EXTERNAL provider DNS record whose retract-then-remove
            // lifecycle the auto-DNS reconcile sweep owns; a raw prune-delete would strand the
            // provider record (a leaked dangling hostname the reconcile GC can then never reclaim).
            // So every `dnsmanaged/` key is kept here — for BOTH a dead site and a live site's
            // foreign host. Everything else off this list is a live resource — kept.
            let per_site = matches!(
                family,
                "site"
                    | "current-principal"
                    | "history"
                    | "sitecontexts"
                    | "alias"
                    | "domainverify"
            );
            if !per_site {
                continue;
            }
            let Some(site) = segs.next().filter(|s| !s.is_empty()) else {
                continue;
            };

            if !is_live(site) {
                // A key of a site that serves nothing (no config body, no deployment pointer).
                prunable.push(PrunableKey {
                    key: key.clone(),
                    reason: PruneReason::DeadSite,
                    detail: format!(
                        "site `{site}` has no live config and no active deployment — a dead-site leftover"
                    ),
                });
                continue;
            }

            // A LIVE site: only a foreign-domain VERIFICATION entry can be an orphan, and only when
            // the site has a RESOLVABLE config to compare the host against (a site live solely by a
            // `current/` pointer with a dangling config is kept — nothing to prove the host foreign
            // against). The managed-DNS ledger is handled above (never classified). Everything else
            // for a live site is kept.
            if family == "domainverify" {
                let Some(host) = segs.next().filter(|h| !h.is_empty()) else {
                    continue;
                };
                let Some(cfg) = config_sites.get(site) else {
                    continue; // live via current pointer, no resolvable config — keep (fail-closed)
                };
                if contexts_uncertain.contains(site) {
                    continue; // contexts store present-but-corrupt — answered set unknown, keep
                }
                if host_is_answered_by(host, cfg) {
                    continue; // the current config answers this host — a live, referenced record
                }
                // The host is NOT in the current config — but that ALONE is not proof of an orphan
                // (Security review Finding B). Load the challenge body and KEEP it when it is a
                // VERIFIED ownership proof (its removal is `domain rm`, not GC — a DNS-verified
                // ancestor still authorizes on-demand TLS for a subtree) OR an UNEXPIRED pending
                // challenge (a verify-before-attach in flight). ONLY an unverified-AND-expired
                // record for a not-in-config host is a provable dead orphan.
                let Some(bytes) = self.kv.get(key).await? else {
                    continue; // vanished between list and load — nothing to prune
                };
                match crate::domain_verify::DomainVerification::from_json(&bytes) {
                    Ok(v) if v.verified => continue, // proven ownership — not GC's to reclaim
                    Ok(v) if !v.is_expired(now) => continue, // unexpired pending — verify in flight
                    Ok(_) => {} // unverified AND expired — a provable dead orphan, fall through
                    Err(_) => continue, // unparseable body — keep, fail-closed
                }
                prunable.push(PrunableKey {
                    key: key.clone(),
                    reason: PruneReason::ForeignDomainVerify,
                    detail: format!(
                        "host `{host}` is not answered by site `{site}`'s current config and its \
                         verification challenge is unverified + expired — a stale/foreign \
                         domain-verification record"
                    ),
                });
            }
        }

        prunable.sort_by(|a, b| a.key.cmp(&b.key));
        let mut live_sites: Vec<String> = current_sites
            .iter()
            .cloned()
            .chain(config_sites.keys().cloned())
            .collect();
        live_sites.sort();
        live_sites.dedup();

        let mut plan = ProjectPrunePlan {
            project: project.to_string(),
            prunable,
            live_sites,
            applied: false,
            removed: 0,
        };

        if apply && !plan.prunable.is_empty() {
            // Finding E (no separate dry-run→apply digest needed): an `--apply` does NOT act on a
            // report handed in from an earlier, lock-free dry-run — it RE-SCANS the live KV from
            // scratch under the claim lock held above and re-classifies every key HERE, so each key
            // in `plan.prunable` is a provable orphan as of THIS locked scan. A concurrent writer
            // that re-created a site or re-attached a domain is serialized out by the same lock, so
            // there is no dry-run/apply drift to reconcile.
            let ops: Vec<WriteOp> = plan
                .prunable
                .iter()
                .map(|p| WriteOp::Delete(p.key.clone()))
                .collect();
            let removed = ops.len();
            // A pruned routing/verification record must stay gone past a crash (it would otherwise
            // resurrect and re-assert a claim the operator just reclaimed), so advance the durable
            // frontier — matching `delete_site`'s crown-jewel discipline.
            self.kv.write_batch_checkpointed(ops).await?;
            plan.applied = true;
            plan.removed = removed;
        }
        Ok(plan)
    }

    /// Atomically point `site` at deployment `id`. Captures NO system class (the activator is
    /// unknown), so the site's [`current_principal`](keys::current_principal) is CLEARED — a
    /// `run_as: deployer` cron on this site then fails closed. The control-plane handler uses
    /// [`activate_with_principal`](Self::activate_with_principal) to carry the verified activator.
    ///
    /// Refuses to activate a deployment whose blobs are not all present.
    pub async fn activate(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        id: &str,
    ) -> Result<(), DeployError> {
        self.activate_with_principal(project, site, id, None).await
    }

    /// The active system-principal anti-hollow mutation (`BOATRAMP_SYSPRINCIPAL_MUTATION`), or `None`.
    /// Present ONLY under `cfg(test)` or the `system-principal-gate-mutation` feature; a shipped build
    /// has neither, so the activation-class record is ALWAYS id-bound + cleared-on-non-system and this
    /// is a dead `None`.
    #[cfg(any(test, feature = "system-principal-gate-mutation"))]
    fn sysprincipal_mutation() -> Option<String> {
        std::env::var("BOATRAMP_SYSPRINCIPAL_MUTATION").ok()
    }
    #[cfg(not(any(test, feature = "system-principal-gate-mutation")))]
    #[inline]
    fn sysprincipal_mutation() -> Option<String> {
        None
    }

    /// Like [`activate`](Self::activate), but also records the **class of the verified actor** who
    /// performed THIS activation (PLAN-system-principal P2) at
    /// [`current_principal`](keys::current_principal), atomically with the `current` pointer. This —
    /// NOT the global, content-addressed [`DeployMeta`] — is the sole authority a `run_as: deployer`
    /// cron consults, so system execution is bound to WHO made THIS (project, site) live. `activator`
    /// of `Some(System)` records `system`; `Some(Tenant)` or `None` CLEARS the record (fail closed),
    /// so a non-system (or unknown) activator can never leave a stale System capture that a later
    /// activation of a System-captured content id would otherwise inherit.
    pub async fn activate_with_principal(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        id: &str,
        activator: Option<crate::tenancy::PrincipalKind>,
    ) -> Result<(), DeployError> {
        let manifest = self
            .get_manifest(id)
            .await?
            .ok_or_else(|| DeployError::NotFound(format!("deployment {id}")))?;
        let missing = self.missing_blobs(&manifest).await?;
        if !missing.is_empty() {
            return Err(DeployError::Incomplete(missing));
        }
        let exists = self.kv.get(&keys::current(project, site)).await?.is_some()
            || self
                .kv
                .get(&keys::site_pointer(project, site))
                .await?
                .is_some();
        self.ensure_default_scope_name_free(project, site, exists)
            .await?;

        // The atomic switch: BOTH the `current` pointer AND the activator-class record flip together
        // (one batch), so a reader never sees a new deployment paired with a stale principal class.
        // The record is BOUND to the activated deployment id (`system:<id>`) — not a bare `system` —
        // so a reader checking the class for a SPECIFIC id (the scheduler, firing the pointer it read
        // a moment earlier) never misapplies a System capture that a concurrent activation wrote for a
        // DIFFERENT id (closes the one-tick pointer-vs-class TOCTOU, Security review N1). System ⇒
        // write `system:<id>`; anything else ⇒ DELETE the record (fail closed), so this activation
        // never inherits a prior System capture.
        let principal_key = keys::current_principal(project, site);
        let mut batch = vec![WriteOp::Put(
            keys::current(project, site),
            id.as_bytes().to_vec(),
        )];
        match activator {
            Some(crate::tenancy::PrincipalKind::System) => {
                // MUTATION SEAM (gate `content_keyed`): write a BARE `system` marker, dropping the
                // per-deployment-id binding — reproducing the pre-N1 state where the class is
                // applicable to the WRONG deployment (the cross-id/TOCTOU escalation). Compiled out of
                // shipped builds; the gate then goes RED (an id-bound query matches a different id).
                let val = if Self::sysprincipal_mutation().as_deref() == Some("content_keyed") {
                    b"system".to_vec()
                } else {
                    format!("system:{id}").into_bytes()
                };
                batch.push(WriteOp::Put(principal_key, val));
            }
            _ => {
                // MUTATION SEAM (gate `skip_clear`): a non-system activation OMITS the delete, leaving
                // a prior System capture stale — the escalation where a Tenant re-activation inherits
                // System. Compiled out of shipped builds; the gate then goes RED. Default: DELETE
                // (fail closed) so this activation never inherits a prior System capture.
                if Self::sysprincipal_mutation().as_deref() != Some("skip_clear") {
                    batch.push(WriteOp::Delete(principal_key));
                }
            }
        }
        // Hold the SAME claim lock the destructive sweeps take (`prune_project`, `delete_site`,
        // `purge_project`, `set_site_config`) across BOTH the `current`+principal batch AND the
        // `history/` write below (Security review Finding D). Without it, an activation could
        // interleave between a concurrent `prune_project`'s under-lock liveness snapshot and its
        // deletes, so a site being activated at snapshot could have its freshly-written `history/`
        // entry deleted. Serializing here closes that race. `record_history` runs under this guard
        // and does NOT take the lock itself (it is only ever called from here), so no re-entrancy.
        let _claim = self.domain_claim_lock.lock().await;
        self.kv.write_batch(batch).await?;

        // Record the activation. Best-effort: `current` above is the source of
        // truth, so a history-write failure must not fail an activation that
        // already took effect.
        let _ = self.record_history(project, site, id).await;
        Ok(())
    }

    /// Whether the verified actor who activated `site`'s current production deployment **to the exact
    /// deployment `id`** was the **system** class (PLAN-system-principal P2). `true` ONLY when a
    /// System·Admin activated THIS `id`; `false` otherwise (a Tenant/unknown activator, no activation,
    /// or a record bound to a DIFFERENT id — the TOCTOU guard) — so a `run_as: deployer` cron fails
    /// closed unless THIS site was made live by a System·Admin. The caller passes the `id` it is about
    /// to serve (read from the `current` pointer): a concurrent activation that moved the class to
    /// another id never matches, so the class is never misapplied across deployments. Read from
    /// [`current_principal`](keys::current_principal), never the global content meta.
    pub async fn current_activator_is_system(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        id: &str,
    ) -> Result<bool, DeployError> {
        // MUTATION SEAM (gate `content_keyed`): check the BARE `system` marker, ignoring the id — the
        // other half of dropping the id binding, so a System capture for ANY deployment satisfies a
        // query for THIS id (the cross-id misapplication). Default: match `system:<id>` exactly.
        let expected = if Self::sysprincipal_mutation().as_deref() == Some("content_keyed") {
            b"system".to_vec()
        } else {
            format!("system:{id}").into_bytes()
        };
        Ok(self
            .kv
            .get(&keys::current_principal(project, site))
            .await?
            .as_deref()
            == Some(expected.as_slice()))
    }

    /// Prepend `id` to `site`'s activation history, de-duplicating by id and
    /// keeping at most [`MAX_HISTORY`] entries.
    async fn record_history(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        id: &str,
    ) -> Result<(), DeployError> {
        let mut history = self.history(project, site).await.unwrap_or_default();
        history.retain(|entry| entry.id != id);
        history.insert(
            0,
            HistoryEntry {
                id: id.to_string(),
                at: now_unix(),
                meta: None,
            },
        );
        history.truncate(MAX_HISTORY);
        self.kv
            .put(&keys::history(project, site), serde_json::to_vec(&history)?)
            .await?;
        Ok(())
    }

    /// A site's activation history, most recent first.
    pub async fn history(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<Vec<HistoryEntry>, DeployError> {
        match self.kv.get(&keys::history(project, site)).await? {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(Vec::new()),
        }
    }

    /// A site's current deployment plus its activation history, each history
    /// entry joined with its [`DeployMeta`] provenance (when recorded).
    pub async fn deployments(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<DeploymentList, DeployError> {
        let mut deployments = self.history(project, site).await?;
        for entry in &mut deployments {
            entry.meta = self.get_meta(&entry.id).await?;
        }
        Ok(DeploymentList {
            current: self.current_id(project, site).await?,
            deployments,
        })
    }

    /// Deployment ids that must survive garbage collection: every `current`
    /// pointer, every named alias, and the history entries the retention policy
    /// in `opts` keeps (most-recent `keep_last` and/or anything within
    /// `keep_age_secs`; with neither set, the entire history).
    ///
    /// **Cross-project union.** Blob and manifest bodies are global CAS, shared
    /// across projects; reachability is therefore the **union** over every
    /// project's live set — a body is collectable only if *no* project references
    /// it. This fans out over [`discover_projects`](Self::discover_projects) and
    /// scans each project's `history/`, `current/`, and `alias/` families.
    async fn live_deployment_ids(
        &self,
        opts: &GcOptions,
        undecodable: &mut Vec<String>,
    ) -> Result<BTreeSet<String>, DeployError> {
        let mut ids = BTreeSet::new();
        let now = now_unix();
        for project in self.discover_projects().await? {
            let pref = ProjectRef::new(&project);
            for key in self.kv.list_prefix(&keys::history_prefix(pref)).await? {
                let Some(bytes) = self.kv.get(&key).await? else {
                    continue;
                };
                // An undecodable history would leave its deployments unreferenced (deleted by a
                // prune): record it, never skip it.
                let Ok(history) = serde_json::from_slice::<Vec<HistoryEntry>>(&bytes) else {
                    undecodable.push(key);
                    continue;
                };
                {
                    for (idx, entry) in history.iter().enumerate() {
                        let within_count = opts.keep_last.is_none_or(|n| idx < n);
                        let within_age = opts
                            .keep_age_secs
                            .is_some_and(|age| now.saturating_sub(entry.at) <= age);
                        if within_count || within_age {
                            ids.insert(entry.id.clone());
                        }
                    }
                }
            }
            // `current` pointers and named aliases are always live.
            for prefix in [keys::current_prefix(pref), keys::alias_project_prefix(pref)] {
                for key in self.kv.list_prefix(&prefix).await? {
                    if let Some(bytes) = self.kv.get(&key).await? {
                        ids.insert(String::from_utf8_lossy(&bytes).into_owned());
                    }
                }
            }
        }
        Ok(ids)
    }

    /// Whether `id`'s manifest was first seen within the grace window — i.e. it
    /// may be an in-flight (uploaded-but-not-yet-activated) deploy that is not
    /// yet reachable. Manifests with no recorded `created_at` (pre-dating the
    /// metadata feature) are not grace-protected.
    async fn within_grace(
        &self,
        id: &str,
        now: u64,
        opts: &GcOptions,
    ) -> Result<bool, DeployError> {
        if opts.grace_secs == 0 {
            return Ok(false);
        }
        match self.get_meta(id).await? {
            Some(meta) => Ok(now.saturating_sub(meta.created_at) < opts.grace_secs),
            None => Ok(false),
        }
    }

    /// Garbage-collect deployments unreachable from any site's `current`
    /// pointer, alias, or retained history, and the blobs no surviving
    /// deployment references.
    ///
    /// Equivalent to [`collect_garbage_with`](Self::collect_garbage_with) with
    /// default options (keep all history, no grace window).
    pub async fn collect_garbage(&self, prune: bool) -> Result<GcReport, DeployError> {
        self.collect_garbage_with(prune, GcOptions::default()).await
    }

    /// Garbage-collect under an explicit retention policy and grace window.
    ///
    /// A manifest survives if it is reachable (see
    /// [`live_deployment_ids`](Self::live_deployment_ids)) **or** was first seen
    /// within `opts.grace_secs` — the latter protects an in-flight deploy whose
    /// manifest is stored and blobs are uploading but which is not yet
    /// activated. A blob survives if any surviving manifest references it.
    ///
    /// With `prune == false` nothing is deleted; the [`GcReport`] describes what
    /// *would* be removed.
    pub async fn collect_garbage_with(
        &self,
        prune: bool,
        opts: GcOptions,
    ) -> Result<GcReport, DeployError> {
        // Fail-closed: a destructive prune against a backend that forbids pruning
        // (a read-fallback `FallbackStorage` — union `list`, primary-only `delete`)
        // is refused BEFORE anything is deleted. Its union `list` would count a
        // secondary-only orphan as reclaimed while the primary-only `delete` no-ops on
        // the read-only secondary and a subsequent read resurrects it — a phantom
        // reclaim. A non-pruning drift/report (`prune == false`) is unaffected and
        // proceeds. Drain-then-drop is the doctrine (see the error message).
        if prune && !self.storage.allows_prune() {
            return Err(DeployError::PruneUnsafeWithFallback);
        }
        // Every record that feeds the referenced set but cannot be decoded (a retained history, a
        // live / in-grace manifest, a stored function — e.g. written by a newer version before a
        // rollback) is HELD: a prune that skipped it would delete what it references. Each is
        // resolved PER RECORD (see `hold_undecodable`): everything it could reference is kept, so
        // one project's unreadable record never stops the prune for every other project; only a
        // record that is not even JSON (nothing it references can be read) — and that no operator
        // has acknowledged — refuses the prune (before anything is deleted).
        let mut undecodable: Vec<String> = Vec::new();
        let mut opaque: Vec<String> = Vec::new();
        let mut live_ids = self.live_deployment_ids(&opts, &mut undecodable).await?;
        // The held HISTORIES feed the live-deployment set (every string one holds may be an id).
        for key in &undecodable {
            self.hold_undecodable(key, &mut live_ids, &mut opaque)
                .await?;
        }
        let held_histories = undecodable.len();
        let now = now_unix();

        let manifest_keys = self.kv.list_prefix("manifests/").await?;
        let manifests_total = manifest_keys.len();
        let mut referenced: BTreeSet<String> = BTreeSet::new();
        let mut orphan_manifests: Vec<String> = Vec::new();
        for key in &manifest_keys {
            let id = key.strip_prefix("manifests/").unwrap_or(key);
            let protected = live_ids.contains(id) || self.within_grace(id, now, &opts).await?;
            if protected {
                if let Some(bytes) = self.kv.get(key).await? {
                    match Manifest::from_bytes(&bytes) {
                        Ok(manifest) => referenced.extend(manifest.blob_hashes()),
                        Err(_) => undecodable.push(key.clone()),
                    }
                }
            } else {
                orphan_manifests.push(key.clone());
            }
        }
        // CRITICAL (data-loss fix): a live FUNCTION's component blobs live in the SAME content-addressed
        // CAS as site files but are NOT named by any site manifest — and `delete_function` defers their
        // cleanup to this prune. Without adding them to `referenced`, the blob sweep below would delete
        // the component of a LIVE function (every function invoke then 404s — a production `identity`
        // incident shape). So reference every stored function's active + retained version components.
        self.extend_live_function_components(&mut referenced, &mut undecodable)
            .await?;
        // The held MANIFESTS and FUNCTIONS feed the referenced-blob set.
        for key in &undecodable[held_histories..] {
            self.hold_undecodable(key, &mut referenced, &mut opaque)
                .await?;
        }
        crate::health_alert::held_records::report("blob-prune", undecodable.iter().cloned());
        if prune && !opaque.is_empty() {
            return Err(DeployError::UndecodableRecords {
                what: "prune refused (nothing deleted): what these records reference cannot be \
                       read (not JSON). Inspect them; once dealt with, acknowledge each with \
                       `boatramp compute ack-undecodable <key>` to let the prune skip it"
                    .to_string(),
                keys: opaque,
            });
        }

        let blobs = self.storage.list("").await?;
        let blobs_total = blobs.len();
        let mut blobs_removed = 0;
        let mut bytes_reclaimed = 0;
        for meta in &blobs {
            if !is_blob_key(&meta.key) {
                continue;
            }
            let hash = meta.key.rsplit('/').next().unwrap_or(&meta.key);
            if !referenced.contains(hash) {
                blobs_removed += 1;
                bytes_reclaimed += meta.size.unwrap_or(0);
                if prune {
                    self.storage.delete(&meta.key).await?;
                }
            }
        }

        // Orphaned content-addressed config bodies: a `siteconfig/<hash>` no
        // longer pointed to by any `site/<site>` (left behind by a config edit;
        // dedup means a body shared by several sites stays while any references
        // it). Tiny KV entries, cleaned under `prune` (not counted in the
        // blob/manifest totals, which are deploy-content concepts).
        if prune {
            // Union of site-config hashes referenced by **any** project's site
            // pointers — a `siteconfig/<hash>` body is global CAS, so it stays
            // while any project references it.
            let mut referenced_configs: BTreeSet<String> = BTreeSet::new();
            for project in self.discover_projects().await? {
                let site_prefix = keys::site_prefix(ProjectRef::new(&project));
                for pointer in self.kv.list_prefix(&site_prefix).await? {
                    if let Some(bytes) = self.kv.get(&pointer).await? {
                        referenced_configs.insert(String::from_utf8_lossy(&bytes).into_owned());
                    }
                }
            }
            for key in self.kv.list_prefix("siteconfig/").await? {
                let hash = key.strip_prefix("siteconfig/").unwrap_or(&key);
                if !referenced_configs.contains(hash) {
                    self.kv.delete(&key).await?;
                }
            }
        }

        let manifests_removed = orphan_manifests.len();
        if prune {
            for key in &orphan_manifests {
                self.kv.delete(key).await?;
                // Drop the companion metadata record alongside the manifest.
                if let Some(id) = key.strip_prefix("manifests/") {
                    let _ = self.kv.delete(&keys::meta(id)).await;
                }
            }
        }

        Ok(GcReport {
            manifests_total,
            manifests_removed,
            blobs_total,
            blobs_removed,
            bytes_reclaimed,
            undecodable_records: undecodable,
        })
    }

    /// HOLD the undecodable record `key` for a prune: unless an operator acknowledged it, keep
    /// everything it could reference ([`possible_references`] → `sink`), or — when it is not even
    /// JSON — record it in `opaque` (the prune must then refuse). Scoped to this one record.
    async fn hold_undecodable(
        &self,
        key: &str,
        sink: &mut BTreeSet<String>,
        opaque: &mut Vec<String>,
    ) -> Result<(), DeployError> {
        if self.undecodable_acknowledged(key).await? {
            return Ok(());
        }
        let Some(bytes) = self.kv.get(key).await? else {
            return Ok(()); // gone meanwhile: references nothing.
        };
        match possible_references(&bytes) {
            Some(refs) => sink.extend(refs),
            None => opaque.push(key.to_string()),
        }
        Ok(())
    }

    /// Add every LIVE function's component blob hashes (its `active` + all retained `versions`) to
    /// `referenced`, across every project. A function's component is content-addressed in the SAME
    /// blob CAS as site files but is referenced by no site manifest, and [`delete_function`] defers
    /// component cleanup to prune — so this is what keeps a prune (or an integrity scan) from treating
    /// a LIVE function's component as garbage. Retained versions are kept too (a rollback target).
    async fn extend_live_function_components(
        &self,
        referenced: &mut std::collections::BTreeSet<String>,
        undecodable: &mut Vec<String>,
    ) -> Result<(), DeployError> {
        for project in self.discover_projects().await? {
            let (functions, bad) = self
                .list_stored_functions_lossy(ProjectRef::new(&project))
                .await?;
            undecodable.extend(bad);
            for f in functions {
                if !f.active.is_empty() {
                    referenced.insert(f.active.clone());
                }
                for v in &f.versions {
                    referenced.insert(v.component.clone());
                }
            }
        }
        Ok(())
    }

    /// The authoritative set of content-addressed blob hashes that are IN USE — referenced by a live
    /// site deployment (its manifest's `blob_hashes`, under the same retention as GC's `live` set) OR
    /// by a live function's component versions. The inverse of GC's "unreferenced" (which this now
    /// feeds): what must be PRESENT in the backend. [`verify_blobs`](Self::verify_blobs) checks each is
    /// present; `collect_garbage` uses the same union so a prune never deletes one.
    pub async fn referenced_blobs(
        &self,
        opts: &GcOptions,
    ) -> Result<std::collections::BTreeSet<String>, DeployError> {
        let mut undecodable = Vec::new();
        let live_ids = self.live_deployment_ids(opts, &mut undecodable).await?;
        let now = now_unix();
        let mut referenced = std::collections::BTreeSet::new();
        for key in self.kv.list_prefix("manifests/").await? {
            let id = key.strip_prefix("manifests/").unwrap_or(&key);
            if (live_ids.contains(id) || self.within_grace(id, now, opts).await?)
                && let Some(bytes) = self.kv.get(&key).await?
            {
                match Manifest::from_bytes(&bytes) {
                    Ok(manifest) => referenced.extend(manifest.blob_hashes()),
                    Err(_) => undecodable.push(key.clone()),
                }
            }
        }
        self.extend_live_function_components(&mut referenced, &mut undecodable)
            .await?;
        // The referenced set is authoritative ("what must be PRESENT"): never answer it from a
        // partial view.
        if !undecodable.is_empty() {
            return Err(DeployError::UndecodableRecords {
                what: "referenced-blob set".to_string(),
                keys: undecodable,
            });
        }
        Ok(referenced)
    }

    /// A referenced blob that is MISSING from the backend — a dead reference (`boatramp blob verify`).
    /// Read-only. `referrer` is a human hint at what points at it (a site deployment or a function).
    pub async fn verify_blobs(
        &self,
        opts: &GcOptions,
    ) -> Result<Vec<DeadBlobReference>, DeployError> {
        let referenced = self.referenced_blobs(opts).await?;
        let mut dead = Vec::new();
        for hash in referenced {
            if !self.has_blob(&hash).await? {
                let referrer = self.describe_blob_referrer(&hash).await;
                dead.push(DeadBlobReference { hash, referrer });
            }
        }
        Ok(dead)
    }

    /// Every referenced blob hash paired with the DECLARED size recorded for it in a live/in-grace
    /// site manifest (file entries + precompressed variants). The size-aware companion of
    /// [`referenced_blobs`](Self::referenced_blobs). Function-component blobs are EXCLUDED — they
    /// carry only a content hash, no declared size, so there is nothing to compare (their integrity
    /// is the hash, covered by [`scrub_blobs`](Self::scrub_blobs)).
    pub async fn referenced_blob_sizes(
        &self,
        opts: &GcOptions,
    ) -> Result<std::collections::BTreeMap<String, u64>, DeployError> {
        let mut undecodable = Vec::new();
        let live_ids = self.live_deployment_ids(opts, &mut undecodable).await?;
        let now = now_unix();
        let mut sizes = std::collections::BTreeMap::new();
        for key in self.kv.list_prefix("manifests/").await? {
            let id = key.strip_prefix("manifests/").unwrap_or(&key);
            if (live_ids.contains(id) || self.within_grace(id, now, opts).await?)
                && let Some(bytes) = self.kv.get(&key).await?
            {
                match Manifest::from_bytes(&bytes) {
                    Ok(manifest) => {
                        for (hash, size) in manifest.blob_sizes() {
                            sizes.entry(hash).or_insert(size);
                        }
                    }
                    Err(_) => undecodable.push(key.clone()),
                }
            }
        }
        if !undecodable.is_empty() {
            return Err(DeployError::UndecodableRecords {
                what: "referenced-blob sizes".to_string(),
                keys: undecodable,
            });
        }
        Ok(sizes)
    }

    /// Referenced blobs whose DECLARED size (a live manifest's entry/variant) disagrees with the
    /// size the backend STORES — the index↔object drift (`boatramp blob verify`,
    /// PLAN-clone-robustness #3). Read-only: it `head`s each referenced blob and compares. A blob
    /// that is ABSENT is NOT reported here (that is a dead reference, [`verify_blobs`](Self::verify_blobs)'s
    /// job); a present blob whose backend reports NO size is recorded with `stored: None` (surfaced,
    /// never silently passed). NOTE this detects the declared≠stored drift against the MANIFEST's
    /// declared size; it is the host-CAS site-file analogue of the clone's der/ derivative drift.
    pub async fn verify_blob_sizes(
        &self,
        opts: &GcOptions,
    ) -> Result<Vec<BlobSizeMismatch>, DeployError> {
        let declared = self.referenced_blob_sizes(opts).await?;
        let mut mismatches = Vec::new();
        for (hash, declared_size) in declared {
            match self.storage.head(&keys::blob(&hash)).await {
                Ok(meta) => match meta.size {
                    Some(stored) if stored == declared_size => {}
                    Some(stored) => {
                        let referrer = self.describe_blob_referrer(&hash).await;
                        mismatches.push(BlobSizeMismatch {
                            hash,
                            referrer,
                            declared: declared_size,
                            stored: Some(stored),
                        });
                    }
                    None => {
                        let referrer = self.describe_blob_referrer(&hash).await;
                        mismatches.push(BlobSizeMismatch {
                            hash,
                            referrer,
                            declared: declared_size,
                            stored: None,
                        });
                    }
                },
                // Absent is a DEAD reference, not a size mismatch — left to `verify_blobs`.
                Err(StorageError::NotFound(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(mismatches)
    }

    /// Best-effort human description of what references `hash` (a live function `project/name`, or a
    /// site deployment) — for the `verify` report. Returns `"unknown"` if it can't be attributed.
    async fn describe_blob_referrer(&self, hash: &str) -> String {
        if let Ok(projects) = self.discover_projects().await {
            for project in &projects {
                if let Ok(funcs) = self.list_stored_functions(ProjectRef::new(project)).await {
                    for f in &funcs {
                        if f.active == hash || f.versions.iter().any(|v| v.component == hash) {
                            return format!("function {project}/{}", f.name);
                        }
                    }
                }
            }
        }
        "site deployment or retained history".to_string()
    }

    /// Verify every stored blob still hashes to its key — an integrity scrub
    /// that detects bit-rot or tampering. Each blob is streamed
    /// through a hasher (never fully buffered); read-only (never deletes). The
    /// serving path can't reject a corrupt blob without buffering, so this
    /// verification is performed offline.
    pub async fn scrub_blobs(&self) -> Result<ScrubReport, DeployError> {
        let blobs = self.storage.list("").await?;
        let mut report = ScrubReport::default();
        for meta in &blobs {
            if !is_blob_key(&meta.key) {
                continue;
            }
            report.checked += 1;
            let expected = meta
                .key
                .rsplit('/')
                .next()
                .unwrap_or(meta.key.as_str())
                .to_string();
            match self.hash_stored_object(&meta.key).await {
                Ok(actual) if actual == expected => {}
                Ok(actual) => report.mismatched.push(BlobMismatch {
                    key: meta.key.clone(),
                    expected,
                    actual,
                }),
                Err(err) => report.errors.push(BlobReadError {
                    key: meta.key.clone(),
                    error: err.to_string(),
                }),
            }
        }
        Ok(report)
    }

    /// Drop these keys from the control-plane KV's local cache (shared-mode
    /// **push** invalidation). A Cloudflare DO /
    /// Queue (or any pusher) calls this — via the `/api/cache/invalidate`
    /// endpoint — when a peer changed those keys, for real-time invalidation
    /// without waiting on the poll interval. A no-op on an uncached/Raft store.
    pub fn invalidate_cache_keys(&self, keys: &[String]) {
        self.kv.invalidate_keys(keys);
    }

    /// Drop the entire control-plane KV cache (the coarse fallback / `SIGHUP`
    /// equivalent over HTTP).
    pub fn invalidate_cache(&self) {
        self.kv.invalidate_cache();
    }

    /// The key-free status (domain + expiry) of every cluster-managed cert in
    /// the control plane (`cert/<domain>`). Empty when certs
    /// live in a file cache instead (single-node `acme`). Never returns key
    /// material. Sorted by domain.
    pub async fn cert_status(&self) -> Result<Vec<crate::cert::CertStatus>, DeployError> {
        let mut out = Vec::new();
        for key in self.kv.list_prefix("cert/").await? {
            let domain = key.strip_prefix("cert/").unwrap_or(&key).to_string();
            if let Some(bytes) = self.kv.get(&key).await?
                && let Ok(cert) = serde_json::from_slice::<crate::cert::StoredCert>(&bytes)
            {
                out.push(crate::cert::CertStatus {
                    domain,
                    not_after_unix: cert.not_after_unix,
                });
            }
        }
        out.sort_by(|a, b| a.domain.cmp(&b.domain));
        Ok(out)
    }

    /// Stream a stored object through a SHA-256 hasher and return the hex digest.
    async fn hash_stored_object(&self, key: &str) -> Result<String, DeployError> {
        let mut body = self.storage.get(key).await?.body;
        let mut hasher = Sha256::new();
        while let Some(chunk) = body.next().await {
            hasher.update(&chunk?);
        }
        Ok(hex::encode(hasher.finalize()))
    }

    /// Every site in `project` that has a current deployment (i.e. a
    /// `project/<proj>/current/<site>` pointer). Used by the background scheduler
    /// to find which sites' consumers and crons to run.
    pub async fn list_sites(&self, project: ProjectRef<'_>) -> Result<Vec<String>, DeployError> {
        let prefix = keys::current_prefix(project);
        let keys = self.kv.list_prefix(&prefix).await?;
        Ok(keys
            .into_iter()
            .filter_map(|k| k.strip_prefix(&prefix).map(str::to_string))
            .collect())
    }

    /// Every site `project` knows of in ANY form: a current deployment, a named alias, or a stored
    /// site config — sorted, deduplicated. For a project-wide policy scan that must not miss a site
    /// that serves only through an alias, or whose config alone carries a setting.
    pub async fn list_known_sites(
        &self,
        project: ProjectRef<'_>,
    ) -> Result<Vec<String>, DeployError> {
        let mut out = std::collections::BTreeSet::new();
        for prefix in [
            keys::current_prefix(project),
            keys::alias_project_prefix(project),
            keys::site_prefix(project),
        ] {
            for key in self.kv.list_prefix(&prefix).await? {
                if let Some(site) = key
                    .strip_prefix(&prefix)
                    .and_then(|rest| rest.split('/').next())
                    .filter(|s| !s.is_empty())
                {
                    out.insert(site.to_string());
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Every `(project, site)` with a current deployment across **all** projects —
    /// the cross-project fan-out for the scheduler/operator.
    pub async fn list_sites_all(&self) -> Result<Vec<(String, String)>, DeployError> {
        let mut out = Vec::new();
        for project in self.discover_projects().await? {
            for site in self.list_sites(ProjectRef::new(&project)).await? {
                out.push((project.clone(), site));
            }
        }
        Ok(out)
    }

    /// Delete a site and its routing/config state (the Kubernetes operator's
    /// `Site` finalizer). Removes the config pointer, the current-deployment
    /// pointer, activation history, aliases, the domain-routing entries the site
    /// owns (so its hosts free up), and any pending domain verifications — all
    /// within `project`. The content-addressed deployment manifests + blobs are
    /// shared and left to `prune`. Idempotent (deleting an absent site is a no-op).
    pub async fn delete_site(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<(), DeployError> {
        use crate::kv::WriteOp;
        // Hold the domain-claim lock so a concurrent attach can't race the routing
        // deletes and leave a dangling `domain/*` → deleted-site entry. Across nodes, the delete is
        // one conditional batch guarded — like every site-config write — on the revision, pointer,
        // contexts and the domain keys it releases, so a concurrent write is never half-deleted.
        let _claim = self.domain_claim_lock.lock().await;
        let rev_key = keys::site_revision(project, site);
        let pointer_key = keys::site_pointer(project, site);
        let contexts_key = keys::site_contexts(project, site);
        for attempt in 0..SITE_WRITE_ATTEMPTS {
            let fresh = attempt > 0;
            let rev_raw = self.read_for_write(&rev_key, fresh).await?;
            let pointer_raw = self.read_for_write(&pointer_key, fresh).await?;
            let contexts_raw = self.read_for_write(&contexts_key, fresh).await?;
            let mut guards = vec![
                Guard::new(rev_key.clone(), rev_raw),
                Guard::new(pointer_key.clone(), pointer_raw.clone()),
                Guard::new(contexts_key.clone(), contexts_raw),
            ];
            let mut batch = vec![
                WriteOp::Delete(pointer_key.clone()),
                WriteOp::Delete(keys::current(project, site)),
                // Sweep the activator-class record (PLAN-system-principal P2) with the pointer, so a
                // re-created site never inherits a deleted site's System capture.
                WriteOp::Delete(keys::current_principal(project, site)),
                WriteOp::Delete(keys::history(project, site)),
                // The per-host tenant context store (v0.4.23) lives outside the config blob, so it
                // must be swept here too or a re-created site could inherit a deleted tenant's
                // bindings.
                WriteOp::Delete(contexts_key.clone()),
                // A re-created site starts a fresh revision epoch (no old tag can match it).
                WriteOp::Delete(rev_key.clone()),
            ];
            let config = match &pointer_raw {
                Some(pointer) => self.site_config_body_at(pointer).await?,
                None => None,
            };
            if let Some(config) = config {
                let mut released = Vec::new();
                for host in config.domains.exact_hosts() {
                    released.push(keys::domain(host));
                }
                for wildcard in &config.domains.wildcards {
                    if let Some(suffix) = wildcard.strip_prefix("*.") {
                        released.push(keys::wildcard(suffix));
                    }
                }
                let owner = DomainOwner::new(project.as_str(), site);
                for key in released {
                    let held = self.read_for_write(&key, fresh).await?;
                    // Free only an entry this site holds (see `plan_site_write`).
                    if let Some(bytes) = &held
                        && !DomainOwner::from_bytes(bytes).same_owner(&owner)
                    {
                        tracing::warn!(
                            %key,
                            site,
                            "deleted site names a domain held by another site; leaving its index \
                             entry alone"
                        );
                        continue;
                    }
                    guards.push(Guard::new(key.clone(), held));
                    batch.push(WriteOp::Delete(key));
                }
            }
            for key in self
                .kv
                .list_prefix(&keys::alias_prefix(project, site))
                .await?
            {
                batch.push(WriteOp::Delete(key));
            }
            for key in self
                .kv
                .list_prefix(&keys::domain_verification_prefix(project, site))
                .await?
            {
                batch.push(WriteOp::Delete(key));
            }
            // Crown-jewel (C2): deleting a SITE identity (its pointer/history/contexts/domain
            // bindings + ownership proofs) must be durable-past-frontier so it cannot resurrect
            // after a crash.
            if self.kv.write_batch_if(&guards, batch).await? {
                self.kv.checkpoint().await?;
                // Freed hosts must stop resolving to this site — invalidate the resolve cache.
                self.bump_domain_epoch();
                return Ok(());
            }
        }
        Err(DeployError::Conflict(format!(
            "site {site:?}: its config kept changing under concurrent writes; retry the delete"
        )))
    }

    /// The deployment id currently serving `site`, if any.
    pub async fn current_id(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<Option<String>, DeployError> {
        match self.kv.get(&keys::current(project, site)).await? {
            Some(bytes) => Ok(Some(String::from_utf8_lossy(&bytes).into_owned())),
            None => Ok(None),
        }
    }

    /// The manifest currently serving `site`, if any.
    pub async fn current_manifest(
        &self,
        project: ProjectRef<'_>,
        site: &str,
    ) -> Result<Option<Manifest>, DeployError> {
        match self.current_id(project, site).await? {
            Some(id) => self.get_manifest(&id).await,
            None => Ok(None),
        }
    }

    /// Resolve a request `path` against `site`'s current deployment.
    ///
    /// Applies a directory-index fallback: an empty/trailing-slash path, or a
    /// path with no matching file, falls back to `<path>/index.html`.
    pub async fn resolve(
        &self,
        project: ProjectRef<'_>,
        site: &str,
        path: &str,
    ) -> Result<Option<FileEntry>, DeployError> {
        let Some(manifest) = self.current_manifest(project, site).await? else {
            return Ok(None);
        };
        Ok(lookup(&manifest, path))
    }
}

/// Look up `path` in `manifest`, applying the directory-index fallback.
fn lookup(manifest: &Manifest, path: &str) -> Option<FileEntry> {
    let trimmed = path.trim_start_matches('/');
    if let Some(entry) = manifest.files.get(trimmed) {
        return Some(entry.clone());
    }
    let index = if trimmed.is_empty() {
        "index.html".to_string()
    } else {
        format!("{}/index.html", trimmed.trim_end_matches('/'))
    };
    manifest.files.get(&index).cloned()
}

/// KV prefix of the operator ACKNOWLEDGEMENTS of undecodable records:
/// `ack-undecodable/<record key>` → when + why. An acknowledged record is SKIPPED (no longer held)
/// by the blob prune, the volume reaper and a project force-delete — the operator's explicit,
/// audited "I have dealt with this record; stop protecting what it may reference".
pub const ACK_UNDECODABLE_PREFIX: &str = "ack-undecodable/";

/// One operator acknowledgement of an undecodable record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndecodableAck {
    /// The acknowledged record's key.
    pub key: String,
    /// Unix seconds when it was acknowledged.
    pub at: u64,
    /// The operator's note.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// Every reference an UNDECODABLE record could hold, over-approximated — `None` when the bytes
/// are not JSON (then nothing can be said and the caller must hold everything).
///
/// Every reference the control plane stores is a string inside a JSON record (a deployment id, a
/// content hash, a spec id), whatever the record's schema version; so the set of every string
/// value and object key — plus every 64-hex substring of them, for a hash embedded in a path like
/// `aa/<hash>` — contains every reference the record makes. Treating all of them as live keeps
/// strictly MORE than the record needs: sound, and scoped to what that one record can name.
#[must_use]
pub fn possible_references(bytes: &[u8]) -> Option<BTreeSet<String>> {
    fn walk(v: &serde_json::Value, out: &mut BTreeSet<String>) {
        match v {
            serde_json::Value::String(s) => add(s, out),
            serde_json::Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            serde_json::Value::Object(o) => {
                for (k, x) in o {
                    add(k, out);
                    walk(x, out);
                }
            }
            _ => {}
        }
    }
    fn add(s: &str, out: &mut BTreeSet<String>) {
        out.insert(s.to_string());
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i].is_ascii_hexdigit() {
                let start = i;
                while i < b.len() && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
                if i - start >= 64 {
                    // Every 64-wide window of a longer hex run (a hash may abut other hex).
                    for w in start..=i - 64 {
                        out.insert(s[w..w + 64].to_ascii_lowercase());
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let mut out = BTreeSet::new();
    walk(&value, &mut out);
    Some(out)
}

/// The control-plane KV prefixes of a project's **data plane** that live OUTSIDE `project/<p>/` and
/// are keyed by the project NAME — so they would otherwise outlive the project and be read by a
/// later project created under the same name: handler KV (`hkv/`), the response cache (`hcache/`),
/// persisted sessions (`session/`), run state (`runstate/`), every messaging family keyed by a
/// `<p>/…` topic (messages, payloads, dead letters, consumer-group offsets, policies, pauses,
/// ready marks, logs), async-deploy status (`functions/<p>/`), and the GraphQL registry and
/// persisted-query safelist. Each ends in `<p>/` so a sibling name (`acme2`) is never matched.
/// (Blob objects and per-site SQL files live in other stores: see [`ProjectDataPurger`].)
#[must_use]
pub fn project_data_plane_prefixes(project: &str) -> Vec<String> {
    let mut out: Vec<String> = [
        "hkv",
        "hcache",
        "session",
        "runstate",
        "functions",
        "graphql",
        "hapq",
        "mq",
        "mqp",
        "mqdead",
        "mqpause",
        "mqpolicy",
        "mqready",
        "mqglog",
        "mqgp",
        "mqgstate",
        "mqlogmax",
        "mqgd",
    ]
    .iter()
    .map(|f| format!("{f}/{project}/"))
    .collect();
    // An operator's acknowledgements of this project's undecodable records are about records that
    // are now gone.
    out.push(format!("{ACK_UNDECODABLE_PREFIX}project/{project}/"));
    out
}

/// The node's purge of a project's data held OUTSIDE the control-plane KV — blob objects
/// (`hblob/<p>/…`, in the project's blob backend) and per-site SQL databases (the libsql files) —
/// run when the project is deleted, and consulted before a project is created under a name, so a
/// later project of the same name never inherits them.
#[async_trait::async_trait]
pub trait ProjectDataPurger: Send + Sync {
    /// Delete every object / database of `project`. Returns how many were removed.
    async fn purge_project_data(&self, project: &str, scope: &PurgeScope) -> Result<usize, String>;
    /// Whether anything of `project` remains (a sample of what, for an operator message).
    async fn project_data_remains(&self, project: &str) -> Result<Vec<String>, String>;
    /// The first object / database the node holds under scope `name` — read RAW, before any
    /// default-scope translation — that is NOT under one of the `own` second segments (or is a bare
    /// single-segment item), so a name whose keyspace the default project still shares is told apart
    /// (see [`DeployStore::default_scope_name_collision`]). Paged; stops at the first hit. The
    /// default reports nothing: a node with no such store has nothing there to purge either.
    async fn first_unowned(
        &self,
        _name: &str,
        _own: &std::collections::BTreeSet<String>,
    ) -> Result<Option<String>, String> {
        Ok(None)
    }
}

/// What a purge of a project's NAME-keyed data may delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PurgeScope {
    /// Everything under the name (the default-scope re-home is finished: the namespaces are
    /// disjoint).
    Whole,
    /// Only these second-level segments under the name (`{family}{name}/{seg}/…`) — the ones the
    /// project owned when the purge was checked, while the default project may still share the
    /// keyspace.
    Segments(std::collections::BTreeSet<String>),
}

impl PurgeScope {
    /// The prefixes to delete under `base` (`{family}{name}/`): `base` itself, or one per segment.
    #[must_use]
    pub fn prefixes(&self, base: &str) -> Vec<String> {
        match self {
            Self::Whole => vec![base.to_string()],
            Self::Segments(segs) => segs.iter().map(|s| format!("{base}{s}/")).collect(),
        }
    }
}

/// The reserved scope segment a compute workload's private blob namespace lives under
/// (`hblob/{project}/_compute/{workload}/…`).
pub const COMPUTE_SCOPE_SEGMENT: &str = "_compute";

/// The stored incarnation of a project: the random id, bound to what distinguishes a RE-CREATE of
/// the name from an update of the same project — the record's `name` and `created_at`. An update
/// (by any version, including a 0.77 node during a rolling upgrade) keeps `created_at`, so the
/// binding holds; a delete and create stamps a new `created_at`, so an incarnation left behind by a
/// node that does not track incarnations (0.77 and earlier) no longer matches the live record and
/// reads as [`STALE_INCARNATION`](crate::project::STALE_INCARNATION).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncarnationRecord {
    /// Format version (2).
    pub v: u32,
    /// The incarnation id.
    pub id: String,
    /// The project name the id was minted for.
    pub name: String,
    /// The `created_at` of the project record the id was minted for.
    pub created_at: u64,
}

/// The current [`IncarnationRecord`] format version.
const INCARNATION_RECORD_VERSION: u32 = 2;

/// The write that binds incarnation `id` to the project record `(name, created_at)`.
fn incarnation_record_op(name: &str, id: &str, created_at: u64) -> Result<WriteOp, DeployError> {
    let rec = IncarnationRecord {
        v: INCARNATION_RECORD_VERSION,
        id: id.to_string(),
        name: name.to_string(),
        created_at,
    };
    Ok(WriteOp::Put(
        crate::project::incarnation_key(name),
        serde_json::to_vec(&rec).map_err(|e| DeployError::Serde(e.to_string()))?,
    ))
}

/// One read for [`resolve_project_incarnation`]: FRESH (linearizable) or the store's ordinary read.
async fn incarnation_read(
    kv: &dyn crate::kv::KvStore,
    key: &str,
    fresh: bool,
) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
    if fresh {
        kv.get_fresh(key).await
    } else {
        kv.get(key).await
    }
}

/// The live project record of `name` (pointer → content-addressed body), if any.
async fn live_project_record(
    kv: &dyn crate::kv::KvStore,
    name: &str,
    fresh: bool,
) -> Result<Option<crate::project::Project>, DeployError> {
    let Some(hash) = incarnation_read(kv, &crate::project::pointer_key(name), fresh).await? else {
        return Ok(None);
    };
    let hash = String::from_utf8_lossy(&hash).into_owned();
    let Some(body) = incarnation_read(kv, &crate::project::spec_key(&hash), fresh).await? else {
        return Ok(None);
    };
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|_| DeployError::UndecodableRecords {
            what: "project".to_string(),
            keys: vec![crate::project::spec_key(&hash)],
        })
}

/// The stored incarnation record of `name`, if any (undecodable → an error: it may bind anything).
async fn stored_incarnation(
    kv: &dyn crate::kv::KvStore,
    name: &str,
    fresh: bool,
) -> Result<Option<IncarnationRecord>, DeployError> {
    let key = crate::project::incarnation_key(name);
    match incarnation_read(kv, &key, fresh).await? {
        None => Ok(None),
        Some(bytes) => serde_json::from_slice::<IncarnationRecord>(&bytes)
            .ok()
            .filter(|r| r.v == INCARNATION_RECORD_VERSION)
            .map(Some)
            .ok_or(DeployError::UndecodableRecords {
                what: "project incarnation".to_string(),
                keys: vec![key],
            }),
    }
}

/// A project's current **incarnation** (see [`crate::project::INCARNATION_PREFIX`]):
/// - the reserved `default` project → [`DEFAULT_INCARNATION`](crate::project::DEFAULT_INCARNATION);
/// - a project created by this version → the random id minted at creation, ONLY while its stored
///   binding names the live project record (same `name` and `created_at` — see
///   [`IncarnationRecord`]);
/// - a stored incarnation whose binding does not match the live record, or with no live record
///   (the name was deleted — and maybe re-created — by a node that does not track incarnations) →
///   [`STALE_INCARNATION`](crate::project::STALE_INCARNATION), never the old id; it raises the
///   `undecodable_records` / held-records alert and refuses every managed-database path;
/// - a project created by 0.77 or earlier → [`legacy_incarnation`](crate::project::legacy_incarnation)
///   of its record's creation time;
/// - no record and no stored incarnation → [`IMPLICIT_INCARNATION`](crate::project::IMPLICIT_INCARNATION).
///
/// Every read is FRESH ([`KvStore::get_fresh`](crate::kv::KvStore::get_fresh)): an ownership
/// decision is never made on a cached or lagging view of the binding. (The per-request admission
/// checks use [`cached_project_incarnation`], over the store's ordinary invalidated reads.)
pub async fn load_project_incarnation(
    kv: &dyn crate::kv::KvStore,
    name: &str,
) -> Result<String, DeployError> {
    resolve_project_incarnation(kv, name, true).await
}

/// [`load_project_incarnation`] over the store's ORDINARY reads (a cluster node's invalidated
/// cache, never a replicated barrier) — for the per-request admission of credentials bound to an
/// incarnation (role grants, S3 sessions, shim tokens). A create or delete of the name rewrites or
/// removes the very keys read here, so a cached view is invalidated by the same write that changes
/// the answer.
pub async fn cached_project_incarnation(
    kv: &dyn crate::kv::KvStore,
    name: &str,
) -> Result<String, DeployError> {
    resolve_project_incarnation(kv, name, false).await
}

async fn resolve_project_incarnation(
    kv: &dyn crate::kv::KvStore,
    name: &str,
    fresh: bool,
) -> Result<String, DeployError> {
    if name == crate::project::DEFAULT_PROJECT {
        return Ok(crate::project::DEFAULT_INCARNATION.to_string());
    }
    let stored = stored_incarnation(kv, name, fresh).await?;
    let live = live_project_record(kv, name, fresh).await?;
    let stale_source = format!("stale-incarnation/{name}");
    match (stored, live) {
        (Some(rec), Some(live)) if rec.name == live.name && rec.created_at == live.created_at => {
            crate::health_alert::held_records::report(&stale_source, std::iter::empty());
            Ok(rec.id)
        }
        (Some(_), _) => {
            if fresh {
                tracing::error!(
                    project = name,
                    "project incarnation is STALE: it was minted for a different project record \
                     (the name was deleted and re-created by a node that does not track \
                     incarnations) — managed databases and project-bound credentials are refused \
                     for this project until `boatramp db leftovers` resolves it"
                );
            }
            crate::health_alert::held_records::report(
                &stale_source,
                std::iter::once(crate::project::incarnation_key(name)),
            );
            Ok(crate::project::STALE_INCARNATION.to_string())
        }
        (None, Some(live)) => Ok(crate::project::legacy_incarnation(live.created_at)),
        (None, None) => Ok(crate::project::IMPLICIT_INCARNATION.to_string()),
    }
}

/// The refusal for creating a project whose name still has managed-database state left by an
/// earlier project of the same name.
fn leftover_refusal(project: &str, keys: &[String]) -> String {
    let shown: Vec<&str> = keys.iter().take(8).map(String::as_str).collect();
    let more = keys.len().saturating_sub(shown.len());
    format!(
        "project `{project}` cannot be created yet: an earlier project of the same name left \
         managed-database state behind ({} record(s): {}{}). It belongs to that project — its \
         databases and roles would collide with the new project's, and handing them over would \
         expose the earlier project's data. List it with `boatramp db leftovers ls`, then reap it \
         (`boatramp db leftovers reap`) or recover it, and create the project again.",
        keys.len(),
        shown.join(", "),
        if more > 0 {
            format!(", +{more} more")
        } else {
            String::new()
        }
    )
}

/// The optimistic-concurrency tag of a site config (`GET /api/sites/{site}/config`'s `ETag`, matched
/// by the PUT's `If-Match`): its revision tag (from [`DeployStore::site_config_and_revision`]) and a
/// hex SHA-256 of its canonical JSON (object keys sorted), quoted. Every write re-tags (the revision
/// advances), and so does any change of content. A site that is deleted and re-created starts a new
/// random revision epoch, so it never reissues an old tag.
#[must_use]
pub fn site_config_etag(config: &SiteConfig, revision: &str) -> String {
    use sha2::Digest as _;
    let canonical = serde_json::to_value(config)
        .and_then(|v| serde_json::to_vec(&v))
        .unwrap_or_default();
    format!(
        "\"{revision}-{}\"",
        hex::encode(sha2::Sha256::digest(&canonical))
    )
}

/// How many times a site-config write recomputes after losing its commit guard to a concurrent
/// writer before it gives up with [`DeployError::Conflict`] (`409` — retry).
pub const SITE_WRITE_ATTEMPTS: usize = 8;

/// One site-config write (see `DeployStore::write_site_config_locked`).
struct SiteWrite<'a> {
    /// The config to store, computed from the freshly read current one (`None` = nothing to write).
    desired: &'a DesiredSiteConfig<'a>,
    /// Keep verified domains the incoming config drops (the whole-config PUT paths).
    cooperative: bool,
    /// The stored `handlers.egress_allow` must still equal this.
    expected_egress: Option<&'a BTreeMap<String, Vec<String>>>,
    /// The incoming `domains.contexts` is the complete map (replace, not merge).
    replace_contexts: bool,
    /// An undecodable stored context record is discarded instead of refusing the write.
    repair_undecodable_contexts: bool,
    /// The stored config must still carry this [`site_config_etag`] (`If-Match`).
    expected_etag: Option<&'a str>,
}

/// Computes a site write's config from the current one (`None` = nothing to write).
type DesiredSiteConfig<'a> =
    dyn Fn(Option<&SiteConfig>) -> Result<Option<SiteConfig>, DeployError> + Send + Sync + 'a;

impl<'a> SiteWrite<'a> {
    fn new(desired: &'a DesiredSiteConfig<'a>) -> Self {
        Self {
            desired,
            cooperative: false,
            expected_egress: None,
            replace_contexts: false,
            repair_undecodable_contexts: false,
            expected_etag: None,
        }
    }
    fn cooperative(mut self) -> Self {
        self.cooperative = true;
        self
    }
    fn expect_egress(mut self, expected: &'a BTreeMap<String, Vec<String>>) -> Self {
        self.expected_egress = Some(expected);
        self
    }
    fn replace_contexts(mut self) -> Self {
        self.replace_contexts = true;
        self
    }
    fn repair_undecodable_contexts(mut self) -> Self {
        self.repair_undecodable_contexts = true;
        self
    }
    fn expect_etag(mut self, etag: &'a str) -> Self {
        self.expected_etag = Some(etag);
        self
    }
}

/// One attempt's guarded batch.
struct SiteWritePlan {
    guards: Vec<Guard>,
    ops: Vec<WriteOp>,
    rev_key: String,
    new_revision: Vec<u8>,
}

fn site_config_changed(site: &str) -> DeployError {
    DeployError::PreconditionFailed(format!(
        "site {site:?}: its config changed since it was read"
    ))
}

/// The public tag of a stored site revision (`<epoch>:<n>`, without the per-write nonce); `"0"` when
/// the site has none.
fn revision_tag(raw: Option<&[u8]>) -> String {
    let Some(raw) = raw else {
        return "0".to_string();
    };
    let text = String::from_utf8_lossy(raw);
    let mut parts = text.splitn(3, ':');
    match (parts.next(), parts.next()) {
        (Some(epoch), Some(n)) => format!("{epoch}:{n}"),
        _ => text.into_owned(),
    }
}

/// The next stored revision after `raw` (`<epoch>:<n>:<nonce>`): the same epoch with `n + 1`, or a
/// fresh random epoch when the site has no (readable) revision — so a deleted-and-recreated site
/// never reuses a tag — and a fresh random nonce.
fn next_site_revision(raw: Option<&[u8]>) -> Vec<u8> {
    let current = raw
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .and_then(|text| {
            let mut parts = text.split(':');
            let epoch = parts.next()?;
            let n: u64 = parts.next()?.parse().ok()?;
            (!epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| (epoch.to_string(), n))
        });
    let (epoch, n) = current.unwrap_or_else(|| (random_hex(8), 0));
    format!("{epoch}:{}:{}", n.saturating_add(1), random_hex(8)).into_bytes()
}

fn random_hex(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    getrandom::getrandom(&mut bytes).expect("system RNG");
    hex::encode(bytes)
}

/// Who authorizes on-demand certificate issuance for a host
/// ([`DeployStore::host_issuance_authority`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IssuanceAuthority {
    /// The project that owns the host.
    pub project: String,
    /// The site the host is attached to.
    pub site: String,
    /// The verified name that covers the host: the host itself (an exact verified record), or the
    /// DNS-verified ancestor zone.
    pub zone: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ObjectMeta;
    use crate::config::DeployConfig;

    /// A project under a reserved internal-DNS label is found whether it exists as an entity or
    /// only as records under its name (keys), and nothing is reported for an ordinary store.
    #[tokio::test]
    async fn a_project_under_a_reserved_label_is_found_by_entity_or_keys() {
        let kv = Arc::new(crate::kv::MemoryKv::new());
        let deploy = DeployStore::new(Arc::new(NullStorage), kv.clone());
        assert!(deploy.reserved_label_projects().await.unwrap().is_empty());
        kv.put("project/acme/site/web", b"x".to_vec())
            .await
            .unwrap();
        assert!(deploy.reserved_label_projects().await.unwrap().is_empty());
        // Records only (no project entity): still found.
        kv.put("project/shared/compute/web", b"x".to_vec())
            .await
            .unwrap();
        assert_eq!(
            deploy.reserved_label_projects().await.unwrap(),
            vec!["shared"]
        );
    }

    /// A KV that runs a queued hook (another node's write) just before this node's next conditional
    /// batch — i.e. after this node read the site's state and computed its write, before it commits.
    struct Interleave {
        inner: Arc<crate::kv::MemoryKv>,
        hooks: std::sync::Mutex<Vec<futures::future::BoxFuture<'static, ()>>>,
        disarm_guard: bool,
    }

    #[async_trait::async_trait]
    impl KvStore for Interleave {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.inner.get(key).await
        }
        async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), crate::kv::KvError> {
            self.inner.put(key, value).await
        }
        async fn delete(&self, key: &str) -> Result<(), crate::kv::KvError> {
            self.inner.delete(key).await
        }
        async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, crate::kv::KvError> {
            self.inner.list_prefix(prefix).await
        }
        async fn write_batch(&self, ops: Vec<WriteOp>) -> Result<(), crate::kv::KvError> {
            self.inner.write_batch(ops).await
        }
        fn atomic_batch_if(&self) -> bool {
            true
        }
        async fn write_batch_if(
            &self,
            guards: &[Guard],
            ops: Vec<WriteOp>,
        ) -> Result<bool, crate::kv::KvError> {
            let hook = self.hooks.lock().unwrap().pop();
            if let Some(hook) = hook {
                hook.await;
            }
            if self.disarm_guard {
                // MUTATION seam: commit without the guard (the pre-0.79 shape).
                self.inner.write_batch(ops).await?;
                return Ok(true);
            }
            self.inner.write_batch_if(guards, ops).await
        }
    }

    fn interleaved(shared: &Arc<crate::kv::MemoryKv>) -> Arc<Interleave> {
        Arc::new(Interleave {
            inner: shared.clone(),
            hooks: std::sync::Mutex::new(Vec::new()),
            disarm_guard: std::env::var("BOATRAMP_SITE_WRITE_MUTATION").as_deref()
                == Ok("unguarded"),
        })
    }

    /// GATE (the review's interleaving) — two control-plane nodes (two stores, two claim locks, one
    /// shared KV) holding the SAME `If-Match` tag: node B reads and computes its write, node A's
    /// write lands, then B commits. B must not also commit (412), and A's update stays.
    #[tokio::test]
    async fn if_match_is_atomic_across_two_writers() {
        let shared = Arc::new(crate::kv::MemoryKv::new());
        let node_a = DeployStore::new(Arc::new(NullStorage), shared.clone());
        let project = ProjectRef::DEFAULT;
        node_a
            .set_site_config(project, "web", &SiteConfig::default())
            .await
            .unwrap();
        let (current, revision) = node_a
            .site_config_and_revision(project, "web")
            .await
            .unwrap();
        let tag = site_config_etag(&current.unwrap_or_default(), &revision);
        let mut from_a = SiteConfig::default();
        from_a.access.trusted_proxies = vec!["10.0.0.0/8".into()];
        let mut from_b = SiteConfig::default();
        from_b.access.trusted_proxies = vec!["192.168.0.0/16".into()];
        let interleave = interleaved(&shared);
        let node_b = DeployStore::new(Arc::new(NullStorage), interleave.clone());
        let a_result = Arc::new(std::sync::Mutex::new(None));
        {
            let (node_a, from_a, tag, a_result) = (
                node_a.clone(),
                from_a.clone(),
                tag.clone(),
                a_result.clone(),
            );
            interleave.hooks.lock().unwrap().push(Box::pin(async move {
                let r = node_a
                    .set_site_config_cooperative_if_match(
                        project,
                        "web",
                        &from_a,
                        &BTreeMap::new(),
                        &tag,
                    )
                    .await;
                *a_result.lock().unwrap() = Some(r.is_ok());
            }));
        }
        let b = node_b
            .set_site_config_cooperative_if_match(project, "web", &from_b, &BTreeMap::new(), &tag)
            .await;
        assert_eq!(*a_result.lock().unwrap(), Some(true), "node A commits");
        assert!(
            matches!(b, Err(DeployError::PreconditionFailed(_))),
            "node B, holding the same tag, must not also commit: {b:?}"
        );
        let stored = node_a
            .get_site_config(project, "web")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.access.trusted_proxies, from_a.access.trusted_proxies);
        // An unconditional write from either node also invalidates outstanding tags.
        let (current, revision) = node_a
            .site_config_and_revision(project, "web")
            .await
            .unwrap();
        let fresh = site_config_etag(&current.unwrap_or_default(), &revision);
        node_b
            .set_site_config(project, "web", &stored)
            .await
            .unwrap();
        assert!(matches!(
            node_a
                .set_site_config_cooperative_if_match(
                    project,
                    "web",
                    &from_b,
                    &BTreeMap::new(),
                    &fresh
                )
                .await,
            Err(DeployError::PreconditionFailed(_))
        ));
    }

    /// GATE — an UNCONDITIONAL read-modify-write can't lose a concurrent update either: node B
    /// computes its egress-overlay edit, node A's edit (another workload) lands in between, and B's
    /// commit then loses its guard and recomputes from the newer config — both edits survive.
    #[tokio::test]
    async fn an_unconditional_edit_recomputes_over_a_concurrent_write() {
        let shared = Arc::new(crate::kv::MemoryKv::new());
        let node_a = DeployStore::new(Arc::new(NullStorage), shared.clone());
        let project = ProjectRef::DEFAULT;
        node_a
            .set_site_config(project, "web", &SiteConfig::default())
            .await
            .unwrap();
        let interleave = interleaved(&shared);
        let node_b = DeployStore::new(Arc::new(NullStorage), interleave.clone());
        {
            let node_a = node_a.clone();
            interleave.hooks.lock().unwrap().push(Box::pin(async move {
                node_a
                    .update_handlers_egress_overlay(project, "web", "a", vec!["a.example".into()])
                    .await
                    .unwrap();
            }));
        }
        node_b
            .update_handlers_egress_overlay(project, "web", "b", vec!["b.example".into()])
            .await
            .unwrap();
        let stored = node_a
            .get_site_config(project, "web")
            .await
            .unwrap()
            .unwrap();
        let egress = &stored.handlers.unwrap().egress_allow;
        assert_eq!(
            egress.get("a"),
            Some(&vec!["a.example".to_string()]),
            "A's edit survives"
        );
        assert_eq!(
            egress.get("b"),
            Some(&vec!["b.example".to_string()]),
            "B's edit lands"
        );
    }

    /// GATE — a cross-node domain-claim race: two sites on two nodes claim the same host; the
    /// second commit's guard (the host key at the value it read) fails, its recompute sees the host
    /// taken, and it is refused — never two owners, never last-writer-wins.
    #[tokio::test]
    async fn a_cross_node_domain_claim_race_has_one_owner() {
        let shared = Arc::new(crate::kv::MemoryKv::new());
        let node_a = DeployStore::new(Arc::new(NullStorage), shared.clone());
        let interleave = interleaved(&shared);
        let node_b = DeployStore::new(Arc::new(NullStorage), interleave.clone());
        let project = ProjectRef::DEFAULT;
        let claim = |site_primary: &str| {
            let mut config = SiteConfig::default();
            config.domains.primary = Some(site_primary.to_string());
            config
        };
        {
            let node_a = node_a.clone();
            let config = claim("shop.example");
            interleave.hooks.lock().unwrap().push(Box::pin(async move {
                node_a
                    .set_site_config(project, "alpha", &config)
                    .await
                    .unwrap();
            }));
        }
        let b = node_b
            .set_site_config(project, "beta", &claim("shop.example"))
            .await;
        assert!(
            matches!(b, Err(DeployError::Conflict(ref m)) if m.contains("already attached")),
            "the second claimer is refused: {b:?}"
        );
        let owner = node_a
            .resolve_site_by_host("shop.example")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(owner.site, "alpha");
    }

    /// GATE (retry safety) — a conditional batch that COMMITTED but whose response reports a lost
    /// guard (a forwarded write retried after a transport error: the duplicate apply fails its own
    /// guard) is recognized by the revision's per-write nonce and reported as success — not as a
    /// spurious 412 / 409.
    #[tokio::test]
    async fn a_write_that_landed_behind_a_lost_guard_response_is_success() {
        struct DuplicateApply(Arc<crate::kv::MemoryKv>);
        #[async_trait::async_trait]
        impl KvStore for DuplicateApply {
            async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
                self.0.get(key).await
            }
            async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), crate::kv::KvError> {
                self.0.put(key, value).await
            }
            async fn delete(&self, key: &str) -> Result<(), crate::kv::KvError> {
                self.0.delete(key).await
            }
            async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, crate::kv::KvError> {
                self.0.list_prefix(prefix).await
            }
            async fn write_batch(&self, ops: Vec<WriteOp>) -> Result<(), crate::kv::KvError> {
                self.0.write_batch(ops).await
            }
            async fn write_batch_if(
                &self,
                guards: &[Guard],
                ops: Vec<WriteOp>,
            ) -> Result<bool, crate::kv::KvError> {
                // The first apply commits; the retried duplicate is what answers.
                assert!(self.0.write_batch_if(guards, ops.clone()).await?);
                self.0.write_batch_if(guards, ops).await
            }
        }
        let shared = Arc::new(crate::kv::MemoryKv::new());
        let store = DeployStore::new(
            Arc::new(NullStorage),
            Arc::new(DuplicateApply(shared.clone())),
        );
        let project = ProjectRef::DEFAULT;
        store
            .set_site_config(project, "web", &SiteConfig::default())
            .await
            .unwrap();
        let (current, revision) = store
            .site_config_and_revision(project, "web")
            .await
            .unwrap();
        let tag = site_config_etag(&current.unwrap_or_default(), &revision);
        let mut next = SiteConfig::default();
        next.access.trusted_proxies = vec!["10.0.0.0/8".into()];
        store
            .set_site_config_cooperative_if_match(project, "web", &next, &BTreeMap::new(), &tag)
            .await
            .expect("the write landed: success, not a precondition failure");
        let stored = store
            .get_site_config(project, "web")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.access.trusted_proxies, next.access.trusted_proxies);
    }

    /// GATE (L3) — a write releases a domain-index entry only if this site holds it: when the
    /// stored config still names a host that another site holds now (a stale config), neither a
    /// config write nor the site's delete removes the other site's entry.
    #[tokio::test]
    async fn releasing_a_domain_never_frees_another_sites_entry() {
        let kv = Arc::new(crate::kv::MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let project = ProjectRef::DEFAULT;
        let mut stale = SiteConfig::default();
        stale.domains.primary = Some("shop.example".into());
        store
            .set_site_config(project, "alpha", &stale)
            .await
            .unwrap();
        // The index entry now belongs to another site (e.g. repaired out of band).
        let beta = DomainOwner::new("default", "beta").to_bytes();
        kv.put(&keys::domain("shop.example"), beta.clone())
            .await
            .unwrap();
        // alpha drops the host from its config: beta's entry survives.
        store
            .set_site_config(project, "alpha", &SiteConfig::default())
            .await
            .unwrap();
        assert_eq!(
            kv.get(&keys::domain("shop.example")).await.unwrap(),
            Some(beta.clone())
        );
        // Same for alpha's delete, with the stale config still naming it.
        store
            .set_site_config(project, "alpha", &SiteConfig::default())
            .await
            .unwrap();
        kv.put(
            &keys::domain("shop.example"),
            DomainOwner::new("default", "alpha").to_bytes(),
        )
        .await
        .unwrap();
        store
            .set_site_config(project, "alpha", &stale)
            .await
            .unwrap();
        kv.put(&keys::domain("shop.example"), beta.clone())
            .await
            .unwrap();
        store.delete_site(project, "alpha").await.unwrap();
        assert_eq!(
            kv.get(&keys::domain("shop.example")).await.unwrap(),
            Some(beta)
        );
    }

    /// The revision tag: a fresh random epoch for a site with none (so a deleted-and-recreated site
    /// never reissues an old tag), `n` counting up within it, and a per-write nonce kept out of the
    /// public tag.
    #[tokio::test]
    async fn a_recreated_site_never_reuses_a_tag() {
        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(crate::kv::MemoryKv::new()));
        let project = ProjectRef::DEFAULT;
        let config = SiteConfig::default();
        store
            .set_site_config(project, "web", &config)
            .await
            .unwrap();
        let (_, first) = store
            .site_config_and_revision(project, "web")
            .await
            .unwrap();
        store
            .set_site_config(project, "web", &config)
            .await
            .unwrap();
        let (_, second) = store
            .site_config_and_revision(project, "web")
            .await
            .unwrap();
        let (epoch, n) = first.split_once(':').unwrap();
        assert_eq!(n, "1");
        assert_eq!(second, format!("{epoch}:2"), "same epoch, next n, no nonce");
        store.delete_site(project, "web").await.unwrap();
        store
            .set_site_config(project, "web", &config)
            .await
            .unwrap();
        let (_, recreated) = store
            .site_config_and_revision(project, "web")
            .await
            .unwrap();
        assert!(recreated.ends_with(":1"));
        assert_ne!(recreated, first, "a new epoch, so the old tag can't match");
    }

    /// The per-project guest-log redaction setting round-trips through the deploy store, is
    /// project-scoped, and clears back to absent (the node-default shape). An absent record
    /// reads as `None`, which the reconcile treats as not-opted-out (redaction follows the
    /// node default) — the secure back-compat default.
    #[tokio::test]
    async fn project_log_redaction_roundtrips_and_is_project_scoped() {
        use crate::compute::ProjectLogRedaction;
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let acme = ProjectRef::new("acme");
        let other = ProjectRef::new("other");

        // Absent ⇒ None (back-compat: redaction follows the node default).
        assert_eq!(store.get_project_log_redaction(acme).await.unwrap(), None);

        // Set an opt-out for `acme` only.
        store
            .set_project_log_redaction(acme, &ProjectLogRedaction { opt_out: true })
            .await
            .unwrap();
        assert_eq!(
            store.get_project_log_redaction(acme).await.unwrap(),
            Some(ProjectLogRedaction { opt_out: true })
        );
        // Another project is unaffected (per-project, never cross-tenant).
        assert_eq!(store.get_project_log_redaction(other).await.unwrap(), None);

        // Clearing reverts to the node default (absent), idempotently.
        store.clear_project_log_redaction(acme).await.unwrap();
        assert_eq!(store.get_project_log_redaction(acme).await.unwrap(), None);
        store.clear_project_log_redaction(acme).await.unwrap();
    }

    /// PLAN-egress-runtime-authz #12 Surface 2: `update_handlers_egress_overlay` is a per-workload,
    /// lock-atomic replace-set — round-trips through `effective_egress_allowlist`, de-registers on an
    /// empty set, and (refinement #1) CONVERGES two concurrent DIFFERENT-workload writes (both land —
    /// no last-writer-wins clobber of a sibling key).
    #[tokio::test]
    async fn update_handlers_egress_overlay_replace_set_roundtrip_and_converges() {
        use crate::kv::MemoryKv;
        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let p = ProjectRef::new("acme");

        // REGISTER (replace-set) a host for workload `/fetch`.
        store
            .update_handlers_egress_overlay(p, "web", "/fetch", vec!["imap.gstruct.com:993".into()])
            .await
            .unwrap();
        let cfg = store.get_site_config(p, "web").await.unwrap().unwrap();
        let h = cfg.handlers.as_ref().unwrap();
        // ROUND-TRIP: the dispatch union reads exactly what was registered, scoped to `/fetch`.
        assert_eq!(
            h.effective_egress_allowlist("/fetch", &[]),
            vec!["imap.gstruct.com:993".to_string()],
            "a self-registered host is live for its OWN workload's next dial"
        );
        assert!(
            h.effective_egress_allowlist("/other", &[]).is_empty(),
            "the write is scoped to /fetch only — a sibling workload sees nothing"
        );

        // DE-REGISTER (empty set) clears the entry.
        store
            .update_handlers_egress_overlay(p, "web", "/fetch", vec![])
            .await
            .unwrap();
        let cfg = store.get_site_config(p, "web").await.unwrap().unwrap();
        assert!(
            cfg.handlers
                .as_ref()
                .is_none_or(|h| !h.egress_allow.contains_key("/fetch")),
            "an empty set de-registers the workload's overlay"
        );

        // CONVERGENCE: two concurrent self-registers for DIFFERENT workloads both land (the lock-atomic
        // RMW reads the sibling's result inside the critical section — no clobber).
        let (a, b) = tokio::join!(
            store.update_handlers_egress_overlay(p, "web", "/a", vec!["a.example:993".into()]),
            store.update_handlers_egress_overlay(p, "web", "/b", vec!["b.example:993".into()]),
        );
        a.unwrap();
        b.unwrap();
        let cfg = store.get_site_config(p, "web").await.unwrap().unwrap();
        let h = cfg.handlers.as_ref().unwrap();
        assert_eq!(
            h.effective_egress_allowlist("/a", &[]),
            vec!["a.example:993".to_string()]
        );
        assert_eq!(
            h.effective_egress_allowlist("/b", &[]),
            vec!["b.example:993".to_string()]
        );
    }

    /// PLAN-egress-runtime-authz #12 review LOW-3: the control-plane put precondition —
    /// `set_site_config_cooperative_if_egress_unchanged` writes ONLY if the stored overlay still
    /// equals what the caller's authz decision was made against; a concurrent overlay change in the
    /// read→write window yields `Conflict` instead of a silent clobber / stale-authz write.
    #[tokio::test]
    async fn set_site_config_if_egress_unchanged_precondition() {
        use crate::config::{HandlersSiteConfig, SiteConfig};
        use crate::kv::MemoryKv;
        use std::collections::BTreeMap;
        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let p = ProjectRef::new("acme");
        let cfg = |overlay: &[(&str, &[&str])]| SiteConfig {
            handlers: Some(
                HandlersSiteConfig::builder()
                    .enabled(true)
                    .egress_allow(
                        overlay
                            .iter()
                            .map(|(k, hs)| {
                                (k.to_string(), hs.iter().map(ToString::to_string).collect())
                            })
                            .collect(),
                    )
                    .build(),
            ),
            ..Default::default()
        };

        // Seed the stored overlay = {fetch: [x]}.
        store
            .set_site_config(p, "web", &cfg(&[("fetch", &["x:993"])]))
            .await
            .unwrap();

        // A write whose precondition MATCHES the stored overlay lands.
        let mut expected: BTreeMap<String, Vec<String>> = BTreeMap::new();
        expected.insert("fetch".into(), vec!["x:993".into()]);
        store
            .set_site_config_cooperative_if_egress_unchanged(
                p,
                "web",
                &cfg(&[("fetch", &["x:993", "y:993"])]),
                &expected,
            )
            .await
            .expect("matching precondition ⇒ write lands");

        // A STALE precondition (stored is now {fetch:[x,y]}, we still claim {fetch:[x]}) ⇒ Conflict,
        // not a silent clobber of the concurrent edit.
        let err = store
            .set_site_config_cooperative_if_egress_unchanged(
                p,
                "web",
                &cfg(&[("fetch", &["z:993"])]),
                &expected,
            )
            .await
            .expect_err("stale precondition ⇒ Conflict");
        assert!(
            matches!(err, DeployError::Conflict(_)),
            "stale egress precondition ⇒ Conflict"
        );
    }

    // The cluster-uniform "does this site belong to this project?" probe backing the standalone-
    // function blob-upload mint binding: a site pointer exists after its config is written, is scoped
    // to its OWN project (a same-named site in another project does not satisfy the probe), and is
    // absent for a never-deployed name.
    #[tokio::test]
    async fn site_pointer_exists_is_project_scoped_and_reflects_deploys() {
        use crate::config::{HandlersSiteConfig, SiteConfig};
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let shop = ProjectRef::new("shop");
        let other = ProjectRef::new("other");

        let cfg = SiteConfig {
            handlers: Some(HandlersSiteConfig::builder().enabled(true).build()),
            ..Default::default()
        };

        // Nothing deployed yet ⇒ no pointer anywhere.
        assert!(
            !site_pointer_exists(kv.as_ref(), shop, "blog")
                .await
                .unwrap()
        );

        // Deploy `blog` in `shop` only.
        store.set_site_config(shop, "blog", &cfg).await.unwrap();

        // The pointer exists in `shop` …
        assert!(
            site_pointer_exists(kv.as_ref(), shop, "blog")
                .await
                .unwrap()
        );
        // … but NOT in a different project (project-scoped), and NOT for another site name.
        assert!(
            !site_pointer_exists(kv.as_ref(), other, "blog")
                .await
                .unwrap(),
            "a site pointer must be scoped to its own project"
        );
        assert!(
            !site_pointer_exists(kv.as_ref(), shop, "unknown")
                .await
                .unwrap(),
            "a never-deployed site name has no pointer"
        );
    }

    // v0.4.23 claim-guard regression fix: a context-bearing host must not 409 its OWN cooperative
    // re-apply (ownership is `(project, site)`; the context tag is metadata), while a genuine
    // cross-site claim of the same host still 409s.
    #[tokio::test]
    async fn claim_guard_compares_ownership_not_the_context_tag() {
        use crate::config::{DomainConfig, SiteConfig};
        use crate::domain_verify::VerificationMethod;
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let portal = SiteName::new("portal");
        // shop.example.com is a real attached (verified) alias — the shape the oracle preserves.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &portal,
                "shop.example.com",
                VerificationMethod::Http,
                0,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &portal, "shop.example.com")
            .await
            .unwrap();

        // 1) Attach shop.example.com to `portal` WITH a tenant context tag (a guest-style write).
        let with_ctx = SiteConfig {
            domains: DomainConfig {
                primary: Some("portal.example.com".into()),
                aliases: vec!["shop.example.com".into()],
                contexts: [("shop.example.com".to_string(), "ten_A".to_string())]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .set_site_config_cooperative(ProjectRef::DEFAULT, "portal", &with_ctx)
            .await
            .unwrap();
        // The tag reached the routing index.
        let owner = store
            .resolve_site_by_host("shop.example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(owner.site, "portal");
        assert_eq!(owner.context.as_deref(), Some("ten_A"));

        // 2) A later cooperative apply that declares ONLY the wildcard must SUCCEED (no 409, the
        //    v0.4.22 regression) and leave the context-wired verified alias intact.
        let wildcard_only = SiteConfig {
            domains: DomainConfig {
                primary: Some("portal.example.com".into()),
                wildcards: vec!["*.portal.example.com".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .set_site_config_cooperative(ProjectRef::DEFAULT, "portal", &wildcard_only)
            .await
            .expect("a context-wired host's own re-apply must not 409");
        let cfg = store
            .get_site_config(ProjectRef::DEFAULT, "portal")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            cfg.domains
                .contexts
                .get("shop.example.com")
                .map(String::as_str),
            Some("ten_A"),
            "the context survives an apply that doesn't mention it"
        );
        let owner2 = store
            .resolve_site_by_host("shop.example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(owner2.context.as_deref(), Some("ten_A"));

        // 3) A DIFFERENT site claiming shop.example.com still 409s (real hijack still guarded).
        let steal = SiteConfig {
            domains: DomainConfig {
                aliases: vec!["shop.example.com".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let err = store
            .set_site_config_cooperative(ProjectRef::DEFAULT, "other", &steal)
            .await;
        assert!(
            matches!(err, Err(DeployError::Conflict(_))),
            "a cross-site claim of an owned host must still 409: {err:?}"
        );
    }

    // v0.4.23 contexts store: per-host tenant tags live OUTSIDE the content-addressed config blob;
    // a cooperative apply that doesn't mention them can't wipe them (union-never-clobber), reads
    // overlay them back, and `remove_site_context` (the `domain rm` path) is the explicit removal.
    #[tokio::test]
    async fn contexts_live_in_their_own_store() {
        use crate::config::{DomainConfig, SiteConfig};
        use crate::kv::{KvStore, MemoryKv};

        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let cfg = SiteConfig {
            domains: DomainConfig {
                primary: Some("shop.example.com".into()),
                contexts: [("shop.example.com".to_string(), "ten_A".to_string())]
                    .into_iter()
                    .collect(),
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .set_site_config_cooperative(ProjectRef::DEFAULT, "portal", &cfg)
            .await
            .unwrap();

        // The authoritative store holds the tag; the read path overlays it back (round-trip).
        assert_eq!(
            store
                .get_site_contexts(ProjectRef::DEFAULT, "portal")
                .await
                .unwrap()
                .and_then(|m| m.get("shop.example.com").cloned())
                .as_deref(),
            Some("ten_A")
        );
        // The persisted BLOB is declarative-only — contexts are stripped from it (the pointer names
        // a blob whose JSON contains no context tag).
        let hash = kv
            .get(&keys::site_pointer(ProjectRef::DEFAULT, "portal"))
            .await
            .unwrap()
            .unwrap();
        let blob = kv
            .get(&keys::site_config_blob(&String::from_utf8_lossy(&hash)))
            .await
            .unwrap()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&blob).contains("ten_A"),
            "the context tag must not be embedded in the content-addressed config blob"
        );

        // A cooperative apply that names NO contexts leaves the runtime tag intact.
        let apply_no_ctx = SiteConfig {
            domains: DomainConfig {
                primary: Some("shop.example.com".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .set_site_config_cooperative(ProjectRef::DEFAULT, "portal", &apply_no_ctx)
            .await
            .unwrap();
        assert_eq!(
            store
                .resolve_site_by_host("shop.example.com")
                .await
                .unwrap()
                .unwrap()
                .context
                .as_deref(),
            Some("ten_A"),
            "an apply omitting the context must not wipe it"
        );

        // `domain rm` (remove_site_context) is the explicit removal: the tag is gone from the store
        // and the routing index no longer carries it (the host still resolves, now untagged).
        assert!(
            store
                .remove_site_context(ProjectRef::DEFAULT, "portal", "shop.example.com")
                .await
                .unwrap()
        );
        assert!(
            store
                .get_site_contexts(ProjectRef::DEFAULT, "portal")
                .await
                .unwrap()
                .map(|m| m.is_empty())
                .unwrap_or(true)
        );
        assert_eq!(
            store
                .resolve_site_by_host("shop.example.com")
                .await
                .unwrap()
                .unwrap()
                .context,
            None,
            "after removal the routing index carries no tenant tag"
        );
    }

    // v0.4.23 aliases ownership oracle: on a cooperative apply, a stored alias that is a VERIFIED
    // (attached) domain survives even when the incoming config omits it; once its verification is
    // removed (`domain rm`), a later apply that omits it prunes it (declarative-authoritative).
    #[tokio::test]
    async fn aliases_oracle_keeps_verified_prunes_unverified_on_omit() {
        use crate::config::{DomainConfig, SiteConfig};
        use crate::domain_verify::VerificationMethod;
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let site = SiteName::new("portal");
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &site,
                "attached.example.com",
                VerificationMethod::Http,
                0,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &site, "attached.example.com")
            .await
            .unwrap();
        let base = |aliases: Vec<String>| SiteConfig {
            domains: DomainConfig {
                primary: Some("portal.example.com".into()),
                aliases,
                ..Default::default()
            },
            ..Default::default()
        };

        // The verified alias is present.
        store
            .set_site_config_cooperative(
                ProjectRef::DEFAULT,
                "portal",
                &base(vec!["attached.example.com".into()]),
            )
            .await
            .unwrap();
        // An apply that OMITS it keeps it (verified ⇒ attached ⇒ owned by the domain lifecycle).
        store
            .set_site_config_cooperative(ProjectRef::DEFAULT, "portal", &base(vec![]))
            .await
            .unwrap();
        assert!(
            store
                .get_site_config(ProjectRef::DEFAULT, "portal")
                .await
                .unwrap()
                .unwrap()
                .domains
                .aliases
                .contains(&"attached.example.com".to_string()),
            "a verified/attached alias survives an apply that omits it"
        );

        // Drop its verification (the `domain rm` half), then an omitting apply PRUNES it.
        store
            .remove_domain_verification(ProjectRef::DEFAULT, &site, "attached.example.com")
            .await
            .unwrap();
        store
            .set_site_config_cooperative(ProjectRef::DEFAULT, "portal", &base(vec![]))
            .await
            .unwrap();
        assert!(
            !store
                .get_site_config(ProjectRef::DEFAULT, "portal")
                .await
                .unwrap()
                .unwrap()
                .domains
                .aliases
                .contains(&"attached.example.com".to_string()),
            "an unverified declared alias prunes on an omitting apply (declarative-authoritative)"
        );
    }

    // Control-plane robustness invariant: a cooperative apply must NEVER strand a verified/attached
    // live domain. Both a verified PRIMARY and a verified WILDCARD survive an apply whose config
    // names NEITHER — the incident shape (a `boatramp apply` from a config file that never lists the
    // out-of-band-attached live domains). Before the fix only a verified ALIAS was preserved (see
    // `aliases_oracle_keeps_verified_prunes_unverified_on_omit`), so an omitting apply dropped the
    // primary/wildcard routing index and the host served the verification placeholder — the API down.
    #[tokio::test]
    async fn cooperative_apply_keeps_verified_primary_and_wildcard_on_omit() {
        use crate::config::{DomainConfig, SiteConfig};
        use crate::domain_verify::VerificationMethod;
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let site = SiteName::new("portal");

        // Attach a verified primary (the first attach becomes the primary) and a DNS-verified
        // wildcard — both live, ownership-verified domains attached via the domain lifecycle.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &site,
                "live.example.com",
                VerificationMethod::Http,
                0,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &site, "live.example.com")
            .await
            .unwrap();
        store
            .attach_verified_domain(ProjectRef::DEFAULT, &site, "live.example.com")
            .await
            .unwrap();
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &site,
                "*.exampleorg.com",
                VerificationMethod::Dns,
                0,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &site, "*.exampleorg.com")
            .await
            .unwrap();
        store
            .attach_verified_domain(ProjectRef::DEFAULT, &site, "*.exampleorg.com")
            .await
            .unwrap();

        // The primary is stored as `domains.primary`; both route before the apply.
        assert_eq!(
            store
                .get_site_config(ProjectRef::DEFAULT, "portal")
                .await
                .unwrap()
                .unwrap()
                .domains
                .primary
                .as_deref(),
            Some("live.example.com")
        );
        for host in ["live.example.com", "t1.exampleorg.com"] {
            assert_eq!(
                store
                    .resolve_site_by_host(host)
                    .await
                    .unwrap()
                    .map(|o| o.site)
                    .as_deref(),
                Some("portal")
            );
        }

        // A declarative apply whose config names NEITHER domain (empty `domains`) — the shape a
        // tenant's `apply` from a file that omits the out-of-band-attached hosts produces.
        let omitting = SiteConfig {
            domains: DomainConfig::default(),
            ..Default::default()
        };
        store
            .set_site_config_cooperative(ProjectRef::DEFAULT, "portal", &omitting)
            .await
            .unwrap();

        // Both STILL serve — neither verified host was stranded by the omitting apply.
        assert_eq!(
            store
                .resolve_site_by_host("live.example.com")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("portal"),
            "a verified PRIMARY survives an apply that omits it (never stranded)"
        );
        assert_eq!(
            store
                .resolve_site_by_host("t1.exampleorg.com")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("portal"),
            "a verified WILDCARD survives an apply that omits it (never stranded)"
        );
    }

    // SECURITY REGRESSION GATE (the counterpart to the omit-preserves test above): a deliberate
    // `boatramp domain rm` — the server-atomic `detach_domain` — MUST actually detach: the host is
    // gone from routing AND its verification record removed. The two cases must diverge: a cooperative
    // `apply` that OMITS a still-verified host keeps it (the test above); a detach drops it (this one).
    // Finding reproduction: `detach_domain` writes the stripped config NON-cooperatively; flip that to
    // cooperative and the still-present verification re-adds the host (the exact pre-fix `domain rm`
    // bug: PUT-cooperative-then-remove-verification left the host routing-but-unverified) — this test
    // then fails on the routing assertions.
    #[tokio::test]
    async fn domain_rm_detaches_host_and_removes_verification() {
        use crate::domain_verify::VerificationMethod;
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let site = SiteName::new("portal");

        // Attach a verified primary + a DNS-verified wildcard.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &site,
                "live.example.com",
                VerificationMethod::Http,
                0,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &site, "live.example.com")
            .await
            .unwrap();
        store
            .attach_verified_domain(ProjectRef::DEFAULT, &site, "live.example.com")
            .await
            .unwrap();
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &site,
                "*.exampleorg.com",
                VerificationMethod::Dns,
                0,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &site, "*.exampleorg.com")
            .await
            .unwrap();
        store
            .attach_verified_domain(ProjectRef::DEFAULT, &site, "*.exampleorg.com")
            .await
            .unwrap();
        // Both route, both verified.
        assert_eq!(
            store
                .resolve_site_by_host("live.example.com")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("portal")
        );
        assert_eq!(
            store
                .resolve_site_by_host("t1.exampleorg.com")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("portal")
        );

        // `domain rm` the primary.
        let changed = store
            .detach_domain(ProjectRef::DEFAULT, &site, "live.example.com")
            .await
            .unwrap();
        assert!(
            changed,
            "detaching an attached+verified host reports a change"
        );
        // Gone from routing AND unverified — no re-persist, no unverified-but-routing leftover.
        assert_eq!(
            store
                .resolve_site_by_host("live.example.com")
                .await
                .unwrap()
                .map(|o| o.site),
            None,
            "domain rm actually detaches the host from routing"
        );
        assert!(
            !store
                .is_domain_verified(ProjectRef::DEFAULT, &site, "live.example.com")
                .await
                .unwrap(),
            "domain rm removes the ownership-verification record"
        );
        // The wildcard is independent — still attached + routing after the primary's detach.
        assert_eq!(
            store
                .resolve_site_by_host("t1.exampleorg.com")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("portal"),
            "detaching one host leaves the site's other verified hosts serving"
        );

        // `domain rm` the wildcard too.
        store
            .detach_domain(ProjectRef::DEFAULT, &site, "*.exampleorg.com")
            .await
            .unwrap();
        assert_eq!(
            store
                .resolve_site_by_host("t1.exampleorg.com")
                .await
                .unwrap()
                .map(|o| o.site),
            None,
            "domain rm detaches a wildcard from routing"
        );
        assert!(
            !store
                .is_domain_verified(ProjectRef::DEFAULT, &site, "*.exampleorg.com")
                .await
                .unwrap(),
            "domain rm removes the wildcard's verification record"
        );
        // Detaching an absent host is an idempotent no-op (false = nothing changed).
        assert!(
            !store
                .detach_domain(ProjectRef::DEFAULT, &site, "live.example.com")
                .await
                .unwrap(),
            "re-detaching an already-gone host changes nothing"
        );
    }

    fn entry(hash: &str) -> FileEntry {
        FileEntry {
            hash: hash.to_string(),
            size: 0,
            content_type: None,
            variants: BTreeMap::new(),
        }
    }

    #[test]
    fn manifest_id_is_deterministic() {
        let mut a = Manifest::default();
        a.files.insert("index.html".into(), entry("aa"));
        a.files.insert("style.css".into(), entry("bb"));

        let mut b = Manifest::default();
        // Insertion order differs; id must not.
        b.files.insert("style.css".into(), entry("bb"));
        b.files.insert("index.html".into(), entry("aa"));

        assert_eq!(a.id().unwrap(), b.id().unwrap());
    }

    #[test]
    fn manifest_carries_schema_version_and_reads_legacy() {
        // New manifests are stamped with the current version.
        let manifest = Manifest::default();
        assert_eq!(manifest.version, crate::SCHEMA_VERSION);
        assert!(manifest.to_bytes().unwrap().starts_with(b"{\"version\":1"));

        // A version-less document (pre-field) still reads as v1.
        let legacy = br#"{"files":{},"config":{}}"#;
        assert_eq!(Manifest::from_bytes(legacy).unwrap().version, 1);
    }

    #[test]
    fn directory_index_fallback() {
        let mut m = Manifest::default();
        m.files.insert("index.html".into(), entry("root"));
        m.files.insert("blog/index.html".into(), entry("blog"));

        assert_eq!(lookup(&m, "").unwrap().hash, "root");
        assert_eq!(lookup(&m, "/").unwrap().hash, "root");
        assert_eq!(lookup(&m, "blog").unwrap().hash, "blog");
        assert_eq!(lookup(&m, "blog/").unwrap().hash, "blog");
        assert!(lookup(&m, "missing.html").is_none());
    }

    /// A do-nothing blob backend, so we can exercise the KV-only site-config and
    /// host-routing logic without a real `Storage`.
    pub(super) struct NullStorage;

    #[async_trait::async_trait]
    impl Storage for NullStorage {
        async fn get(&self, _: &str) -> Result<GetObject, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn get_range(
            &self,
            _: &str,
            _: u64,
            _: Option<u64>,
        ) -> Result<GetObject, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn put(
            &self,
            _: &str,
            _: ByteStream,
            _: PutMeta,
        ) -> Result<ObjectMeta, StorageError> {
            Err(StorageError::unsupported("null"))
        }
        async fn head(&self, _: &str) -> Result<ObjectMeta, StorageError> {
            Err(StorageError::NotFound(String::new()))
        }
        async fn delete(&self, _: &str) -> Result<(), StorageError> {
            Ok(())
        }
        async fn list(&self, _: &str) -> Result<Vec<ObjectMeta>, StorageError> {
            Ok(Vec::new())
        }
    }

    /// An in-memory blob store, so a GC test can observe real blob deletion.
    #[derive(Default)]
    struct MemStorage {
        objects: Mutex<std::collections::HashMap<String, Vec<u8>>>,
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
            let size = bytes.len() as u64;
            let body: ByteStream =
                futures::stream::once(async move { Ok(bytes::Bytes::from(bytes)) }).boxed();
            Ok(GetObject {
                meta: ObjectMeta {
                    key: key.to_string(),
                    size: Some(size),
                    ..Default::default()
                },
                body,
            })
        }
        async fn get_range(
            &self,
            key: &str,
            _: u64,
            _: Option<u64>,
        ) -> Result<GetObject, StorageError> {
            self.get(key).await
        }
        async fn put(
            &self,
            key: &str,
            mut body: ByteStream,
            _: PutMeta,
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
                .keys()
                .filter(|k| k.starts_with(prefix))
                .map(|k| ObjectMeta {
                    key: k.clone(),
                    ..Default::default()
                })
                .collect())
        }
    }

    /// A single blob (`hash`) written to storage.
    fn once_bytes(b: &'static [u8]) -> ByteStream {
        futures::stream::once(async move { Ok(bytes::Bytes::from_static(b)) }).boxed()
    }

    /// A manifest referencing the given `(path, blob-hash)` files.
    fn manifest_with(files: &[(&str, &str)]) -> Manifest {
        let mut m = Manifest::default();
        for (path, hash) in files {
            m.files.insert(
                (*path).to_string(),
                FileEntry {
                    hash: (*hash).to_string(),
                    size: 1,
                    content_type: None,
                    variants: Default::default(),
                },
            );
        }
        m
    }

    /// PLAN-system-principal P2 — the deployer-class authority is bound to the per-(project, site)
    /// ACTIVATION by the verified actor, NOT the global content-addressed `DeployMeta`. This is the
    /// faithful gate for the cross-tenant escalation a content-keyed capture allowed (a Tenant
    /// activating a System-captured content id onto their own site). Proves: only a System activator
    /// confers system; a Tenant / unknown / cross-site / re-activation-of-the-same-id activator does
    /// NOT; and the record is per-(project, site), never shared by content.
    #[tokio::test]
    async fn activation_principal_is_per_site_and_fail_closed() {
        use crate::kv::MemoryKv;
        use crate::tenancy::PrincipalKind;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        // Two distinct content-addressed manifest ids (no blobs ⇒ activatable anywhere).
        let id = store.put_manifest(&empty_manifest(false)).await.unwrap();
        let id2 = store.put_manifest(&empty_manifest(true)).await.unwrap();
        assert_ne!(id, id2);
        let op = ProjectRef::new("operator");
        let attacker = ProjectRef::new("attacker");

        // A System·Admin activates it on the operator's site ⇒ that site is system FOR THAT id.
        store
            .activate_with_principal(op, "site", &id, Some(PrincipalKind::System))
            .await
            .unwrap();
        assert!(
            store
                .current_activator_is_system(op, "site", &id)
                .await
                .unwrap(),
            "a System activator confers system on ITS site (for the activated id)"
        );
        // N1 (TOCTOU guard): the class is bound to the EXACT id. A query for a DIFFERENT id — e.g. the
        // id a concurrent activation is moving away from — reads non-system, so the class is never
        // misapplied across deployments.
        assert!(
            !store
                .current_activator_is_system(op, "site", &id2)
                .await
                .unwrap(),
            "the System capture is bound to its deployment id — a different id is never system"
        );

        // THE EXPLOIT, now closed: the attacker activates the SAME (System-captured) content id onto
        // their OWN site as a Tenant. Their site must NOT be system — the class is per-site activation,
        // not a property of the shared content.
        store
            .activate_with_principal(attacker, "site", &id, Some(PrincipalKind::Tenant))
            .await
            .unwrap();
        assert!(
            !store
                .current_activator_is_system(attacker, "site", &id)
                .await
                .unwrap(),
            "a Tenant activating System-captured content gets NO system (cross-tenant escalation closed)"
        );
        // The operator's site is unaffected — no shared global key.
        assert!(
            store
                .current_activator_is_system(op, "site", &id)
                .await
                .unwrap(),
            "the operator's per-site capture is independent of another project's activation"
        );

        // A Tenant / unknown activator CLEARS a prior System capture on the SAME site (no stale
        // escalation): re-activating the same id as a non-system actor downgrades it.
        store
            .activate_with_principal(op, "site", &id, Some(PrincipalKind::Tenant))
            .await
            .unwrap();
        assert!(
            !store
                .current_activator_is_system(op, "site", &id)
                .await
                .unwrap(),
            "a Tenant re-activation of the same id OVERWRITES the prior System capture (fail closed)"
        );

        // The plain `activate` (unknown actor) and an un-activated site are both non-system.
        store.activate(op, "site", &id).await.unwrap();
        assert!(
            !store
                .current_activator_is_system(op, "site", &id)
                .await
                .unwrap(),
            "the classless `activate` clears the capture (fail closed)"
        );
        assert!(
            !store
                .current_activator_is_system(op, "never-activated", &id)
                .await
                .unwrap(),
            "an un-activated site is never system"
        );
        // CI anti-hollow marker (grepped by the mutation gate): reached ONLY when every assertion
        // above held. Each `BOATRAMP_SYSPRINCIPAL_MUTATION` (`content_keyed` / `skip_clear`) turns one
        // of them RED, so this line is never printed under a mutation.
        println!("SYSTEM PRINCIPAL ACTIVATION OK");
    }

    #[tokio::test]
    async fn function_storage_versioning_alias_rollback() {
        use crate::function::{Function, FunctionConfig, Lifecycle, Owner};
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        assert!(
            store
                .list_stored_functions(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .is_empty()
        );

        let mut f = Function::new(
            "resize",
            Owner::Project("acme".into()),
            "hashA",
            FunctionConfig::default(),
            Lifecycle::Independent,
            1,
        );
        store.put_function(ProjectRef::DEFAULT, &f).await.unwrap();
        assert_eq!(
            store
                .get_function(ProjectRef::DEFAULT, "resize")
                .await
                .unwrap()
                .unwrap()
                .active,
            "hashA"
        );
        assert_eq!(
            store
                .list_stored_functions(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .len(),
            1
        );

        // A new version + an alias, persisted and read back.
        f.upsert_version("hashB", Lifecycle::Independent, 2);
        f.set_alias("prod", "hashA").unwrap();
        store.put_function(ProjectRef::DEFAULT, &f).await.unwrap();
        let got = store
            .get_function(ProjectRef::DEFAULT, "resize")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.active, "hashB");
        assert_eq!(got.aliases.get("prod").map(String::as_str), Some("hashA"));

        // Delete is idempotent + reports prior existence.
        assert!(
            store
                .delete_function(ProjectRef::DEFAULT, "resize")
                .await
                .unwrap()
        );
        assert!(
            store
                .get_function(ProjectRef::DEFAULT, "resize")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !store
                .delete_function(ProjectRef::DEFAULT, "resize")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn delete_function_sweeps_the_whole_subtree_only_for_that_function() {
        use crate::function::keys as fk;
        use crate::kv::{KvStore, MemoryKv};

        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let proj = ProjectRef::new("acme");
        // Seed a function's meta + its whole subtree (version/alias/trigger/invocation)
        // + its separate metering record.
        for k in [
            fk::meta("acme", "greeter"),
            fk::version("acme", "greeter", "v1"),
            fk::alias("acme", "greeter", "prod"),
            fk::trigger("acme", "greeter", "t1"),
            fk::invocation("acme", "greeter", "i1"),
            fk::metering("acme", "greeter"),
        ] {
            kv.put(&k, vec![1]).await.unwrap();
        }
        // A sibling whose name shares the `greeter` prefix must be untouched.
        kv.put(&fk::version("acme", "greeterx", "z1"), vec![1])
            .await
            .unwrap();

        assert!(store.delete_function(proj, "greeter").await.unwrap());

        // Nothing left for `greeter`: meta, the whole subtree, and metering all gone.
        assert!(
            kv.get(&fk::meta("acme", "greeter"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            kv.list_prefix(&format!("{}/", fk::meta("acme", "greeter")))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            kv.get(&fk::metering("acme", "greeter"))
                .await
                .unwrap()
                .is_none()
        );
        // The sibling is untouched (no over-match on the shared name prefix).
        assert!(
            kv.get(&fk::version("acme", "greeterx", "z1"))
                .await
                .unwrap()
                .is_some()
        );
    }

    fn project_named(name: &str, created_at: u64) -> crate::project::Project {
        crate::project::Project {
            version: 1,
            name: name.into(),
            created_at,
            meta: Default::default(),
            config: Default::default(),
            secrets_ref: None,
        }
    }

    /// HIGH-1 (round 3): creating a project mints a fresh, random incarnation; deleting it removes
    /// the incarnation; creating the name again gets a DIFFERENT one. A pre-incarnation record
    /// derives `legacy-<created_at>`, the reserved project is `default`, and a record-less name is
    /// `implicit` — none of which a created project ever gets.
    /// The over-approximation a held record is kept by: every string (and every 64-hex run inside
    /// one, e.g. a hash in a path) of a JSON record; `None` for bytes that are not JSON.
    #[test]
    fn possible_references_over_approximates_a_json_record() {
        let h = "ab".repeat(32);
        let doc = format!(r#"{{"active":"{h}","nested":[{{"path":"aa/{h}"}}],"n":3,"k{h}":null}}"#);
        let refs = possible_references(doc.as_bytes()).expect("JSON");
        assert!(refs.contains(&h), "the bare hash");
        assert!(refs.contains(&format!("aa/{h}")), "the whole string too");
        assert!(refs.contains(&format!("k{h}")), "object keys count");
        assert!(possible_references(b"\xff not json").is_none());
    }

    /// MEDIUM-1 (round 4) / MEDIUM-2 (round 5): the 0.77-writer sequence. A node that does not
    /// track incarnations UPDATES a project created on 0.78 (kept: same `created_at`), then deletes
    /// it (keeping `projectinc/`, an unknown key to it) and a DIFFERENT owner re-creates the name on
    /// it. The stored incarnation is bound to the record's name and `created_at`, so it reads STALE
    /// (never the old id), alerts, refuses a 0.78 update, and is resolved only by the operator —
    /// after the live credential state was moved aside — with a FRESH incarnation.
    #[tokio::test]
    async fn a_name_recreated_by_a_non_incarnation_node_reads_stale() {
        use crate::kv::{KvStore, MemoryKv};
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        store.put_project(&project_named("x", 10)).await.unwrap();
        let first = store.project_incarnation("x").await.unwrap();
        kv.put("managed-sql-cred/x/pg/t", b"old".to_vec())
            .await
            .unwrap();
        kv.put("managed-sql-owned/x/pg/t", b"marker".to_vec())
            .await
            .unwrap();
        // MEDIUM-2 (round 5): a 0.77 UPDATE (a new record — new content hash — with the same
        // `created_at`, written without touching `projectinc/`) is the SAME project: the binding
        // holds and the id is kept.
        let mut updated_by_077 = project_named("x", 10);
        updated_by_077.meta.display = "renamed by a 0.77 node".into();
        let updated_hash = updated_by_077.id();
        assert_ne!(updated_hash, project_named("x", 10).id());
        kv.put(
            &crate::project::spec_key(&updated_hash),
            serde_json::to_vec(&updated_by_077).unwrap(),
        )
        .await
        .unwrap();
        kv.put(&crate::project::pointer_key("x"), updated_hash.into_bytes())
            .await
            .unwrap();
        assert_eq!(
            store.project_incarnation("x").await.unwrap(),
            first,
            "an update is not a re-create"
        );

        // 0.77 delete: pointer + history only.
        kv.delete(&crate::project::pointer_key("x")).await.unwrap();
        kv.delete(&crate::project::history_key("x")).await.unwrap();
        assert_eq!(store.project_incarnation("x").await.unwrap(), "stale");
        // 0.77 re-create by another owner (no leftover check, no incarnation write).
        let other = project_named("x", 20);
        let hash = other.id();
        kv.put(
            &crate::project::spec_key(&hash),
            serde_json::to_vec(&other).unwrap(),
        )
        .await
        .unwrap();
        kv.put(&crate::project::pointer_key("x"), hash.into_bytes())
            .await
            .unwrap();
        let now = store.project_incarnation("x").await.unwrap();
        assert_eq!(now, "stale", "never the old id ({first})");
        assert!(
            crate::health_alert::held_records::snapshot()
                .get("stale-incarnation/x")
                .is_some_and(|k| k.contains("projectinc/x")),
            "a stale incarnation raises the held-records alert"
        );
        assert_eq!(
            store.stale_incarnations().await.unwrap(),
            vec!["x".to_string()]
        );
        // A 0.78 update is refused until it is resolved.
        assert!(matches!(
            store.put_project(&project_named("x", 20)).await,
            Err(DeployError::Conflict(_))
        ));

        // Operator resolution: refused while live credential state remains under the name (the
        // node moves it into a leftover record first — never deletes it); then a fresh id is bound
        // to the live record.
        assert!(matches!(
            store.reset_stale_incarnation("x").await,
            Err(DeployError::Conflict(m)) if m.contains("managed-sql-cred/x/")
        ));
        assert_eq!(
            store
                .stored_project_incarnation("x")
                .await
                .unwrap()
                .unwrap()
                .id,
            first,
            "the stale id the moved state is filed under"
        );
        kv.delete("managed-sql-cred/x/pg/t").await.unwrap();
        assert!(matches!(
            store.reset_stale_incarnation("x").await,
            Err(DeployError::Conflict(m)) if m.contains("managed-sql-owned/x/")
        ));
        kv.delete("managed-sql-owned/x/pg/t").await.unwrap();
        store.reset_stale_incarnation("x").await.unwrap();
        let fresh = store.project_incarnation("x").await.unwrap();
        assert!(
            fresh != first && fresh != "stale" && fresh.len() == 32,
            "{fresh}"
        );
        assert!(
            kv.list_prefix("managed-sql-cred/x/")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            kv.list_prefix("managed-sql-owned/x/")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(!crate::health_alert::held_records::snapshot().contains_key("stale-incarnation/x"));
        assert!(
            store.reset_stale_incarnation("x").await.is_err(),
            "not stale any more"
        );
        store.put_project(&project_named("x", 20)).await.unwrap();
        assert_eq!(
            store.project_incarnation("x").await.unwrap(),
            fresh,
            "kept on update"
        );

        // A 0.77 delete WITHOUT a re-create, then a 0.78 create: the leftover check runs first,
        // then the stale record is replaced by a fresh mint.
        store.put_project(&project_named("y", 1)).await.unwrap();
        let y1 = store.project_incarnation("y").await.unwrap();
        kv.delete(&crate::project::pointer_key("y")).await.unwrap();
        kv.put("managed-sql-cred/y/pg/t", b"old".to_vec())
            .await
            .unwrap();
        assert!(matches!(
            store.put_project(&project_named("y", 2)).await,
            Err(DeployError::Conflict(_))
        ));
        kv.delete("managed-sql-cred/y/pg/t").await.unwrap();
        store.put_project(&project_named("y", 2)).await.unwrap();
        let y2 = store.project_incarnation("y").await.unwrap();
        assert!(y2 != y1 && y2 != "stale", "{y2}");
    }

    /// Round 6 LOW-2: a token binds what the authorizer will see — grants normalized with the
    /// policy. A legacy bare site target (`publisher:blog`) is the `default` project's
    /// `default/blog`: no binding, and no "no such project" refusal; a project role on `blog`
    /// binds project `blog`.
    #[tokio::test]
    async fn mint_bindings_follow_the_normalized_grants() {
        use crate::authz::GrantedRole;
        use crate::kv::MemoryKv;
        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let legacy = [GrantedRole::scoped("publisher", "blog")];
        let (b, missing) = store.role_incarnation_bindings(&legacy).await.unwrap();
        assert!(b.is_empty() && missing.is_empty(), "{b:?} {missing:?}");
        store.put_project(&project_named("blog", 1)).await.unwrap();
        let (b, _) = store.role_incarnation_bindings(&legacy).await.unwrap();
        assert!(b.is_empty(), "still the default project's: {b:?}");
        let (b, _) = store
            .role_incarnation_bindings(&[GrantedRole::scoped("project_admin", "blog")])
            .await
            .unwrap();
        assert_eq!(
            b.get("blog"),
            Some(&store.project_incarnation("blog").await.unwrap())
        );
    }

    /// Round 7 (b): the unowned-data scan pages through the KV (a bounded `list_from` per page,
    /// never the whole family in memory) and still finds a stranger past the first page.
    #[tokio::test]
    async fn unowned_scan_pages_past_the_first_page() {
        use crate::kv::{KvStore, MemoryKv};
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        kv.put("project/default/site/blog", b"cfg".to_vec())
            .await
            .unwrap();
        kv.put("hkv/blog/k", b"x".to_vec()).await.unwrap(); // un-migrated: bare default data
        store.put_project(&project_named("shop", 1)).await.unwrap();
        store
            .set_site_config(ProjectRef::new("shop"), "web", &SiteConfig::default())
            .await
            .unwrap();
        for i in 0..600 {
            kv.put(&format!("hkv/shop/web/{i:04}"), b"own".to_vec())
                .await
                .unwrap();
        }
        assert_eq!(
            store.default_scope_name_collision("shop").await.unwrap(),
            None
        );
        kv.put("hkv/shop/zzz/late", b"stranger".to_vec())
            .await
            .unwrap();
        assert!(
            store
                .default_scope_name_collision("shop")
                .await
                .unwrap()
                .is_some_and(|m| m.contains("hkv/shop/zzz/late"))
        );
    }

    /// A purger that reports a fixed first unowned item, and can be made to fail its purge.
    struct Segments {
        stored: std::collections::BTreeSet<String>,
        bare: bool,
        fail_purge: bool,
    }
    #[async_trait::async_trait]
    impl ProjectDataPurger for Segments {
        async fn purge_project_data(&self, _: &str, _: &PurgeScope) -> Result<usize, String> {
            if self.fail_purge {
                Err("object store unreachable".into())
            } else {
                Ok(0)
            }
        }
        async fn project_data_remains(&self, _: &str) -> Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        async fn first_unowned(
            &self,
            name: &str,
            own: &std::collections::BTreeSet<String>,
        ) -> Result<Option<String>, String> {
            if self.bare {
                return Ok(Some(format!("a bare `{name}` object")));
            }
            Ok(self
                .stored
                .iter()
                .find(|s| !own.contains(*s))
                .map(|s| format!("`{name}/{s}/` objects")))
        }
    }

    /// HIGH (round 5): while the default-scope re-home is unfinished — the store un-migrated (the
    /// default project's data at the bare `{family}{site}/…` spelling) or in migration 2's dual
    /// soak (the bare copies still there) — a name equal to a default-project site shares that
    /// site's data-plane keyspace. Such a project is neither created, nor deleted, nor purged, nor
    /// counted for leftovers (each refused with a "finish the migration" error, nothing touched);
    /// a non-colliding name is unaffected. Once the re-home is finalized, the name is free and a
    /// purge of the project never touches the default project's (re-homed) data.
    #[tokio::test]
    async fn a_name_sharing_the_unfinished_default_scope_is_never_purged_or_created() {
        use crate::kv::{KvStore, MemoryKv};
        use crate::migrate::{SCHEMA_KEY, SchemaState};
        let set_state = |kv: Arc<MemoryKv>, version: u32, unfinalized: Vec<u32>| async move {
            let state = SchemaState {
                version,
                unfinalized,
                ..Default::default()
            };
            kv.put(SCHEMA_KEY, serde_json::to_vec(&state).unwrap())
                .await
                .unwrap();
        };
        // Both unfinished layouts.
        for dual in [false, true] {
            let kv = Arc::new(MemoryKv::new());
            let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
            // The default project's site `blog`, with guest data at the bare (un-re-homed) spelling.
            kv.put("project/default/site/blog", b"cfg".to_vec())
                .await
                .unwrap();
            kv.put("hkv/blog/k", b"default's data".to_vec())
                .await
                .unwrap();
            if dual {
                kv.put("hkv/default/blog/k", b"default's data".to_vec())
                    .await
                    .unwrap();
                set_state(kv.clone(), 2, vec![2]).await;
            }
            assert!(
                store.default_scope_rehome_unfinished().await.unwrap(),
                "{dual}"
            );
            let refused = |r: Result<(), DeployError>, what: &str| match r {
                Err(DeployError::Conflict(m)) => assert!(
                    m.contains("boatramp migrate") && m.contains("`blog`"),
                    "{what} ({dual}): {m}"
                ),
                other => panic!("{what} ({dual}) must be refused: {other:?}"),
            };
            refused(
                store
                    .put_project(&project_named("blog", 1))
                    .await
                    .map(|_| ()),
                "create",
            );
            refused(
                store
                    .project_name_data_leftovers("blog", 8)
                    .await
                    .map(|_| ()),
                "leftover count",
            );
            refused(store.purge_project("blog").await.map(|_| ()), "purge");
            refused(
                store.purge_project_data_plane("blog").await.map(|_| ()),
                "data-plane purge",
            );
            refused(store.delete_project("blog").await.map(|_| ()), "delete");
            assert_eq!(
                kv.get("hkv/blog/k").await.unwrap().as_deref(),
                Some(&b"default's data"[..]),
                "nothing of the default project touched ({dual})"
            );
            // A name the default project does not use is unaffected.
            store.put_project(&project_named("acme", 1)).await.unwrap();
            // …but the default project gets no NEW site or workload named like it meanwhile.
            let err = store
                .set_site_config(ProjectRef::DEFAULT, "acme", &SiteConfig::default())
                .await
                .unwrap_err();
            assert!(
                matches!(&err, DeployError::Conflict(m) if m.contains("boatramp migrate")),
                "{err}"
            );
            store.purge_project("acme").await.unwrap();
            // With no project of the name, a default site of any name is fine.
            store
                .set_site_config(ProjectRef::DEFAULT, "acme", &SiteConfig::default())
                .await
                .unwrap();

            // Round 6 MEDIUM-1: the default project's FUNCTIONS live at the bare `fn/<function>`
            // scope — project `fn`'s keyspace (a project that predates the `fn` reservation).
            kv.put("hkv/fn/mailer/k", b"default function's data".to_vec())
                .await
                .unwrap();
            kv.put("mq/fn/mailer/1", b"queued".to_vec()).await.unwrap();
            let fn_project = project_named("fn", 1);
            let fn_hash = fn_project.id();
            kv.put(
                &crate::project::spec_key(&fn_hash),
                serde_json::to_vec(&fn_project).unwrap(),
            )
            .await
            .unwrap();
            kv.put(&crate::project::pointer_key("fn"), fn_hash.into_bytes())
                .await
                .unwrap();
            let reserved = |r: Result<(), DeployError>, what: &str| match r {
                Err(DeployError::Conflict(m)) => {
                    assert!(m.contains("boatramp migrate"), "{what} ({dual}): {m}");
                }
                other => panic!("{what} ({dual}) must be refused: {other:?}"),
            };
            reserved(store.purge_project("fn").await.map(|_| ()), "purge fn");
            reserved(store.delete_project("fn").await.map(|_| ()), "delete fn");
            reserved(
                store.project_name_data_leftovers("fn", 8).await.map(|_| ()),
                "leftovers fn",
            );
            reserved(
                store
                    .default_scope_name_collision("_compute")
                    .await
                    .unwrap()
                    .map_or(Ok(()), |m| {
                        Err(DeployError::Conflict(format!("{m} boatramp migrate")))
                    }),
                "_compute",
            );
            assert!(kv.get("hkv/fn/mailer/k").await.unwrap().is_some());
            assert!(kv.get("mq/fn/mailer/1").await.unwrap().is_some());

            // Derived from the KEYS: a name no config lists, whose stored data no project owns
            // (a default site deleted earlier, say), is refused too…
            kv.put("hkv/ghost/k", b"default's".to_vec()).await.unwrap();
            let err = store
                .put_project(&project_named("ghost", 1))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, DeployError::Conflict(m) if m.contains("not attributable")),
                "{err}"
            );
            // …while a live project's own site data attributes to it, and a stray second segment
            // under it does not.
            store.put_project(&project_named("shop", 1)).await.unwrap();
            store
                .set_site_config(ProjectRef::new("shop"), "web", &SiteConfig::default())
                .await
                .unwrap();
            kv.put("hkv/shop/web/k", b"shop's".to_vec()).await.unwrap();
            kv.put("hkv/shop/fn/f/k", b"shop's function".to_vec())
                .await
                .unwrap();
            assert_eq!(
                store.default_scope_name_collision("shop").await.unwrap(),
                None
            );
            kv.put("mqgstate/shop/zzz/g", b"default's?".to_vec())
                .await
                .unwrap();
            assert!(
                store
                    .default_scope_name_collision("shop")
                    .await
                    .unwrap()
                    .is_some_and(|m| m.contains("mqgstate/shop/zzz/g"))
            );
            kv.delete("mqgstate/shop/zzz/g").await.unwrap();
            // The node's object store / SQL files count the same way.
            store.set_project_data_purger(Arc::new(Segments {
                stored: ["web".to_string(), "stray".to_string()].into(),
                bare: false,
                fail_purge: false,
            }));
            assert!(
                store
                    .default_scope_name_collision("shop")
                    .await
                    .unwrap()
                    .is_some_and(|m| m.contains("shop/stray/"))
            );
            store.set_project_data_purger(Arc::new(Segments {
                stored: Default::default(),
                bare: true,
                fail_purge: false,
            }));
            assert!(
                store
                    .default_scope_name_collision("shop")
                    .await
                    .unwrap()
                    .is_some()
            );
            store.set_project_data_purger(Arc::new(Segments {
                stored: Default::default(),
                bare: false,
                fail_purge: false,
            }));

            // Round 7 (a): the purge deletes ONLY the segments the check attributed to the project.
            // Data written under another segment between the check and the purge (it may be the
            // default project's) survives; the project's own does not.
            let scope = store.project_purge_scope("shop").await.unwrap();
            assert!(
                matches!(&scope, PurgeScope::Segments(s) if s.contains("web") && s.contains("fn")),
                "{scope:?}"
            );
            kv.put(
                "hkv/shop/late/k",
                b"default's, written after the check".to_vec(),
            )
            .await
            .unwrap();
            store.purge_project_scoped("shop", &scope).await.unwrap();
            assert!(kv.get("hkv/shop/web/k").await.unwrap().is_none());
            assert!(kv.get("hkv/shop/fn/f/k").await.unwrap().is_none());
            assert!(
                kv.get("hkv/shop/late/k").await.unwrap().is_some(),
                "never wiped: not attributed at the check"
            );
            kv.delete("hkv/shop/late/k").await.unwrap();

            // …and the project record goes only AFTER the data purge succeeded: a failing purge
            // leaves the project (and its attribution) in place for a retry.
            store.put_project(&project_named("shop", 2)).await.unwrap();
            store.set_project_data_purger(Arc::new(Segments {
                stored: Default::default(),
                bare: false,
                fail_purge: true,
            }));
            assert!(store.purge_project("shop").await.is_err());
            assert!(
                kv.get(&crate::project::pointer_key("shop"))
                    .await
                    .unwrap()
                    .is_some(),
                "the record outlives a failed data purge"
            );
            store.set_project_data_purger(Arc::new(Segments {
                stored: Default::default(),
                bare: false,
                fail_purge: false,
            }));
            store.purge_project("shop").await.unwrap();
        }

        // Finalized: the bare copies are gone, the name is free, and the project's purge never
        // touches the default project's re-homed data.
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        kv.put("project/default/site/blog", b"cfg".to_vec())
            .await
            .unwrap();
        kv.put("hkv/default/blog/k", b"default's data".to_vec())
            .await
            .unwrap();
        set_state(kv.clone(), 2, vec![]).await;
        assert!(!store.default_scope_rehome_unfinished().await.unwrap());
        store.put_project(&project_named("blog", 1)).await.unwrap();
        kv.put("hkv/blog/web/k", b"the project's".to_vec())
            .await
            .unwrap();
        store.purge_project("blog").await.unwrap();
        assert!(kv.get("hkv/blog/web/k").await.unwrap().is_none());
        assert!(kv.get("hkv/default/blog/k").await.unwrap().is_some());
    }

    /// LOW-3 (round 4): a FRESH read bypasses the read cache — an ownership decision never acts on
    /// a value another writer has since changed behind the cache.
    #[tokio::test]
    async fn get_fresh_reads_through_the_cache() {
        use crate::kv::{CachedKv, KvStore, MemoryKv};
        let backing: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let cached = CachedKv::new(backing.clone(), 16);
        backing.put("k", b"v1".to_vec()).await.unwrap();
        assert_eq!(cached.get("k").await.unwrap().as_deref(), Some(&b"v1"[..]));
        // Another writer (bypassing this cache) changes it.
        backing.put("k", b"v2".to_vec()).await.unwrap();
        assert_eq!(
            cached.get("k").await.unwrap().as_deref(),
            Some(&b"v1"[..]),
            "cached"
        );
        assert_eq!(
            cached.get_fresh("k").await.unwrap().as_deref(),
            Some(&b"v2"[..])
        );
        backing.delete("k").await.unwrap();
        assert_eq!(cached.get_fresh("k").await.unwrap(), None);
        assert_eq!(
            cached.get("k").await.unwrap(),
            None,
            "the cache was refreshed too"
        );
    }

    #[tokio::test]
    async fn every_project_creation_gets_a_fresh_incarnation() {
        use crate::kv::{KvStore, MemoryKv};
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());

        assert_eq!(
            store.project_incarnation("default").await.unwrap(),
            "default"
        );
        assert_eq!(store.project_incarnation("acme").await.unwrap(), "implicit");

        store.put_project(&project_named("acme", 10)).await.unwrap();
        let first = store.project_incarnation("acme").await.unwrap();
        assert_eq!(first.len(), 32, "128 random bits, hex: {first}");
        assert!(!crate::project::is_legacy_class_incarnation(&first));
        // Updating the record keeps it.
        let mut updated = project_named("acme", 10);
        updated.meta.display = "Acme".into();
        store.put_project(&updated).await.unwrap();
        assert_eq!(store.project_incarnation("acme").await.unwrap(), first);

        assert!(store.delete_project("acme").await.unwrap());
        assert_eq!(store.project_incarnation("acme").await.unwrap(), "implicit");
        store.put_project(&project_named("acme", 20)).await.unwrap();
        let second = store.project_incarnation("acme").await.unwrap();
        assert_ne!(first, second, "a re-created project is a new incarnation");

        // A record an older version wrote (no incarnation key) derives from its creation time.
        kv.delete(&crate::project::incarnation_key("acme"))
            .await
            .unwrap();
        assert_eq!(
            store.project_incarnation("acme").await.unwrap(),
            crate::project::legacy_incarnation(20)
        );
    }

    /// HIGH-1 (round 3): a project cannot be created under a name that still has managed-database
    /// security state from an earlier project (credentials, markers, leftover records, legacy
    /// tombstones); a purge removes the live credentials, markers and legacy tombstones but KEEPS
    /// the leftover records (they stand for databases that still exist).
    #[tokio::test]
    async fn creation_refuses_leftovers_and_purge_keeps_leftover_records() {
        use crate::kv::{KvStore, MemoryKv};
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        for key in [
            "managed-sql-cred/acme/pg/x",
            "managed-sql-owned/acme/pg/x",
            "managed-sql-orphan/acme/0123/db__deleted_1",
            "tenant-tombstone/acme/db__deleted_0",
        ] {
            kv.put(key, b"v".to_vec()).await.unwrap();
            let err = store
                .put_project(&project_named("acme", 1))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, DeployError::Conflict(m) if m.contains(key)),
                "{key}: {err}"
            );
            assert!(
                kv.get(&crate::project::pointer_key("acme"))
                    .await
                    .unwrap()
                    .is_none(),
                "nothing created"
            );
            kv.delete(key).await.unwrap();
        }
        // A sibling name's state is not a leftover of `acme`.
        kv.put("managed-sql-cred/acme2/pg/x", b"v".to_vec())
            .await
            .unwrap();
        store.put_project(&project_named("acme", 1)).await.unwrap();

        // Purge: live state + legacy tombstone go, the bound leftover record stays.
        for key in [
            "managed-sql-cred/acme/pg/x",
            "managed-sql-owned/acme/pg/x",
            "tenant-tombstone/acme/db__deleted_0",
            "managed-sql-orphan/acme/0123/db__deleted_1",
        ] {
            kv.put(key, b"v".to_vec()).await.unwrap();
        }
        store.purge_project("acme").await.unwrap();
        assert!(
            kv.list_prefix("managed-sql-cred/acme/")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            kv.list_prefix("managed-sql-owned/acme/")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            kv.list_prefix("tenant-tombstone/acme/")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            kv.get(&crate::project::incarnation_key("acme"))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            kv.list_prefix("managed-sql-orphan/acme/").await.unwrap(),
            vec!["managed-sql-orphan/acme/0123/db__deleted_1".to_string()]
        );
        assert!(
            kv.get("managed-sql-cred/acme2/pg/x")
                .await
                .unwrap()
                .is_some(),
            "a sibling name is untouched"
        );
    }

    #[tokio::test]
    async fn delete_project_refusal_names_what_remains() {
        use crate::function::keys as fk;
        use crate::kv::{KvStore, MemoryKv};

        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        // Leftover owned resources under project/acme/: a function + two graphql safelist ops.
        kv.put(&fk::meta("acme", "greeter"), vec![1]).await.unwrap();
        kv.put("project/acme/graphql/safelist/op1", vec![1])
            .await
            .unwrap();
        kv.put("project/acme/graphql/safelist/op2", vec![1])
            .await
            .unwrap();

        let msg = store.delete_project("acme").await.unwrap_err().to_string();
        // The refusal names exactly what's left (no guessing) + points at the cascade.
        assert!(msg.contains("functions: [greeter]"), "{msg}");
        assert!(msg.contains("graphql"), "{msg}");
        assert!(msg.contains("--force"), "{msg}");
    }

    #[tokio::test]
    async fn function_invocation_and_idempotency_storage() {
        use crate::function::{
            Function, FunctionConfig, Invocation, InvocationResult, InvocationStatus, InvokeMode,
            Lifecycle, Owner,
        };
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        // A function whose invocation sub-keys must NOT leak into the function list.
        let f = Function::new(
            "greeter",
            Owner::Project("acme".into()),
            "hashA",
            FunctionConfig::default(),
            Lifecycle::Independent,
            1,
        );
        store.put_function(ProjectRef::DEFAULT, &f).await.unwrap();

        let mut inv = Invocation {
            id: "inv-1".into(),
            function: "greeter".into(),
            version: "hashA".into(),
            mode: InvokeMode::Async,
            status: InvocationStatus::Queued,
            idempotency_key: Some("key-1".into()),
            attempts: 0,
            lease_expires: None,
            request_b64: None,
            request_content_type: None,
            result: None,
            created: 10,
            updated: 10,
        };
        store
            .put_invocation(ProjectRef::DEFAULT, &inv)
            .await
            .unwrap();
        store
            .put_idempotency(ProjectRef::DEFAULT, "greeter", "key-1", "inv-1")
            .await
            .unwrap();

        // Read back, resolve the idempotency pointer, and list.
        assert_eq!(
            store
                .get_invocation(ProjectRef::DEFAULT, "greeter", "inv-1")
                .await
                .unwrap()
                .unwrap()
                .status,
            InvocationStatus::Queued
        );
        assert_eq!(
            store
                .get_idempotency(ProjectRef::DEFAULT, "greeter", "key-1")
                .await
                .unwrap(),
            Some("inv-1".to_string())
        );
        assert_eq!(
            store
                .list_invocations(ProjectRef::DEFAULT, "greeter")
                .await
                .unwrap()
                .len(),
            1
        );
        // The invocation + idempotency sub-keys must not be mistaken for functions.
        assert_eq!(
            store
                .list_stored_functions(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .len(),
            1
        );

        // Transition to a terminal, captured result.
        inv.status = InvocationStatus::Succeeded;
        inv.attempts = 1;
        inv.result = Some(InvocationResult {
            status: 200,
            content_type: Some("text/plain".into()),
            body_b64: "aGVsbG8=".into(),
        });
        inv.updated = 20;
        store
            .put_invocation(ProjectRef::DEFAULT, &inv)
            .await
            .unwrap();
        let got = store
            .get_invocation(ProjectRef::DEFAULT, "greeter", "inv-1")
            .await
            .unwrap()
            .unwrap();
        assert!(got.is_terminal());
        assert_eq!(got.result.unwrap().status, 200);

        // An unrecorded key resolves to nothing.
        assert!(
            store
                .get_idempotency(ProjectRef::DEFAULT, "greeter", "absent")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn notification_ledger_provisions_and_retracts_through_the_store() {
        use crate::blob_notify::{ManagedResource, ProvisionTier};
        use crate::blob_provision::{ProvisionError, WatchProvider, ensure_watch, retract_watch};
        use crate::kv::MemoryKv;

        // A minimal provider standing in for a cloud SDK.
        struct StoreMock;
        #[async_trait::async_trait]
        impl WatchProvider for StoreMock {
            fn name(&self) -> &str {
                "mock"
            }
            fn recipe(&self, _prefix: &str) -> String {
                String::new()
            }
            async fn provision(
                &self,
                _prefix: &str,
            ) -> Result<Vec<ManagedResource>, ProvisionError> {
                Ok(vec![ManagedResource::new("queue", "q-1")])
            }
            async fn verify(&self, _prefix: &str) -> Result<bool, ProvisionError> {
                Ok(true)
            }
            async fn retract(&self, _res: &[ManagedResource]) -> Result<(), ProvisionError> {
                Ok(())
            }
        }

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        assert!(
            store
                .get_managed_notification(ProjectRef::DEFAULT, "ingest", "uploads/")
                .await
                .unwrap()
                .is_none()
        );

        // Provision through the real store (its `LedgerSink` impl) → recorded.
        let provider = StoreMock;
        let out = ensure_watch(
            &provider,
            ProvisionTier::Provision,
            "ingest",
            "uploads/",
            &store,
            7,
        )
        .await
        .unwrap();
        assert!(matches!(
            out,
            crate::blob_provision::ProvisionOutcome::Ready
        ));
        let record = store
            .get_managed_notification(ProjectRef::DEFAULT, "ingest", "uploads/")
            .await
            .unwrap()
            .expect("the pipeline is recorded in the store ledger");
        assert_eq!(record.provider, "mock");
        assert_eq!(
            store
                .list_managed_notifications(ProjectRef::DEFAULT, "ingest")
                .await
                .unwrap()
                .len(),
            1
        );

        // Retract removes the ledger entry.
        retract_watch(&provider, &record, &store).await.unwrap();
        assert!(
            store
                .get_managed_notification(ProjectRef::DEFAULT, "ingest", "uploads/")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn workflow_definition_and_run_storage() {
        use crate::kv::MemoryKv;
        use crate::workflow::{Step, Workflow, WorkflowRun};

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        assert!(
            store
                .get_workflow(ProjectRef::DEFAULT, "etl")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .list_workflows(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .is_empty()
        );

        let wf = Workflow {
            name: "etl".into(),
            steps: vec![
                Step {
                    id: "a".into(),
                    function: "extract".into(),
                    depends_on: vec![],
                    retry: Default::default(),
                    compensate: None,
                },
                Step {
                    id: "b".into(),
                    function: "load".into(),
                    depends_on: vec!["a".into()],
                    retry: Default::default(),
                    compensate: None,
                },
            ],
        };
        store.put_workflow(ProjectRef::DEFAULT, &wf).await.unwrap();
        assert_eq!(
            store
                .get_workflow(ProjectRef::DEFAULT, "etl")
                .await
                .unwrap()
                .unwrap(),
            wf
        );
        assert_eq!(
            store
                .list_workflows(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .len(),
            1
        );

        // A run is stored under the workflow's runs prefix — not mistaken for a def.
        let run = WorkflowRun::start(&wf, "r1", None, 5);
        store
            .put_workflow_run(ProjectRef::DEFAULT, &run)
            .await
            .unwrap();
        assert_eq!(
            store
                .get_workflow_run(ProjectRef::DEFAULT, "etl", "r1")
                .await
                .unwrap()
                .unwrap(),
            run
        );
        assert_eq!(
            store
                .list_workflow_runs(ProjectRef::DEFAULT, "etl")
                .await
                .unwrap()
                .len(),
            1
        );
        // The run sub-key must not appear in the definition list.
        assert_eq!(
            store
                .list_workflows(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .len(),
            1
        );

        // Delete reports prior existence + is idempotent.
        assert!(
            store
                .delete_workflow(ProjectRef::DEFAULT, "etl")
                .await
                .unwrap()
        );
        assert!(
            store
                .get_workflow(ProjectRef::DEFAULT, "etl")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !store
                .delete_workflow(ProjectRef::DEFAULT, "etl")
                .await
                .unwrap()
        );
    }

    /// The review's L3 (+ delta L4): the scheduler's post-fire stamp is a compare-and-swap on the
    /// RAW stored bytes — it updates the record it fired (also one stored in an older serialized
    /// shape), never resurrects a trigger unregistered meanwhile, and leaves a trigger rewritten
    /// into another one alone.
    #[tokio::test]
    async fn a_stale_trigger_write_back_never_resurrects_it() {
        use crate::function::{FunctionTrigger, TriggerKind};
        use crate::kv::{KvStore, MemoryKv};
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let listed = FunctionTrigger {
            id: "decl-cron-x".into(),
            kind: TriggerKind::Cron {
                schedule: "* * * * *".into(),
                overlap: Default::default(),
            },
            last_fired_minute: None,
        };
        let p = ProjectRef::DEFAULT;
        let key = crate::function::keys::trigger(p.as_str(), "f", "decl-cron-x");
        let get = || store.get_trigger(p, "f", "decl-cron-x");
        // An OLDER serialized shape of the same record (field order, spacing, an explicit default):
        // a re-serialization would never match it; the raw-bytes CAS stamps it.
        kv.put(
            &key,
            br#"{ "kind": {"type":"cron","schedule":"* * * * *","overlap":"Skip"}, "id": "decl-cron-x" }"#
                .to_vec(),
        )
        .await
        .unwrap();
        assert!(store.stamp_trigger_fire(p, "f", &listed, 7).await.unwrap());
        assert_eq!(get().await.unwrap().unwrap().last_fired_minute, Some(7));
        // Stamped again (the listing is stale: it still says `None`): lands on the fresh record.
        assert!(store.stamp_trigger_fire(p, "f", &listed, 8).await.unwrap());
        assert_eq!(get().await.unwrap().unwrap().last_fired_minute, Some(8));
        // Removed while the fire ran: refused, nothing reappears.
        store.delete_trigger(p, "f", "decl-cron-x").await.unwrap();
        assert!(!store.stamp_trigger_fire(p, "f", &listed, 9).await.unwrap());
        assert_eq!(get().await.unwrap(), None);
        // Rewritten into another trigger meanwhile: left alone.
        let other = FunctionTrigger {
            kind: TriggerKind::Cron {
                schedule: "0 0 * * *".into(),
                overlap: Default::default(),
            },
            ..listed.clone()
        };
        store.put_trigger(p, "f", &other).await.unwrap();
        assert!(!store.stamp_trigger_fire(p, "f", &listed, 10).await.unwrap());
        assert_eq!(get().await.unwrap(), Some(other));
    }

    #[tokio::test]
    async fn function_trigger_storage_round_trips() {
        use crate::function::{
            Function, FunctionConfig, FunctionTrigger, Lifecycle, Owner, TriggerKind,
        };
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let f = Function::new(
            "worker",
            Owner::Project("acme".into()),
            "hashA",
            FunctionConfig::default(),
            Lifecycle::Independent,
            1,
        );
        store.put_function(ProjectRef::DEFAULT, &f).await.unwrap();
        assert!(
            store
                .list_triggers(ProjectRef::DEFAULT, "worker")
                .await
                .unwrap()
                .is_empty()
        );

        let cron = FunctionTrigger {
            id: "tick".into(),
            kind: TriggerKind::Cron {
                schedule: "* * * * *".into(),
                overlap: Default::default(),
            },
            last_fired_minute: None,
        };
        store
            .put_trigger(ProjectRef::DEFAULT, "worker", &cron)
            .await
            .unwrap();
        let queue = FunctionTrigger {
            id: "jobs".into(),
            kind: TriggerKind::Queue {
                topic: "jobs".into(),
                group: String::new(),
                start: Default::default(),
            },
            last_fired_minute: None,
        };
        store
            .put_trigger(ProjectRef::DEFAULT, "worker", &queue)
            .await
            .unwrap();

        assert_eq!(
            store
                .list_triggers(ProjectRef::DEFAULT, "worker")
                .await
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            store
                .get_trigger(ProjectRef::DEFAULT, "worker", "tick")
                .await
                .unwrap()
                .unwrap(),
            cron
        );
        // Trigger sub-keys don't leak into the function list.
        assert_eq!(
            store
                .list_stored_functions(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .len(),
            1
        );

        // Dedup state persists through an update.
        let mut fired = cron.clone();
        fired.last_fired_minute = Some(42);
        store
            .put_trigger(ProjectRef::DEFAULT, "worker", &fired)
            .await
            .unwrap();
        assert_eq!(
            store
                .get_trigger(ProjectRef::DEFAULT, "worker", "tick")
                .await
                .unwrap()
                .unwrap()
                .last_fired_minute,
            Some(42)
        );

        // Delete reports prior existence + is idempotent.
        assert!(
            store
                .delete_trigger(ProjectRef::DEFAULT, "worker", "tick")
                .await
                .unwrap()
        );
        assert!(
            !store
                .delete_trigger(ProjectRef::DEFAULT, "worker", "tick")
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .list_triggers(ProjectRef::DEFAULT, "worker")
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn function_metering_storage_is_tenant_isolated() {
        use crate::function::{Metering, MeteringSample};
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        assert!(
            store
                .get_metering(ProjectRef::DEFAULT, "a")
                .await
                .unwrap()
                .is_none()
        );

        let mut ma = Metering::new("a");
        ma.record(
            &MeteringSample {
                success: true,
                duration_ms: 4,
                bytes_in: 1,
                bytes_out: 2,
            },
            10,
        );
        store.put_metering(ProjectRef::DEFAULT, &ma).await.unwrap();

        let mut mb = Metering::new("b");
        mb.record(
            &MeteringSample {
                success: false,
                duration_ms: 9,
                bytes_in: 0,
                bytes_out: 0,
            },
            11,
        );
        store.put_metering(ProjectRef::DEFAULT, &mb).await.unwrap();

        // Each function's aggregate is stored + read independently.
        assert_eq!(
            store
                .get_metering(ProjectRef::DEFAULT, "a")
                .await
                .unwrap()
                .unwrap()
                .successes,
            1
        );
        assert_eq!(
            store
                .get_metering(ProjectRef::DEFAULT, "b")
                .await
                .unwrap()
                .unwrap()
                .failures,
            1
        );
        let all = store.list_metering(ProjectRef::DEFAULT).await.unwrap();
        assert_eq!(all.len(), 2);
    }

    #[tokio::test]
    async fn managed_dns_ledger_round_trip_and_retract() {
        use crate::dns_managed::{ManagedDns, ManagedRecord};
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        assert!(
            store
                .get_managed_dns(
                    ProjectRef::DEFAULT,
                    &SiteName::new("blog"),
                    "www.example.com"
                )
                .await
                .unwrap()
                .is_none()
        );

        let ledger = ManagedDns::new(
            "www.example.com",
            "cloudflare",
            vec![ManagedRecord {
                kind: "A".into(),
                name: "www.example.com".into(),
                value: "203.0.113.7".into(),
                ttl: 300,
            }],
            10,
        );
        store
            .set_managed_dns(ProjectRef::DEFAULT, &SiteName::new("blog"), &ledger)
            .await
            .unwrap();
        // Lookup normalizes the host, so a differently-cased/dotted query hits it.
        assert_eq!(
            store
                .get_managed_dns(
                    ProjectRef::DEFAULT,
                    &SiteName::new("blog"),
                    "WWW.example.com."
                )
                .await
                .unwrap(),
            Some(ledger.clone())
        );
        assert_eq!(
            store
                .list_managed_dns(ProjectRef::DEFAULT, &SiteName::new("blog"))
                .await
                .unwrap(),
            vec![ledger]
        );

        store
            .remove_managed_dns(
                ProjectRef::DEFAULT,
                &SiteName::new("blog"),
                "www.example.com",
            )
            .await
            .unwrap();
        assert!(
            store
                .list_managed_dns(ProjectRef::DEFAULT, &SiteName::new("blog"))
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// `list_all_managed_dns` fans out across projects AND sites, and — the
    /// property the DNS reconcile sweep depends on — finds a ledger entry for a
    /// site that has **no config at all** (e.g. fully removed via
    /// [`DeployStore::delete_site`], which never sweeps `dnsmanaged/`). A
    /// site-scoped `list_managed_dns` can't see this: only the project-wide scan
    /// does.
    #[tokio::test]
    async fn list_all_managed_dns_finds_entries_across_sites_and_projects() {
        use crate::dns_managed::{ManagedDns, ManagedRecord};
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let record = |host: &str| ManagedRecord {
            kind: "A".into(),
            name: host.to_string(),
            value: "203.0.113.7".into(),
            ttl: 300,
        };

        store
            .set_managed_dns(
                ProjectRef::DEFAULT,
                &SiteName::new("blog"),
                &ManagedDns::new(
                    "blog.example.com",
                    "manual",
                    vec![record("blog.example.com")],
                    1,
                ),
            )
            .await
            .unwrap();
        store
            .set_managed_dns(
                ProjectRef::new("other-project"),
                &SiteName::new("shop"),
                &ManagedDns::new(
                    "shop.example.com",
                    "manual",
                    vec![record("shop.example.com")],
                    1,
                ),
            )
            .await
            .unwrap();
        // A site with ZERO config — the `delete_site` edge case: its ledger entry
        // must still surface, with no `site_pointer`/`current`/`history` key for it.
        store
            .set_managed_dns(
                ProjectRef::DEFAULT,
                &SiteName::new("deleted-site"),
                &ManagedDns::new(
                    "stale.example.com",
                    "manual",
                    vec![record("stale.example.com")],
                    1,
                ),
            )
            .await
            .unwrap();
        assert!(
            store
                .get_site_config(ProjectRef::DEFAULT, "deleted-site")
                .await
                .unwrap()
                .is_none(),
            "the deleted-site scenario has no config at all"
        );

        let mut found: Vec<(String, String, String)> = store
            .list_all_managed_dns()
            .await
            .unwrap()
            .into_iter()
            .map(|(project, site, ledger)| (project, site, ledger.host))
            .collect();
        found.sort();

        assert_eq!(
            found,
            vec![
                (
                    "default".to_string(),
                    "blog".to_string(),
                    "blog.example.com".to_string()
                ),
                (
                    "default".to_string(),
                    "deleted-site".to_string(),
                    "stale.example.com".to_string()
                ),
                (
                    "other-project".to_string(),
                    "shop".to_string(),
                    "shop.example.com".to_string()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn site_config_round_trip_and_host_routing() {
        use crate::config::{DomainConfig, SiteConfig};
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let config = SiteConfig {
            domains: DomainConfig {
                primary: Some("example.com".into()),
                aliases: vec!["www.example.com".into()],
                wildcards: vec!["*.example.com".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .set_site_config(ProjectRef::DEFAULT, "blog", &config)
            .await
            .unwrap();

        let resolved = |host: &'static str| {
            let store = store.clone();
            async move {
                store
                    .resolve_site_by_host(host)
                    .await
                    .unwrap()
                    .map(|o| o.site)
            }
        };
        assert_eq!(resolved("example.com").await.as_deref(), Some("blog")); // exact primary
        assert_eq!(resolved("www.example.com").await.as_deref(), Some("blog")); // exact alias
        assert_eq!(resolved("api.example.com").await.as_deref(), Some("blog")); // wildcard
        assert_eq!(resolved("a.b.example.com").await.as_deref(), Some("blog")); // wildcard, deep
        assert_eq!(resolved("other.com").await, None);

        // Clearing the domains drops the index entries.
        store
            .set_site_config(ProjectRef::DEFAULT, "blog", &SiteConfig::default())
            .await
            .unwrap();
        assert_eq!(resolved("example.com").await, None);
    }

    /// The hot-path resolve cache memoizes **misses** as well as hits; a domain
    /// added *after* a host was first resolved (and cached as unmapped) must take
    /// effect — the domain-index write invalidates the negative entry. Guards the
    /// generation bump against serving a stale "not found" for a freshly-claimed host.
    #[tokio::test]
    async fn resolve_cache_invalidates_negative_entry_on_domain_add() {
        use crate::config::{DomainConfig, SiteConfig};
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        // Prime the negative cache: this host maps to nothing yet.
        assert_eq!(
            store.resolve_site_by_host("shop.example").await.unwrap(),
            None
        );
        // Claim it for a site.
        store
            .set_site_config(
                ProjectRef::DEFAULT,
                "shop",
                &SiteConfig {
                    domains: DomainConfig {
                        primary: Some("shop.example".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        // The stale "not found" must not be served — the write bumped the generation.
        assert_eq!(
            store
                .resolve_site_by_host("shop.example")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("shop")
        );
        // Removing the site frees the host again (delete_site also invalidates).
        store
            .delete_site(ProjectRef::DEFAULT, "shop")
            .await
            .unwrap();
        assert_eq!(
            store.resolve_site_by_host("shop.example").await.unwrap(),
            None
        );
    }

    /// Multi-tenant wildcard-vhost precedence (regression pin). In ONE project, a **wildcard**
    /// site (`*.exampleorg.com` → `portal`) coexists in the same suffix with an **exact** site
    /// (`console.exampleorg.com` → `console`) and a per-tenant **exact** custom host on a third
    /// site (`vip.exampleorg.com` → `vip`). The pins: exact always beats the wildcard, and the
    /// wildcard catches every un-attached tenant label at any depth.
    #[tokio::test]
    async fn wildcard_vhost_precedence_exact_beats_wildcard() {
        use crate::config::{DomainConfig, SiteConfig};
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let attach = |site: &'static str, domains: DomainConfig| {
            let store = store.clone();
            async move {
                store
                    .set_site_config(
                        ProjectRef::DEFAULT,
                        site,
                        &SiteConfig {
                            domains,
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
            }
        };
        // `portal` owns the wildcard for the whole suffix.
        attach(
            "portal",
            DomainConfig {
                wildcards: vec!["*.exampleorg.com".into()],
                ..Default::default()
            },
        )
        .await;
        // `console` owns an EXACT host under the same suffix.
        attach(
            "console",
            DomainConfig {
                primary: Some("console.exampleorg.com".into()),
                ..Default::default()
            },
        )
        .await;
        // A per-tenant custom EXACT host under the suffix, on a third site.
        attach(
            "vip",
            DomainConfig {
                primary: Some("vip.exampleorg.com".into()),
                ..Default::default()
            },
        )
        .await;

        let resolved = |host: &'static str| {
            let store = store.clone();
            async move {
                store
                    .resolve_site_by_host(host)
                    .await
                    .unwrap()
                    .map(|o| o.site)
            }
        };
        // Exact beats wildcard: an exactly-attached host wins over `*.exampleorg.com`.
        assert_eq!(
            resolved("console.exampleorg.com").await.as_deref(),
            Some("console")
        );
        assert_eq!(resolved("vip.exampleorg.com").await.as_deref(), Some("vip"));
        // The wildcard catches every un-attached tenant label — at any depth.
        assert_eq!(
            resolved("tenant7.exampleorg.com").await.as_deref(),
            Some("portal")
        );
        assert_eq!(
            resolved("anything-else.exampleorg.com").await.as_deref(),
            Some("portal")
        );
        assert_eq!(
            resolved("deep.team.exampleorg.com").await.as_deref(),
            Some("portal")
        );
        // A host outside the suffix has no claim (the bare suffix is not a sub-label match either).
        assert_eq!(resolved("exampleorg.com").await, None);
        assert_eq!(resolved("console.example.com").await, None);
    }

    /// A `*.`-host attaches and routes with **no real DNS** via the admin override (what
    /// `attach_domain_unverified` does: start a DNS challenge, mark it verified without a proof,
    /// attach) — so an operator can wire `*.exampleorg.com` in a dev run and have every tenant
    /// label route immediately.
    #[tokio::test]
    async fn wildcard_attaches_and_routes_without_real_dns_admin_override() {
        use crate::domain_verify::VerificationMethod;
        use crate::kv::MemoryKv;

        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let site = SiteName::new("portal");
        // The admin-override sequence, with no live DNS lookup anywhere: a wildcard needs the DNS
        // method, but the proof is asserted out-of-band (marked verified), then attached.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &site,
                "*.exampleorg.com",
                VerificationMethod::Dns,
                0,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &site, "*.exampleorg.com")
            .await
            .unwrap();
        store
            .attach_verified_domain(ProjectRef::DEFAULT, &site, "*.exampleorg.com")
            .await
            .unwrap();

        // It routes immediately: any tenant label under the suffix resolves to the portal site.
        assert_eq!(
            store
                .resolve_site_by_host("tenant7.exampleorg.com")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("portal")
        );
        // The wildcard matches sub-labels only — the bare suffix is not claimed.
        assert_eq!(
            store
                .resolve_site_by_host("exampleorg.com")
                .await
                .unwrap()
                .map(|o| o.site),
            None
        );
    }

    #[tokio::test]
    async fn site_config_is_content_addressed_and_dedups() {
        use crate::config::SiteConfig;
        use crate::kv::MemoryKv;

        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());

        // Distinguish the sites by a *non-domain* field: two sites can't share a
        // domain (the host-uniqueness guard refuses it), but they can share an
        // identical body — which is what this test is about.
        let mut cfg = SiteConfig::default();
        cfg.security.https_redirect = true;
        // Two different sites with identical config dedup to one body blob.
        store
            .set_site_config(ProjectRef::DEFAULT, "s1", &cfg)
            .await
            .unwrap();
        let mut cfg2 = cfg.clone();
        cfg2.security.https_redirect = false;
        store
            .set_site_config(ProjectRef::DEFAULT, "s2", &cfg2)
            .await
            .unwrap();
        store
            .set_site_config(ProjectRef::DEFAULT, "s3", &cfg)
            .await
            .unwrap(); // identical to s1

        // Pointers exist for each site; bodies are deduped (s1 == s3 → one blob).
        let bodies = kv.list_prefix("siteconfig/").await.unwrap();
        assert_eq!(bodies.len(), 2, "s1/s3 share a body; s2 distinct");
        let pointers = kv.list_prefix("project/default/site/").await.unwrap();
        assert_eq!(pointers.len(), 3);

        // Round-trips.
        assert!(
            store
                .get_site_config(ProjectRef::DEFAULT, "s1")
                .await
                .unwrap()
                .unwrap()
                .security
                .https_redirect
        );
        assert_eq!(
            store
                .get_site_config(ProjectRef::DEFAULT, "missing")
                .await
                .unwrap(),
            None
        );

        // Editing s1 flips its pointer and orphans its old body; GC reclaims it
        // (s3 still references it, so it survives until s3 changes too).
        let mut edited = cfg.clone();
        edited.security.frame_options = Some("DENY".into());
        store
            .set_site_config(ProjectRef::DEFAULT, "s1", &edited)
            .await
            .unwrap();
        store.collect_garbage(true).await.unwrap();
        // s1's old body is still referenced by s3 → not collected.
        assert_eq!(kv.list_prefix("siteconfig/").await.unwrap().len(), 3);
        // Now change s3 too; the old shared body becomes orphaned and is GC'd.
        store
            .set_site_config(ProjectRef::DEFAULT, "s3", &edited)
            .await
            .unwrap();
        store.collect_garbage(true).await.unwrap();
        let remaining = kv.list_prefix("siteconfig/").await.unwrap();
        assert_eq!(remaining.len(), 2, "orphaned shared body reclaimed");
        // Everything still reads correctly after GC.
        assert!(
            store
                .get_site_config(ProjectRef::DEFAULT, "s1")
                .await
                .unwrap()
                .unwrap()
                .security
                .https_redirect
        );
        assert!(
            !store
                .get_site_config(ProjectRef::DEFAULT, "s2")
                .await
                .unwrap()
                .unwrap()
                .security
                .https_redirect
        );
    }

    #[tokio::test]
    async fn cert_status_lists_domains_and_expiry_without_keys() {
        use crate::cert::StoredCert;
        use crate::kv::MemoryKv;

        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        // Two stored certs (as the cluster cert store writes them) + an unrelated key.
        for (domain, not_after) in [("b.example.com", 2000u64), ("a.example.com", 1000u64)] {
            let cert = StoredCert::new("CHAINPEM", "KEYPEM", not_after);
            kv.put(
                &crate::cert::cert_key(domain),
                serde_json::to_vec(&cert).unwrap(),
            )
            .await
            .unwrap();
        }
        kv.put("site/x/config", b"{}".to_vec()).await.unwrap();

        let status = store.cert_status().await.unwrap();
        assert_eq!(status.len(), 2);
        // Sorted by domain; carries expiry, never key material.
        assert_eq!(status[0].domain, "a.example.com");
        assert_eq!(status[0].not_after_unix, 1000);
        assert_eq!(status[1].domain, "b.example.com");
    }

    #[tokio::test]
    async fn domain_verification_gates_attachment() {
        use crate::domain_verify::VerificationMethod;

        let store = store();

        // Start a challenge; re-starting under the same method is idempotent.
        let v1 = store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("blog"),
                "example.com",
                VerificationMethod::Dns,
                100,
            )
            .await
            .unwrap();
        let v2 = store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("blog"),
                "example.com",
                VerificationMethod::Dns,
                200,
            )
            .await
            .unwrap();
        assert_eq!(v1.token, v2.token, "same method → same pending token");
        assert!(
            !store
                .is_domain_verified(ProjectRef::DEFAULT, &SiteName::new("blog"), "example.com")
                .await
                .unwrap()
        );

        // Unverified hosts cannot be attached — the gate.
        assert!(
            store
                .attach_verified_domain(ProjectRef::DEFAULT, &SiteName::new("blog"), "example.com")
                .await
                .is_err()
        );

        // Verify, then attach: the host enters routing as the primary.
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &SiteName::new("blog"), "example.com")
            .await
            .unwrap();
        assert!(
            store
                .is_domain_verified(ProjectRef::DEFAULT, &SiteName::new("blog"), "example.com")
                .await
                .unwrap()
        );
        store
            .attach_verified_domain(ProjectRef::DEFAULT, &SiteName::new("blog"), "example.com")
            .await
            .unwrap();
        assert_eq!(
            store
                .resolve_site_by_host("example.com")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("blog")
        );
        // A second verified host becomes an alias, not the primary.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("blog"),
                "www.example.com",
                VerificationMethod::Http,
                300,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(
                ProjectRef::DEFAULT,
                &SiteName::new("blog"),
                "www.example.com",
            )
            .await
            .unwrap();
        let config = store
            .attach_verified_domain(
                ProjectRef::DEFAULT,
                &SiteName::new("blog"),
                "www.example.com",
            )
            .await
            .unwrap();
        assert_eq!(config.domains.primary.as_deref(), Some("example.com"));
        assert_eq!(config.domains.aliases, vec!["www.example.com".to_string()]);

        // A wildcard is verified at its base name and attached as a wildcard.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("blog"),
                "*.example.com",
                VerificationMethod::Dns,
                400,
            )
            .await
            .unwrap();
        // The challenge keys on the base host, so the wildcard shares it.
        assert!(
            store
                .is_domain_verified(ProjectRef::DEFAULT, &SiteName::new("blog"), "*.example.com")
                .await
                .unwrap()
        );
        let config = store
            .attach_verified_domain(ProjectRef::DEFAULT, &SiteName::new("blog"), "*.example.com")
            .await
            .unwrap();
        assert_eq!(config.domains.wildcards, vec!["*.example.com".to_string()]);

        // Listing surfaces every challenge; removing drops the record.
        assert_eq!(
            store
                .list_domain_verifications(ProjectRef::DEFAULT, &SiteName::new("blog"))
                .await
                .unwrap()
                .len(),
            2
        );
        assert!(
            store
                .remove_domain_verification(
                    ProjectRef::DEFAULT,
                    &SiteName::new("blog"),
                    "example.com"
                )
                .await
                .unwrap()
        );
        assert!(
            !store
                .is_domain_verified(ProjectRef::DEFAULT, &SiteName::new("blog"), "example.com")
                .await
                .unwrap()
        );
    }

    /// The host-uniqueness hijack guard: a host already routed to one site cannot
    /// be claimed by another — neither via `attach_verified_domain` nor via a
    /// direct `set_site_config` — so a site-writer can't steal another's domain.
    #[tokio::test]
    async fn host_cannot_be_hijacked_across_sites() {
        use crate::config::{DomainConfig, SiteConfig};
        use crate::domain_verify::VerificationMethod;

        let store = store();

        // Site `a` legitimately verifies + attaches `shared.example`.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("a"),
                "shared.example",
                VerificationMethod::Http,
                100,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &SiteName::new("a"), "shared.example")
            .await
            .unwrap();
        store
            .attach_verified_domain(ProjectRef::DEFAULT, &SiteName::new("a"), "shared.example")
            .await
            .unwrap();
        assert_eq!(
            store
                .resolve_site_by_host("shared.example")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("a")
        );

        // Site `b` verifies the same host (imagine control briefly changed hands,
        // or a stale challenge) and tries to attach — it must be refused, not
        // silently steal the live mapping.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("b"),
                "shared.example",
                VerificationMethod::Http,
                200,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &SiteName::new("b"), "shared.example")
            .await
            .unwrap();
        let err = store
            .attach_verified_domain(ProjectRef::DEFAULT, &SiteName::new("b"), "shared.example")
            .await
            .expect_err("second site must not hijack an attached host");
        assert!(matches!(err, DeployError::Conflict(_)), "got {err:?}");

        // The direct config path is guarded too (this is what a raw
        // `PUT /config` with a stolen domain would hit).
        let stolen = SiteConfig {
            domains: DomainConfig {
                primary: Some("shared.example".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let err = store
            .set_site_config(ProjectRef::DEFAULT, "b", &stolen)
            .await
            .expect_err("set_site_config must refuse another site's host");
        assert!(matches!(err, DeployError::Conflict(_)), "got {err:?}");

        // The original owner is untouched.
        assert_eq!(
            store
                .resolve_site_by_host("shared.example")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("a")
        );

        // Re-writing the *same* site's own config (no owner change) is fine — the
        // guard only fires across sites.
        let readd = SiteConfig {
            domains: DomainConfig {
                primary: Some("shared.example".into()),
                aliases: vec!["www.shared.example".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .set_site_config(ProjectRef::DEFAULT, "a", &readd)
            .await
            .unwrap();
        assert_eq!(
            store
                .resolve_site_by_host("www.shared.example")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("a")
        );
    }

    /// The declarative domain tenant source (Stage 0): a per-host `contexts` tag is written into
    /// the routing index and resolved back, an exact alias inherits the primary's tag, and a
    /// wildcard carries its own — so one deployment serves many storefronts, each domain a tenant.
    #[tokio::test]
    async fn domain_context_tag_is_written_and_inherited() {
        use crate::config::{DomainConfig, SiteConfig};

        let store = store();
        let cfg = SiteConfig {
            domains: DomainConfig {
                primary: Some("acme-store.com".into()),
                aliases: vec!["www.acme-store.com".into()],
                wildcards: vec!["*.globex-store.com".into()],
                contexts: std::collections::BTreeMap::from([
                    ("acme-store.com".into(), "acme".into()),
                    ("*.globex-store.com".into(), "globex".into()),
                ]),
                ..Default::default()
            },
            ..Default::default()
        };
        store
            .set_site_config(ProjectRef::DEFAULT, "shop", &cfg)
            .await
            .unwrap();

        async fn ctx(store: &DeployStore, host: &str) -> Option<String> {
            store
                .resolve_site_by_host(host)
                .await
                .unwrap()
                .and_then(|o| o.context)
        }
        // The primary carries its tag; the alias inherits the primary's; a subdomain inherits the
        // wildcard's — three distinct hosts, the right tenant on each.
        assert_eq!(ctx(&store, "acme-store.com").await.as_deref(), Some("acme"));
        assert_eq!(
            ctx(&store, "www.acme-store.com").await.as_deref(),
            Some("acme")
        );
        assert_eq!(
            ctx(&store, "tenant7.globex-store.com").await.as_deref(),
            Some("globex")
        );
    }

    /// The hijack guard folds case + trailing dot: a variant-cased or
    /// dot-suffixed host can't write a second routing key past the guard, and
    /// routing resolves any casing to the one owner.
    #[tokio::test]
    async fn host_uniqueness_is_case_and_dot_insensitive() {
        use crate::config::{DomainConfig, SiteConfig};
        use crate::domain_verify::VerificationMethod;

        let store = store();
        // Site `a` legitimately attaches `example.com`.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("a"),
                "example.com",
                VerificationMethod::Http,
                100,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &SiteName::new("a"), "example.com")
            .await
            .unwrap();
        store
            .attach_verified_domain(ProjectRef::DEFAULT, &SiteName::new("a"), "example.com")
            .await
            .unwrap();

        // Site `b` tries to claim case / trailing-dot variants of the same host.
        for variant in ["Example.COM", "example.com.", "EXAMPLE.com."] {
            let cfg = SiteConfig {
                domains: DomainConfig {
                    primary: Some(variant.into()),
                    ..Default::default()
                },
                ..Default::default()
            };
            let err = store
                .set_site_config(ProjectRef::DEFAULT, "b", &cfg)
                .await
                .expect_err("variant claim must be refused");
            assert!(
                matches!(err, DeployError::Conflict(_)),
                "variant {variant:?} must Conflict, got {err:?}"
            );
        }

        // Routing folds case + trailing dot to the one owner.
        for h in ["example.com", "Example.com", "EXAMPLE.COM", "example.com."] {
            assert_eq!(
                store
                    .resolve_site_by_host(h)
                    .await
                    .unwrap()
                    .map(|o| o.site)
                    .as_deref(),
                Some("a"),
                "host {h:?} must resolve to site a"
            );
        }
    }

    /// The self-serve edge lookup: a pending HTTP challenge is found by
    /// (host, token), and only then — not for the wrong token/host, a DNS
    /// challenge, or an expired one.
    #[tokio::test]
    async fn self_serve_challenge_lookup_matches_pending_http_only() {
        use crate::domain_verify::{CHALLENGE_TTL_SECS, VerificationMethod};

        let store = store();
        let v = store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("docs"),
                "docs.example",
                VerificationMethod::Http,
                1_000,
            )
            .await
            .unwrap();

        // Exact (host, token) within the TTL → found.
        let found = store
            .find_pending_http_challenge("docs.example", &v.token, 1_000)
            .await
            .unwrap();
        assert_eq!(
            found.as_ref().map(|f| f.token.clone()),
            Some(v.token.clone())
        );
        // A trailing dot / uppercase host still normalizes to a match.
        assert!(
            store
                .find_pending_http_challenge("Docs.Example.", &v.token, 1_000)
                .await
                .unwrap()
                .is_some()
        );

        // Wrong token, wrong host → no match (never leaks another host's token).
        assert!(
            store
                .find_pending_http_challenge("docs.example", "not-the-token", 1_000)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .find_pending_http_challenge("other.example", &v.token, 1_000)
                .await
                .unwrap()
                .is_none()
        );

        // Past the TTL → refused (a stale token can't be redeemed forever).
        assert!(
            store
                .find_pending_http_challenge(
                    "docs.example",
                    &v.token,
                    1_000 + CHALLENGE_TTL_SECS + 1
                )
                .await
                .unwrap()
                .is_none()
        );

        // A DNS-method challenge is never served over the HTTP edge route.
        let dv = store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("dns-site"),
                "dns.example",
                VerificationMethod::Dns,
                1_000,
            )
            .await
            .unwrap();
        assert!(
            store
                .find_pending_http_challenge("dns.example", &dv.token, 1_000)
                .await
                .unwrap()
                .is_none()
        );
    }

    /// A wildcard can only be attached with DNS proof; an HTTP token at the base
    /// host is refused. And a stale HTTP self-serve index entry (left by a later
    /// method change) never serves the wrong challenge — the lookup re-validates.
    #[tokio::test]
    async fn wildcard_requires_dns_and_stale_index_is_safe() {
        use crate::domain_verify::VerificationMethod;

        let store = store();

        // HTTP-verify the base host, then try to attach the wildcard → refused.
        let http = store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("s"),
                "*.example.com",
                VerificationMethod::Http,
                100,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &SiteName::new("s"), "*.example.com")
            .await
            .unwrap();
        let err = store
            .attach_verified_domain(ProjectRef::DEFAULT, &SiteName::new("s"), "*.example.com")
            .await
            .expect_err("wildcard with only HTTP proof must be refused");
        assert!(matches!(err, DeployError::Conflict(_)), "got {err:?}");

        // Drop it and re-verify via DNS → the wildcard now attaches. This replaces
        // the record (the old HTTP token's self-serve index entry is dropped on
        // remove), and re-proves via DNS.
        store
            .remove_domain_verification(ProjectRef::DEFAULT, &SiteName::new("s"), "*.example.com")
            .await
            .unwrap();
        // The removed HTTP token is no longer self-servable.
        assert!(
            store
                .find_pending_http_challenge("example.com", &http.token, 100)
                .await
                .unwrap()
                .is_none()
        );
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("s"),
                "*.example.com",
                VerificationMethod::Dns,
                200,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(ProjectRef::DEFAULT, &SiteName::new("s"), "*.example.com")
            .await
            .unwrap();
        let cfg = store
            .attach_verified_domain(ProjectRef::DEFAULT, &SiteName::new("s"), "*.example.com")
            .await
            .unwrap();
        assert_eq!(cfg.domains.wildcards, vec!["*.example.com".to_string()]);

        // Stale-index safety: an HTTP challenge whose record is later switched to
        // DNS (without removal) leaves a dangling token index; the lookup loads
        // the current (DNS) record and refuses to serve the old HTTP token.
        let h2 = store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("s2"),
                "host.example",
                VerificationMethod::Http,
                300,
            )
            .await
            .unwrap();
        assert!(
            store
                .find_pending_http_challenge("host.example", &h2.token, 300)
                .await
                .unwrap()
                .is_some()
        );
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("s2"),
                "host.example",
                VerificationMethod::Dns,
                300,
            )
            .await
            .unwrap();
        assert!(
            store
                .find_pending_http_challenge("host.example", &h2.token, 300)
                .await
                .unwrap()
                .is_none(),
            "a stale HTTP index must not serve a token whose record is now DNS"
        );
    }

    #[tokio::test]
    async fn pending_verifications_are_capped_per_site() {
        let store = store();
        // Seed the cap's worth of distinct pending hosts — all accepted.
        for i in 0..64 {
            store
                .start_domain_verification(
                    ProjectRef::DEFAULT,
                    &SiteName::new("site"),
                    &format!("h{i}.example"),
                    VerificationMethod::Http,
                    100,
                )
                .await
                .unwrap();
        }
        // One more genuinely-new host is refused (bounds the reconcile fan-out).
        let err = store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("site"),
                "overflow.example",
                VerificationMethod::Http,
                100,
            )
            .await
            .expect_err("the 65th pending host must be rejected");
        assert!(matches!(err, DeployError::Conflict(_)), "got {err:?}");
        // Re-running an EXISTING host still works (returns early before the cap).
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("site"),
                "h0.example",
                VerificationMethod::Http,
                100,
            )
            .await
            .expect("re-running an existing challenge is not capped");
        // A different site has its own budget.
        store
            .start_domain_verification(
                ProjectRef::DEFAULT,
                &SiteName::new("other"),
                "fresh.example",
                VerificationMethod::Http,
                100,
            )
            .await
            .expect("a different site is unaffected");
    }

    fn store() -> DeployStore {
        use crate::kv::MemoryKv;
        DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()))
    }

    #[tokio::test]
    async fn a_workload_whose_instance_ids_collide_with_another_is_refused() {
        use crate::compute::{ComputeWorkload, PlacementConstraints};
        let s = store();
        let wl = |name: &str| ComputeWorkload {
            version: crate::SCHEMA_VERSION,
            name: name.into(),
            active: "h".into(),
            replicas: 1,
            placement: PlacementConstraints::default(),
            priority: Default::default(),
        };
        s.set_compute_workload(ProjectRef::new("acme"), &wl("prod-web"))
            .await
            .unwrap();
        s.set_compute_workload(ProjectRef::DEFAULT, &wl("pg-shared"))
            .await
            .unwrap();
        // `acme-prod`/`web` and `acme`/`prod-web` both derive `acme-prod-web-<n>`.
        let e = s
            .set_compute_workload(ProjectRef::new("acme-prod"), &wl("web"))
            .await
            .unwrap_err();
        assert!(matches!(e, DeployError::Conflict(_)), "{e}");
        // Project `pg`'s `shared` would derive the `default` workload `pg-shared`'s ids.
        assert!(matches!(
            s.set_compute_workload(ProjectRef::new("pg"), &wl("shared"))
                .await
                .unwrap_err(),
            DeployError::Conflict(_)
        ));
        // ...and the other way round.
        s.set_compute_workload(ProjectRef::new("ops"), &wl("cache"))
            .await
            .unwrap();
        assert!(matches!(
            s.set_compute_workload(ProjectRef::DEFAULT, &wl("ops-cache"))
                .await
                .unwrap_err(),
            DeployError::Conflict(_)
        ));
        // A tenant can never take a managed-DB server's ids.
        assert!(matches!(
            s.set_compute_workload(ProjectRef::new("bramp"), &wl("db-abc"))
                .await
                .unwrap_err(),
            DeployError::Conflict(_)
        ));
        s.set_compute_workload(ProjectRef::DEFAULT, &wl("bramp-db-abc"))
            .await
            .unwrap();
        // The import/sync paths run the same check over the slice they write.
        let slice = |name: &str| crate::kv::KvDumpEntry {
            key: crate::compute::workload_key("acme-prod", name),
            value: b"{}".to_vec(),
            version: 1,
        };
        assert!(matches!(
            s.check_imported_compute_workloads(ProjectRef::new("acme-prod"), &[slice("web")])
                .await
                .unwrap_err(),
            DeployError::Conflict(_)
        ));
        s.check_imported_compute_workloads(ProjectRef::new("acme-prod"), &[slice("api")])
            .await
            .unwrap();
        // The refusal names neither the other workload nor its project.
        let msg = s
            .set_compute_workload(ProjectRef::new("acme-prod"), &wl("web"))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            !msg.contains("prod-web") && !msg.contains("`acme`"),
            "{msg}"
        );
        // The claim index: a stale claim (owner gone) is reclaimed; a live one refuses even when
        // the scan cannot see the other workload yet (a concurrent create that claimed first).
        s.kv.put("compute-stem/zz-q", b"gone\nx".to_vec())
            .await
            .unwrap();
        s.set_compute_workload(ProjectRef::new("zz"), &wl("q"))
            .await
            .unwrap();
        s.kv.put("compute-stem/yy-r", b"other\nworkload".to_vec())
            .await
            .unwrap();
        s.kv.put(
            &crate::compute::workload_key("other", "workload"),
            serde_json::to_vec(&wl("workload")).unwrap(),
        )
        .await
        .unwrap();
        assert!(matches!(
            s.set_compute_workload(ProjectRef::new("yy"), &wl("r"))
                .await
                .unwrap_err(),
            DeployError::Conflict(_)
        ));
        // A very recent claim whose workload is not written yet (a concurrent create in flight)
        // is live, not stale.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        s.kv.put(
            "compute-stem/xx-s",
            format!("racer\ninflight\n{now}").into_bytes(),
        )
        .await
        .unwrap();
        assert!(matches!(
            s.set_compute_workload(ProjectRef::new("xx"), &wl("s"))
                .await
                .unwrap_err(),
            DeployError::Conflict(_)
        ));
        // Deleting a workload releases its claim.
        s.delete_compute_workload(ProjectRef::new("zz"), "q")
            .await
            .unwrap();
        assert!(s.kv.get("compute-stem/zz-q").await.unwrap().is_none());
        // Updating an existing workload, and distinct stems, still work.
        s.set_compute_workload(ProjectRef::new("acme"), &wl("prod-web"))
            .await
            .unwrap();
        s.set_compute_workload(ProjectRef::new("acme"), &wl("prod"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn default_project_is_visible_on_a_fresh_store_and_ensure_is_idempotent() {
        let s = store();
        let default = crate::project::DEFAULT_PROJECT;

        // Reader backstop: even before any write, `default` resolves and lists.
        assert!(
            s.get_project(default).await.unwrap().is_some(),
            "`project show default` must never 404, even on a fresh store"
        );
        let listed = s.list_projects().await.unwrap();
        assert_eq!(
            listed.iter().filter(|p| p.name == default).count(),
            1,
            "`project ls` must show exactly one `default` on a fresh store"
        );
        // A non-existent project is still absent (the backstop is default-only).
        assert!(s.get_project("nope").await.unwrap().is_none());

        // project_exists (the middleware's ghost guard): default always exists;
        // an uncreated project does not, so a write to it is rejected upstream.
        assert!(s.project_exists(default).await.unwrap());
        assert!(!s.project_exists("nope").await.unwrap());

        // Boot ensure materializes the record once, then is a no-op.
        assert!(
            s.ensure_default_project().await.unwrap(),
            "first ensure creates"
        );
        assert!(
            !s.ensure_default_project().await.unwrap(),
            "second ensure is idempotent (presence-checked)"
        );

        // After materialization the record is real (not the backstop) and still unique.
        let listed = s.list_projects().await.unwrap();
        assert_eq!(
            listed.iter().filter(|p| p.name == default).count(),
            1,
            "materializing `default` must not duplicate it in the listing"
        );
        assert_eq!(s.get_project(default).await.unwrap().unwrap().name, default);
    }

    #[tokio::test]
    async fn daemon_config_store_round_trips_and_rolls_back() {
        use crate::daemon_config::DaemonConfig;
        let s = store();
        // None set → baseline.
        assert!(s.get_daemon_config().await.unwrap().is_none());
        assert!(s.daemon_config_generation().await.unwrap().is_none());

        // Set gen 1.
        let g1cfg = DaemonConfig {
            default_site: Some("one".into()),
            ..Default::default()
        };
        let g1 = s.set_daemon_config(&g1cfg).await.unwrap();
        assert_eq!(
            s.daemon_config_generation().await.unwrap().as_deref(),
            Some(g1.as_str())
        );
        assert_eq!(s.get_daemon_config().await.unwrap().unwrap(), g1cfg);
        assert!(s.daemon_config_history().await.unwrap().is_empty());

        // Set gen 2 → gen 1 goes to history.
        let g2cfg = DaemonConfig {
            default_site: Some("two".into()),
            ..Default::default()
        };
        let g2 = s.set_daemon_config(&g2cfg).await.unwrap();
        assert_ne!(g1, g2);
        assert_eq!(s.daemon_config_history().await.unwrap(), vec![g1.clone()]);

        // Rollback → back to gen 1.
        let rolled = s.rollback_daemon_config().await.unwrap();
        assert_eq!(rolled.as_deref(), Some(g1.as_str()));
        assert_eq!(
            s.daemon_config_generation().await.unwrap().as_deref(),
            Some(g1.as_str())
        );
        assert_eq!(s.get_daemon_config().await.unwrap().unwrap(), g1cfg);
        // No further history → rollback is a no-op signal.
        assert!(s.rollback_daemon_config().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn compute_store_round_trips() {
        use crate::compute::{ComputeSpec, ComputeWorkload, PlacementConstraints, RootSource};
        let s = store();
        let spec = ComputeSpec::builder(RootSource::Rootfs("r".repeat(64)), 1, 256, 8080)
            .kernel("k".repeat(64))
            .entrypoint(vec!["/app".into()])
            .build();
        // Content-addressed spec: storing returns the hash; re-reads match.
        let hash = s.put_compute_spec(&spec).await.unwrap();
        assert_eq!(hash, spec.id());
        assert_eq!(s.get_compute_spec(&hash).await.unwrap(), Some(spec));
        assert!(s.get_compute_spec("deadbeef").await.unwrap().is_none());

        // Workload desired state: set / get / list / delete.
        let workload = ComputeWorkload {
            version: crate::SCHEMA_VERSION,
            name: "api".into(),
            active: hash.clone(),
            replicas: 3,
            placement: PlacementConstraints::default(),
            priority: Default::default(),
        };
        s.set_compute_workload(ProjectRef::DEFAULT, &workload)
            .await
            .unwrap();
        assert_eq!(
            s.get_compute_workload(ProjectRef::DEFAULT, "api")
                .await
                .unwrap(),
            Some(workload)
        );
        assert_eq!(
            s.list_compute_workloads(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            s.delete_compute_workload(ProjectRef::DEFAULT, "api")
                .await
                .unwrap()
        );
        assert!(
            !s.delete_compute_workload(ProjectRef::DEFAULT, "api")
                .await
                .unwrap()
        );
        assert!(
            s.list_compute_workloads(ProjectRef::DEFAULT)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// A distinct, blob-free manifest (distinguished only by its config), so it
    /// activates without a real blob backend.
    fn empty_manifest(clean_urls: bool) -> Manifest {
        Manifest {
            config: DeployConfig {
                clean_urls,
                ..DeployConfig::default()
            },
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn deploy_meta_records_sizes_and_merges_provenance() {
        let store = store();
        let mut manifest = Manifest::default();
        manifest.files.insert("index.html".into(), {
            let mut e = entry("aa");
            e.size = 10;
            e
        });
        manifest.files.insert("app.js".into(), {
            let mut e = entry("bb");
            e.size = 32;
            e
        });

        // First store carries provenance.
        let id = store
            .put_manifest_with(
                &manifest,
                DeployMetaInput {
                    source: Some("abc123".into()),
                    message: Some("first".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let meta = store.get_meta(&id).await.unwrap().unwrap();
        assert_eq!(meta.file_count, 2);
        assert_eq!(meta.total_size, 42);
        assert_eq!(meta.source.as_deref(), Some("abc123"));
        let created = meta.created_at;

        // Re-store with empty input preserves created_at and prior provenance.
        store
            .put_manifest_with(&manifest, DeployMetaInput::default())
            .await
            .unwrap();
        let meta = store.get_meta(&id).await.unwrap().unwrap();
        assert_eq!(meta.created_at, created);
        assert_eq!(meta.source.as_deref(), Some("abc123"));
        assert_eq!(meta.message.as_deref(), Some("first"));
    }

    #[tokio::test]
    async fn aliases_round_trip_and_guard_completeness() {
        let store = store();
        let manifest = empty_manifest(false);
        let id = store.put_manifest(&manifest).await.unwrap();

        // Unknown deployment cannot be aliased.
        assert!(matches!(
            store
                .set_alias(ProjectRef::DEFAULT, "blog", "staging", "deadbeef")
                .await,
            Err(DeployError::NotFound(_))
        ));

        store
            .set_alias(ProjectRef::DEFAULT, "blog", "staging", &id)
            .await
            .unwrap();
        assert_eq!(
            store
                .get_alias(ProjectRef::DEFAULT, "blog", "staging")
                .await
                .unwrap(),
            Some(id.clone())
        );
        let aliases = store
            .list_aliases(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap();
        assert_eq!(aliases.get("staging"), Some(&id));

        assert!(
            store
                .remove_alias(ProjectRef::DEFAULT, "blog", "staging")
                .await
                .unwrap()
        );
        assert!(
            !store
                .remove_alias(ProjectRef::DEFAULT, "blog", "staging")
                .await
                .unwrap()
        );
        assert_eq!(
            store
                .get_alias(ProjectRef::DEFAULT, "blog", "staging")
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn retention_keep_last_collects_older_history() {
        let store = store();
        // Three distinct deployments, activated oldest→newest.
        let m1 = empty_manifest(false);
        let m2 = empty_manifest(true);
        let mut m3 = empty_manifest(true);
        m3.config.trailing_slash = crate::config::TrailingSlash::Always;
        let id1 = store.put_manifest(&m1).await.unwrap();
        let id2 = store.put_manifest(&m2).await.unwrap();
        let id3 = store.put_manifest(&m3).await.unwrap();
        store
            .activate(ProjectRef::DEFAULT, "blog", &id1)
            .await
            .unwrap();
        store
            .activate(ProjectRef::DEFAULT, "blog", &id2)
            .await
            .unwrap();
        store
            .activate(ProjectRef::DEFAULT, "blog", &id3)
            .await
            .unwrap();

        // Default: full history kept, nothing collectable.
        let report = store.collect_garbage(false).await.unwrap();
        assert_eq!(report.manifests_removed, 0);

        // keep_last = 1 keeps only the most recent (== current id3); id1 and id2
        // become orphans. An alias to id1 rescues it.
        store
            .set_alias(ProjectRef::DEFAULT, "blog", "pinned", &id1)
            .await
            .unwrap();
        let report = store
            .collect_garbage_with(
                false,
                GcOptions {
                    keep_last: Some(1),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(report.manifests_removed, 1); // only id2 (id1 aliased, id3 current)
    }

    #[tokio::test]
    async fn grace_window_protects_in_flight_manifest() {
        let store = store();
        // An uploaded-but-never-activated manifest: an orphan.
        let id = store.put_manifest(&empty_manifest(false)).await.unwrap();
        assert!(store.get_manifest(&id).await.unwrap().is_some());

        // With a grace window it is protected (treated as in-flight)...
        let report = store
            .collect_garbage_with(
                false,
                GcOptions {
                    grace_secs: 3600,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(report.manifests_removed, 0);

        // ...without one, it is collectable.
        let report = store.collect_garbage(false).await.unwrap();
        assert_eq!(report.manifests_removed, 1);
    }

    /// GC prune is REFUSED on a backend whose `allows_prune()` is `false` (a read-fallback
    /// `FallbackStorage` — its union `list` over a primary-only `delete` would report a secondary-only
    /// orphan reclaimed while a read resurrects it). A dry-run/report (`prune == false`) still proceeds.
    #[tokio::test]
    async fn gc_refuses_prune_on_no_prune_backend() {
        use crate::kv::MemoryKv;
        /// A `Storage` that forbids pruning (models the `FallbackStorage` composite) — every op is a
        /// benign default; the point is `allows_prune() == false`.
        struct NoPruneStorage;
        #[async_trait::async_trait]
        impl Storage for NoPruneStorage {
            async fn get(&self, _: &str) -> Result<GetObject, StorageError> {
                Err(StorageError::NotFound(String::new()))
            }
            async fn get_range(
                &self,
                _: &str,
                _: u64,
                _: Option<u64>,
            ) -> Result<GetObject, StorageError> {
                Err(StorageError::NotFound(String::new()))
            }
            async fn put(
                &self,
                _: &str,
                _: ByteStream,
                _: PutMeta,
            ) -> Result<ObjectMeta, StorageError> {
                Err(StorageError::unsupported("no-prune"))
            }
            async fn head(&self, _: &str) -> Result<ObjectMeta, StorageError> {
                Err(StorageError::NotFound(String::new()))
            }
            async fn delete(&self, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
            async fn list(&self, _: &str) -> Result<Vec<ObjectMeta>, StorageError> {
                Ok(Vec::new())
            }
            fn allows_prune(&self) -> bool {
                false
            }
        }

        let store = DeployStore::new(Arc::new(NoPruneStorage), Arc::new(MemoryKv::new()));
        // A destructive prune is refused BEFORE anything is touched.
        assert!(
            matches!(
                store.collect_garbage(true).await,
                Err(DeployError::PruneUnsafeWithFallback)
            ),
            "GC prune must be refused on a no-prune (read-fallback) backend"
        );
        // A non-pruning drift/report pass is unaffected.
        assert!(
            store.collect_garbage(false).await.is_ok(),
            "a non-pruning GC report must still proceed on a no-prune backend"
        );
    }

    #[tokio::test]
    async fn resolve_manifest_id_exact_prefix_and_missing() {
        let store = store();
        let id = store.put_manifest(&empty_manifest(true)).await.unwrap();

        // Exact id resolves to itself.
        assert_eq!(
            store.resolve_manifest_id(&id).await.unwrap().as_deref(),
            Some(id.as_str())
        );
        // A unique prefix (the DNS-label use case) resolves to the full id.
        assert_eq!(
            store
                .resolve_manifest_id(&id[..16])
                .await
                .unwrap()
                .as_deref(),
            Some(id.as_str())
        );
        // An unknown prefix resolves to nothing.
        assert!(
            store
                .resolve_manifest_id("ffffffffffffffff")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn delete_site_removes_config_routing_and_aliases() {
        let store = store();
        let mut cfg = SiteConfig::default();
        cfg.domains.primary = Some("blog.example".into());
        cfg.domains.wildcards = vec!["*.preview.blog.example".into()];
        store
            .set_site_config(ProjectRef::DEFAULT, "blog", &cfg)
            .await
            .unwrap();
        // A real deployment so the alias points at something valid.
        let id = store.put_manifest(&empty_manifest(true)).await.unwrap();
        store
            .set_alias(ProjectRef::DEFAULT, "blog", "stable", &id)
            .await
            .unwrap();

        // Present: config stored + its hosts route to it.
        assert!(
            store
                .get_site_config(ProjectRef::DEFAULT, "blog")
                .await
                .unwrap()
                .is_some()
        );
        assert_eq!(
            store
                .resolve_site_by_host("blog.example")
                .await
                .unwrap()
                .map(|o| o.site)
                .as_deref(),
            Some("blog")
        );

        store
            .delete_site(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap();

        // Gone: config pointer, domain routing (host freed), aliases.
        assert!(
            store
                .get_site_config(ProjectRef::DEFAULT, "blog")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .resolve_site_by_host("blog.example")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .list_aliases(ProjectRef::DEFAULT, "blog")
                .await
                .unwrap()
                .is_empty()
        );

        // Idempotent — deleting an absent site is a no-op.
        store
            .delete_site(ProjectRef::DEFAULT, "blog")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn gc_blob_reachability_is_a_cross_project_union() {
        use crate::kv::MemoryKv;
        // A real blob store so blob deletion is observable.
        let store = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));

        // Three blobs: `shared` (referenced by project acme), `keep` (project shop's
        // current), and `dead` (referenced by no live deployment anywhere). The blob
        // key is the content hash, so hash the actual bytes (put_blob verifies it).
        let shared = sha256_hex(b"shared-blob");
        let keep = sha256_hex(b"keep-blob");
        let dead = sha256_hex(b"dead-blob");
        store
            .put_blob(&shared, once_bytes(b"shared-blob"))
            .await
            .unwrap();
        store
            .put_blob(&keep, once_bytes(b"keep-blob"))
            .await
            .unwrap();
        store
            .put_blob(&dead, once_bytes(b"dead-blob"))
            .await
            .unwrap();

        let m_shared = manifest_with(&[("index.html", &shared)]);
        let m_keep = manifest_with(&[("index.html", &keep)]);
        let m_dead = manifest_with(&[("old.html", &dead)]);
        let id_shared = store.put_manifest(&m_shared).await.unwrap();
        let id_keep = store.put_manifest(&m_keep).await.unwrap();
        let id_dead = store.put_manifest(&m_dead).await.unwrap();

        // Project "acme": current → the shared manifest (its only reference to `shared`).
        let acme = ProjectRef::new("acme");
        store.activate(acme, "site", &id_shared).await.unwrap();
        // Project "shop": activated the shared manifest first, then `keep`, so with
        // keep_last=1 the shared manifest is an ORPHAN *within shop* — its survival
        // depends entirely on acme still referencing it (the cross-project union).
        let shop = ProjectRef::new("shop");
        store.activate(shop, "site", &id_shared).await.unwrap();
        store.activate(shop, "site", &id_keep).await.unwrap();
        // `m_dead` is stored but never activated in any project.

        let report = store
            .collect_garbage_with(
                true,
                GcOptions {
                    keep_last: Some(1),
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // The truly-dead manifest and its unshared blob are collected.
        assert!(store.get_manifest(&id_dead).await.unwrap().is_none());
        assert!(
            !store.has_blob(&dead).await.unwrap(),
            "dead blob is reclaimed"
        );
        assert_eq!(report.manifests_removed, 1, "only the dead manifest goes");

        // The shared manifest + blob SURVIVE: orphaned in shop but current in acme.
        // A per-project (non-union) GC would have wrongly collected them.
        assert!(
            store.get_manifest(&id_shared).await.unwrap().is_some(),
            "shared manifest kept by acme's reference"
        );
        assert!(
            store.has_blob(&shared).await.unwrap(),
            "shared blob kept — reachability is the union across projects"
        );
        // shop's current is untouched.
        assert!(store.has_blob(&keep).await.unwrap());
        assert_eq!(
            store.current_id(acme, "site").await.unwrap().as_deref(),
            Some(id_shared.as_str())
        );
    }

    #[tokio::test]
    async fn gc_preserves_live_function_components() {
        // REGRESSION (data-loss bug): a live FUNCTION's component blobs live in the same CAS as site
        // files but are named by no site manifest, and `delete_function` defers their cleanup to
        // prune. Before the fix, `collect_garbage`'s referenced set omitted them, so a prune deleted a
        // LIVE function's component (every invoke then 404s — a production `identity` incident). With
        // the fix they are referenced and survive; an unreferenced orphan is still reclaimed.
        use crate::function::{Function, FunctionConfig, Lifecycle, Owner};
        use crate::kv::MemoryKv;
        let store = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
        let active = sha256_hex(b"identity.wasm");
        let retained = sha256_hex(b"identity-v1.wasm");
        let dead = sha256_hex(b"orphan.wasm");
        store
            .put_blob(&active, once_bytes(b"identity.wasm"))
            .await
            .unwrap();
        store
            .put_blob(&retained, once_bytes(b"identity-v1.wasm"))
            .await
            .unwrap();
        store
            .put_blob(&dead, once_bytes(b"orphan.wasm"))
            .await
            .unwrap();

        // A live function with a retained older version + a newer active one — no site manifests.
        let mut f = Function::new(
            "identity",
            Owner::Project("default".into()),
            &retained,
            FunctionConfig::default(),
            Lifecycle::Independent,
            1,
        );
        f.upsert_version(&active, Lifecycle::Independent, 2);
        store.put_function(ProjectRef::DEFAULT, &f).await.unwrap();

        store.collect_garbage(true).await.unwrap();

        assert!(
            store.has_blob(&active).await.unwrap(),
            "a LIVE function's active component must survive prune"
        );
        assert!(
            store.has_blob(&retained).await.unwrap(),
            "a retained function version's component must survive prune (rollback target)"
        );
        assert!(
            !store.has_blob(&dead).await.unwrap(),
            "a genuinely unreferenced blob is still reclaimed"
        );
    }

    /// Two-version safety: records written by a NEWER version (here: an extra tenancy key this build
    /// refuses) are never silently skipped where skipping weakens a decision. A prune is REFUSED with
    /// the keys named and NOTHING deleted (the undecodable function's component and the undecodable
    /// live manifest's blobs used to be treated as garbage); a dry run lists them; the function
    /// listing errors (the persona scan reads it fail-closed) while the lossy listing names them; the
    /// project-delete cascade still names the function; a token whose metadata cannot be decoded can
    /// still be revoked; workloads / databases / backend policy error instead of reading as absent.
    #[tokio::test]
    async fn undecodable_stored_records_are_never_silently_skipped() {
        use crate::function::{Function, FunctionConfig, Lifecycle, Owner};
        use crate::kv::MemoryKv;
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(MemStorage::default()), kv.clone());
        let newer_tenancy = serde_json::json!({
            "mode": "scoped", "column": "tenant_id",
            "sources": [{"kind": "token", "claim": "tid", "namespacex": "idp-b"}],
            "read": "own", "write": "own"
        });

        // A live function, then its record rewritten by a "newer version".
        let component = sha256_hex(b"fn.wasm");
        store
            .put_blob(&component, once_bytes(b"fn.wasm"))
            .await
            .unwrap();
        let f = Function::new(
            "svc",
            Owner::Project("default".into()),
            &component,
            FunctionConfig::default(),
            Lifecycle::Independent,
            1,
        );
        store.put_function(ProjectRef::DEFAULT, &f).await.unwrap();
        let fkey = crate::function::keys::meta("default", "svc");
        let mut rec: serde_json::Value =
            serde_json::from_slice(&kv.get(&fkey).await.unwrap().unwrap()).unwrap();
        rec["config"]["tenancy"] = newer_tenancy.clone();
        kv.put(&fkey, serde_json::to_vec(&rec).unwrap())
            .await
            .unwrap();

        // A live (activated) site deployment, then its manifest rewritten likewise.
        let page = sha256_hex(b"page");
        store.put_blob(&page, once_bytes(b"page")).await.unwrap();
        let mut files = BTreeMap::new();
        files.insert(
            "index.html".to_string(),
            FileEntry {
                hash: page.clone(),
                size: 4,
                content_type: None,
                variants: BTreeMap::new(),
            },
        );
        let id = store
            .put_manifest(&Manifest {
                files,
                ..Default::default()
            })
            .await
            .unwrap();
        store
            .activate(ProjectRef::DEFAULT, "web", &id)
            .await
            .unwrap();
        let mkey = keys::manifest(&id);
        let mut man: serde_json::Value =
            serde_json::from_slice(&kv.get(&mkey).await.unwrap().unwrap()).unwrap();
        man["config"]["handlers"] = serde_json::json!([{
            "route": "/api/*", "component": "app.wasm", "tenancy": newer_tenancy
        }]);
        kv.put(&mkey, serde_json::to_vec(&man).unwrap())
            .await
            .unwrap();

        // An unreferenced blob — garbage either way.
        let junk = sha256_hex(b"junk");
        store.put_blob(&junk, once_bytes(b"junk")).await.unwrap();

        // Prune (round 3, MEDIUM-1): the held records are JSON, so everything they could reference
        // is KEPT and the prune RUNS — one unreadable record no longer stops it for everything else.
        let report = store.collect_garbage(true).await.expect("prune runs");
        assert!(
            report.undecodable_records.contains(&fkey)
                && report.undecodable_records.contains(&mkey),
            "{:?}",
            report.undecodable_records
        );
        assert!(
            store.has_blob(&component).await.unwrap(),
            "function component kept"
        );
        assert!(store.has_blob(&page).await.unwrap(), "live site file kept");
        assert!(kv.get(&mkey).await.unwrap().is_some(), "live manifest kept");
        assert!(
            !store.has_blob(&junk).await.unwrap(),
            "real garbage reclaimed"
        );

        // A held record that is not even JSON: nothing it references can be read, so the prune
        // REFUSES (nothing deleted) — until an operator acknowledges it.
        let junk2 = sha256_hex(b"junk2");
        store.put_blob(&junk2, once_bytes(b"junk2")).await.unwrap();
        let opaque = crate::function::keys::meta("default", "opaque");
        kv.put(&opaque, b"\xff\x00 not json".to_vec())
            .await
            .unwrap();
        let err = store
            .collect_garbage(true)
            .await
            .expect_err("prune refused on an opaque record");
        assert!(
            matches!(&err, DeployError::UndecodableRecords { keys, .. } if keys == &vec![opaque.clone()]),
            "{err}"
        );
        assert!(store.has_blob(&junk2).await.unwrap(), "nothing deleted");
        store
            .acknowledge_undecodable(&opaque, "planted by a restore; dealt with")
            .await
            .unwrap();
        store
            .collect_garbage(true)
            .await
            .expect("an acknowledged record no longer holds the prune");
        assert!(!store.has_blob(&junk2).await.unwrap());
        assert!(store.has_blob(&component).await.unwrap(), "still kept");
        // An acknowledgement only ever applies to a record that does not decode.
        assert!(matches!(
            store
                .acknowledge_undecodable(&mkey.replace(&id, "missing"), "")
                .await,
            Err(DeployError::NotFound(_))
        ));
        kv.delete(&opaque).await.unwrap();
        // The authoritative referenced set errors too.
        assert!(store.referenced_blobs(&GcOptions::default()).await.is_err());

        // Function listing: strict errors, lossy names the key, cascade names the function.
        assert!(matches!(
            store.list_stored_functions(ProjectRef::DEFAULT).await,
            Err(DeployError::UndecodableRecords { .. })
        ));
        let (ok, bad) = store
            .list_stored_functions_lossy(ProjectRef::DEFAULT)
            .await
            .unwrap();
        assert!(ok.is_empty() && bad == vec![fkey.clone()]);
        assert_eq!(
            store
                .stored_function_names(ProjectRef::DEFAULT)
                .await
                .unwrap(),
            vec!["svc".to_string()]
        );

        // A token whose metadata this build cannot decode is still revocable.
        kv.put(
            &crate::authz::token_meta_key("rev-abc123"),
            b"{\"from\":\"the future\"}".to_vec(),
        )
        .await
        .unwrap();
        assert!(store.revoke_token("rev-abc").await.unwrap());
        assert!(
            kv.get(&crate::authz::revoked_key("rev-abc123"))
                .await
                .unwrap()
                .is_some()
        );

        // Desired-state / quota / policy records: an error, never a partial or absent view.
        kv.put(
            &crate::compute::workload_key("default", "w"),
            b"{\"x\":1}".to_vec(),
        )
        .await
        .unwrap();
        assert!(
            store
                .list_compute_workloads(ProjectRef::DEFAULT)
                .await
                .is_err()
        );
        kv.put(
            &keys::project_database(ProjectRef::DEFAULT, "db"),
            b"{\"x\":1}".to_vec(),
        )
        .await
        .unwrap();
        assert!(
            store
                .list_project_databases(ProjectRef::DEFAULT)
                .await
                .is_err()
        );
        kv.put(
            &keys::project_config(ProjectRef::DEFAULT, "backend_policy"),
            b"{\"forbid\":\"not-a-list\"}".to_vec(),
        )
        .await
        .unwrap();
        assert!(
            store
                .get_project_backend_policy(ProjectRef::DEFAULT)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn verify_blobs_detects_a_dead_function_reference() {
        // A live function references a component that is MISSING from the backend (the identity-404
        // shape) — `verify_blobs` reports it as a dead reference, attributed to the function.
        use crate::function::{Function, FunctionConfig, Lifecycle, Owner};
        use crate::kv::MemoryKv;
        let store = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
        let present = sha256_hex(b"present.wasm");
        let missing = sha256_hex(b"missing.wasm");
        store
            .put_blob(&present, once_bytes(b"present.wasm"))
            .await
            .unwrap();
        // Register `identity` whose active component blob was NOT uploaded (or was lost).
        let f = Function::new(
            "identity",
            Owner::Project("default".into()),
            &missing,
            FunctionConfig::default(),
            Lifecycle::Independent,
            1,
        );
        store.put_function(ProjectRef::DEFAULT, &f).await.unwrap();
        // A healthy function too, so verify reports ONLY the dead one.
        let g = Function::new(
            "healthy",
            Owner::Project("default".into()),
            &present,
            FunctionConfig::default(),
            Lifecycle::Independent,
            1,
        );
        store.put_function(ProjectRef::DEFAULT, &g).await.unwrap();

        let dead = store.verify_blobs(&GcOptions::default()).await.unwrap();
        assert_eq!(dead.len(), 1, "exactly the one missing component: {dead:?}");
        assert_eq!(dead[0].hash, missing);
        assert!(
            dead[0].referrer.contains("identity"),
            "the dead reference must name the referring function: {}",
            dead[0].referrer
        );
    }

    #[tokio::test]
    async fn verify_blob_sizes_detects_declared_vs_stored_drift() {
        // A live manifest declares a blob's size, but the STORED object is a DIFFERENT length (the
        // stale/truncated-derivative shape — declared 26599 but 9 bytes stored). `verify_blob_sizes`
        // reports exactly that drift and ignores a blob whose declared size matches its stored size.
        use crate::kv::MemoryKv;
        let store = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));

        let bad = sha256_hex(b"stale-key-bad");
        let good = sha256_hex(b"intact-key-good");
        // Store arbitrary-length objects at the CAS keys directly (bypassing the content-verified
        // `put_blob`): the drift under test is exactly "stored bytes ≠ what the index declares", so
        // the stored object must NOT hash to its key. `bad` is 9 bytes, `good` is 12 bytes.
        store
            .storage()
            .put(
                &keys::blob(&bad),
                once_bytes(b"truncated"),
                PutMeta::default(),
            )
            .await
            .unwrap();
        store
            .storage()
            .put(
                &keys::blob(&good),
                once_bytes(b"intact-bytes"),
                PutMeta::default(),
            )
            .await
            .unwrap();

        // The live manifest DECLARES bad=26599 (≠ 9) and good=12 (= 12).
        let mut m = Manifest::default();
        m.files.insert(
            "thumb.jpg".into(),
            FileEntry {
                hash: bad.clone(),
                size: 26599,
                content_type: None,
                variants: Default::default(),
            },
        );
        m.files.insert(
            "logo.png".into(),
            FileEntry {
                hash: good.clone(),
                size: 12,
                content_type: None,
                variants: Default::default(),
            },
        );
        let id = store.put_manifest(&m).await.unwrap();
        store
            .activate(ProjectRef::DEFAULT, "www", &id)
            .await
            .unwrap();

        let mism = store
            .verify_blob_sizes(&GcOptions::default())
            .await
            .unwrap();
        assert_eq!(
            mism.len(),
            1,
            "only the drifted blob is a size mismatch (the matching one is silent): {mism:?}"
        );
        assert_eq!(mism[0].hash, bad);
        assert_eq!(mism[0].declared, 26599, "the manifest-declared size");
        assert_eq!(mism[0].stored, Some(9), "the actual stored byte count");

        // The matching blob is NOT reported — proves the detector compares declared vs stored, not
        // a vacuous declared-vs-declared (which would surface zero OR both).
        assert!(
            mism.iter().all(|m| m.hash != good),
            "a blob whose stored size matches its declared size is never reported"
        );
    }

    #[tokio::test]
    async fn same_site_name_in_two_projects_is_isolated() {
        use crate::kv::MemoryKv;
        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));
        let acme = ProjectRef::new("acme");
        let shop = ProjectRef::new("shop");

        // Two projects each have a site literally named "www" — independent records.
        let id_a = store.put_manifest(&empty_manifest(false)).await.unwrap();
        let id_b = store.put_manifest(&empty_manifest(true)).await.unwrap();
        store.activate(acme, "www", &id_a).await.unwrap();
        store.activate(shop, "www", &id_b).await.unwrap();

        // Distinct current pointers — no cross-talk.
        assert_eq!(
            store.current_id(acme, "www").await.unwrap().as_deref(),
            Some(id_a.as_str())
        );
        assert_eq!(
            store.current_id(shop, "www").await.unwrap().as_deref(),
            Some(id_b.as_str())
        );
        assert_ne!(id_a, id_b);

        // Distinct configs + aliases keyed under each project.
        let mut cfg_a = SiteConfig::default();
        cfg_a.domains.primary = Some("acme.example".into());
        store.set_site_config(acme, "www", &cfg_a).await.unwrap();
        let mut cfg_b = SiteConfig::default();
        cfg_b.domains.primary = Some("shop.example".into());
        store.set_site_config(shop, "www", &cfg_b).await.unwrap();
        store
            .set_alias(acme, "www", "staging", &id_a)
            .await
            .unwrap();

        assert_eq!(
            store
                .get_site_config(acme, "www")
                .await
                .unwrap()
                .unwrap()
                .domains
                .primary
                .as_deref(),
            Some("acme.example")
        );
        assert_eq!(
            store
                .get_site_config(shop, "www")
                .await
                .unwrap()
                .unwrap()
                .domains
                .primary
                .as_deref(),
            Some("shop.example")
        );
        // acme's alias is not visible under shop.
        assert!(
            store
                .get_alias(acme, "www", "staging")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_alias(shop, "www", "staging")
                .await
                .unwrap()
                .is_none()
        );
        assert!(store.list_aliases(shop, "www").await.unwrap().is_empty());

        // Each host resolves to its owning (project, site); deleting one leaves the other.
        assert_eq!(
            store.resolve_site_by_host("acme.example").await.unwrap(),
            Some(DomainOwner::new("acme", "www"))
        );
        assert_eq!(
            store.resolve_site_by_host("shop.example").await.unwrap(),
            Some(DomainOwner::new("shop", "www"))
        );
        store.delete_site(acme, "www").await.unwrap();
        assert!(store.get_site_config(acme, "www").await.unwrap().is_none());
        assert!(
            store.get_site_config(shop, "www").await.unwrap().is_some(),
            "deleting acme/www must not touch shop/www"
        );
        assert!(store.current_id(shop, "www").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn project_entity_crud_and_delete_guard() {
        use crate::project::Project;
        let store = store();
        let acme = Project {
            version: crate::SCHEMA_VERSION,
            name: "acme".into(),
            created_at: 1,
            meta: Default::default(),
            config: Default::default(),
            secrets_ref: None,
        };
        // Create + read back; content-addressed id round-trips.
        let hash = store.put_project(&acme).await.unwrap();
        assert_eq!(hash, acme.id());
        assert_eq!(store.get_project("acme").await.unwrap(), Some(acme.clone()));
        assert!(store.get_project("ghost").await.unwrap().is_none());
        // `default` is always present (the always-exists backstop), alongside acme.
        let names: Vec<String> = store
            .list_projects()
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(names, vec!["acme".to_string(), "default".to_string()]);

        // Delete refuses while the project owns a resource…
        store
            .set_site_config(ProjectRef::new("acme"), "www", &SiteConfig::default())
            .await
            .unwrap();
        assert!(matches!(
            store.delete_project("acme").await,
            Err(DeployError::Conflict(_))
        ));
        // …and succeeds once it is empty.
        store
            .delete_site(ProjectRef::new("acme"), "www")
            .await
            .unwrap();
        assert!(store.delete_project("acme").await.unwrap());
        assert!(store.get_project("acme").await.unwrap().is_none());

        // The reserved default project can never be deleted.
        assert!(matches!(
            store.delete_project("default").await,
            Err(DeployError::Conflict(_))
        ));
    }

    #[tokio::test]
    async fn open_blob_cached_caches_small_and_streams_large() {
        use crate::kv::MemoryKv;
        let store = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));

        // A small blob is served from the in-memory cache, byte-for-byte, and lands
        // resident so the next read is a hit (no re-open of storage).
        let small = b"hello, static hot path";
        let small_hash = sha256_hex(small);
        store
            .put_blob(&small_hash, once_bytes(small))
            .await
            .unwrap();
        match store
            .open_blob_cached(&small_hash, small.len() as u64)
            .await
            .unwrap()
        {
            BlobBody::Cached(bytes) => assert_eq!(&bytes[..], small),
            BlobBody::Stream(_) => panic!("small blob should be cached, not streamed"),
            BlobBody::Mapped(_) => panic!("small blob should be cached, not mapped"),
        }
        {
            let cache = store.blob_body_cache.read().unwrap();
            assert!(cache.map.contains_key(&small_hash));
            assert_eq!(cache.bytes, small.len());
        }
        assert!(matches!(
            store
                .open_blob_cached(&small_hash, small.len() as u64)
                .await
                .unwrap(),
            BlobBody::Cached(_)
        ));

        // A blob over the threshold always streams and is never cached.
        let large = vec![7u8; SMALL_BLOB_CACHE_MAX as usize + 1];
        let large_hash = sha256_hex(&large);
        let put_body = {
            let large = large.clone();
            futures::stream::once(async move { Ok(bytes::Bytes::from(large)) }).boxed()
        };
        store.put_blob(&large_hash, put_body).await.unwrap();
        match store
            .open_blob_cached(&large_hash, large.len() as u64)
            .await
            .unwrap()
        {
            BlobBody::Stream(object) => {
                let mut body = object.body;
                let mut got = Vec::new();
                while let Some(chunk) = body.next().await {
                    got.extend_from_slice(&chunk.unwrap());
                }
                assert_eq!(got, large);
            }
            BlobBody::Cached(_) => panic!("large blob must stream, not cache"),
            // MemStorage has no local file to map, so a large blob streams here.
            BlobBody::Mapped(_) => panic!("MemStorage can't memory-map; expected a stream"),
        }
        assert!(
            !store
                .blob_body_cache
                .read()
                .unwrap()
                .map
                .contains_key(&large_hash)
        );
    }

    #[tokio::test]
    async fn enumerate_and_purge_project_are_scoped() {
        use crate::compute::{
            ComputeSpec, ComputeWorkload, PlacementConstraints, RootSource, VolumeRef,
        };
        use crate::function::{Function, FunctionConfig, Lifecycle, Owner};
        use crate::kv::MemoryKv;
        use crate::project::Project;

        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");
        let other = ProjectRef::new("other");

        // Register the project.
        store
            .put_project(&Project {
                version: crate::SCHEMA_VERSION,
                name: "acme".into(),
                created_at: 1,
                meta: Default::default(),
                config: Default::default(),
                secrets_ref: None,
            })
            .await
            .unwrap();

        // A site with an exact-host domain claim (freed by delete_site).
        let mut cfg = SiteConfig::default();
        cfg.domains.primary = Some("acme.example".into());
        store.set_site_config(acme, "www", &cfg).await.unwrap();
        // Attach the host so the global `domain/*` routing claim exists.
        kv.put(
            &keys::domain("acme.example"),
            crate::project::DomainOwner::new("acme", "www").to_bytes(),
        )
        .await
        .unwrap();

        // A function.
        store
            .put_function(
                acme,
                &Function::new(
                    "worker",
                    Owner::Project("acme".into()),
                    "component-hash",
                    FunctionConfig::default(),
                    Lifecycle::default(),
                    0,
                ),
            )
            .await
            .unwrap();

        // A compute workload whose active spec mounts a named volume.
        let spec = ComputeSpec::builder(RootSource::Rootfs("r".repeat(64)), 1, 256, 8080)
            .kernel("k".repeat(64))
            .entrypoint(vec!["/app".into()])
            .volumes(vec![VolumeRef::new("/data", "pg-data", 1024)])
            .build();
        let hash = store.put_compute_spec(&spec).await.unwrap();
        store
            .set_compute_workload(
                acme,
                &ComputeWorkload {
                    version: crate::SCHEMA_VERSION,
                    name: "pg".into(),
                    active: hash,
                    replicas: 1,
                    placement: PlacementConstraints::default(),
                    priority: Default::default(),
                },
            )
            .await
            .unwrap();

        // A secret (same control-plane KV, under project/acme/secret/).
        kv.put(&keys::secret(acme, "api-key"), b"sealed".to_vec())
            .await
            .unwrap();
        // A GraphQL safelist entry + a subgraph (both OUTSIDE project/acme/).
        kv.put(
            &format!("{}deadbeef", keys::graphql_safelist_prefix(acme)),
            b"query{me}".to_vec(),
        )
        .await
        .unwrap();
        kv.put(
            &format!("{}users", keys::graphql_subgraph_prefix(acme)),
            b"type Query{me:ID}".to_vec(),
        )
        .await
        .unwrap();
        kv.put("graphql/acme/version", 3u64.to_be_bytes().to_vec())
            .await
            .unwrap();
        // A reverse-index entry for acme, plus one for `other` that must survive.
        kv.put(
            &crate::project::owner_key(crate::project::owner_kind::COMPUTE, "pg"),
            b"acme".to_vec(),
        )
        .await
        .unwrap();
        kv.put(
            &crate::project::owner_key(crate::project::owner_kind::SITE, "elsewhere"),
            b"other".to_vec(),
        )
        .await
        .unwrap();

        // A second project's resource + a shared global CAS key — must be untouched.
        store
            .set_site_config(other, "shop", &SiteConfig::default())
            .await
            .unwrap();
        kv.put("siteconfig/shared-cas", b"body".to_vec())
            .await
            .unwrap();

        // --- enumerate reports each family with the right names + the volume ---
        let plan = store.enumerate_project_resources("acme").await.unwrap();
        assert_eq!(plan.project, "acme");
        assert_eq!(plan.sites, vec!["www".to_string()]);
        assert_eq!(plan.functions, vec!["worker".to_string()]);
        assert_eq!(plan.compute.len(), 1);
        assert_eq!(plan.compute[0].name, "pg");
        assert_eq!(plan.compute[0].volumes, vec!["pg-data".to_string()]);
        assert_eq!(plan.all_volumes(), vec!["pg-data".to_string()]);
        assert_eq!(plan.secrets, vec!["api-key".to_string()]);
        assert_eq!(plan.safelist, 1);
        assert_eq!(plan.subgraphs, vec!["users".to_string()]);
        assert!(!plan.is_empty());

        // --- enumerate mutated nothing (the config-pointer site is still present) ---
        assert!(store.get_project("acme").await.unwrap().is_some());
        assert!(store.get_site_config(acme, "www").await.unwrap().is_some());

        // --- teardown mirrors the cascade: delete the resources, then purge ---
        store.delete_site(acme, "www").await.unwrap();
        store.delete_function(acme, "worker").await.unwrap();
        store.delete_compute_workload(acme, "pg").await.unwrap();
        let purged = store.purge_project("acme").await.unwrap();
        assert!(purged > 0, "purge removed residual keys");

        // acme is gone: pointer, resource prefix, graphql, safelist, reverse index.
        assert!(store.get_project("acme").await.unwrap().is_none());
        assert!(
            kv.list_prefix(&crate::project::resource_prefix("acme"))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(kv.list_prefix("graphql/acme/").await.unwrap().is_empty());
        assert!(
            kv.list_prefix(&keys::graphql_safelist_prefix(acme))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            kv.get(&crate::project::pointer_key("acme"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            kv.get(&crate::project::history_key("acme"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            kv.get(&crate::project::owner_key(
                crate::project::owner_kind::COMPUTE,
                "pg"
            ))
            .await
            .unwrap()
            .is_none()
        );
        // The freed host claim is gone.
        assert!(
            kv.get(&keys::domain("acme.example"))
                .await
                .unwrap()
                .is_none()
        );

        // The second project + the shared global CAS key are intact.
        assert!(
            store
                .get_site_config(other, "shop")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            !kv.list_prefix(&crate::project::resource_prefix("other"))
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            kv.get(&crate::project::owner_key(
                crate::project::owner_kind::SITE,
                "elsewhere"
            ))
            .await
            .unwrap(),
            Some(b"other".to_vec())
        );
        assert!(kv.get("siteconfig/shared-cas").await.unwrap().is_some());

        // purge refuses the reserved default.
        assert!(matches!(
            store.purge_project("default").await,
            Err(DeployError::Conflict(_))
        ));
    }

    /// A legacy (pre-v0.3.12) replica record was persisted with NO `project` field
    /// (it did not exist yet), so it deserializes with an empty `handle.project`.
    /// On read, `list_replica_states` / `list_all_replica_states` must **backfill**
    /// the project from the KV key (`project/<proj>/compute_state/…`) so the backend
    /// derives the REAL project's identity/IPAM key — never `""`. This is the
    /// adoption/reconcile backfill point.
    #[tokio::test]
    async fn read_backfills_project_into_a_legacy_replica_record() {
        use crate::compute::{Endpoint, ReplicaPhase, Scheme, Snapshot, replica_state_key};
        use crate::kv::MemoryKv;
        let kv = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());

        // A legacy record body: exactly what an old binary wrote — no `project` key
        // on the handle, and a parked snapshot with no `project` key either. Written
        // raw under the acme-scoped replica-state key.
        let legacy = serde_json::json!({
            "handle": { "workload": "web", "replica": 0, "backend_ref": "10.0.0.5:8080" },
            "node": 1,
            "backend": "container",
            "endpoint": { "scheme": "http", "host": "10.0.0.5", "port": 8080 },
            "healthy": false,
            "phase": "Zero",
            "snapshot": { "workload": "web", "replica": 0, "data_ref": "img|/rootfs|10.0.0.5|8080" }
        });
        // Sanity: it really has no project field (the pre-v0.3.12 shape).
        assert!(legacy["handle"].get("project").is_none());
        kv.put(
            &replica_state_key("acme", "web", 0),
            serde_json::to_vec(&legacy).unwrap(),
        )
        .await
        .unwrap();

        // Per-workload read backfills the project onto the handle AND the snapshot.
        let states = store
            .list_replica_states(ProjectRef::new("acme"), "web")
            .await
            .unwrap();
        assert_eq!(states.len(), 1);
        assert_eq!(
            states[0].handle.project, "acme",
            "handle project backfilled"
        );
        assert_eq!(states[0].handle.workload, "web");
        assert_eq!(
            states[0].snapshot.as_ref().unwrap().project,
            "acme",
            "parked snapshot's project backfilled too"
        );
        assert_eq!(states[0].phase, ReplicaPhase::Zero);

        // The cross-project read also backfills from each record's own key.
        let all = store.list_all_replica_states().await.unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].handle.project, "acme");

        // And a freshly-written record (project already set) round-trips unchanged —
        // the backfill is idempotent, never overwriting a real project.
        store
            .set_replica_state(
                ProjectRef::new("beta"),
                &crate::compute::ObservedInstance {
                    handle: crate::compute::InstanceHandle::new(
                        "beta".into(),
                        "web".into(),
                        0,
                        "10.0.0.6:8080".into(),
                    ),
                    node: 1,
                    backend: "container".into(),
                    endpoint: Endpoint::new(Scheme::Http, "10.0.0.6".into(), 8080),
                    region: None,
                    healthy: true,
                    started_at: None,
                    phase: ReplicaPhase::Running,
                    readiness: crate::compute::Readiness::Provisioned,
                    data_dir: None,
                    snapshot: None::<Snapshot>,
                    active_spec: None,
                    binding_key_fp: None,
                },
            )
            .await
            .unwrap();
        let beta = store
            .list_replica_states(ProjectRef::new("beta"), "web")
            .await
            .unwrap();
        assert_eq!(beta[0].handle.project, "beta");
    }

    #[tokio::test]
    async fn aot_artifact_put_open_has_round_trip() {
        use crate::kv::MemoryKv;
        let store = DeployStore::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
        let fp = "deadbeef".repeat(8); // a 64-hex engine fingerprint
        let wasm_hash = "a".repeat(64);

        // Key format + partition.
        assert_eq!(
            keys::aot_artifact(&fp, &wasm_hash),
            format!("aot/{fp}/{wasm_hash}")
        );
        assert!(!store.has_aot_artifact(&fp, &wasm_hash).await.unwrap());

        // Arbitrary (non-content-addressed) bytes — the AOT path must NOT hash-verify
        // (native code, not the wasm hash; integrity is the MAC at the serve layer).
        let artifact = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        let body = {
            let a = artifact.clone();
            futures::stream::once(async move { Ok(bytes::Bytes::from(a)) }).boxed()
        };
        store.put_aot_artifact(&fp, &wasm_hash, body).await.unwrap();
        assert!(store.has_aot_artifact(&fp, &wasm_hash).await.unwrap());

        let obj = store.open_aot_artifact(&fp, &wasm_hash).await.unwrap();
        let mut got = Vec::new();
        let mut rbody = obj.body;
        while let Some(chunk) = rbody.next().await {
            got.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(
            got, artifact,
            "AOT bytes round-trip verbatim (no hash check)"
        );

        // A DIFFERENT fingerprint partition is a miss — an incompatible node never fetches.
        assert!(!store.has_aot_artifact("cafe", &wasm_hash).await.unwrap());
    }

    /// The overlay flow-policy storage (overlay follow-up #3): absent reads as `None` + the ABSENT
    /// version; a set round-trips the RAW bytes + bumps the version; and a stale `If-Match`
    /// conflicts (optimistic concurrency / CAS) — the shape the `PUT /api/overlay/policy` surface
    /// relies on, mirroring the RBAC policy store.
    #[tokio::test]
    async fn overlay_flow_policy_versioned_round_trip_and_cas() {
        use crate::kv::MemoryKv;
        let store = DeployStore::new(Arc::new(NullStorage), Arc::new(MemoryKv::new()));

        // Absent → None + the ABSENT sentinel version.
        let (got, v0) = store.get_overlay_flow_policy_versioned().await.unwrap();
        assert!(got.is_none());
        assert_eq!(v0.as_str(), PolicyVersion::ABSENT);

        // Store a policy against the ABSENT version → succeeds, bumps the version.
        let body = b"permit(principal, action, resource);".to_vec();
        let v1 = store
            .set_overlay_flow_policy_if_match(&v0, &body)
            .await
            .unwrap();
        assert_ne!(v1.as_str(), PolicyVersion::ABSENT);
        let (got, cur) = store.get_overlay_flow_policy_versioned().await.unwrap();
        assert_eq!(got.as_deref(), Some(body.as_slice()));
        assert_eq!(cur, v1);

        // A write against the STALE (now-superseded) v0 conflicts (lost-edit race closed).
        let err = store
            .set_overlay_flow_policy_if_match(
                &v0,
                b"permit(principal, action, resource);".to_vec().as_slice(),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, DeployError::Conflict(_)),
            "a stale If-Match must 409, got {err:?}"
        );

        // A write against the CURRENT version succeeds (and clearing with empty stores empty bytes,
        // which the load path treats as the gate being off).
        let _v2 = store
            .set_overlay_flow_policy_if_match(&v1, b"")
            .await
            .unwrap();
        let (got, _) = store.get_overlay_flow_policy_versioned().await.unwrap();
        assert_eq!(
            got.as_deref(),
            Some(&b""[..]),
            "an empty policy stores empty bytes (gate off)"
        );
    }

    // ---- project prune (GC of provably-orphaned control-plane state) --------------------------

    fn live_cfg(primary: &str, aliases: &[&str]) -> crate::config::SiteConfig {
        crate::config::SiteConfig {
            domains: crate::config::DomainConfig {
                primary: Some(primary.to_string()),
                aliases: aliases.iter().map(ToString::to_string).collect(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// A realistic `DomainVerification` JSON body for the prune tests (Security review Finding B:
    /// prune loads the body and keeps a verified proof or an unexpired pending challenge). A bogus
    /// placeholder value would simply fail to parse and be kept fail-closed — these build the three
    /// shapes the classifier actually distinguishes.
    fn dv_body(host: &str, verified: bool, created_at_unix: u64) -> Vec<u8> {
        use crate::domain_verify::{DomainVerification, VerificationMethod};
        DomainVerification {
            version: crate::SCHEMA_VERSION,
            host: crate::domain_verify::normalize_host(host),
            token: "deadbeefdeadbeefdeadbeefdeadbeef".to_string(),
            method: VerificationMethod::Dns,
            verified,
            created_at_unix,
        }
        .to_json()
        .unwrap()
    }
    /// An UNVERIFIED + EXPIRED challenge (`created_at_unix == 1` ⇒ older than the TTL vs wall-clock
    /// now) — the ONLY `domainverify` shape prune may delete for a not-in-config host.
    fn dv_unverified_expired(host: &str) -> Vec<u8> {
        dv_body(host, false, 1)
    }
    /// A VERIFIED ownership proof (never expires) — KEPT even for a not-in-config host (`domain rm`).
    fn dv_verified(host: &str) -> Vec<u8> {
        dv_body(host, true, 1)
    }
    /// An UNEXPIRED pending challenge (stamped ~now) — KEPT (a verify-before-attach in flight).
    fn dv_pending_fresh(host: &str) -> Vec<u8> {
        dv_body(host, false, crate::time::now_unix())
    }

    /// The motivating case: a `--force` clone commingle (or a `deploy apply` that rewrote a site's
    /// domains) leaves ledger entries for a FOREIGN host the current config no longer answers to.
    /// Prune reclaims ONLY the provable orphan — a foreign host's UNVERIFIED + EXPIRED verification
    /// challenge — and KEEPS everything else (Security review A + B):
    ///   - the `dnsmanaged/` auto-DNS ledger (foreign OR active) is NEVER touched — the reconcile
    ///     sweep owns its retract-then-remove, so prune leaving it avoids orphaning the provider
    ///     record (Finding A);
    ///   - a foreign host's VERIFIED ownership proof is kept (`domain rm`, not GC) and an UNEXPIRED
    ///     pending challenge is kept (verify-before-attach in flight) (Finding B);
    ///   - active-host records + the config are referenced, kept.
    /// `--apply` removes exactly the dry-run set and is idempotent on a second run.
    #[tokio::test]
    async fn prune_project_prunes_foreign_domain_leftovers_and_keeps_active() {
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");

        // A LIVE site answering to its primary + alias.
        store
            .set_site_config(
                acme,
                "shop",
                &live_cfg("active.example.com", &["www.active.example.com"]),
            )
            .await
            .unwrap();

        // Active-host verification + managed-DNS ledger entries (the config answers to these).
        let active_verify = keys::domain_verification(acme, "shop", "active.example.com");
        kv.put(&active_verify, dv_verified("active.example.com"))
            .await
            .unwrap();
        let active_dns = crate::dns_managed::dnsmanaged_key("acme", "shop", "active.example.com");
        kv.put(&active_dns, b"{}".to_vec()).await.unwrap();

        // Foreign-host leftovers a commingle left behind (NOT in the current config):
        //  - a stale, never-completed challenge (unverified + expired) — the ONLY provable orphan;
        let foreign_stale = keys::domain_verification(acme, "shop", "foreign.example.net");
        kv.put(&foreign_stale, dv_unverified_expired("foreign.example.net"))
            .await
            .unwrap();
        //  - a VERIFIED ownership proof for a no-longer-attached host — KEPT (Finding B);
        let foreign_proof = keys::domain_verification(acme, "shop", "oldproof.example.net");
        kv.put(&foreign_proof, dv_verified("oldproof.example.net"))
            .await
            .unwrap();
        //  - an UNEXPIRED pending challenge for a not-yet-attached host — KEPT (Finding B);
        let foreign_pending = keys::domain_verification(acme, "shop", "pending.example.net");
        kv.put(&foreign_pending, dv_pending_fresh("pending.example.net"))
            .await
            .unwrap();
        //  - the foreign host's auto-DNS ledger — KEPT (Finding A: reconcile owns it).
        let foreign_dns = crate::dns_managed::dnsmanaged_key("acme", "shop", "foreign.example.net");
        kv.put(&foreign_dns, b"{}".to_vec()).await.unwrap();

        // Dry-run: reports ONLY the stale foreign challenge, mutates nothing.
        let plan = store.prune_project("acme", false).await.unwrap();
        assert!(
            !plan.applied && plan.removed == 0,
            "dry-run changes nothing"
        );
        let pruned: BTreeSet<&str> = plan.prunable.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(
            pruned,
            BTreeSet::from([foreign_stale.as_str()]),
            "only the unverified+expired foreign challenge is a provable orphan: {:?}",
            plan.prunable
        );
        for kept in [
            &active_verify,
            &active_dns,
            &foreign_proof,
            &foreign_pending,
            &foreign_dns,
        ] {
            assert!(
                !pruned.contains(kept.as_str()),
                "must be kept (Finding A/B): {kept}"
            );
        }
        assert_eq!(plan.live_sites, vec!["shop".to_string()]);
        // Nothing was deleted by the dry-run.
        assert!(kv.get(&foreign_stale).await.unwrap().is_some());

        // Apply: removes EXACTLY the dry-run set (the one stale challenge).
        let applied = store.prune_project("acme", true).await.unwrap();
        assert!(applied.applied && applied.removed == 1);
        assert!(kv.get(&foreign_stale).await.unwrap().is_none());
        // Everything else — including BOTH dnsmanaged ledgers and the site config — is untouched.
        for kept in [
            &active_verify,
            &active_dns,
            &foreign_proof,
            &foreign_pending,
            &foreign_dns,
        ] {
            assert!(
                kv.get(kept).await.unwrap().is_some(),
                "must survive: {kept}"
            );
        }
        assert!(store.get_site_config(acme, "shop").await.unwrap().is_some());

        // Idempotent: a second run prunes nothing (the stale challenge is gone, the rest is kept).
        let again = store.prune_project("acme", true).await.unwrap();
        assert!(again.is_clean() && again.removed == 0);
    }

    /// A site with no resolvable config and no `current/` deployment pointer is dead: every per-site
    /// routing/config leftover it still owns (a dangling `site/` pointer, history, contexts, aliases,
    /// the activator-class record, verification ledger) is a provable orphan — EXCEPT its
    /// `dnsmanaged/` auto-DNS ledger, which is kept even for a dead site (Security review Finding A:
    /// the reconcile sweep retracts-then-removes it so the external provider record is not stranded).
    /// A LIVE site alongside is untouched.
    #[tokio::test]
    async fn prune_project_prunes_dead_site_residuals_keeps_live_site() {
        use crate::kv::MemoryKv;
        use crate::project_prune::PruneReason;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");

        store
            .set_site_config(acme, "shop", &live_cfg("shop.example.com", &[]))
            .await
            .unwrap();

        // GHOST site — leftover per-site keys only (no config body, no current pointer). The
        // dangling `site/` pointer resolves to an absent body; everything else is a bare leftover.
        let dangling_pointer = keys::site_pointer(acme, "ghost"); // → a hash whose body is absent
        let prunable_ghost_keys = [
            dangling_pointer.clone(),
            keys::current_principal(acme, "ghost"),
            keys::history(acme, "ghost"),
            keys::site_contexts(acme, "ghost"),
            keys::alias(acme, "ghost", "staging"),
            keys::domain_verification(acme, "ghost", "ghost.example.com"),
        ];
        // The dead site's auto-DNS ledger — KEPT (Finding A), NOT a dead-site orphan.
        let ghost_dns = crate::dns_managed::dnsmanaged_key("acme", "ghost", "ghost.example.com");
        kv.put(&dangling_pointer, b"deadbeefdeadbeef".to_vec())
            .await
            .unwrap();
        for k in prunable_ghost_keys.iter().skip(1) {
            kv.put(k, b"x".to_vec()).await.unwrap();
        }
        kv.put(&ghost_dns, b"{}".to_vec()).await.unwrap();

        let plan = store.prune_project("acme", true).await.unwrap();
        assert_eq!(
            plan.removed,
            prunable_ghost_keys.len(),
            "every ghost key EXCEPT the dnsmanaged ledger is pruned: {:?}",
            plan.prunable
        );
        assert!(
            plan.prunable
                .iter()
                .all(|p| p.reason == PruneReason::DeadSite),
            "ghost keys are dead-site orphans: {:?}",
            plan.prunable
        );
        for k in &prunable_ghost_keys {
            assert!(
                kv.get(k).await.unwrap().is_none(),
                "ghost key must be gone: {k}"
            );
        }
        // The dead site's auto-DNS ledger is KEPT — prune never touches `dnsmanaged/` (Finding A).
        assert!(
            kv.get(&ghost_dns).await.unwrap().is_some(),
            "a dead site's dnsmanaged ledger must survive prune (reconcile owns its retraction)"
        );
        // The live site's config pointer survives (referenced).
        assert!(store.get_site_config(acme, "shop").await.unwrap().is_some());
        assert!(
            kv.get(&keys::site_pointer(acme, "shop"))
                .await
                .unwrap()
                .is_some()
        );
    }

    /// Sealed secrets, per-tenant secrets + their index, email profiles, and managed-SQL credentials
    /// are NEVER prunable — even when a real orphan (a foreign-domain leftover) is present so the
    /// sweep genuinely runs. The exclusion is structural (applied before classification).
    #[tokio::test]
    async fn prune_project_never_prunes_sealed_or_managed_cred() {
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");

        store
            .set_site_config(acme, "shop", &live_cfg("shop.example.com", &[]))
            .await
            .unwrap();

        let sealed = [
            keys::secret(acme, "api-key"),
            keys::email_profile(acme, "smtp"),
            keys::tenant_secret(acme, "firm-a", "oauth-secret"),
            keys::tenant_secret_index(acme, "firm-a"),
            "managed-sql-cred/acme/shop".to_string(),
        ];
        for k in &sealed {
            kv.put(k, b"SEALED-UNDER-KEK".to_vec()).await.unwrap();
        }
        // A genuine orphan so the sweep has work to do (unverified + expired foreign challenge).
        let foreign = keys::domain_verification(acme, "shop", "foreign.example.net");
        kv.put(&foreign, dv_unverified_expired("foreign.example.net"))
            .await
            .unwrap();

        let plan = store.prune_project("acme", true).await.unwrap();
        let pruned: BTreeSet<&str> = plan.prunable.iter().map(|p| p.key.as_str()).collect();
        assert!(
            pruned.contains(foreign.as_str()),
            "the real orphan is pruned"
        );
        for k in &sealed {
            assert!(
                !pruned.contains(k.as_str()),
                "a sealed/cred key must never be prunable: {k}"
            );
            assert!(
                kv.get(k).await.unwrap().is_some(),
                "a sealed/cred key must survive an apply: {k}"
            );
        }
    }

    /// Live project resources and out-of-`project/<p>/` owned state (graphql subgraph SDLs, hapq
    /// APQ) are RETAINED — they are in PRESENT but not provably orphaned. The scan never reaches them.
    #[tokio::test]
    async fn prune_project_keeps_graphql_hapq_and_live_resources() {
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");

        store
            .set_site_config(acme, "shop", &live_cfg("shop.example.com", &[]))
            .await
            .unwrap();
        // Keys that must survive: a subgraph SDL, a persisted APQ op, a project config + a function.
        let subgraph = format!("{}users", keys::graphql_subgraph_prefix(acme));
        let apq = format!("{}abc123", keys::graphql_safelist_prefix(acme));
        let cfg_key = keys::project_config(acme, "tenancy");
        let fn_key = "project/acme/functions/hello".to_string();
        for k in [&subgraph, &apq, &cfg_key, &fn_key] {
            kv.put(k, b"keep-me".to_vec()).await.unwrap();
        }
        // A real orphan so the sweep runs (unverified + expired foreign challenge).
        let foreign = keys::domain_verification(acme, "shop", "foreign.example.net");
        kv.put(&foreign, dv_unverified_expired("foreign.example.net"))
            .await
            .unwrap();

        let plan = store.prune_project("acme", true).await.unwrap();
        let pruned: BTreeSet<&str> = plan.prunable.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(
            pruned.len(),
            1,
            "only the foreign orphan is pruned: {:?}",
            plan.prunable
        );
        for k in [&subgraph, &apq, &cfg_key, &fn_key] {
            assert!(kv.get(k).await.unwrap().is_some(), "must be retained: {k}");
        }
    }

    /// Cross-tenant isolation: pruning project `alpha` touches ZERO of project `bravo`'s keys. A
    /// single-project fixture is blind to a leak, so the fixture seeds BOTH tenants with the shared
    /// keyspace shape (a live site + a foreign-domain leftover + a dead-site ghost each).
    #[tokio::test]
    async fn prune_project_is_tenant_scoped_two_project_fixture() {
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let alpha = ProjectRef::new("alpha");
        let bravo = ProjectRef::new("bravo");

        // Distinct domains per project (a host is globally unique in the routing index).
        store
            .set_site_config(alpha, "s", &live_cfg("alpha.example.com", &[]))
            .await
            .unwrap();
        store
            .set_site_config(bravo, "s", &live_cfg("bravo.example.com", &[]))
            .await
            .unwrap();
        // Alpha carries all three `domainverify` shapes for not-in-config hosts (Finding B): a
        // stale (unverified+expired) one that PRUNES, plus a verified proof and an unexpired pending
        // challenge that are KEPT. Realistic bodies — a bogus value would just be kept fail-closed.
        let alpha_stale = keys::domain_verification(alpha, "s", "foreign-a.example.net");
        let alpha_proof = keys::domain_verification(alpha, "s", "proof-a.example.net");
        let alpha_pending = keys::domain_verification(alpha, "s", "pending-a.example.net");
        kv.put(&alpha_stale, dv_unverified_expired("foreign-a.example.net"))
            .await
            .unwrap();
        kv.put(&alpha_proof, dv_verified("proof-a.example.net"))
            .await
            .unwrap();
        kv.put(&alpha_pending, dv_pending_fresh("pending-a.example.net"))
            .await
            .unwrap();
        // Bravo carries the same shapes (incl. a stale orphan + a dead-site ghost) — none may be
        // touched by pruning alpha.
        let bravo_foreign = keys::domain_verification(bravo, "s", "foreign-b.example.net");
        let bravo_ghost = keys::history(bravo, "ghost");
        kv.put(
            &bravo_foreign,
            dv_unverified_expired("foreign-b.example.net"),
        )
        .await
        .unwrap();
        kv.put(&bravo_ghost, b"t".to_vec()).await.unwrap();

        // Snapshot ALL of bravo's keyspace before pruning alpha.
        let bravo_before: BTreeSet<String> = kv
            .list_prefix("project/bravo/")
            .await
            .unwrap()
            .into_iter()
            .collect();

        let plan = store.prune_project("alpha", true).await.unwrap();
        assert_eq!(
            plan.removed, 1,
            "only alpha's unverified+expired foreign leftover is pruned: {:?}",
            plan.prunable
        );
        assert!(kv.get(&alpha_stale).await.unwrap().is_none());
        // Alpha's verified proof + unexpired pending challenge are KEPT (Finding B).
        assert!(
            kv.get(&alpha_proof).await.unwrap().is_some(),
            "a verified ownership proof is kept"
        );
        assert!(
            kv.get(&alpha_pending).await.unwrap().is_some(),
            "an unexpired pending challenge is kept"
        );

        // ZERO of bravo's keys changed — no foreign byte removed from the other tenant.
        let bravo_after: BTreeSet<String> = kv
            .list_prefix("project/bravo/")
            .await
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(
            bravo_before, bravo_after,
            "pruning alpha must not touch bravo"
        );
        assert!(kv.get(&bravo_foreign).await.unwrap().is_some());
        assert!(kv.get(&bravo_ghost).await.unwrap().is_some());
    }

    /// ADVERSARIAL (prefix over-capture): a project whose NAME is a prefix of a sibling's
    /// (`a` vs `ab`). Pruning `a` must scan ONLY `project/a/…` and never over-capture `ab`'s keys.
    /// The trailing `/` in `resource_prefix` (`project/a/`) is what makes `project/ab/…` out of
    /// scope; this guards that invariant at the store level.
    #[tokio::test]
    async fn prune_project_does_not_over_capture_a_prefix_sibling() {
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let a = ProjectRef::new("a");
        let ab = ProjectRef::new("ab");

        // `a` has a live site + a foreign leftover (so the sweep genuinely runs and deletes). The
        // leftover is an unverified+expired challenge for a not-in-config host — a provable orphan.
        store
            .set_site_config(a, "s", &live_cfg("a.example.com", &[]))
            .await
            .unwrap();
        let a_foreign = keys::domain_verification(a, "s", "foreign.example.net");
        kv.put(&a_foreign, dv_unverified_expired("foreign.example.net"))
            .await
            .unwrap();

        // `ab` has BOTH a live site and a dead-site ghost — exactly the shapes `a`'s prune would
        // classify as prunable if its scan ever reached `ab`'s keyspace.
        store
            .set_site_config(ab, "s", &live_cfg("ab.example.com", &[]))
            .await
            .unwrap();
        let ab_foreign = keys::domain_verification(ab, "s", "foreign.example.net");
        let ab_ghost_hist = keys::history(ab, "ghost");
        let ab_ghost_dv = keys::domain_verification(ab, "ghost", "ghost.example.com");
        for k in [&ab_foreign, &ab_ghost_hist, &ab_ghost_dv] {
            kv.put(k, b"t".to_vec()).await.unwrap();
        }

        let ab_before: BTreeSet<String> = kv
            .list_prefix("project/ab/")
            .await
            .unwrap()
            .into_iter()
            .collect();

        let plan = store.prune_project("a", true).await.unwrap();
        // Only `a`'s own foreign leftover — nothing from `ab`.
        assert_eq!(
            plan.removed, 1,
            "only a's foreign leftover: {:?}",
            plan.prunable
        );
        assert!(
            plan.prunable
                .iter()
                .all(|p| p.key.starts_with("project/a/") && !p.key.starts_with("project/ab/")),
            "every pruned key is under project/a/, none under project/ab/: {:?}",
            plan.prunable
        );
        assert!(kv.get(&a_foreign).await.unwrap().is_none());

        let ab_after: BTreeSet<String> = kv
            .list_prefix("project/ab/")
            .await
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(ab_before, ab_after, "pruning `a` must not touch `ab`");
    }

    /// ADVERSARIAL (fail-closed liveness): a site live SOLELY via a `current/<site>` deployment
    /// pointer whose config body is NOT resolvable (a dangling `site/` pointer). There is no
    /// current config to prove any host foreign against, so a foreign-looking `domainverify`/
    /// `dnsmanaged` entry MUST be KEPT (not classified dead-site, not classified foreign) — the
    /// uncertainty ⇒ keep stance. Also confirms the `current/` anchor itself is never pruned.
    #[tokio::test]
    async fn prune_project_keeps_records_when_site_live_by_current_but_config_unresolvable() {
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");

        // A `current/` pointer makes the site LIVE; the `site/` pointer dangles (body absent), so
        // `get_site_config` → None (no resolvable config to compare hosts against).
        let current = keys::current(acme, "shop");
        kv.put(&current, b"deploy-id-xyz".to_vec()).await.unwrap();
        let dangling_ptr = keys::site_pointer(acme, "shop");
        kv.put(&dangling_ptr, b"deadbeefdeadbeef".to_vec())
            .await
            .unwrap();

        // A record that WOULD look foreign if a config existed.
        let maybe_foreign = keys::domain_verification(acme, "shop", "whatever.example.net");
        kv.put(&maybe_foreign, b"t".to_vec()).await.unwrap();
        let maybe_foreign_dns =
            crate::dns_managed::dnsmanaged_key("acme", "shop", "whatever.example.net");
        kv.put(&maybe_foreign_dns, b"{}".to_vec()).await.unwrap();

        let plan = store.prune_project("acme", true).await.unwrap();
        assert!(
            plan.is_clean() && plan.removed == 0,
            "nothing is provably orphaned — a live-by-current site with no resolvable config keeps \
             everything (fail-closed): {:?}",
            plan.prunable
        );
        for k in [&current, &dangling_ptr, &maybe_foreign, &maybe_foreign_dns] {
            assert!(kv.get(k).await.unwrap().is_some(), "must be kept: {k}");
        }
    }

    /// ADVERSARIAL (no false-foreign on a wildcard subdomain, end-to-end through the store): a
    /// LIVE site whose config carries a `*.example.com` wildcard must KEEP a `domainverify` /
    /// `dnsmanaged` entry for a subdomain (`shop.example.com`) and for the apex — only a genuinely
    /// unrelated host is pruned. Exercises the normalization join (verification vs domain-entry)
    /// against real stored key shapes, not just the pure helper.
    #[tokio::test]
    async fn prune_project_keeps_wildcard_covered_hosts() {
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");

        let cfg = crate::config::SiteConfig {
            domains: crate::config::DomainConfig {
                wildcards: vec!["*.example.com".to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        store.set_site_config(acme, "shop", &cfg).await.unwrap();

        let sub_dv = keys::domain_verification(acme, "shop", "shop.example.com");
        let apex_dv = keys::domain_verification(acme, "shop", "example.com");
        let wild_dns = crate::dns_managed::dnsmanaged_key("acme", "shop", "*.example.com");
        let foreign_dv = keys::domain_verification(acme, "shop", "elsewhere.net");
        // The wildcard-covered hosts are kept by the config-answers-this-host test BEFORE any body
        // load, so a placeholder value is fine for them; the unrelated host needs a realistic
        // unverified+expired body to be the one provable orphan.
        for k in [&sub_dv, &apex_dv, &wild_dns] {
            kv.put(k, b"t".to_vec()).await.unwrap();
        }
        kv.put(&foreign_dv, dv_unverified_expired("elsewhere.net"))
            .await
            .unwrap();

        let plan = store.prune_project("acme", true).await.unwrap();
        let pruned: BTreeSet<&str> = plan.prunable.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(
            pruned.len(),
            1,
            "only the unrelated host is foreign: {:?}",
            plan.prunable
        );
        assert!(pruned.contains(foreign_dv.as_str()));
        for k in [&sub_dv, &apex_dv, &wild_dns] {
            assert!(
                kv.get(k).await.unwrap().is_some(),
                "a wildcard-covered host must be kept: {k}"
            );
        }
    }

    /// A present-but-undecodable per-host tenant-context store is an ERROR for every read that feeds
    /// the `domain` tenant source (it used to read as an EMPTY map, silently unbinding the hosts).
    #[tokio::test]
    async fn a_corrupt_site_context_store_is_an_error_not_empty() {
        use crate::kv::MemoryKv;
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");
        let mut cfg = live_cfg("shop.example.com", &[]);
        cfg.domains
            .contexts
            .insert("tenant.example.net".to_string(), "t".to_string());
        store.set_site_config(acme, "shop", &cfg).await.unwrap();
        let read = store.get_site_config(acme, "shop").await.unwrap().unwrap();
        assert_eq!(
            read.domains
                .contexts
                .get("tenant.example.net")
                .map(String::as_str),
            Some("t")
        );

        kv.put(
            &keys::site_contexts(acme, "shop"),
            b"\xff not json".to_vec(),
        )
        .await
        .unwrap();
        let err = store
            .get_site_config(acme, "shop")
            .await
            .expect_err("corrupt contexts are an error");
        assert!(err.to_string().contains("tenant contexts"), "{err}");
        assert!(
            store
                .remove_site_context(acme, "shop", "tenant.example.net")
                .await
                .is_err()
        );
    }

    /// Fail-closed on a CORRUPT `sitecontexts/<site>` store (Security review FINDING 1): a live
    /// storefront that answers a host ONLY via a runtime tenant context, whose contexts store is
    /// present-but-unparsable, must have its domain-verification / auto-DNS records KEPT — the
    /// answered-host set is uncertain, so the destructive GC must not treat the site as answering
    /// nothing (which the serve-path `unwrap_or_default()` overlay would otherwise imply).
    #[tokio::test]
    async fn prune_project_fails_closed_on_corrupt_sitecontexts_store() {
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");

        // A live site answering `tenant.example.net` ONLY through a tenant context (no
        // primary/alias/wildcard covers it). `set_site_config` writes the context store.
        let mut cfg = live_cfg("shop.example.com", &[]);
        cfg.domains
            .contexts
            .insert("tenant.example.net".to_string(), "t".to_string());
        store.set_site_config(acme, "shop", &cfg).await.unwrap();

        // The context-answered host's verification + auto-DNS ledger records.
        let ctx_dv = keys::domain_verification(acme, "shop", "tenant.example.net");
        let ctx_dns = crate::dns_managed::dnsmanaged_key("acme", "shop", "tenant.example.net");
        for k in [&ctx_dv, &ctx_dns] {
            kv.put(k, b"t".to_vec()).await.unwrap();
        }

        // Sanity: with a HEALTHY contexts store, the context host is answered (kept) — only a truly
        // foreign host (unverified + expired, not in config) prunes.
        let foreign = keys::domain_verification(acme, "shop", "nope.example.org");
        kv.put(&foreign, dv_unverified_expired("nope.example.org"))
            .await
            .unwrap();
        let healthy = store.prune_project("acme", false).await.unwrap();
        let healthy_pruned: BTreeSet<&str> =
            healthy.prunable.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(
            healthy_pruned,
            BTreeSet::from([foreign.as_str()]),
            "healthy contexts: only the foreign host prunes, context host kept: {:?}",
            healthy.prunable
        );

        // Now CORRUPT the contexts store (torn-WAL / quarantine shape): present but not JSON.
        kv.put(
            &keys::site_contexts(acme, "shop"),
            b"\xff\xff not json".to_vec(),
        )
        .await
        .unwrap();

        let plan = store.prune_project("acme", true).await.unwrap();
        let pruned: BTreeSet<&str> = plan.prunable.iter().map(|p| p.key.as_str()).collect();
        // With the answered-host set unreadable, NO host of this site can be proven foreign — so the
        // whole site's verification/auto-DNS records are kept, the plainly-foreign one included
        // (it, too, could have been a context host we can no longer see). Maximally fail-closed.
        for k in [&ctx_dv, &ctx_dns, &foreign] {
            assert!(
                !pruned.contains(k.as_str()),
                "corrupt contexts must keep ALL of the site's domain records: {k} in {:?}",
                plan.prunable
            );
            assert!(kv.get(k).await.unwrap().is_some());
        }
    }

    /// Security review Finding A — prune NEVER classifies or deletes a `dnsmanaged/` auto-DNS ledger
    /// key, in EVERY risky position: a FOREIGN host on a live site, an ACTIVE host on a live site,
    /// and a DEAD-site ledger. The auto-DNS reconcile sweep owns the retract-then-remove, so a raw
    /// prune-delete here would strand the external provider record (a leaked dangling hostname the
    /// reconcile GC can then never reclaim). A real `domainverify` orphan alongside confirms the
    /// sweep genuinely runs and deletes — it just never touches `dnsmanaged/`.
    #[tokio::test]
    async fn prune_project_never_touches_dnsmanaged_ledger() {
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");

        store
            .set_site_config(acme, "shop", &live_cfg("shop.example.com", &[]))
            .await
            .unwrap();

        // dnsmanaged ledgers in every risky position — ALL must survive.
        let live_foreign_dns =
            crate::dns_managed::dnsmanaged_key("acme", "shop", "foreign.example.net");
        let live_active_dns =
            crate::dns_managed::dnsmanaged_key("acme", "shop", "shop.example.com");
        let dead_dns = crate::dns_managed::dnsmanaged_key("acme", "ghost", "ghost.example.com");
        for k in [&live_foreign_dns, &live_active_dns, &dead_dns] {
            kv.put(k, b"{}".to_vec()).await.unwrap();
        }
        // A genuine domainverify orphan so the sweep really deletes something.
        let foreign_dv = keys::domain_verification(acme, "shop", "foreign.example.net");
        kv.put(&foreign_dv, dv_unverified_expired("foreign.example.net"))
            .await
            .unwrap();

        let plan = store.prune_project("acme", true).await.unwrap();
        let pruned: BTreeSet<&str> = plan.prunable.iter().map(|p| p.key.as_str()).collect();
        // The one domainverify orphan is reclaimed; NO dnsmanaged key is ever classified.
        assert_eq!(
            pruned,
            BTreeSet::from([foreign_dv.as_str()]),
            "only the domainverify orphan is pruned, never a dnsmanaged key: {:?}",
            plan.prunable
        );
        for k in [&live_foreign_dns, &live_active_dns, &dead_dns] {
            assert!(
                kv.get(k).await.unwrap().is_some(),
                "a dnsmanaged ledger must survive prune (reconcile owns its retraction): {k}"
            );
        }
        assert!(kv.get(&foreign_dv).await.unwrap().is_none());
    }

    /// Security review Finding C — a destructive `--apply` is REFUSED under a degraded/quarantined
    /// control-plane KV (the `DEGRADED.json` boot breadcrumb is present), so a live site whose
    /// `current/`/`site/` pointer is transiently absent in the self-healed view can never be
    /// misclassified dead and deleted. The read-only dry-run report still runs, and a CLEAN store
    /// (no breadcrumb) applies normally.
    #[tokio::test]
    async fn prune_project_apply_refused_under_degraded_kv() {
        use crate::kv::{DegradedMarker, MemoryKv};

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let marker = DegradedMarker {
            stamp: 1_700_000_000,
            quarantined_ids: vec![42, 43],
            loss_window: "wal ids 42..=43 beyond the durable frontier".to_string(),
            quarantine_dir: "/var/lib/boatramp/kv/wal-quarantine/1700000000".to_string(),
            frontier: 41,
            frontier_source: "wal_replay".to_string(),
            rolled_back_to_generation: None,
            quarantined_manifest_ids: Vec::new(),
            orphaned_nonacked_objects: Vec::new(),
            quarantined_compactions_ids: Vec::new(),
        };
        let store =
            DeployStore::new(Arc::new(NullStorage), kv.clone()).with_kv_degraded(Some(marker));
        let acme = ProjectRef::new("acme");

        // A live site + a genuine orphan (unverified+expired foreign challenge) so a healthy apply
        // WOULD have real work to do.
        store
            .set_site_config(acme, "shop", &live_cfg("shop.example.com", &[]))
            .await
            .unwrap();
        let foreign = keys::domain_verification(acme, "shop", "foreign.example.net");
        kv.put(&foreign, dv_unverified_expired("foreign.example.net"))
            .await
            .unwrap();

        // The read-only dry-run report STILL runs while degraded (the operator wants the plan).
        let report = store.prune_project("acme", false).await.unwrap();
        assert!(
            !report.applied && report.prunable.iter().any(|p| p.key == foreign),
            "a dry-run report still works + lists the orphan while degraded: {:?}",
            report.prunable
        );

        // The destructive apply is REFUSED (fail-closed) and deletes NOTHING.
        let err = store.prune_project("acme", true).await.unwrap_err();
        assert!(
            matches!(err, DeployError::Conflict(_)),
            "apply under a degraded KV must be refused: {err:?}"
        );
        assert!(
            kv.get(&foreign).await.unwrap().is_some(),
            "a refused apply must delete nothing"
        );

        // Control: a CLEAN store (no degraded breadcrumb) over the same KV applies normally.
        let clean = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let applied = clean.prune_project("acme", true).await.unwrap();
        assert!(
            applied.applied && applied.removed == 1,
            "a clean store applies the prune: {:?}",
            applied.prunable
        );
        assert!(kv.get(&foreign).await.unwrap().is_none());
    }

    /// Security review N1 — the domain-verification writers (`start` / `mark` / `remove`) now take
    /// the same `domain_claim_lock` the destructive sweeps hold, so a challenge cannot be
    /// minted/verified between a prune's locked scan and its batched delete and then be deleted from
    /// under the writer. This exercises all three writers end-to-end THROUGH the lock (which would
    /// hang on a re-entrant deadlock if `put_domain_verification` also took it) and confirms the
    /// outcomes prune then draws on them: a VERIFIED proof minted via the real writer survives a
    /// prune apply even for a not-in-config host, while a `remove_domain_verification` then clears it.
    #[tokio::test]
    async fn domain_verification_writers_lock_and_survive_prune_without_deadlock() {
        use crate::domain_verify::VerificationMethod;
        use crate::kv::MemoryKv;

        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let store = DeployStore::new(Arc::new(NullStorage), kv.clone());
        let acme = ProjectRef::new("acme");
        let site = SiteName::new("shop");

        // A live site answering only `shop.example.com`.
        store
            .set_site_config(acme, "shop", &live_cfg("shop.example.com", &[]))
            .await
            .unwrap();

        // Mint + verify an ownership proof for a host NOT in the config, via the REAL (now
        // lock-taking) writers. `start` (locked) → `put` (unlocked internal) must not deadlock.
        let now = crate::time::now_unix();
        store
            .start_domain_verification(
                acme,
                &site,
                "proof.example.net",
                VerificationMethod::Dns,
                now,
            )
            .await
            .unwrap();
        store
            .mark_domain_verified(acme, &site, "proof.example.net")
            .await
            .unwrap();
        let proof_key = keys::domain_verification(acme, "shop", "proof.example.net");

        // Prune (apply) takes the SAME lock across its scan+delete. The verified proof for the
        // not-in-config host is KEPT (Finding B), and no deadlock occurred (the call returned).
        let plan = store.prune_project("acme", true).await.unwrap();
        assert!(
            plan.is_clean(),
            "a verified proof minted via the real writer is kept by prune: {:?}",
            plan.prunable
        );
        assert!(kv.get(&proof_key).await.unwrap().is_some());

        // The locked `remove_domain_verification` clears the proof (its own `domain rm` path) — again
        // through the lock, no deadlock.
        assert!(
            store
                .remove_domain_verification(acme, &site, "proof.example.net")
                .await
                .unwrap()
        );
        assert!(kv.get(&proof_key).await.unwrap().is_none());
    }
}

/// The scheduler's idle-cost primitives: seek-based enumeration ([`DeployStore::child_segments`])
/// and the pending-invocation / pending-run hint indexes.
#[cfg(test)]
mod pending_index_tests {
    use super::*;
    use crate::function::{Invocation, InvocationStatus, InvokeMode};
    use crate::kv::MemoryKv;

    fn store_over(kv: Arc<MemoryKv>) -> DeployStore {
        DeployStore::new(Arc::new(super::tests::NullStorage), kv)
    }

    fn inv(id: &str, status: InvocationStatus) -> Invocation {
        Invocation {
            id: id.into(),
            function: "f".into(),
            version: "v1".into(),
            mode: InvokeMode::Async,
            status,
            idempotency_key: None,
            attempts: 0,
            lease_expires: None,
            request_b64: None,
            request_content_type: None,
            result: None,
            created: 0,
            updated: 0,
        }
    }

    fn ids(list: &[Invocation]) -> Vec<String> {
        let mut v: Vec<String> = list.iter().map(|i| i.id.clone()).collect();
        v.sort();
        v
    }

    /// `child_segments` names exactly the distinct first segments a full listing would, including
    /// names that sort between a segment's leaf and its sub-keys (`a-b`, `a.b` sort between `a` and
    /// `a/…`), a segment with only sub-keys, and one that extends another (`a0`).
    #[tokio::test]
    async fn child_segments_matches_a_full_listing() {
        let kv = Arc::new(MemoryKv::new());
        for key in [
            "p/a",
            "p/a/x",
            "p/a/y/z",
            "p/a-b",
            "p/a-b/q",
            "p/a.b/only-sub",
            "p/a0",
            "p/b/only/sub",
            "p/zz",
            "q/outside",
            "p//empty-segment",
        ] {
            kv.put(key, b"v".to_vec()).await.unwrap();
        }
        let store = store_over(kv.clone());
        let got = store.child_segments("p/").await.unwrap();
        let mut want: Vec<String> = kv
            .list_prefix("p/")
            .await
            .unwrap()
            .iter()
            .filter_map(|k| k["p/".len()..].split('/').next().map(str::to_string))
            .filter(|s| !s.is_empty())
            .collect();
        want.sort();
        want.dedup();
        assert_eq!(got, want);
        assert_eq!(got, ["a", "a-b", "a.b", "a0", "b", "zz"]);
        assert!(store.child_segments("none/").await.unwrap().is_empty());
    }

    /// The writers keep every pending invocation marked; settling for good unmarks it; a record with
    /// no marker (an older version's, or a crash between write and marker) is missed by the pending
    /// read until the full scan restores its marker; a deleted function leaves no markers.
    #[tokio::test]
    async fn the_pending_index_tracks_exactly_the_pending_invocations() {
        let kv = Arc::new(MemoryKv::new());
        let store = store_over(kv.clone());
        let p = ProjectRef::new("acme");
        store
            .put_invocation(p, &inv("q1", InvocationStatus::Queued))
            .await
            .unwrap();
        store
            .put_invocation(p, &inv("done", InvocationStatus::Succeeded))
            .await
            .unwrap();
        assert!(
            store
                .enqueue_invocation_if_absent(p, &inv("q2", InvocationStatus::Queued))
                .await
                .unwrap()
        );
        assert!(
            store
                .refire_invocation(p, &inv("done", InvocationStatus::Queued))
                .await
                .unwrap(),
            "a terminal record re-fires"
        );
        assert_eq!(
            ids(&store.list_pending_invocations(p, "f").await.unwrap()),
            ["done", "q1", "q2"]
        );

        // Claim then settle q1 for good: it leaves the index.
        let q1 = store.get_invocation(p, "f", "q1").await.unwrap().unwrap();
        let mut running = q1.clone();
        running.status = InvocationStatus::Running;
        assert!(store.claim_invocation(p, &q1, &running).await.unwrap());
        let mut settled = running.clone();
        settled.status = InvocationStatus::Succeeded;
        assert!(
            store
                .settle_invocation(p, &running, &settled)
                .await
                .unwrap()
        );
        assert!(
            kv.get(&crate::function::keys::pending("acme", "f", "q1"))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            ids(&store.list_pending_invocations(p, "f").await.unwrap()),
            ["done", "q2"]
        );

        // A pending record without a marker: missed by the pending read, restored by the full scan.
        kv.put(
            &crate::function::keys::invocation("acme", "f", "legacy"),
            serde_json::to_vec(&inv("legacy", InvocationStatus::Queued)).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            ids(&store.list_pending_invocations(p, "f").await.unwrap()),
            ["done", "q2"]
        );
        assert_eq!(
            ids(&store.reconcile_pending_invocations(p, "f").await.unwrap()),
            ["done", "legacy", "q2"]
        );
        assert_eq!(
            ids(&store.list_pending_invocations(p, "f").await.unwrap()),
            ["done", "legacy", "q2"]
        );

        // A stale marker (its record settled by a writer that skipped the index) is pruned on read.
        kv.put(
            &crate::function::keys::invocation("acme", "f", "q2"),
            serde_json::to_vec(&inv("q2", InvocationStatus::Failed)).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            ids(&store.list_pending_invocations(p, "f").await.unwrap()),
            ["done", "legacy"]
        );
        assert!(
            kv.get(&crate::function::keys::pending("acme", "f", "q2"))
                .await
                .unwrap()
                .is_none()
        );

        // Deleting the function removes its markers too (they are outside its record tree).
        store.delete_function(p, "f").await.unwrap();
        assert!(
            kv.list_prefix(&crate::function::keys::pending_prefix("acme", "f"))
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// The prune never strands a record a concurrent writer is making pending: whatever the
    /// interleaving of the writer's (mark, write, mark) with the pruner's (delete, re-read, re-mark),
    /// a pending record ends up marked. Exercised at each split point of the writer.
    #[tokio::test]
    async fn a_prune_racing_a_writer_never_unmarks_a_pending_record() {
        let marker = crate::function::keys::pending("acme", "f", "r");
        let record = crate::function::keys::invocation("acme", "f", "r");
        let queued = serde_json::to_vec(&inv("r", InvocationStatus::Queued)).unwrap();
        let done = serde_json::to_vec(&inv("r", InvocationStatus::Succeeded)).unwrap();
        // Writer steps: 0 = mark, 1 = write Queued, 2 = mark. The prune runs between steps `at`
        // and `at + 1` (and its re-read sees the record as of then).
        for at in 0..=3 {
            let kv = Arc::new(MemoryKv::new());
            let store = store_over(kv.clone());
            kv.put(&record, done.clone()).await.unwrap();
            for step in 0..3 {
                if step == at {
                    store
                        .prune_invocation_pending(ProjectRef::new("acme"), "f", "r")
                        .await
                        .unwrap();
                }
                match step {
                    1 => kv.put(&record, queued.clone()).await.unwrap(),
                    _ => kv.put(&marker, Vec::new()).await.unwrap(),
                }
            }
            if at == 3 {
                store
                    .prune_invocation_pending(ProjectRef::new("acme"), "f", "r")
                    .await
                    .unwrap();
            }
            assert!(
                kv.get(&marker).await.unwrap().is_some(),
                "prune at step {at} left the pending record unmarked"
            );
        }
    }

    /// A KV whose plain `get` answers from a stale snapshot (a lagging cluster follower) while
    /// `get_fresh` answers from the live store.
    struct LaggingGets {
        live: Arc<MemoryKv>,
        stale: MemoryKv,
    }

    #[async_trait::async_trait]
    impl KvStore for LaggingGets {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.stale.get(key).await
        }
        async fn get_fresh(&self, key: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.live.get(key).await
        }
        async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), crate::kv::KvError> {
            self.live.put(key, value).await
        }
        async fn delete(&self, key: &str) -> Result<(), crate::kv::KvError> {
            self.live.delete(key).await
        }
        async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, crate::kv::KvError> {
            self.live.list_prefix(prefix).await
        }
    }

    /// The prune's re-read is linearizable: on a node whose plain reads lag (still showing the
    /// record terminal after a writer made it pending again), the marker survives.
    #[tokio::test]
    async fn a_prune_on_a_lagging_node_keeps_the_marker_of_a_pending_record() {
        let live = Arc::new(MemoryKv::new());
        let stale = MemoryKv::new();
        let record = crate::function::keys::invocation("acme", "f", "r");
        let marker = crate::function::keys::pending("acme", "f", "r");
        stale
            .put(
                &record,
                serde_json::to_vec(&inv("r", InvocationStatus::Succeeded)).unwrap(),
            )
            .await
            .unwrap();
        live.put(
            &record,
            serde_json::to_vec(&inv("r", InvocationStatus::Queued)).unwrap(),
        )
        .await
        .unwrap();
        live.put(&marker, Vec::new()).await.unwrap();
        let store = DeployStore::new(
            Arc::new(super::tests::NullStorage),
            Arc::new(LaggingGets {
                live: live.clone(),
                stale,
            }),
        );
        store
            .prune_invocation_pending(ProjectRef::new("acme"), "f", "r")
            .await
            .unwrap();
        assert!(
            live.get(&marker).await.unwrap().is_some(),
            "a stale read dropped the marker of a pending record"
        );
    }

    /// A KV without a native seek (`list_from` is the trait default), counting listings.
    struct NoSeek {
        inner: MemoryKv,
        lists: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl KvStore for NoSeek {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.inner.get(key).await
        }
        async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), crate::kv::KvError> {
            self.inner.put(key, value).await
        }
        async fn delete(&self, key: &str) -> Result<(), crate::kv::KvError> {
            self.inner.delete(key).await
        }
        async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, crate::kv::KvError> {
            self.lists
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.list_prefix(prefix).await
        }
    }

    /// A KV whose `list_from` ignores the cursor (always the first key) — an ordering it can't
    /// honour; it claims a native seek.
    struct StuckSeek(MemoryKv);

    #[async_trait::async_trait]
    impl KvStore for StuckSeek {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.0.get(key).await
        }
        async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), crate::kv::KvError> {
            self.0.put(key, value).await
        }
        async fn delete(&self, key: &str) -> Result<(), crate::kv::KvError> {
            self.0.delete(key).await
        }
        async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, crate::kv::KvError> {
            self.0.list_prefix(prefix).await
        }
        async fn list_from(
            &self,
            prefix: &str,
            _after: &str,
            limit: usize,
        ) -> Result<Vec<String>, crate::kv::KvError> {
            // Yield, so the test's timeout can fire if `child_segments` loops on this.
            tokio::task::yield_now().await;
            let mut keys = self.0.list_prefix(prefix).await?;
            keys.truncate(limit);
            Ok(keys)
        }
        fn seeks_natively(&self) -> bool {
            true
        }
    }

    /// Without a native seek, `child_segments` lists ONCE (not one full listing per seek); with a
    /// seek that does not advance, it falls back to the listing instead of looping. Both exact.
    #[tokio::test]
    async fn child_segments_lists_once_without_a_seek_and_survives_a_stuck_one() {
        let keys = ["p/a", "p/a/x", "p/b/y", "p/c"];
        let no_seek = Arc::new(NoSeek {
            inner: MemoryKv::new(),
            lists: std::sync::atomic::AtomicUsize::new(0),
        });
        let stuck = Arc::new(StuckSeek(MemoryKv::new()));
        for key in keys {
            no_seek.put(key, b"v".to_vec()).await.unwrap();
            stuck.put(key, b"v".to_vec()).await.unwrap();
        }
        let store = DeployStore::new(Arc::new(super::tests::NullStorage), no_seek.clone());
        assert_eq!(store.child_segments("p/").await.unwrap(), ["a", "b", "c"]);
        assert_eq!(
            no_seek.lists.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "one listing, not one per seek"
        );
        let store = DeployStore::new(Arc::new(super::tests::NullStorage), stuck);
        let got = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            store.child_segments("p/"),
        )
        .await
        .expect("a stuck seek must not loop")
        .unwrap();
        assert_eq!(got, ["a", "b", "c"]);
    }

    /// The decoded-manifest cache grows to what its reader revisits: with capacity reserved for
    /// N deployments, a cyclic walk over N > the initial capacity hits on every revisit.
    #[tokio::test]
    async fn the_manifest_cache_holds_every_reserved_deployment() {
        let kv = Arc::new(MemoryKv::new());
        let store = store_over(kv.clone());
        let n = MANIFEST_CACHE_MIN + 44;
        let mut ids = Vec::new();
        for i in 0..n {
            let manifest = Manifest {
                config: serde_json::from_value(serde_json::json!({"spa": i % 2 == 0}))
                    .unwrap_or_default(),
                files: [(
                    format!("f{i}"),
                    FileEntry {
                        hash: "0".repeat(64),
                        size: 1,
                        content_type: None,
                        variants: Default::default(),
                    },
                )]
                .into(),
                ..Default::default()
            };
            let id = manifest.id().unwrap();
            kv.put(&keys::manifest(&id), manifest.to_bytes().unwrap())
                .await
                .unwrap();
            ids.push(id);
        }
        store.reserve_manifest_cache(n);
        for id in &ids {
            store.get_manifest_cached(id).await.unwrap().unwrap();
        }
        // Remove the stored manifests: a second cyclic walk must be served entirely from cache.
        for id in &ids {
            kv.delete(&keys::manifest(id)).await.unwrap();
        }
        for id in &ids {
            assert!(
                store.get_manifest_cached(id).await.unwrap().is_some(),
                "manifest {id} was evicted on a cyclic walk"
            );
        }
        assert!(store.manifest_cache_usage().1 >= n);
    }

    /// Workflow runs: the same index — pending runs marked, a terminal run unmarked, the full scan
    /// restores a missing marker, deleting the workflow drops its markers.
    #[tokio::test]
    async fn the_pending_index_tracks_exactly_the_pending_workflow_runs() {
        use crate::workflow::{WorkflowRun, WorkflowStatus};
        let kv = Arc::new(MemoryKv::new());
        let store = store_over(kv.clone());
        let p = ProjectRef::new("acme");
        let run = |id: &str, status: WorkflowStatus| {
            let mut r: WorkflowRun = serde_json::from_value(serde_json::json!({
                "id": id, "workflow": "w", "status": "running", "steps": {},
                "created": 0, "updated": 0
            }))
            .unwrap();
            r.status = status;
            r
        };
        store
            .put_workflow_run(p, &run("a", WorkflowStatus::Running))
            .await
            .unwrap();
        store
            .put_workflow_run(p, &run("b", WorkflowStatus::Running))
            .await
            .unwrap();
        store
            .put_workflow_run(p, &run("b", WorkflowStatus::Succeeded))
            .await
            .unwrap();
        let pending = |list: Vec<WorkflowRun>| {
            let mut v: Vec<String> = list.into_iter().map(|r| r.id).collect();
            v.sort();
            v
        };
        assert_eq!(
            pending(store.list_pending_workflow_runs(p, "w").await.unwrap()),
            ["a"]
        );
        kv.put(
            &crate::workflow::keys::run("acme", "w", "legacy"),
            serde_json::to_vec(&run("legacy", WorkflowStatus::Running)).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            pending(store.reconcile_pending_workflow_runs(p, "w").await.unwrap()),
            ["a", "legacy"]
        );
        assert_eq!(
            pending(store.list_pending_workflow_runs(p, "w").await.unwrap()),
            ["a", "legacy"]
        );
        store.delete_workflow(p, "w").await.unwrap();
        assert!(
            kv.list_prefix(&crate::workflow::keys::pending_prefix("acme", "w"))
                .await
                .unwrap()
                .is_empty()
        );
    }
}
