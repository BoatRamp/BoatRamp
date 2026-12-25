//! [`KvStore`] backed by [SlateDB](https://slatedb.io): a transactional LSM-tree
//! store whose storage layer is an `object_store` backend — local filesystem,
//! S3/R2, GCS, Azure, etc. The same KV runs over any of them, which suits
//! object-store deployments (and the clustering/Cloudflare direction).
//!
//! Durability is the object-store write completing (not a local fsync); writes
//! are object-store-latency-bound. SlateDB is single-writer (manifest fencing).
//!
//! ## Flush interval and the two roles boatramp gives SlateDB
//!
//! A `put` is acknowledged only after the next WAL flush, so a single awaited
//! write costs roughly one `flush_interval`. SlateDB's default (≈100 ms)
//! favours throughput: many concurrent writes coalesce into one flush. boatramp
//! uses SlateDB for two jobs with opposite needs:
//!
//! - **Control plane** (deploy manifests, the per-site "current" pointer):
//!   writes are few, serialized, and a human is waiting — so we open it with a
//!   *low* flush interval ([`SlateKv::open_local_with_flush`]) and group
//!   related writes into one [`KvStore::write_batch`] (a single SlateDB
//!   `WriteBatch` → one flush, all-or-nothing).
//! - **Handler `wasi:keyvalue`** store: request-driven, high-concurrency — it
//!   keeps the throughput-oriented default ([`SlateKv::open_local`]).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use boatramp_core::kv::{DegradedMarker, KvError, KvStore, WriteOp};
use slatedb::config::{FlushOptions, FlushType};
use slatedb::object_store::local::LocalFileSystem;
use slatedb::object_store::path::Path as ObjPath;
use slatedb::object_store::{ObjectStore, ObjectStoreExt};
use slatedb::{Db, DbReader, DbReaderBuilder, Settings, WriteBatch};

pub use crate::wal_repair::{RepairMode, RepairReport, WalRepairError};
// The cold-open recovery policy lives in `boatramp-core` (available without the `slatedb` feature,
// which `boatramp-node::build_kv` needs); re-exported here for the storage-facing openers.
pub use boatramp_core::kv::KvOpenPolicy;

/// A SlateDB-backed key/value store — either the single **writer** or a
/// read-only **reader replica**. SlateDB is
/// single-writer (manifest fencing); the shared-store topology is therefore one
/// writer process plus read replicas that poll the manifest for new data. A
/// reader serves `get`/`list_prefix`; writes on it error (control-plane writes
/// go to the writer process, and the changelog keeps replicas' caches coherent).
#[derive(Clone)]
pub struct SlateKv {
    backend: Backend,
    /// The `object_store` backend this store was opened over — the SAME value handed to
    /// `Db::builder(path, store)`. Retained so the supervised [`maintenance_gc`](KvStore::maintenance_gc)
    /// can run an online-safe [`kv_gc_online`] over it WITHOUT reopening the store or threading the
    /// object store separately through the node. Shared across clones (every clone fronts the same `Db`).
    store: Arc<dyn ObjectStore>,
    /// The store root (the `path` prefix handed to `Db::builder`) — e.g. `"kv"` for the local
    /// control-plane store, or the R2/S3 key prefix. Pairs with [`store`](Self::store) for
    /// [`kv_gc_online`] / [`kv_physical_stats`].
    root: String,
    /// Serializes [`compare_and_swap`](KvStore::compare_and_swap) and
    /// [`write_batch_if`](KvStore::write_batch_if) (held EXCLUSIVELY across the read→compare→write)
    /// against every other write in this process (held SHARED across the write call), so no plain
    /// write can land on a guarded key between a guard's read and its commit. Held only until the
    /// write is in the memtable (visible), never across the durability flush — so it stays cheap.
    /// Originally (B10):
    /// SlateDB has no read-conditional-write primitive, but it is single-writer (manifest fencing),
    /// so the only concurrent CAS racers are tasks in THIS process. Holding this async mutex across
    /// the get→compare→write makes the CAS linearizable within the writer — the property the
    /// async-lane shard claim needs. Cheap (contended only by the drain's claims, off the hot path).
    cas_lock: Arc<tokio::sync::RwLock<()>>,
    /// **Checkpoint dirty flag** (v0.9.0 KV-recovery, C1): set by every write, cleared by
    /// [`checkpoint`](KvStore::checkpoint). The periodic cadence task's `checkpoint()` skips the
    /// memtable-freeze (and the manifest PUT it entails) when this is `false`, so an IDLE store does
    /// not churn a new empty L0 SST on every tick. A crown-jewel write sets it, then its own
    /// `checkpoint()` observes it and freezes — so the frontier advances past the write before it
    /// acks. Shared across clones (all clones front the same `Db`).
    dirty: Arc<AtomicBool>,
}

#[derive(Clone)]
enum Backend {
    Writer(Arc<Db>),
    Reader(Arc<DbReader>),
}

fn backend<E: std::fmt::Display>(err: E) -> KvError {
    KvError::backend(err.to_string())
}

/// Map a SlateDB open/build error into a [`KvError`], and — when it looks like a **torn WAL
/// tail** (the P0 failure mode: a partial trailing WAL object with a bad version word, or the
/// empty-SSTable symptom) — extend the message to name the OPT-IN repair. The default cold open
/// stays FAIL-LOUD (SAFETY: quarantining acked-into-WAL data is an operator decision, never
/// automatic), so this only makes the loud failure *actionable*, it does not repair anything.
/// Whether a SlateDB open/build error Display looks like a **torn / unbootable STORE** — a corruption
/// the self-heal-on-open (or `kv recover`) targets — as opposed to a concurrent-writer / lifecycle
/// error (a fence or a closed store), which recover must NOT be pointed at. Shared by
/// [`map_open_error`] (message shape) and the self-heal decision in [`SlateKv::open_self_heal`]
/// (whether a failed plain open is even a candidate for self-heal). See C4.
fn open_error_looks_torn(raw: &str) -> bool {
    // Concurrent-writer fence / closed store: NOT a torn store — exclude first.
    if raw.contains("detected newer DB client")
        || raw.contains("Fenced")
        || raw.contains("db is closed")
    {
        return false;
    }
    // The torn-SST signatures slatedb surfaces on replay of a partial object: the >10-byte partial
    // (`InvalidVersion { actual_version: 0 }`) and the empty-SSTable symptom. Matched on the message
    // (slatedb exposes no stable typed variant for these across versions). slatedb's ACTUAL `Display`
    // for the version error is `"unsupported {format} format version. supported_versions=…,
    // actual_version=…"` — it does NOT contain the Debug name `"InvalidVersion"`, and only
    // incidentally contains `"actual_version"`. C4 BROADENS to EVERY unbootable-store shape: a
    // truncated edge → `ChecksumMismatch` / `WalTruncated`, a torn block → "wal data error" /
    // "invalid sst" / "empty block", a missing object → the wrapped object-store not-found.
    raw.contains("InvalidVersion")
        || raw.contains("actual_version")
        || (raw.contains("unsupported") && raw.contains("format version"))
        || raw.contains("empty SSTable")
        || raw.contains("EmptySSTable")
        || raw.contains("checksum mismatch")
        || raw.contains("ChecksumMismatch")
        || raw.contains("wal truncated")
        || raw.contains("WalTruncated")
        || raw.contains("wal data error")
        || raw.contains("invalid sst")
        || raw.contains("empty block")
        || raw.contains("empty manifest")
        || raw.contains("invalid DB state")
        // v0.11.1 — the mid-compaction unclean-exit shape: the latest manifest decodes but `Db::open`
        // dies with `Invalid error: invalid compaction` (a referenced compacted SST was removed by a
        // crash/GC). This routes a normal-open invalid-compaction failure into the last-good-generation
        // walk (`recover_last_good_manifest`), which adopts the newest generation that OPENS CLEAN.
        || raw.contains("invalid compaction")
        || raw.contains("InvalidCompaction")
}

/// Whether a SlateDB open error Display is a **lifecycle** problem — a concurrent-writer fence or a
/// closed store — as opposed to a torn/unbootable store. A lifecycle error is NEVER a recovery
/// candidate (recover is the wrong tool). Extracted so [`SlateKv::open_self_heal`] can carve it out
/// BEFORE attempting the F2 manifest recovery (which must not run on a fence/closed store), matching
/// the carve-out in [`map_open_error`].
fn open_error_is_lifecycle(raw: &str) -> bool {
    raw.contains("detected newer DB client")
        || raw.contains("Fenced")
        || raw.contains("db is closed")
}

/// Map a SlateDB open/build error into a [`KvError`], and — when it looks like a **torn/unbootable
/// store** — extend the message to name the recovery paths. The default cold open (strict) stays
/// FAIL-LOUD; this only makes the loud failure *actionable*. Under the v0.9.0 self-heal-on-open
/// default a torn TRAILING tail is auto-quarantined instead, so this loud message is reached only in
/// strict mode or for an unsafe shape.
fn map_open_error(err: slatedb::Error) -> KvError {
    let raw = err.to_string();
    // `map_open_error` is only ever called on an open FAILURE, so the recover pointer is correct for
    // the whole torn set. `Fenced`/closed (a lifecycle problem) is carved out by `open_error_looks_torn`.
    let looks_torn = open_error_looks_torn(&raw);
    let is_lifecycle = raw.contains("detected newer DB client")
        || raw.contains("Fenced")
        || raw.contains("db is closed");
    if looks_torn {
        KvError::backend(format!(
            "control-plane SlateDB store failed to open: the store is torn/corrupt ({raw}). \
             This is the crash/snapshot partial-tail (or truncated-edge) case. To recover, run \
             `boatramp kv recover` (dry-run) — the daemon-mediated/boot-time SUPERSET that \
             diagnoses the WHOLE store (the WAL tail AND the compacted/L0 SSTs), repairs a safe \
             trailing tail in place, and can adopt a clean volume snapshot for an unsafe shape — \
             or, for an offline tail-only quarantine, `boatramp kv repair` (a DRY-RUN diagnoses \
             and NAMES any torn object it cannot auto-repair; then `--apply`). You may also \
             redeploy with the env `BOATRAMP_KV_REPAIR=1` (equivalently `boatramp serve \
             --repair-wal`) — now the DEFAULT self-heal, so the env is redundant. Repair \
             quarantines only a torn TRAILING WAL tail; a torn compacted/L0 SST is reported (not \
             auto-removed — it needs `kv recover --adopt-volume`). A hard-crash repair may lose \
             the most-recent acked-into-WAL-but-not-yet-L0 writes; a graceful shutdown is lossless."
        ))
    } else if is_lifecycle {
        // A concurrent-writer fence or a closed store — do NOT point at recover (wrong tool).
        KvError::backend(format!(
            "control-plane SlateDB store failed to open ({raw}). This looks like a concurrent \
             writer / lifecycle error (another process holds the single-writer fence, or the store \
             was closed), NOT a torn store — resolve the writer conflict rather than running \
             `kv recover`."
        ))
    } else {
        // Any OTHER open failure is still unbootable — append the recover pointer (C4), hedged.
        KvError::backend(format!(
            "control-plane SlateDB store failed to open ({raw}). If this is a crash/snapshot \
             corruption, run `boatramp kv recover` (dry-run) to diagnose the whole store; an \
             offline tail-only quarantine is `boatramp kv repair`. `BOATRAMP_KV_REPAIR=1` / \
             `serve --repair-wal` (now the default self-heal) repairs a safe trailing tail on open."
        ))
    }
}

/// A one-line human summary of a [`RepairReport`] for the dry-run surface.
fn describe_report(report: &RepairReport) -> String {
    let classes: Vec<String> = report
        .candidates
        .iter()
        .map(|c| format!("{:020}[{} bytes, {:?}]", c.id, c.size, c.class))
        .collect();
    // Surface the out-of-scope torn objects (torn compacted/L0 SSTs + torn non-trailing WAL
    // objects) so the compacted-SST case is unmistakable: these are DETECTION-ONLY (never
    // auto-removed) and REQUIRE MANIFEST-AWARE RECOVERY — repair will NOT open the store while any
    // remain. Named explicitly so a dry-run doesn't read as "nothing to do" when it isn't.
    let out_of_scope = if report.out_of_scope_torn.is_empty() {
        String::new()
    } else {
        let paths: Vec<String> = report
            .out_of_scope_torn
            .iter()
            .map(|t| format!("{} ({:?}, {} bytes)", t.path, t.kind, t.size))
            .collect();
        format!(
            " OUT-OF-SCOPE torn SST(s) this tool will NOT auto-remove (requires manifest-aware \
             recovery; escalate): [{}].",
            paths.join(", ")
        )
    };
    format!(
        "durable frontier (replay_after_wal_id) = {}; WAL candidates beyond it (highest first): \
         [{}]; would quarantine {:?} (trailing torn tail).{} Re-run with `--apply` to perform it.",
        report.frontier,
        classes.join(", "),
        report.quarantined,
        out_of_scope,
    )
}

/// SlateDB [`Settings`] with `flush_interval` overridden, everything else left
/// at its default.
fn settings_with_flush(flush_interval: Duration) -> Settings {
    Settings {
        flush_interval: Some(flush_interval),
        ..Settings::default()
    }
}

/// The durable degraded-state breadcrumb object path (v0.9.0 KV-recovery, C6): `{root}/DEGRADED.json`,
/// an object-store file alongside `wal/` / `compacted/` / `manifest/` so it is readable WITHOUT the
/// LSM store being bootable (the recovery-mode `GET /api/kv-status` + `boatramp kv status` read it).
fn degraded_marker_path(root: &str) -> ObjPath {
    ObjPath::from(format!("{root}/DEGRADED.json"))
}

/// Write the [`DegradedMarker`] breadcrumb after a non-empty self-heal (C6). Best-effort: the store
/// is already open and serving, so a marker-write failure is LOGGED, not fatal (it only costs the
/// operator the breadcrumb, never availability). Returns the stamp for the log line.
pub async fn write_degraded_marker(
    store: &Arc<dyn ObjectStore>,
    root: &str,
    report: &RepairReport,
) -> String {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let loss_window = match (
        report.quarantined.iter().min(),
        report.quarantined.iter().max(),
    ) {
        (Some(&lo), Some(&hi)) => format!(
            "WAL ids {lo:020}..={hi:020} beyond the durable frontier {:020} were quarantined; these \
             bytes are preserved for FORENSICS ONLY (no supported recovery of acked pairs)",
            report.frontier
        ),
        _ => format!("frontier {:020}; no ids quarantined", report.frontier),
    };
    let marker = DegradedMarker {
        stamp,
        quarantined_ids: report.quarantined.clone(),
        loss_window,
        quarantine_dir: report.quarantine_dir.clone().unwrap_or_default(),
        // v0.11.0 legibility: a WAL-tail self-heal recovered via WAL replay at the durable frontier.
        frontier: report.frontier,
        frontier_source: "wal_replay".to_string(),
        rolled_back_to_generation: None,
        quarantined_manifest_ids: Vec::new(),
        orphaned_nonacked_objects: Vec::new(),
        quarantined_compactions_ids: Vec::new(),
    };
    let path = degraded_marker_path(root);
    if let Err(e) = store.put(&path, marker.to_json_bytes().into()).await {
        tracing::warn!(error = %e, path = %path, "failed to write the KV DEGRADED.json breadcrumb (self-heal still succeeded)");
    }
    format!("{stamp:020}")
}

/// Write the [`DegradedMarker`] breadcrumb for an F2 **last-good-generation manifest rollback**
/// (v0.11.0). Distinct shape from [`write_degraded_marker`]: `rolled_back_to_generation` + the
/// quarantined manifest ids, `frontier_source = "manifest_gen_rollback"`, and `loss_window = "none"`
/// for the pure-N-1 case (the rollback is lossless-for-acked — N-1 + WAL replay = a normal open). If
/// the crash ALSO tore a WAL tail beyond F, the embedded WAL-tail sub-report's quarantine is reflected
/// in the loss window. Carries NO secrets (MF6): only generation ids, WAL ids, the stamp, and the
/// frontier. Best-effort like its sibling (the store is already open + verified).
pub async fn write_manifest_recovery_marker(
    store: &Arc<dyn ObjectStore>,
    root: &str,
    report: &crate::wal_repair::ManifestRecoveryReport,
) -> String {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // The pure-N-1 rollback is lossless. If the WAL-tail sub-heal ALSO quarantined a torn tail beyond
    // F (a crash that tore BOTH the manifest and a later in-flight WAL object), name that bounded
    // FORENSIC-ONLY window; otherwise "none".
    let loss_window = match (
        report.wal_repair.quarantined.iter().min(),
        report.wal_repair.quarantined.iter().max(),
    ) {
        (Some(&lo), Some(&hi)) => format!(
            "rolled back to manifest generation {} (frontier {:020}); ADDITIONALLY a torn WAL tail \
             (ids {lo:020}..={hi:020}) beyond the frontier was quarantined — those bytes are FORENSIC \
             ONLY (no supported recovery of acked pairs from a torn version-0 SST)",
            report.rolled_back_to_generation, report.frontier,
        ),
        _ => "none".to_string(),
    };
    let marker = DegradedMarker {
        stamp,
        quarantined_ids: report.wal_repair.quarantined.clone(),
        loss_window,
        quarantine_dir: report.manifest_quarantine_dir.clone().unwrap_or_default(),
        frontier: report.frontier,
        frontier_source: "manifest_gen_rollback".to_string(),
        rolled_back_to_generation: Some(report.rolled_back_to_generation),
        quarantined_manifest_ids: report.quarantined_manifest_ids.clone(),
        orphaned_nonacked_objects: report.orphaned_nonacked_objects.clone(),
        quarantined_compactions_ids: Vec::new(),
    };
    let path = degraded_marker_path(root);
    if let Err(e) = store.put(&path, marker.to_json_bytes().into()).await {
        tracing::warn!(error = %e, path = %path, "failed to write the KV manifest-rollback DEGRADED.json breadcrumb (recovery still succeeded)");
    }
    format!("{stamp:020}")
}

/// Write the [`DegradedMarker`] breadcrumb for a v0.11.1 **corrupt-`.compactions` reset**. Distinct
/// shape: `frontier_source = "compactions_reset"`, the quarantined `.compactions` ids, and
/// `loss_window = "none"` — the reset is lossless-for-acked (`.compactions` holds only compactor
/// bookkeeping, NO committed data). Carries NO secrets (only ids + the stamp). Best-effort like its
/// siblings (the store is already reset + verified).
pub async fn write_compactions_reset_marker(
    store: &Arc<dyn ObjectStore>,
    root: &str,
    report: &crate::wal_repair::CompactionsResetReport,
) -> String {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let marker = DegradedMarker {
        stamp,
        quarantined_ids: Vec::new(),
        loss_window: "none".to_string(),
        quarantine_dir: report.quarantine_dir.clone().unwrap_or_default(),
        frontier: 0,
        frontier_source: "compactions_reset".to_string(),
        rolled_back_to_generation: None,
        quarantined_manifest_ids: Vec::new(),
        orphaned_nonacked_objects: Vec::new(),
        quarantined_compactions_ids: report.quarantined_compactions_ids.clone(),
    };
    let path = degraded_marker_path(root);
    if let Err(e) = store.put(&path, marker.to_json_bytes().into()).await {
        tracing::warn!(error = %e, path = %path, "failed to write the KV compactions-reset DEGRADED.json breadcrumb (recovery still succeeded)");
    }
    format!("{stamp:020}")
}

/// Read the [`DegradedMarker`] breadcrumb, if any, for `GET /api/kv-status` + `boatramp kv status`.
/// `Ok(None)` when no marker is present (a clean store, or a zero-loss self-heal). Reads through the
/// object store, so it works even when the LSM store itself will not open.
pub async fn read_degraded_marker(
    store: &Arc<dyn ObjectStore>,
    root: &str,
) -> Result<Option<DegradedMarker>, KvError> {
    let path = degraded_marker_path(root);
    match store.get(&path).await {
        Ok(get) => {
            let bytes = get.bytes().await.map_err(backend)?;
            Ok(DegradedMarker::from_json_bytes(&bytes))
        }
        // Absent ⇒ no degraded state. Any object-store NotFound maps here.
        Err(object_store::Error::NotFound { .. }) => Ok(None),
        Err(e) => Err(backend(e)),
    }
}

/// Clear the [`DegradedMarker`] breadcrumb (`boatramp kv status --ack`). Returns whether a marker was
/// present (so `--ack` can report "acknowledged" vs "nothing to acknowledge"). Deleting an absent
/// marker is not an error (idempotent).
pub async fn clear_degraded_marker(
    store: &Arc<dyn ObjectStore>,
    root: &str,
) -> Result<bool, KvError> {
    let existed = read_degraded_marker(store, root).await?.is_some();
    let path = degraded_marker_path(root);
    match store.delete(&path).await {
        Ok(()) => Ok(existed),
        Err(object_store::Error::NotFound { .. }) => Ok(false),
        Err(e) => Err(backend(e)),
    }
}

/// How to reach an S3-compatible object store (e.g. Cloudflare R2) for a
/// [`SlateKv::open_s3_with_flush`]. Credentials are read from the ambient AWS
/// environment, so only the addressing lives here.
#[derive(Debug, Clone)]
pub struct S3StoreConfig {
    /// The bucket the SlateDB store lives in.
    pub bucket: String,
    /// Custom endpoint (R2: `https://<account>.r2.cloudflarestorage.com`).
    pub endpoint: Option<String>,
    /// Region (R2 uses `auto`).
    pub region: Option<String>,
    /// Use path-style addressing (R2 accepts it).
    pub path_style: bool,
}

/// Build an `object_store` S3 backend from [`S3StoreConfig`] + ambient AWS
/// credentials. SlateDB fences its manifest with conditional puts, so the store
/// is built with ETag-based conditional put (which R2 supports).
/// Build the `LocalFileSystem` object store rooted at `dir` exactly as the local control-plane
/// opener does (`open_local_settings`). Exposed so the `boatramp kv repair` CLI can build the
/// SAME store the opener would, and run the repair against it (root `"kv"`).
pub fn local_object_store(dir: &Path) -> Result<LocalFileSystem, KvError> {
    // F1 (v0.11.0, the correctness precondition for the auto manifest-recovery): fsync every local
    // write. object_store 0.14.2 defaults `fsync=false`, so slatedb's manifest/WAL PUT (temp-file →
    // hard-link to the final name → remove temp) can make the FINAL name visible BEFORE the file's
    // data blocks / parent-dir entry are forced to stable storage. A hard VM stop (a fly machine
    // restart hard-stops the VM), a crash-consistent volume snapshot mid-PUT, or power loss then
    // leaves a 0-byte object at its final name — the "empty manifest" (and the torn-WAL-tail) outage
    // class. `with_fsync(true)` makes object_store fsync the file BEFORE the hard-link and the parent
    // dir AFTER, so the final name only appears once its data is durable — closing the
    // torn-at-final-name window for SIGKILL AND snapshot/hard-stop.
    //
    // This is the SINGLE local construction path: the control-plane store, every per-site store, the
    // repair/verify/migrate opens, and the cluster node-local Raft durable store all route through
    // here (via `open_local_*` / `open_local_reader` / `local_object_store` in `boatramp kv`), so
    // fsync covers EVERY local writer path (MF1). S3/R2 opens (`build_s3_object_store`) get NO fsync
    // — a remote object-store PUT is durable-on-ack.
    Ok(LocalFileSystem::new_with_prefix(dir)
        .map_err(backend)?
        .with_fsync(true))
}

/// Build the S3/R2 object store from an [`S3StoreConfig`] (ambient AWS creds), exactly as the
/// S3 control-plane opener does. Exposed so the `boatramp kv repair` CLI can build the SAME
/// store the opener would and run the repair against it (root = the configured prefix).
pub fn s3_object_store(cfg: &S3StoreConfig) -> Result<Arc<dyn ObjectStore>, KvError> {
    build_s3_object_store(cfg)
}

pub(crate) fn build_s3_object_store(cfg: &S3StoreConfig) -> Result<Arc<dyn ObjectStore>, KvError> {
    use object_store::aws::{AmazonS3Builder, S3ConditionalPut};
    let mut builder = AmazonS3Builder::from_env()
        .with_bucket_name(&cfg.bucket)
        .with_region(cfg.region.clone().unwrap_or_else(|| "auto".into()))
        .with_conditional_put(S3ConditionalPut::ETagMatch);
    if let Some(endpoint) = &cfg.endpoint {
        builder = builder.with_endpoint(endpoint);
    }
    if cfg.path_style {
        builder = builder.with_virtual_hosted_style_request(false);
    }
    Ok(Arc::new(builder.build().map_err(backend)?))
}

// ===================================================================================
// KV data-observability + offline compaction/GC (a data-observability request).
//
// The control-plane SlateDB store can grow its PHYSICAL footprint (superseded SSTs + old
// manifests + old WAL objects) far past its LOGICAL (live) size when the embedded compactor/GC
// cannot keep up with a high checkpoint-per-write churn — the 17.2 GB ENOSPC incident. These
// read-only stats make the logical-vs-physical gap visible, and the offline compaction/GC lever
// reclaims it. All are backend-agnostic (local disk or S3/R2): they go through the same
// `object_store` + root the opener uses, and the `slatedb::admin::Admin` API over that store.
//
// OFFLINE ONLY for the mutating path: SlateDB is single-writer (manifest fencing) AND a running
// daemon runs its OWN embedded compactor + GC, so a second live `Admin` compactor would contend
// the fence. The CLI (`boatramp kv compact`) refuses/documents offline, exactly like `kv repair`
// / `kv recover`. The stats reads are safe to run against a quiesced store.
// ===================================================================================

/// Physical byte total + object count for one top-level subdirectory of the SlateDB store layout
/// (`wal/`, `compacted/`, `manifest/`, `compactions/`, or an unexpected `other`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvDirStat {
    /// The subdirectory name (first path segment under the store root).
    pub name: String,
    /// Number of objects under it.
    pub objects: u64,
    /// Total bytes of those objects.
    pub bytes: u64,
}

/// The PHYSICAL footprint of the SlateDB store: a walk of every object under the store root,
/// bucketed by top-level subdir. This is "how much disk the store actually occupies" — SSTs (live
/// AND superseded), every manifest version, every WAL object, and the compactor job state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvPhysicalStats {
    /// Total bytes across every object under the root.
    pub total_bytes: u64,
    /// Total object count under the root.
    pub total_objects: u64,
    /// Per-subdir breakdown (`wal`, `compacted`, `manifest`, `compactions`, `other`), sorted by name.
    pub dirs: Vec<KvDirStat>,
}

/// The LOGICAL (live) size of the store: the sum of the estimated sizes of every SST the CURRENT
/// manifest references (L0 SST views + every SST in every sorted run). Everything physical beyond
/// this — superseded SSTs, old manifests, replayed WAL — is reclaimable garbage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvLogicalStats {
    /// The manifest version these figures were read from.
    pub manifest_id: u64,
    /// Count of L0 SST views referenced by the manifest.
    pub l0_count: u64,
    /// Count of sorted runs referenced by the manifest.
    pub sorted_run_count: u64,
    /// Count of SSTs referenced (L0 views + every SST across all sorted runs).
    pub live_sst_count: u64,
    /// Sum of `estimate_size()` over every referenced SST — the live bytes.
    pub live_bytes: u64,
}

/// Walk every object under `root` and bucket it by its first path segment (`wal`/`compacted`/
/// `manifest`/`compactions`, else `other`). Backend-agnostic (the `object_store` `list`, the same
/// the WAL-repair scan uses). Read-only.
pub async fn kv_physical_stats(
    store: &Arc<dyn ObjectStore>,
    root: &str,
) -> Result<KvPhysicalStats, KvError> {
    use futures::StreamExt;
    use std::collections::BTreeMap;

    let root_prefix = ObjPath::from(root);
    let mut stream = store.list(Some(&root_prefix));
    let mut buckets: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut total_bytes = 0u64;
    let mut total_objects = 0u64;
    while let Some(item) = stream.next().await {
        let meta = item.map_err(backend)?;
        let size = meta.size;
        total_bytes = total_bytes.saturating_add(size);
        total_objects = total_objects.saturating_add(1);
        let bucket = subdir_bucket(&meta.location, root);
        let entry = buckets.entry(bucket).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = entry.1.saturating_add(size);
    }
    let dirs = buckets
        .into_iter()
        .map(|(name, (objects, bytes))| KvDirStat {
            name,
            objects,
            bytes,
        })
        .collect();
    Ok(KvPhysicalStats {
        total_bytes,
        total_objects,
        dirs,
    })
}

/// The first path segment of `location` under `root` — the SlateDB subdir the object lives in. An
/// object whose path has no segment under the root (none expected in a well-formed store) buckets
/// into `other`.
fn subdir_bucket(location: &ObjPath, root: &str) -> String {
    let full = location.to_string();
    let rest = full
        .strip_prefix(root)
        .map(|r| r.trim_start_matches('/'))
        .unwrap_or(full.as_str());
    match rest.split('/').next() {
        Some(seg) if !seg.is_empty() && rest.contains('/') => seg.to_string(),
        _ => "other".to_string(),
    }
}

/// Sum the estimated sizes of every SST the latest manifest references. The `slatedb::admin::Admin`
/// read path is read-only (it never mutates the store). An empty store (no manifest yet) reports
/// all-zero. Read-only.
pub async fn kv_logical_stats(
    store: &Arc<dyn ObjectStore>,
    root: &str,
) -> Result<KvLogicalStats, KvError> {
    let admin = kv_admin(store, root);
    let Some(manifest) = admin.read_manifest(None).await.map_err(backend)? else {
        return Ok(KvLogicalStats {
            manifest_id: 0,
            l0_count: 0,
            sorted_run_count: 0,
            live_sst_count: 0,
            live_bytes: 0,
        });
    };
    let mut live_bytes = 0u64;
    let mut live_sst_count = 0u64;
    for view in manifest.l0() {
        live_bytes = live_bytes.saturating_add(view.sst.estimate_size());
        live_sst_count += 1;
    }
    for sr in manifest.compacted() {
        for view in sr.sst_views() {
            live_bytes = live_bytes.saturating_add(view.sst.estimate_size());
            live_sst_count += 1;
        }
    }
    Ok(KvLogicalStats {
        manifest_id: manifest.id(),
        l0_count: manifest.l0().len() as u64,
        sorted_run_count: manifest.compacted().len() as u64,
        live_sst_count,
        live_bytes,
    })
}

/// Build a read/maintenance [`Admin`](slatedb::admin::Admin) over the SAME object store + root the
/// opener uses. Single-writer: the caller guarantees the daemon is stopped for any mutating use.
fn kv_admin(store: &Arc<dyn ObjectStore>, root: &str) -> slatedb::admin::Admin {
    slatedb::admin::Admin::builder(root.to_string(), store.clone()).build()
}

/// The outcome of an offline [`kv_compact`] pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvCompactOutcome {
    /// Runs present BEFORE (L0 SST views + sorted runs in the manifest).
    pub runs_before: u64,
    /// Runs present AFTER (ideally 1 sorted run, 0 L0).
    pub runs_after: u64,
    /// `true` if the full-merge landed (manifest reached a single sorted run with no L0). `false` if
    /// there was nothing to merge (≤1 run / already one sorted run), or the merge did not complete
    /// within the timeout.
    pub merged: bool,
    /// Human-readable description of the full-merge that was run, if one was run.
    pub spec: Option<String>,
    /// `true` if a full-merge was run but did not reach the merged shape before the timeout (a
    /// diagnostic — the caller must NOT report success).
    pub timed_out: bool,
}

/// OFFLINE one-shot full-merge compaction via the standalone `slatedb::admin::Admin` compactor: run
/// the compactor with the embedded size-tiered scheduler TUNED to merge EVERY L0 SST view + EVERY
/// sorted run into a SINGLE sorted run in one step (`min_compaction_sources = 2`,
/// `max_compaction_sources`/`include_size_threshold` set effectively unbounded — see
/// [`compactor_run_options`]), poll the manifest until the merge lands (`l0` empty + exactly one
/// sorted run) or `timeout` elapses, then stop it gracefully. Does NOT garbage-collect (that is
/// [`kv_gc`]); after a successful merge the old inputs are unreferenced garbage a GC pass reclaims.
///
/// Why the scheduler drives the merge rather than an explicit
/// [`submit_compaction`](slatedb::admin::Admin::submit_compaction): `submit_compaction` requires a
/// pre-existing `.compactions` job-state object (a store whose embedded compactor never initialized
/// one — exactly the offline-maintenance case — yields `InvalidDBState`). Running the compactor
/// creates `.compactions` itself and lets slatedb's own validator pick the sources/destination, so
/// it is robust whether the store came from a live daemon (where `.compactions` exists) or not, and
/// it sidesteps the known fragility of racing a hand-rolled spec against the coordinator's own
/// proposals. The TUNED scheduler proposes a single all-L0 → one-SR merge (then merges any remaining
/// runs together), which is the same one-shot full merge the ask calls for.
///
/// OFFLINE ONLY: the daemon must be stopped (SlateDB single-writer fencing + the daemon's own
/// embedded compactor would contend). A store already at ≤1 run returns `merged: false` without
/// running the compactor.
pub async fn kv_compact(
    store: &Arc<dyn ObjectStore>,
    root: &str,
    timeout: Duration,
) -> Result<KvCompactOutcome, KvError> {
    let admin = kv_admin(store, root);
    let manifest = admin
        .read_manifest(None)
        .await
        .map_err(backend)?
        .ok_or_else(|| KvError::backend("kv compact: the store has no manifest to compact"))?;

    let l0_count = manifest.l0().len();
    let sr_count = manifest.compacted().len();
    let runs_before = (l0_count + sr_count) as u64;

    // Nothing to merge: 0/1 total run, or already a single sorted run with no L0.
    if runs_before < 2 || (l0_count == 0 && sr_count == 1) {
        return Ok(KvCompactOutcome {
            runs_before,
            runs_after: runs_before,
            merged: false,
            spec: None,
            timed_out: false,
        });
    }

    // Run the standalone compactor with the full-merge-tuned scheduler + a tight poll cadence. It
    // blocks until the cancellation token fires; a watcher (reading the manifest through a SECOND
    // Admin so it never shares the compactor's borrow of `admin`) cancels the token the moment the
    // merge lands, or after `timeout`.
    let token = tokio_util::sync::CancellationToken::new();
    let opts = compactor_run_options();
    let watcher_token = token.clone();
    let watcher_store = store.clone();
    let watcher_root = root.to_string();
    let watcher = async move {
        let watch_admin = kv_admin(&watcher_store, &watcher_root);
        let deadline = tokio::time::Instant::now() + timeout;
        let mut timed_out = false;
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if let Ok(Some(m)) = watch_admin.read_manifest(None).await
                && m.l0().is_empty()
                && m.compacted().len() == 1
            {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                timed_out = true;
                break;
            }
        }
        watcher_token.cancel();
        timed_out
    };

    let (compact_res, timed_out) =
        tokio::join!(admin.run_compactor_with_options(token, opts), watcher);
    compact_res.map_err(backend)?;

    // Re-read the final shape to report accurately (never claim a merge that did not land).
    let after = admin
        .read_manifest(None)
        .await
        .map_err(backend)?
        .ok_or_else(|| KvError::backend("kv compact: manifest vanished mid-compaction"))?;
    let runs_after = (after.l0().len() + after.compacted().len()) as u64;
    let merged = after.l0().is_empty() && after.compacted().len() == 1;
    Ok(KvCompactOutcome {
        runs_before,
        runs_after,
        merged,
        spec: Some(format!(
            "full-merge {runs_before} run(s) ({l0_count} L0 + {sr_count} sorted run(s)) -> 1 sorted run"
        )),
        timed_out: timed_out && !merged,
    })
}

/// The `CompactorOptions` the offline full-merge pass runs with: a tight poll/commit cadence (so a
/// small store merges in well under a second) and the size-tiered scheduler TUNED so a single
/// proposal sweeps every available run into one output — `min_compaction_sources = 2` (merge as soon
/// as there are ≥2 runs), `max_compaction_sources` unbounded (no clamp splitting the merge into
/// batches), and `include_size_threshold` enormous (every sorted run qualifies to join the merge
/// regardless of size skew). The embedded worker stays enabled (it executes the merge in-process).
fn compactor_run_options() -> slatedb::config::CompactorOptions {
    let mut scheduler_options = std::collections::HashMap::new();
    scheduler_options.insert("min_compaction_sources".to_string(), "2".to_string());
    scheduler_options.insert("max_compaction_sources".to_string(), u32::MAX.to_string());
    scheduler_options.insert("include_size_threshold".to_string(), "1e9".to_string());
    slatedb::config::CompactorOptions {
        poll_interval: Duration::from_millis(50),
        commit_compacted_interval: Duration::from_millis(50),
        scheduler_options,
        ..Default::default()
    }
}

/// The outcome of an offline [`kv_gc`] pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvGcOutcome {
    /// `true` if this was a dry-run (logged candidates, deleted nothing, dropped no checkpoint).
    pub dry_run: bool,
    /// Number of protective checkpoints dropped before the reclaim (apply only — see [`kv_gc`]).
    pub dropped_checkpoints: usize,
}

/// OFFLINE garbage-collection pass via the standalone `slatedb::admin::Admin` GC: one foreground
/// run that reclaims objects no longer referenced by the latest manifest — superseded/compacted-away
/// SSTs, old manifest versions, replayed WAL objects, stale compactor job files. `dry_run` LOGS the
/// candidates and deletes NOTHING (the safe default); otherwise deletion is IRREVERSIBLE. `min_age`
/// is the minimum object age before reclamation — pass a low/zero value for an offline store to
/// reclaim promptly (there are no concurrent writers whose in-flight objects a young-object cutoff
/// would protect). The zero-byte WAL FENCE directory is left in slatedb's conservative dry-run
/// default regardless (its deletion is the documented single-writer data-loss footgun, and fence
/// objects are negligible), so this never deletes a fence object.
///
/// APPLY also DROPS every manifest checkpoint first. slatedb writes a 15-minute protective checkpoint
/// on each compaction commit (pinning the pre-compaction manifest + its now-superseded SSTs) so that
/// an in-flight reader scan cannot have an SST deleted out from under it. OFFLINE there are no reader
/// scans, and without dropping these the GC cannot reclaim the just-compacted-away SSTs for 15
/// minutes — which would make an operator's `kv compact --apply` appear to free almost nothing. This
/// is IRREVERSIBLE and the reason the OFFLINE requirement is load-bearing: dropping a protective
/// checkpoint while the daemon still serves reads could surface a missing-SST error to a live reader.
/// A dry-run drops no checkpoint (read-only).
///
/// OFFLINE ONLY: a running daemon's embedded GC + this standalone GC would both mutate the store.
pub async fn kv_gc(
    store: &Arc<dyn ObjectStore>,
    root: &str,
    dry_run: bool,
    min_age: Duration,
) -> Result<KvGcOutcome, KvError> {
    let admin = kv_admin(store, root);
    let mut dropped_checkpoints = 0;
    if !dry_run {
        // Drops EVERY checkpoint. Safe today: nothing in the repo creates a detached/backup
        // checkpoint (`create_checkpoint` is unused, clone-detach disabled), so the only checkpoints
        // present are slatedb's own transient protective ones. FOOTGUN for the future: if a backup
        // feature ever uses slatedb's detached-checkpoint mechanism on the control-plane store,
        // restrict this to the compactor's protective checkpoints instead of dropping all.
        for cp in admin.list_checkpoints(None).await.map_err(backend)? {
            admin.delete_checkpoint(cp.id).await.map_err(backend)?;
            dropped_checkpoints += 1;
        }
    }
    admin
        .run_gc_once(gc_options(dry_run, min_age))
        .await
        .map_err(backend)?;
    Ok(KvGcOutcome {
        dry_run,
        dropped_checkpoints,
    })
}

/// Build the per-directory GC options: `manifest` / `wal` / `compacted` / `compactions` all share
/// `dry_run` + `min_age`; the WAL `wal_fence` directory stays in its conservative dry-run default
/// (never deleted here — the documented data-loss footgun). `interval: None` is irrelevant for the
/// one-shot [`Admin::run_gc_once`].
fn gc_options(dry_run: bool, min_age: Duration) -> slatedb::config::GarbageCollectorOptions {
    use slatedb::config::{GarbageCollectorDirectoryOptions, GarbageCollectorOptions};
    let dir = GarbageCollectorDirectoryOptions {
        interval: None,
        min_age,
        dry_run,
    };
    GarbageCollectorOptions {
        manifest_options: Some(dir),
        wal_options: Some(dir),
        // Fence objects: keep slatedb's conservative dry-run (NEVER delete a WAL fence here).
        wal_fence_options: Some(GarbageCollectorDirectoryOptions {
            interval: None,
            min_age,
            dry_run: true,
        }),
        compacted_options: Some(dir),
        compactions_options: Some(dir),
        // Clone-detach is not part of a control-plane store; leave it disabled.
        detach_options: None,
        metric_level: None,
        // DISABLED deliberately (v0.34.0 fix). The boundary file is only a write-fence OPTIMIZATION —
        // SlateDB's manifest + compactions GC call `advance_boundary()` with `?` BEFORE their delete
        // pass, and `advance_boundary` issues `PutMode::Update` once the `gc/manifest.boundary` file
        // exists. `object_store`'s `LocalFileSystem` (a local fly volume — our single-node data dir)
        // returns `NotImplemented` for `PutMode::Update`, which aborts `collect()` before any delete;
        // SlateDB's `run_gc_task` then SWALLOWS the error (logs, never propagates). Net: after the
        // FIRST GC creates the boundary file, every later GC silently deletes ZERO manifests — both the
        // offline `kv compact --apply` AND the online supervised `kv_gc_online` — so `manifest/` +
        // `compactions/` grow unbounded (the v0.33.0 manifest-GC leak was never actually reclaimed).
        // Disabling the boundary makes the GC go straight to its delete pass (SlateDB supports + tests
        // this path, and never reuses a manifest id, so the fence is unnecessary for our single-writer
        // monotonic-id control plane); it is a safe superset that also works on S3 (where Update IS
        // implemented). See `boatramp-kv-compact-manifest-gc-gap.md`.
        boundary_files_enabled: false,
        object_store_max_retries: None,
    }
}

/// ONLINE-SAFE garbage-collection pass — the reclaim the daemon runs on a schedule against its OWN
/// live store (via the supervised [`KvStore::maintenance_gc`], which SlateKv overrides to call this
/// on the writer). Unlike [`kv_gc`] it NEVER drops checkpoints and never
/// compacts: it is exactly `slatedb::admin::Admin::run_gc_once` over the `manifest`/`wal`/`compacted`/
/// `compactions` directories, each of which only LISTS and DELETES objects that the latest manifest
/// no longer references (not the latest manifest, not any object pinned by an active checkpoint, and
/// nothing younger than `min_age`). That predicate is precisely what SlateDB's embedded GC does, so
/// it is safe concurrent with the live single writer and its readers — it writes no fencing manifest
/// (verified: `manifest_gc` deletes via `delete_manifest_unchecked`). It reclaims the manifest/
/// bookkeeping leak that accumulates when the unsupervised embedded GC task has died; it does NOT
/// force-reclaim freshly-superseded SSTs still inside their 15-minute protective-checkpoint window
/// (those come back naturally once the checkpoint ages out — no checkpoint-drop needed). Pass a
/// conservative `min_age` (≥ a few minutes) so a young object a concurrent reader is mid-scan on is
/// never a candidate.
pub async fn kv_gc_online(
    store: &Arc<dyn ObjectStore>,
    root: &str,
    min_age: Duration,
) -> Result<(), KvError> {
    kv_admin(store, root)
        .run_gc_once(gc_options(false, min_age))
        .await
        .map_err(backend)
}

impl SlateKv {
    /// Open a store over an arbitrary `object_store` backend (rooted at `path`)
    /// using SlateDB's default settings — the throughput-oriented profile for
    /// the high-concurrency handler store.
    pub async fn open(store: Arc<dyn ObjectStore>, path: &str) -> Result<Self, KvError> {
        Self::open_with(store, path, Settings::default()).await
    }

    /// Open like [`SlateKv::open`] but with an explicit `flush_interval`. A low
    /// value (a few milliseconds) trades coalescing for the per-write latency
    /// the control plane wants.
    pub async fn open_with_flush(
        store: Arc<dyn ObjectStore>,
        path: &str,
        flush_interval: Duration,
    ) -> Result<Self, KvError> {
        Self::open_with(store, path, settings_with_flush(flush_interval)).await
    }

    /// Open a control-plane store over an S3-compatible object store (e.g.
    /// Cloudflare R2), rooted at the key prefix `path`, with the low
    /// control-plane flush interval. Credentials come from the ambient AWS
    /// environment (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`), matching the
    /// S3 blob backend, so a container needs only R2 credentials — no Cloudflare
    /// token. SlateDB's single-writer manifest fencing suits the DO-singleton
    /// container; durable state then survives a scale-to-zero stop.
    pub async fn open_s3_with_flush(
        cfg: &S3StoreConfig,
        path: &str,
        flush_interval: Duration,
    ) -> Result<Self, KvError> {
        Self::open_with_flush(build_s3_object_store(cfg)?, path, flush_interval).await
    }

    /// Like [`SlateKv::open_with_flush`] but, when `repair` is set, first runs the opt-in
    /// [WAL tail repair](crate::wal_repair::repair_wal_tail) over the SAME `store` + `path`
    /// BEFORE opening — so a store whose cold open would otherwise fail on a torn trailing
    /// WAL tail (a hard-crash / snapshot partial) is repaired in place, then opened. `None`
    /// is the default cold open (unchanged; still fails LOUD on a torn tail). The repair
    /// enforces its own data-loss guard (trailing-only + beyond-frontier + refuse-on-mid-gap
    /// + refuse-on-unreadable-manifest) and refuses rather than dropping acked data.
    pub async fn open_with_flush_repair(
        store: Arc<dyn ObjectStore>,
        path: &str,
        flush_interval: Duration,
        repair: Option<RepairMode>,
    ) -> Result<Self, KvError> {
        Self::open_with_repair(store, path, settings_with_flush(flush_interval), repair).await
    }

    /// Like [`SlateKv::open_s3_with_flush`] but with the opt-in WAL repair (see
    /// [`SlateKv::open_with_flush_repair`]).
    pub async fn open_s3_with_flush_repair(
        cfg: &S3StoreConfig,
        path: &str,
        flush_interval: Duration,
        repair: Option<RepairMode>,
    ) -> Result<Self, KvError> {
        Self::open_with_flush_repair(build_s3_object_store(cfg)?, path, flush_interval, repair)
            .await
    }

    async fn open_with(
        store: Arc<dyn ObjectStore>,
        path: &str,
        settings: Settings,
    ) -> Result<Self, KvError> {
        Self::open_with_repair(store, path, settings, None).await
    }

    /// The single open choke point. When `repair` is `Some`, the WAL tail repair runs FIRST
    /// (against the same `store` + `path`), before `Db::builder().build()`. On a plain cold
    /// open (`None`) a torn-tail build error is mapped to a LOUD, actionable message that
    /// names the opt-in repair — the default MUST still fail loud (SAFETY: an operator, not
    /// an automatic open, decides to quarantine acked-into-WAL data).
    async fn open_with_repair(
        store: Arc<dyn ObjectStore>,
        path: &str,
        settings: Settings,
        repair: Option<RepairMode>,
    ) -> Result<Self, KvError> {
        if let Some(mode) = repair {
            let report = crate::wal_repair::repair_wal_tail(&store, path, mode)
                .await
                .map_err(|e| KvError::backend(e.to_string()))?;
            match mode {
                RepairMode::DryRun => {
                    // A dry-run must NOT open the store — it only reports the plan. Surface the
                    // plan as an error so a `--dry-run` caller never silently proceeds to serve.
                    return Err(KvError::backend(format!(
                        "WAL repair dry-run (no mutation performed): {}",
                        describe_report(&report)
                    )));
                }
                RepairMode::Apply => {
                    if report.applied {
                        tracing::warn!(
                            frontier = report.frontier,
                            quarantined = ?report.quarantined,
                            dir = report.quarantine_dir.as_deref().unwrap_or(""),
                            "control-plane WAL tail repaired: quarantined a torn trailing tail \
                             beyond the durable frontier. NOTE: a hard-crash repair may have lost \
                             the most-recent acked-into-WAL-but-not-yet-L0 writes (the graceful \
                             shutdown path is lossless)."
                        );
                    } else {
                        tracing::info!(
                            frontier = report.frontier,
                            "control-plane WAL repair: no torn trailing tail found; opening normally"
                        );
                    }
                }
            }
        }
        let db = match Db::builder(path.to_string(), store.clone())
            .with_settings(settings)
            .build()
            .await
        {
            Ok(db) => db,
            Err(err) => return Err(map_open_error(err)),
        };
        Ok(Self::from_writer(db, store, path.to_string()))
    }

    /// Wrap an opened SlateDB writer `Db` as a control-plane [`SlateKv`] (fresh CAS lock + a clean
    /// checkpoint dirty flag). The single writer-handle constructor, shared by every open path.
    /// `store` + `root` are the SAME object store + path the `Db` was built over, retained so the
    /// supervised [`maintenance_gc`](KvStore::maintenance_gc) can reclaim online without reopening.
    fn from_writer(db: Db, store: Arc<dyn ObjectStore>, root: String) -> Self {
        Self {
            backend: Backend::Writer(Arc::new(db)),
            store,
            root,
            cas_lock: Arc::new(tokio::sync::RwLock::new(())),
            dirty: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Open a local control-plane store under `dir` with the given [`KvOpenPolicy`] (v0.9.0
    /// KV-recovery, C3/C7/C8/C11). Builds the SAME `LocalFileSystem`-over-`"kv"` store the plain
    /// opener uses, so the self-heal sees exactly the objects the open would replay.
    pub async fn open_local_with_flush_policy(
        dir: impl AsRef<Path>,
        flush_interval: Duration,
        policy: KvOpenPolicy,
    ) -> Result<Self, KvError> {
        std::fs::create_dir_all(&dir)?;
        let fs = local_object_store(dir.as_ref())?;
        Self::open_with_policy(
            Arc::new(fs),
            "kv",
            settings_with_flush(flush_interval),
            policy,
        )
        .await
    }

    /// Open an S3/R2 control-plane store with the given [`KvOpenPolicy`] (see
    /// [`open_local_with_flush_policy`](Self::open_local_with_flush_policy)).
    pub async fn open_s3_with_flush_policy(
        cfg: &S3StoreConfig,
        path: &str,
        flush_interval: Duration,
        policy: KvOpenPolicy,
    ) -> Result<Self, KvError> {
        Self::open_with_policy(
            build_s3_object_store(cfg)?,
            path,
            settings_with_flush(flush_interval),
            policy,
        )
        .await
    }

    /// Open with a [`KvOpenPolicy`]: [`Strict`](KvOpenPolicy::Strict) is the plain cold open (a torn
    /// store fails LOUD, unchanged); [`SelfHeal`](KvOpenPolicy::SelfHeal) auto-recovers a
    /// provably-safe trailing torn WAL tail and fails LOUD on any unsafe shape (C3/C7).
    async fn open_with_policy(
        store: Arc<dyn ObjectStore>,
        path: &str,
        settings: Settings,
        policy: KvOpenPolicy,
    ) -> Result<Self, KvError> {
        match policy {
            KvOpenPolicy::Strict => Self::open_with_repair(store, path, settings, None).await,
            KvOpenPolicy::SelfHeal => Self::open_self_heal(store, path, settings).await,
        }
    }

    /// The self-heal-on-open path (v0.9.0 KV-recovery, C3/C7). Runs pre-open in the fenced,
    /// single-writer context (no concurrent writer), so the frontier the self-heal reads is exactly
    /// the one the open replays.
    ///
    /// 1. FAST PATH: try a plain open. A clean store (the overwhelming common case) opens with ZERO
    ///    repair-scan overhead. A non-torn failure (a concurrent-writer fence, a closed store) fails
    ///    LOUD unchanged — self-heal is NEVER attempted for those (`open_error_looks_torn`).
    /// 2. C3 — DRY-RUN FIRST: on a torn/unbootable open, scan the WHOLE store WITHOUT mutating. Any
    ///    refusal (mid-range gap/hole, unreadable manifest) propagates LOUD; any out-of-scope torn
    ///    object (a torn compacted/L0 SST, a torn non-trailing WAL object) is an UNSAFE shape ⇒ fail
    ///    LOUD, mutate NOTHING (fixes the ordering bug where a naive apply would quarantine the WAL
    ///    tail then still die on a torn compacted SST). Only a SOLE safe-trailing-torn-tail proceeds.
    /// 3. APPLY: quarantine the safe tail (copy → manifest → delete → REAL-open verify, C4). A
    ///    verification failure fails LOUD (never claim success). Then write the durable
    ///    `{root}/DEGRADED.json` breadcrumb (C6) + a structured WARN, and open the serving writer.
    /// 4. A refusal at ANY step is FATAL (C7): return `Err` — NEVER boot-anyway. The caller turns a
    ///    fatal open into a recovery-mode listener (C5), not an `exit(1)` crash-loop.
    async fn open_self_heal(
        store: Arc<dyn ObjectStore>,
        path: &str,
        settings: Settings,
    ) -> Result<Self, KvError> {
        // 1. Fast path — a clean store opens directly.
        match Db::builder(path.to_string(), store.clone())
            .with_settings(settings.clone())
            .build()
            .await
        {
            Ok(db) => {
                tracing::info!(
                    "control-plane KV opened cleanly (self-heal armed; nothing to repair)"
                );
                return Ok(Self::from_writer(db, store, path.to_string()));
            }
            Err(err) => {
                let raw = err.to_string();
                if open_error_is_lifecycle(&raw) {
                    // A concurrent-writer fence / closed store: fail LOUD, NEVER self-heal or recover
                    // (recover is the wrong tool — see `map_open_error`).
                    return Err(map_open_error(err));
                }

                // F2 (v0.11.0) — the empty/torn LATEST manifest shape. Attempt the last-good-generation
                // cold-open recovery BEFORE the WAL-tail self-heal (which needs a readable manifest for
                // its frontier). We try it unconditionally on a non-lifecycle failure (not gated on the
                // exact error string) so the empty-manifest shape is caught regardless of how slatedb
                // words the decode failure. It returns `LatestReadable` (a no-op, one manifest read)
                // when the latest manifest is actually readable — then we fall through to the WAL-tail
                // path; `RolledBack` when it recovered; `Err` (fatal) when it REFUSED loud.
                match crate::wal_repair::recover_last_good_manifest(&store, path, RepairMode::Apply)
                    .await
                {
                    Ok(crate::wal_repair::ManifestRecovery::LatestReadable { .. }) => {
                        // Latest manifest + SSTs readable ⇒ NOT a torn-manifest shape. First check the
                        // v0.11.1 corrupt-`.compactions` shape: a compactor-ON open that failed
                        // `Invalid error: invalid compaction` while the manifest/SSTs are intact means the
                        // `.compactions` bookkeeping object is corrupt (compactor-ON only; no acked-data
                        // liveness). Reset it (quarantine `.compactions` + remove the compactions GC
                        // boundary) and reopen — distinct from the manifest-rollback walk.
                        match crate::wal_repair::recover_corrupt_compactions(
                            &store,
                            path,
                            RepairMode::Apply,
                        )
                        .await
                        {
                            Ok(crate::wal_repair::CompactionsRecovery::Reset(report)) => {
                                let stamp =
                                    write_compactions_reset_marker(&store, path, &report).await;
                                tracing::warn!(
                                    target: "kv_self_healed",
                                    quarantined_compactions_ids = ?report.quarantined_compactions_ids,
                                    boundary_removed = report.boundary_removed,
                                    quarantine_dir = report.quarantine_dir.as_deref().unwrap_or(""),
                                    degraded_marker = %stamp,
                                    "control-plane KV RECOVERED on open (lossless): the `.compactions` \
                                     bookkeeping object was corrupt (invalid compaction); reset it \
                                     (quarantined the `.compactions` object(s) + removed the compactions \
                                     GC boundary) so the compactor fresh-starts from the manifest — zero \
                                     acked loss (`.compactions` carries no committed data). Review with \
                                     `boatramp kv status`; `--ack` clears the breadcrumb."
                                );
                                let db = Db::builder(path.to_string(), store.clone())
                                    .with_settings(settings)
                                    .build()
                                    .await
                                    .map_err(map_open_error)?;
                                return Ok(Self::from_writer(db, store, path.to_string()));
                            }
                            Ok(crate::wal_repair::CompactionsRecovery::NotCorrupt) => {
                                // Not the compactions shape either. Only proceed to the WAL-tail self-heal
                                // if the open error looked torn; any other non-lifecycle failure is
                                // unknown ⇒ fail LOUD (unchanged).
                                if !open_error_looks_torn(&raw) {
                                    return Err(map_open_error(err));
                                }
                                tracing::warn!(
                                    error = %raw,
                                    "control-plane KV cold open failed with a torn/unbootable signature \
                                     (latest manifest + SSTs readable, `.compactions` not corrupt); \
                                     running WAL-tail self-heal (dry-run first, C3)"
                                );
                            }
                            Err(e) => {
                                // The `.compactions` reset was attempted but REFUSED (post-reset verify
                                // failed). FATAL (C7) — the caller binds the recovery-mode listener.
                                return Err(KvError::backend(e.to_string()));
                            }
                        }
                    }
                    Ok(crate::wal_repair::ManifestRecovery::RolledBack(report)) => {
                        // C2/UX C2 — a lossless last-good-generation rollback. Write the durable
                        // manifest-rollback breadcrumb + a structured WARN, then open the serving writer
                        // over the now-G-latest, WAL-healed store (a FRESH handle — Arch C6).
                        let stamp = write_manifest_recovery_marker(&store, path, &report).await;
                        tracing::warn!(
                            target: "kv_self_healed",
                            rolled_back_to_generation = report.rolled_back_to_generation,
                            frontier = report.frontier,
                            quarantined_manifest_ids = ?report.quarantined_manifest_ids,
                            wal_tail_quarantined = ?report.wal_repair.quarantined,
                            manifest_quarantine_dir =
                                report.manifest_quarantine_dir.as_deref().unwrap_or(""),
                            degraded_marker = %stamp,
                            "control-plane KV RECOVERED on open (lossless): the latest manifest was \
                             empty/torn; auto-rolled-back to the last-good manifest generation and \
                             replayed the WAL forward — zero acked loss (N-1 + WAL replay = a normal \
                             open). The torn manifest generation(s) were quarantined for forensics. \
                             Review with `boatramp kv status`; `--ack` clears the breadcrumb."
                        );
                        let db = Db::builder(path.to_string(), store.clone())
                            .with_settings(settings)
                            .build()
                            .await
                            .map_err(map_open_error)?;
                        return Ok(Self::from_writer(db, store, path.to_string()));
                    }
                    Err(e) => {
                        // The manifest shape was detected but F2 REFUSED (no decodable generation, a WAL
                        // GC hole, or below the GC boundary). FATAL (C7) — the caller binds the
                        // recovery-mode listener; NEVER a lossy WAL-from-0.
                        return Err(KvError::backend(e.to_string()));
                    }
                }
            }
        }

        // 2. C3 — dry-run the WHOLE store first; a refusal (mid-range gap/hole, unreadable manifest)
        //    propagates LOUD, mutating nothing.
        let dry = crate::wal_repair::repair_wal_tail(&store, path, RepairMode::DryRun)
            .await
            .map_err(|e| KvError::backend(e.to_string()))?;
        if !dry.out_of_scope_torn.is_empty() {
            // UNSAFE shape — a torn compacted/L0 SST (or torn non-trailing WAL object) the self-heal
            // must NOT touch. Fail LOUD naming it; mutate NOTHING (C3/C7).
            let objects: Vec<String> = dry
                .out_of_scope_torn
                .iter()
                .map(|t| format!("{} ({:?})", t.path, t.kind))
                .collect();
            return Err(KvError::backend(format!(
                "control-plane KV self-heal REFUSED: the store at `{path}` holds a torn SST OUTSIDE \
                 the safe trailing-WAL-tail scope that auto-heal must NOT remove (a compacted/L0 SST \
                 is manifest-referenced; removing it would drop acked data). Torn out-of-scope \
                 object(s): [{}]. This is beyond auto-heal AND beyond `kv repair` (tail-only). \
                 Recover with `boatramp kv recover --adopt-volume <mounted-path>` (attach a clean \
                 volume snapshot). Nothing was mutated.",
                objects.join(", ")
            )));
        }
        if dry.quarantined.is_empty() {
            // Torn open but NOTHING safe to quarantine (a truncated edge the probe cannot localize,
            // or a corruption inside a readable-looking object). Cannot self-heal ⇒ fail LOUD.
            return Err(KvError::backend(format!(
                "control-plane KV self-heal could not localize a safe trailing torn WAL tail at \
                 `{path}` (the store is torn but no auto-healable tail was found — e.g. a truncated \
                 edge or a torn readable object). Recover with `boatramp kv recover`. Nothing was \
                 mutated."
            )));
        }

        // 3. APPLY — quarantine the sole safe trailing torn tail (+ C4 real-open verify inside).
        let report = crate::wal_repair::repair_wal_tail(&store, path, RepairMode::Apply)
            .await
            .map_err(|e| KvError::backend(e.to_string()))?;
        // C6 — a non-empty self-heal writes the durable degraded breadcrumb + a structured WARN.
        if !report.quarantined.is_empty() {
            let stamp = write_degraded_marker(&store, path, &report).await;
            tracing::warn!(
                target: "kv_self_healed",
                frontier = report.frontier,
                quarantined_ids = ?report.quarantined,
                quarantine_dir = report.quarantine_dir.as_deref().unwrap_or(""),
                degraded_marker = %stamp,
                "control-plane KV SELF-HEALED on open: quarantined a torn trailing WAL tail beyond \
                 the durable frontier and opened. A hard-crash tail MAY have held acked-into-WAL- \
                 but-not-yet-L0 writes; those bytes are preserved for FORENSICS ONLY (no supported \
                 recovery of acked pairs from a torn version-0 SST). Ack with `boatramp kv status \
                 --ack` once reviewed."
            );
        }

        // 4. Open the serving writer over the now-clean store (the Apply's verify used a throwaway).
        let db = Db::builder(path.to_string(), store.clone())
            .with_settings(settings)
            .build()
            .await
            .map_err(map_open_error)?;
        Ok(Self::from_writer(db, store, path.to_string()))
    }

    /// Open a **read-only replica** over an `object_store` backend that some
    /// other process is the writer for. It serves
    /// reads from the committed manifest/L0 and polls for the writer's new data;
    /// writes error. Pair with the shared-mode changelog (`--shared-cache-
    /// coherence`) so a replica's config cache is invalidated on peer writes.
    pub async fn open_reader(store: Arc<dyn ObjectStore>, path: &str) -> Result<Self, KvError> {
        let reader = DbReaderBuilder::new(path.to_string(), store.clone())
            .build()
            .await
            .map_err(backend)?;
        Ok(Self {
            backend: Backend::Reader(Arc::new(reader)),
            // Retained for field-parity with the writer handle; a reader's `maintenance_gc` is a
            // no-op (reclamation is the writer's job), so these are never used to delete here.
            store,
            root: path.to_string(),
            cas_lock: Arc::new(tokio::sync::RwLock::new(())),
            dirty: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Open a read-only replica over a local directory (mainly for tests; real
    /// replicas share an object store with the writer).
    pub async fn open_local_reader(dir: impl AsRef<Path>) -> Result<Self, KvError> {
        // F1 (MF1): route through `local_object_store` rather than a bare
        // `LocalFileSystem::new_with_prefix`, so there is no fsync bypass a future edit could silently
        // skip. A read replica never writes, so the fsync flag is inert here — but keeping the single
        // construction path is the invariant (Arch C8: the one former bypass, now closed).
        let fs = local_object_store(dir.as_ref())?;
        Self::open_reader(Arc::new(fs), "kv").await
    }

    /// Open a store over a local directory (an `object_store` `LocalFileSystem`)
    /// with SlateDB's default settings.
    pub async fn open_local(dir: impl AsRef<Path>) -> Result<Self, KvError> {
        Self::open_local_settings(dir, Settings::default()).await
    }

    /// Open a local-directory store with a low `flush_interval` for the
    /// latency-sensitive control plane.
    pub async fn open_local_with_flush(
        dir: impl AsRef<Path>,
        flush_interval: Duration,
    ) -> Result<Self, KvError> {
        Self::open_local_settings(dir, settings_with_flush(flush_interval)).await
    }

    /// Open a local control-plane store with the opt-in WAL repair (see
    /// [`SlateKv::open_with_flush_repair`]). Builds the SAME `LocalFileSystem` object store +
    /// `"kv"` root the plain [`open_local_with_flush`](Self::open_local_with_flush) uses, so the
    /// repair sees exactly the objects the open would replay.
    pub async fn open_local_with_flush_repair(
        dir: impl AsRef<Path>,
        flush_interval: Duration,
        repair: Option<RepairMode>,
    ) -> Result<Self, KvError> {
        std::fs::create_dir_all(&dir)?;
        let fs = local_object_store(dir.as_ref())?;
        Self::open_with_flush_repair(Arc::new(fs), "kv", flush_interval, repair).await
    }

    async fn open_local_settings(
        dir: impl AsRef<Path>,
        settings: Settings,
    ) -> Result<Self, KvError> {
        std::fs::create_dir_all(&dir)?;
        let fs = local_object_store(dir.as_ref())?;
        Self::open_with(Arc::new(fs), "kv", settings).await
    }

    /// Flush and cleanly close the database (call before dropping for
    /// durability). A no-op for a read replica.
    pub async fn close(&self) -> Result<(), KvError> {
        match &self.backend {
            Backend::Writer(db) => db.close().await.map_err(backend),
            Backend::Reader(_) => Ok(()),
        }
    }

    fn writer(&self) -> Result<&Db, KvError> {
        match &self.backend {
            Backend::Writer(db) => Ok(db),
            Backend::Reader(_) => Err(KvError::backend(
                "this SlateDB handle is a read-only replica; writes go to the writer process",
            )),
        }
    }

    /// Record that a write happened since the last checkpoint, so the next
    /// [`checkpoint`](KvStore::checkpoint) actually freezes the memtable (and an idle store's
    /// cadence checkpoint stays a cheap no-op). Called by every write path.
    fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Release);
    }
}

#[async_trait]
impl KvStore for SlateKv {
    async fn flush(&self) -> Result<(), KvError> {
        match &self.backend {
            // Force SlateDB's WAL/memtable to durable storage now (it otherwise
            // flushes on the configured timer), so a graceful shutdown loses no
            // committed writes. No-op for a read replica.
            Backend::Writer(db) => db.flush().await.map_err(backend),
            Backend::Reader(_) => Ok(()),
        }
    }

    async fn close(&self) -> Result<(), KvError> {
        // The real SlateDB `close()`: freeze memtables to L0, advance the durable frontier
        // (`replay_after_wal_id`), and shut down the writer/flusher/compactor tasks — so a
        // subsequent cold open has an empty WAL replay range (no torn tail). Unlike `flush()`
        // (WAL only), this is what makes the graceful shutdown lossless. The caller MUST have
        // quiesced every writer first: `Db::close()` marks the store closed then flushes, so a
        // late write errors `Closed` or forces a new WAL segment. No-op on a read replica.
        //
        // Delegates to the inherent [`SlateKv::close`] so both entry points share one impl.
        // Named `SlateKv::close` (NOT `Self::close`) deliberately: inside this trait `close` impl,
        // `Self::close` would resolve to THIS trait method — an infinite recursion — whereas
        // `SlateKv::close` names the inherent method. `allow(clippy::use_self)` keeps that explicit.
        #[allow(clippy::use_self)]
        SlateKv::close(self).await
    }

    async fn checkpoint(&self) -> Result<(), KvError> {
        // Advance the durable frontier WITHOUT closing: freeze the active memtable → L0 so every
        // acked write so far is past `replay_after_wal_id` (verified in slatedb 0.16 `db.rs:1816`
        // `flush_with_options` + `config.rs:474` `FlushType::MemTable`: it "freezes the active
        // memtable and writes all immutable memtable entries to the object store", advancing the
        // frontier exactly as `close()` does, minus the shutdown). This is the C1/C2 primitive that
        // makes the self-heal-on-open default lossless-for-acked.
        //
        // DIRTY-GATED (C1): skip the freeze — and the manifest PUT + empty L0 SST it would emit —
        // when nothing has been written since the last checkpoint, so an idle store's periodic
        // cadence tick is free. `swap(false)` claims the dirty state atomically; on a flush error we
        // RE-ARM the flag so the next checkpoint retries (never silently drop a pending freeze). A
        // crown-jewel write set the flag just before calling this, so the freeze here captures it.
        match &self.backend {
            Backend::Writer(db) => {
                // Claim the dirty state atomically; only then freeze. On a flush error, RE-ARM the
                // flag so the next checkpoint retries (never silently drop a pending freeze).
                if self.dirty.swap(false, Ordering::AcqRel)
                    && let Err(err) = db
                        .flush_with_options(FlushOptions {
                            flush_type: FlushType::MemTable,
                        })
                        .await
                {
                    self.dirty.store(true, Ordering::Release);
                    return Err(backend(err));
                }
                Ok(())
            }
            // A read replica has no memtable/frontier of its own (it polls the writer's manifest).
            Backend::Reader(_) => Ok(()),
        }
    }

    async fn maintenance_gc(&self, min_age: std::time::Duration) -> Result<(), KvError> {
        // ONLY the single writer reclaims: SlateDB is single-writer (manifest fencing), and a read
        // replica serves the writer's committed manifest/L0 — reclamation is exclusively the writer's
        // job, so a reader is a no-op (never deletes from a store another process owns).
        match &self.backend {
            Backend::Writer(_) => {
                // Measure the physical footprint before/after so each successful run reports the bytes
                // reclaimed (the 16.5 GB-leak incident's missing "it's working" signal). Both reads are
                // BEST-EFFORT: a stats error must never mask the reclaim result — the GC still ran.
                let before = kv_physical_stats(&self.store, &self.root).await.ok();
                // The reclaim itself — a plain online-safe `run_gc_once` (NO checkpoint-drop, NO
                // compaction): exactly what the embedded GC does, so it is safe concurrent with this
                // live writer and its readers. An error propagates so the supervised cadence task can
                // log it and retry next tick (the loop must survive it — that IS the durable fix).
                kv_gc_online(&self.store, &self.root, min_age).await?;
                let after = kv_physical_stats(&self.store, &self.root).await.ok();
                match (before, after) {
                    (Some(before), Some(after)) => {
                        let reclaimed = before.total_bytes.saturating_sub(after.total_bytes);
                        let objects = before.total_objects.saturating_sub(after.total_objects);
                        tracing::info!(
                            target: "kv_maintenance_gc",
                            reclaimed_bytes = reclaimed,
                            reclaimed_objects = objects,
                            total_bytes_after = after.total_bytes,
                            total_objects_after = after.total_objects,
                            min_age_s = min_age.as_secs(),
                            "control-plane KV online maintenance GC ran: reclaimed {reclaimed} B \
                             ({objects} objects); store now {} B across {} objects",
                            after.total_bytes,
                            after.total_objects,
                        );
                    }
                    _ => {
                        // Stats unavailable (e.g. a transient list error) — the GC still ran; report
                        // that it ran rather than a byte count we could not measure.
                        tracing::info!(
                            target: "kv_maintenance_gc",
                            min_age_s = min_age.as_secs(),
                            "control-plane KV online maintenance GC ran (physical-stats unavailable; \
                             reclaimed-bytes not measured this tick)"
                        );
                    }
                }
                Ok(())
            }
            Backend::Reader(_) => Ok(()),
        }
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, KvError> {
        let value = match &self.backend {
            Backend::Writer(db) => db.get(key.as_bytes()).await.map_err(backend)?,
            Backend::Reader(reader) => reader.get(key.as_bytes()).await.map_err(backend)?,
        };
        Ok(value.map(|bytes| bytes.to_vec()))
    }

    async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), KvError> {
        // slatedb 0.16: `put`/`write` return a `WriteHandle` after the in-memory WAL/memtable update
        // and are NOT durable until `await_durable()` (a semantics change from 0.13, where an awaited
        // put was durable). The control plane needs durable writes — a deploy manifest / current
        // pointer must survive a crash — so we await durability here, preserving 0.13's awaited-put
        // behavior. (`write_batch_relaxed` deliberately does NOT await, for the bus fast path.)
        let handle = {
            let _shared = self.cas_lock.read().await;
            self.writer()?
                .put(key.as_bytes(), &value)
                .await
                .map_err(backend)?
        };
        handle.await_durable().await.map_err(backend)?;
        self.mark_dirty();
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), KvError> {
        let handle = {
            let _shared = self.cas_lock.read().await;
            self.writer()?
                .delete(key.as_bytes())
                .await
                .map_err(backend)?
        };
        handle.await_durable().await.map_err(backend)?;
        self.mark_dirty();
        Ok(())
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, KvError> {
        // Scan the ordered keyspace from the prefix and stop once keys no longer
        // share it. Both writer and reader expose the same `scan`/`DbIterator`.
        let mut iter = match &self.backend {
            Backend::Writer(db) => db
                .scan(prefix.as_bytes().to_vec()..)
                .await
                .map_err(backend)?,
            Backend::Reader(reader) => reader
                .scan(prefix.as_bytes().to_vec()..)
                .await
                .map_err(backend)?,
        };
        let mut out = Vec::new();
        while let Some(kv) = iter.next().await.map_err(backend)? {
            let key = String::from_utf8_lossy(kv.key.as_ref());
            if !key.starts_with(prefix) {
                break;
            }
            out.push(key.into_owned());
        }
        Ok(out)
    }

    async fn list_from(
        &self,
        prefix: &str,
        after: &str,
        limit: usize,
    ) -> Result<Vec<String>, KvError> {
        // Seek straight to the cursor in the ordered keyspace and walk forward,
        // capped at `limit` — O(limit), not O(keys-under-prefix) like the default.
        let start = format!("{prefix}{after}").into_bytes();
        let range = (
            std::ops::Bound::Excluded(start),
            std::ops::Bound::<Vec<u8>>::Unbounded,
        );
        let mut iter = match &self.backend {
            Backend::Writer(db) => db.scan(range).await.map_err(backend)?,
            Backend::Reader(reader) => reader.scan(range).await.map_err(backend)?,
        };
        let mut out = Vec::new();
        while out.len() < limit {
            let Some(kv) = iter.next().await.map_err(backend)? else {
                break;
            };
            let key = String::from_utf8_lossy(kv.key.as_ref());
            if !key.starts_with(prefix) {
                break;
            }
            out.push(key.into_owned());
        }
        Ok(out)
    }

    fn seeks_natively(&self) -> bool {
        true
    }

    fn atomic_write_batch(&self) -> bool {
        // One SlateDB `WriteBatch` = a single atomic, durable commit (below), so the ready-set
        // fast path (B2) is safe over SlateKv: the ready marker rides the same batch as the index.
        true
    }

    fn supports_cas(&self) -> bool {
        // SlateDB is single-writer (manifest fencing), and the CAS below holds `cas_lock` across the
        // get→compare→write — so it is linearizable within this writer process (the only place a CAS
        // racer can be). Safe for the async-lane shard claim (B10) on a single-node SlateDB deploy.
        matches!(self.backend, Backend::Writer(_))
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        value: Vec<u8>,
    ) -> Result<bool, KvError> {
        // Hold the process-local CAS lock across read→compare→write so no other task in THIS writer
        // interleaves. SlateDB is single-writer, so no other process writes this store — making this
        // a linearizable compare-and-set. A durable `put` (awaited flush) commits the swap.
        let handle = {
            let _exclusive = self.cas_lock.write().await;
            let db = self.writer()?;
            let current = db.get(key.as_bytes()).await.map_err(backend)?;
            if current.as_deref() != expected {
                return Ok(false);
            }
            db.put(key.as_bytes(), &value).await.map_err(backend)?
        };
        // Durable (slatedb 0.16 await_durable, as in `put` above): the CAS swap must survive a crash.
        // Awaited outside the lock — the swap is already visible, so no racer can miss it.
        handle.await_durable().await.map_err(backend)?;
        self.mark_dirty();
        Ok(true)
    }

    fn atomic_batch_if(&self) -> bool {
        // Same reasoning as `supports_cas`: the single writer holds `cas_lock` across the guard read,
        // the compare and the one atomic WriteBatch.
        matches!(self.backend, Backend::Writer(_))
    }

    async fn write_batch_if(
        &self,
        guards: &[boatramp_core::kv::Guard],
        ops: Vec<WriteOp>,
    ) -> Result<bool, KvError> {
        let handle = {
            let _exclusive = self.cas_lock.write().await;
            let db = self.writer()?;
            for guard in guards {
                let current = db.get(guard.key.as_bytes()).await.map_err(backend)?;
                if !guard.holds(current.as_deref()) {
                    return Ok(false);
                }
            }
            let mut batch = WriteBatch::new();
            for op in ops {
                match op {
                    WriteOp::Put(key, value) => batch.put(key.as_bytes(), &value),
                    WriteOp::Delete(key) => batch.delete(key.as_bytes()),
                }
            }
            db.write(batch).await.map_err(backend)?
        };
        handle.await_durable().await.map_err(backend)?;
        self.mark_dirty();
        Ok(true)
    }

    async fn write_batch(&self, ops: Vec<WriteOp>) -> Result<(), KvError> {
        // Collect the whole group into one SlateDB WriteBatch: a single atomic,
        // durable commit (one flush) rather than one per key.
        let mut batch = WriteBatch::new();
        for op in ops {
            match op {
                WriteOp::Put(key, value) => batch.put(key.as_bytes(), &value),
                WriteOp::Delete(key) => batch.delete(key.as_bytes()),
            }
        }
        let handle = {
            let _shared = self.cas_lock.read().await;
            self.writer()?.write(batch).await.map_err(backend)?
        };
        handle.await_durable().await.map_err(backend)?;
        self.mark_dirty();
        Ok(())
    }

    /// Durability-relaxed grouped write (see [`KvStore::write_batch_relaxed`]): commit the group to
    /// the in-memory memtable/WAL buffer and return WITHOUT awaiting the object-store flush (SlateDB
    /// `WriteOptions { await_durable: false }`). The buffered entries are flushed on the store's
    /// configured `flush_interval` — OR sooner when a later durable [`write_batch`](Self::write_batch)
    /// (the messaging checkpoint) forces the WAL buffer out. The batch is still atomic; only the
    /// *ack timing* changes. On a process crash before the next flush, entries acked here are lost —
    /// which is why only the bus publish path may call it, bounded to N un-durable messages by the
    /// caller's checkpoint (see `LogMessaging`).
    async fn write_batch_relaxed(&self, ops: Vec<WriteOp>) -> Result<(), KvError> {
        let mut batch = WriteBatch::new();
        for op in ops {
            match op {
                WriteOp::Put(key, value) => batch.put(key.as_bytes(), &value),
                WriteOp::Delete(key) => batch.delete(key.as_bytes()),
            }
        }
        // slatedb 0.16: `write` returns after the in-memory WAL/memtable update and is durable only
        // once `await_durable()` is called on the handle. We deliberately DROP the handle without
        // awaiting it — the relaxed (non-durable) semantics the bus fast path wants (equivalent to
        // 0.13's `WriteOptions { await_durable: false }`). The entries flush on the store's
        // `flush_interval` or when a later durable `write_batch` forces the WAL buffer out.
        {
            let _shared = self.cas_lock.read().await;
            self.writer()?.write(batch).await.map_err(backend)?;
        }
        // Mark dirty so the periodic cadence checkpoint (or a later durable write's checkpoint)
        // freezes these buffered entries to L0 too — bounding the relaxed path's loss window as a
        // side benefit. The ack timing the bus wants is unchanged (this does NOT force a flush now).
        self.mark_dirty();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SlateDB settings for tests: the background **compactor and GC tasks are
    /// disabled** (`None`), so `close()` has nothing to drain. Those two task
    /// shutdowns — `close()` awaits `shutdown_task(COMPACTOR)` then
    /// `shutdown_task(GC)` — were the source of the intermittent close/reopen
    /// stall on a loaded CI host. The durability path these tests exercise (WAL
    /// flush → L0 → reopen) is unaffected; production keeps both enabled (it
    /// wants compaction + space reclamation over the store's lifetime).
    ///
    /// `flush_interval: None` keeps SlateDB's default flush timer (mirrors
    /// [`SlateKv::open_local`]); `Some(d)` overrides it (mirrors
    /// [`SlateKv::open_local_with_flush`]).
    fn test_settings(flush_interval: Option<Duration>) -> Settings {
        let mut settings = Settings::default();
        if let Some(interval) = flush_interval {
            settings.flush_interval = Some(interval);
        }
        settings.compactor_options = None;
        settings.garbage_collector_options = None;
        settings
    }

    /// Like [`test_settings`] but with the compactor + GC LEFT ON (the production profile). Needed by the
    /// v0.11.1 corrupt-`.compactions` gate: `.compactions` is decoded ONLY on a compactor-ON open, so the
    /// fast-path cold open must be compactor-ON to fail `InvalidCompaction` and route into recovery. For a
    /// small InMemory store the compactor-ON open+close is fast and does not stall (the stall is the
    /// on-disk/musl path).
    fn test_settings_compactor_on(flush_interval: Option<Duration>) -> Settings {
        let mut settings = Settings::default();
        if let Some(interval) = flush_interval {
            settings.flush_interval = Some(interval);
        }
        settings
    }

    /// Repair-then-open a LOCAL store with the TEST settings (compactor + GC OFF — see
    /// [`test_settings`]), driving the SAME WAL-repair + reopen path as
    /// [`SlateKv::open_local_with_flush_repair`] but WITHOUT the drain-on-`close()` stall. The
    /// on-disk B-series repair tests `close()` the opened store; under the production
    /// `settings_with_flush` profile (compactor + GC ON) that `close()` awaits
    /// `shutdown_task(COMPACTOR)` then `shutdown_task(GC)` and can STALL on a loaded CI host —
    /// the exact kv_slatedb close/reopen flake `test_settings` exists to kill. The WAL tail
    /// repair runs BEFORE `Db::builder().build()` and is independent of the compactor/GC
    /// options, so the recovery + loud-error assertions are unchanged. `repair = None` is the
    /// plain default cold open (still fails LOUD on a torn trailing tail).
    async fn open_local_repair_test(
        dir: impl AsRef<Path>,
        repair: Option<RepairMode>,
    ) -> Result<SlateKv, KvError> {
        std::fs::create_dir_all(&dir)?;
        let fs = local_object_store(dir.as_ref())?;
        SlateKv::open_with_repair(
            Arc::new(fs),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
            repair,
        )
        .await
    }

    /// LOCAL diagnostic (serve-latency-floor, Ask B-3): measure the REAL latency of a single SlateDB
    /// `get` of a stable "secret"-like key through the PRODUCTION open path (`Settings::default()` ⇒
    /// compactor + GC on, plus the default 512 MiB foyer block cache that `DbBuilder::new` wires and
    /// `with_settings` never touches). With that block cache a WARM get should be sub-millisecond; the
    /// serve-path floor assumed ~8 ms/secret-get, so this settles whether the get is actually slow and
    /// under what conditions:
    ///   - `cold`   : the first read (populates the block cache from the SST on disk);
    ///   - `warm`   : repeated reads of the same key (should be block-cache hits ⇒ sub-ms);
    ///   - `churn`  : the same key while a background writer creates SST churn (put+flush many keys) —
    ///                tests the hypothesis that a write-heavy control plane evicts/invalidates the
    ///                block for a stable key, forcing a disk read every serve despite the cache.
    ///
    /// Run: `cargo test -p boatramp-storage --features slatedb slatedb_get_latency -- --ignored --nocapture`
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "diagnostic; run with --ignored --nocapture"]
    async fn slatedb_get_latency() {
        use std::time::Instant;
        const KEY: &str = "project/default/config/secret/api-key";

        let dir = tempfile::tempdir().unwrap();
        let kv = Arc::new(
            SlateKv::open_local_with_flush_policy(
                dir.path(),
                Duration::from_millis(5),
                KvOpenPolicy::Strict,
            )
            .await
            .unwrap(),
        );
        // A stable key, flushed to an SST (not the live memtable) — the shape of a config/secret read
        // on a long-running node.
        kv.put(KEY, b"s3cr3t-value".to_vec()).await.unwrap();
        kv.flush().await.unwrap();

        let pct = |mut v: Vec<std::time::Duration>, p: usize| {
            v.sort();
            v[(v.len() * p / 100).min(v.len() - 1)]
        };

        // Cold first read, then warm repeats.
        let cold = {
            let t = Instant::now();
            assert!(kv.get(KEY).await.unwrap().is_some());
            t.elapsed()
        };
        let mut warm = Vec::new();
        for _ in 0..2000 {
            let t = Instant::now();
            let _ = kv.get(KEY).await.unwrap();
            warm.push(t.elapsed());
        }
        println!(
            "SLATEDB-GET warm: cold={:?}  p50={:?}  p99={:?}",
            cold,
            pct(warm.clone(), 50),
            pct(warm, 99)
        );

        // CHURN FIRST (to completion), THEN measure — a write-heavy control plane shape: many distinct
        // keys + frequent flushes create L0 SSTs, and compaction rewrites the sorted run containing the
        // stable key into NEW SST ids, so the block cached under the OLD id is stale and the next get
        // must read the new SST block from the object store (a MISS). If that happens, `p50` jumps from
        // the ~8µs cache-hit to the ~cold-read latency (here local SSD ~0.3ms; on fly's network /data
        // volume that cold read is milliseconds — the real floor, if the control plane churns).
        for i in 0..400u64 {
            kv.put(&format!("churn/{i:08}"), vec![0u8; 512])
                .await
                .unwrap();
            if i % 8 == 0 {
                kv.flush().await.unwrap();
            }
        }
        // Let the background compactor rewrite SSTs.
        tokio::time::sleep(Duration::from_millis(750)).await;
        let mut churn = Vec::new();
        for _ in 0..2000 {
            let t = Instant::now();
            let _ = kv.get(KEY).await.unwrap();
            churn.push(t.elapsed());
        }
        println!(
            "SLATEDB-GET after 400-key churn+compaction: p50={:?}  p99={:?}",
            pct(churn.clone(), 50),
            pct(churn, 99)
        );
    }

    /// Run a SlateDB test `body` under a timeout guard, retrying on a **fresh**
    /// directory. With the background compactor + GC disabled ([`test_settings`])
    /// the close/reopen stall this used to paper over is gone, so this is now a
    /// cheap backstop only: `#[serial]` (below) removes intra-binary concurrency,
    /// and should any future hang appear it fails **fast** (≈100s) rather than
    /// stalling the job for hours.
    async fn with_fresh_slatedb_dir<F, Fut>(name: &str, body: F)
    where
        F: Fn(std::path::PathBuf) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        for attempt in 0..4u32 {
            let dir = std::env::temp_dir().join(format!(
                "boatramp-slatedb-{name}-{}-{attempt}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            match tokio::time::timeout(std::time::Duration::from_secs(25), body(dir.clone())).await
            {
                Ok(()) => {
                    let _ = std::fs::remove_dir_all(&dir);
                    return;
                }
                Err(_) => eprintln!(
                    "slatedb test `{name}` attempt {attempt} exceeded 25s (SlateDB \
                     close/reopen stalled); retrying on a fresh dir"
                ),
            }
        }
        panic!("slatedb test `{name}` stalled on every attempt");
    }

    /// **F1 GATE (v0.11.0)** — the control-plane local store is constructed with fsync ON. object_store
    /// 0.14.2 defaults `fsync=false`; without `.with_fsync(true)` in [`local_object_store`] the final
    /// manifest/WAL name can become visible before its data blocks are durable → the empty-manifest /
    /// torn-WAL-tail outage on a hard stop or snapshot. `LocalFileSystem` derives `Debug` over its
    /// `fsync: bool` field, so the constructed store's `Debug` names the flag — a behavioral introspection
    /// (object_store exposes no fsync getter). Mutation this guards: dropping `.with_fsync(true)` from
    /// `local_object_store` flips this to `fsync: false` and the assert fails RED.
    #[test]
    fn control_plane_local_store_is_constructed_with_fsync() {
        let dir = std::env::temp_dir().join(format!("boatramp-fsync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fs = local_object_store(&dir).expect("construct the local control-plane store");
        let dbg = format!("{fs:?}");
        assert!(
            dbg.contains("fsync: true"),
            "the control-plane LocalFileSystem MUST be built with fsync ON (F1); got: {dbg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn slatedb_round_trips() {
        with_fresh_slatedb_dir("roundtrip", |dir| async move {
            let kv = SlateKv::open_local_settings(&dir, test_settings(None))
                .await
                .unwrap();

            kv.put("alias/blog/staging", b"id-1".to_vec())
                .await
                .unwrap();
            kv.put("alias/blog/prod", b"id-2".to_vec()).await.unwrap();
            kv.put("other/x", b"z".to_vec()).await.unwrap();
            assert_eq!(
                kv.get("alias/blog/staging").await.unwrap(),
                Some(b"id-1".to_vec())
            );
            assert_eq!(kv.get("missing").await.unwrap(), None);

            let mut keys = kv.list_prefix("alias/blog/").await.unwrap();
            keys.sort();
            assert_eq!(keys, vec!["alias/blog/prod", "alias/blog/staging"]);

            // Native bounded range scan: ordered, cursor-exclusive, limited, and
            // it never leaks the `other/x` key that sorts just past the prefix.
            assert_eq!(
                kv.list_from("alias/blog/", "", 10).await.unwrap(),
                vec!["alias/blog/prod", "alias/blog/staging"],
            );
            assert_eq!(
                kv.list_from("alias/blog/", "", 1).await.unwrap(),
                vec!["alias/blog/prod"],
                "limit caps the batch",
            );
            assert_eq!(
                kv.list_from("alias/blog/", "prod", 10).await.unwrap(),
                vec!["alias/blog/staging"],
                "resumes strictly after the cursor",
            );
            assert_eq!(
                kv.list_from("alias/blog/", "staging", 10).await.unwrap(),
                Vec::<String>::new(),
                "past the last key → empty (no other-prefix leak)",
            );

            kv.delete("alias/blog/staging").await.unwrap();
            assert_eq!(kv.get("alias/blog/staging").await.unwrap(), None);

            kv.close().await.unwrap();
        })
        .await;
    }

    /// GATE (B7) — the SlateDB backend satisfies the **IDENTICAL** shared `KvStore` conformance
    /// suite every backend runs (`boatramp_core::kv::conformance::kv_conformance`), the same one
    /// `MemoryKv`/`CachedKv`/`CheckpointKv`/`SqlKv`/`FsStorage` run — so SlateDB can't silently drift
    /// from the contract (empty-vs-absent value, overwrite, `list_prefix`/`list_from` range
    /// semantics, delete-of-missing idempotency, binary values, value-based `compare_and_swap`). Opens
    /// a real local SlateDB over a temp dir with the compactor + GC disabled ([`test_settings`], which
    /// removes the close/reopen drain stall — unrelated to the KV contract under test), drives the
    /// shared suite, then closes. Runs at the merge gate: the lean per-push lane builds `slatedb`.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn slatedb_satisfies_the_conformance_suite() {
        with_fresh_slatedb_dir("conformance", |dir| async move {
            let kv = SlateKv::open_local_settings(&dir, test_settings(None))
                .await
                .unwrap();
            boatramp_core::kv::conformance::kv_conformance(&kv).await;
            kv.close().await.unwrap();
        })
        .await;
    }

    /// SlateKv's compare-and-swap (B10): the single-writer `cas_lock` makes it a linearizable CAS
    /// within the writer process — expected-absent create, exact-bytes match, stale-expected refusal,
    /// and a concurrent-racer set with exactly one winner (the property the async-lane claim needs).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn slatedb_compare_and_swap_is_linearizable() {
        with_fresh_slatedb_dir("cas", |dir| async move {
            let kv = Arc::new(
                SlateKv::open_local_settings(&dir, test_settings(None))
                    .await
                    .unwrap(),
            );
            assert!(
                kv.supports_cas(),
                "the writer advertises a linearizable CAS"
            );

            // Expected-absent creates; expected-absent on a present key does not swap.
            assert!(
                kv.compare_and_swap("inv/1", None, b"queued".to_vec())
                    .await
                    .unwrap()
            );
            assert_eq!(kv.get("inv/1").await.unwrap(), Some(b"queued".to_vec()));
            assert!(
                !kv.compare_and_swap("inv/1", None, b"x".to_vec())
                    .await
                    .unwrap()
            );
            // A stale expected does not swap; the exact prior bytes do.
            assert!(
                !kv.compare_and_swap("inv/1", Some(b"WRONG"), b"x".to_vec())
                    .await
                    .unwrap()
            );
            assert_eq!(kv.get("inv/1").await.unwrap(), Some(b"queued".to_vec()));
            assert!(
                kv.compare_and_swap("inv/1", Some(b"queued"), b"running".to_vec())
                    .await
                    .unwrap()
            );
            assert_eq!(kv.get("inv/1").await.unwrap(), Some(b"running".to_vec()));

            // Race: many tasks in this single writer process try queued→<id>; exactly one wins.
            kv.put("inv/2", b"queued".to_vec()).await.unwrap();
            let mut set = tokio::task::JoinSet::new();
            for i in 0..16u32 {
                let kv = kv.clone();
                set.spawn(async move {
                    kv.compare_and_swap("inv/2", Some(b"queued"), i.to_le_bytes().to_vec())
                        .await
                        .unwrap()
                });
            }
            let mut wins = 0;
            while let Some(r) = set.join_next().await {
                if r.unwrap() {
                    wins += 1;
                }
            }
            assert_eq!(
                wins, 1,
                "exactly one racing CAS wins on the single-writer store"
            );

            Arc::try_unwrap(kv).ok().unwrap().close().await.unwrap();
        })
        .await;
    }

    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn flush_persists_then_reopens() {
        // Durability is a property of the object store, not the local disk: SlateDB
        // writes the WAL / L0 SSTs / manifest to the `ObjectStore`, and a reopen replays
        // them from it. So this exercises the exact flush → close (memtable → L0) →
        // reopen-replay path against a **shared in-memory** store (the same instance for
        // both opens, so the reopen reads exactly what close persisted) — with ZERO disk
        // I/O. That removes this test's historical flake: `close()` flushes memtables to
        // L0 and the reopen replays, and on the contended shared musl CI runner that
        // real `LocalFileSystem` I/O occasionally stalled past the timeout (it was the
        // only test that reopened). In-memory it is deterministic and needs no timeout
        // harness. `slatedb_round_trips` keeps the on-disk `LocalFileSystem` path.
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());

        // A low flush interval (slatedb 0.16: a durable `put` awaits `await_durable()`, which waits for
        // the timer-driven WAL flush — so a long interval would hang; 5 ms keeps the awaited write fast,
        // matching the production control-plane store). Then an explicit `flush()`, close (memtable →
        // L0), and reopen-replay — the durability + reopen contract this test exists to exercise.
        let kv = SlateKv::open_with(
            store.clone(),
            "kv",
            test_settings(Some(std::time::Duration::from_millis(5))),
        )
        .await
        .unwrap();
        kv.put("k", b"v".to_vec()).await.unwrap(); // durable (awaits durability before returning)
        kv.flush().await.unwrap(); // exercise the explicit flush() path too
        kv.close().await.unwrap();

        let reopened = SlateKv::open_with(store.clone(), "kv", test_settings(None))
            .await
            .unwrap();
        assert_eq!(reopened.get("k").await.unwrap(), Some(b"v".to_vec()));
        reopened.close().await.unwrap();
    }

    /// **C1 GATE** — a mid-life `checkpoint()` (a MemTable freeze, NO close) advances the durable
    /// frontier (`replay_after_wal_id`) past the prior acked writes: the write moves from the WAL
    /// into L0, so a subsequent crash's WAL replay range no longer holds it. This is the primitive
    /// the crown-jewel per-write frontier-sync and the periodic cadence are built on. Runs over a
    /// shared `InMemory` store (deterministic, non-stalling — no close/reopen), reading the frontier
    /// via the read-only `Admin` path `repair_wal_tail` uses.
    ///
    /// Mutation this guards: make `checkpoint()` a no-op (drop the `flush_with_options(MemTable)`).
    /// Then the frontier never advances on a checkpoint and this `f1 > f0` assertion fails RED —
    /// which is exactly why the self-heal-on-open default would then be able to drop an acked write.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn checkpoint_advances_the_durable_frontier_without_close() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let kv = SlateKv::open_with(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
        )
        .await
        .unwrap();
        // A durable crown-jewel-shaped write (sealed secret). Durable ≠ frontier-advanced: it lives
        // in the WAL until a memtable freeze.
        kv.put("secret/acme/idp", b"sealed".to_vec()).await.unwrap();
        let f0 = crate::wal_repair::repair_wal_tail(&store, "kv", RepairMode::DryRun)
            .await
            .unwrap()
            .frontier;

        // Checkpoint: freeze the memtable → L0, advancing the frontier — WITHOUT closing the store.
        kv.checkpoint().await.unwrap();
        let f1 = crate::wal_repair::repair_wal_tail(&store, "kv", RepairMode::DryRun)
            .await
            .unwrap()
            .frontier;
        assert!(
            f1 > f0,
            "checkpoint() must advance the durable frontier (was {f0}, now {f1}) — the crown-jewel \
             frontier-sync invariant"
        );
        // The write is still readable, and a SECOND checkpoint on the now-idle store is a cheap
        // dirty-gated no-op (the frontier does not move again).
        assert_eq!(
            kv.get("secret/acme/idp").await.unwrap(),
            Some(b"sealed".to_vec())
        );
        kv.checkpoint().await.unwrap();
        let f2 = crate::wal_repair::repair_wal_tail(&store, "kv", RepairMode::DryRun)
            .await
            .unwrap()
            .frontier;
        assert_eq!(
            f2, f1,
            "an idle checkpoint is a dirty-gated no-op (frontier unchanged)"
        );
        kv.close().await.unwrap();
    }

    // ===================================================================================
    // Self-heal-on-open gates (v0.9.0 KV-recovery, C3/C7). InMemory (non-stalling): seed a real
    // store, inject a torn shape, then open via `open_with_policy` and assert the flip's behavior.
    // ===================================================================================

    /// Seed a real store over `store`: one durable write + a clean close (frontier past the write).
    /// Returns the durable frontier so a test can inject strictly beyond it.
    async fn seed_and_frontier(store: &Arc<dyn ObjectStore>, root: &str) -> u64 {
        {
            let kv = SlateKv::open_with(
                store.clone(),
                root,
                test_settings(Some(Duration::from_millis(5))),
            )
            .await
            .unwrap();
            kv.put("secret/acme/idp", b"sealed-oauth".to_vec())
                .await
                .unwrap();
            kv.close().await.unwrap();
        }
        crate::wal_repair::repair_wal_tail(store, root, RepairMode::DryRun)
            .await
            .unwrap()
            .frontier
    }

    /// Put a crafted >10-byte version-0 torn WAL object at `{root}/wal/{id:020}.sst`.
    async fn put_torn_wal(store: &Arc<dyn ObjectStore>, root: &str, id: u64) {
        let mut body = vec![0xABu8; 64];
        let n = body.len();
        body[n - 2..n].copy_from_slice(&0u16.to_be_bytes());
        store
            .put(
                &ObjPath::from(format!("{root}/wal/{id:020}.sst")),
                body.into(),
            )
            .await
            .unwrap();
    }

    /// The highest `{root}/wal/{id:020}.sst` id currently present (the object the most-recent,
    /// not-yet-L0-frozen write lives in). Used by the linchpin to tear the secret's OWN WAL object
    /// in the mutation (no-checkpoint) case, modelling a crash that interrupts that very write.
    async fn highest_wal_id(store: &Arc<dyn ObjectStore>, root: &str) -> u64 {
        use futures::StreamExt;
        let prefix = ObjPath::from(format!("{root}/wal"));
        let mut stream = store.list(Some(&prefix));
        let mut max = 0u64;
        while let Some(item) = stream.next().await {
            if let Some(id) = item
                .ok()
                .and_then(|m| m.location.filename().map(str::to_string))
                .and_then(|n| n.strip_suffix(".sst").and_then(|s| s.parse::<u64>().ok()))
            {
                max = max.max(id);
            }
        }
        max
    }

    /// **LINCHPIN GATE (C1+C2)** — the single proof the self-heal-on-open DEFAULT cannot drop an
    /// ACKED crown-jewel write. A sealed-secret write goes through the frontier-syncing (checkpointed)
    /// path, so it is frozen to L0 *past the durable frontier before ack*; a subsequent hard crash
    /// leaves a torn trailing WAL object, self-heal quarantines it, and the secret — already in L0 —
    /// SURVIVES. The assertion is FIXED (the secret survives).
    ///
    /// Anti-hollow (env-driven, NO production seam): under
    /// `BOATRAMP_LINCHPIN_MUTATION=no_frontier_sync` the crown-jewel write SKIPS the checkpoint —
    /// modelling a crown-jewel write left frontier-async (the C2 miss Security caught in daemon-config)
    /// — so the secret stays in the WAL object the crash tears, self-heal quarantines THAT object, and
    /// the secret is LOST (or the open refuses): the fixed survival assertion then FAILS RED. That red
    /// is the proof the checkpoint on the crown-jewel write path is load-bearing. The injection tears
    /// the secret's own WAL object only in the mutation case because that is where the un-checkpointed
    /// secret actually lives; with the checkpoint it has moved to L0 and the crash tears a fresh object.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn crown_jewel_write_survives_torn_tail_self_heal_linchpin() {
        use slatedb::object_store::memory::InMemory;
        let skip_checkpoint =
            std::env::var("BOATRAMP_LINCHPIN_MUTATION").unwrap_or_default() == "no_frontier_sync";

        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let kv = SlateKv::open_with(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
        )
        .await
        .unwrap();

        // The acked crown-jewel write. In prod this is the CheckpointKv-wrapped / `*_checkpointed`
        // path: put (await_durable) THEN checkpoint (freeze the memtable → L0, advancing the frontier
        // PAST this write). The mutation skips the checkpoint (the frontier-async C2 miss).
        kv.put("secret/acme/idp", b"sealed-crown-jewel".to_vec())
            .await
            .unwrap();
        if !skip_checkpoint {
            kv.checkpoint().await.unwrap();
        }

        // Model a hard crash: a torn in-flight WAL object, and NO clean close.
        let frontier = crate::wal_repair::repair_wal_tail(&store, "kv", RepairMode::DryRun)
            .await
            .unwrap()
            .frontier;
        if skip_checkpoint {
            // No checkpoint ⇒ the secret is still in its WAL object, beyond the un-advanced frontier.
            // Tearing THAT object = the crash interrupted the secret's own write ⇒ self-heal drops it.
            put_torn_wal(&store, "kv", highest_wal_id(&store, "kv").await).await;
        } else {
            // Checkpoint advanced the frontier past the secret (now in L0). The crash tears a FRESH
            // in-flight object beyond the frontier; self-heal quarantines it, the L0 secret survives.
            put_torn_wal(&store, "kv", frontier + 1).await;
        }
        drop(kv); // a hard crash, NOT a graceful close

        // Self-heal reopen (the DEFAULT). FIXED assertion: the acked secret survives.
        let opened = SlateKv::open_with_policy(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
            KvOpenPolicy::SelfHeal,
        )
        .await
        .expect(
            "LINCHPIN: self-heal must OPEN past a torn tail (a refusal here under the mutation is \
             also RED for the survival guarantee)",
        );
        assert_eq!(
            opened.get("secret/acme/idp").await.unwrap(),
            Some(b"sealed-crown-jewel".to_vec()),
            "LINCHPIN: an ACKED crown-jewel write MUST survive a torn-tail self-heal — it is \
             frontier-synced to L0 before ack, so the quarantined torn tail never held it"
        );
        opened.close().await.unwrap();
    }

    /// The highest `{root}/manifest/{:020}.manifest` generation id present (for the F2 manifest-tear
    /// fixtures).
    async fn highest_manifest_id(store: &Arc<dyn ObjectStore>, root: &str) -> u64 {
        use futures::StreamExt;
        let prefix = ObjPath::from(format!("{root}/manifest"));
        let mut stream = store.list(Some(&prefix));
        let mut max = 0u64;
        while let Some(item) = stream.next().await {
            if let Some(id) = item
                .ok()
                .and_then(|m| m.location.filename().map(str::to_string))
                .and_then(|n| {
                    n.strip_suffix(".manifest")
                        .and_then(|s| s.parse::<u64>().ok())
                })
            {
                max = max.max(id);
            }
        }
        max
    }

    /// Tear the LATEST manifest by injecting a 0-byte `manifest/{highest+1}.manifest` — the production
    /// empty-manifest outage signature.
    async fn tear_latest_manifest(store: &Arc<dyn ObjectStore>, root: &str) -> u64 {
        let torn_id = highest_manifest_id(store, root).await + 1;
        store
            .put(
                &ObjPath::from(format!("{root}/manifest/{torn_id:020}.manifest")),
                Vec::<u8>::new().into(),
            )
            .await
            .unwrap();
        torn_id
    }

    /// **MF5 anti-hollow mutation seam** (test-side only, mirrors v0.9.0's `BOATRAMP_LINCHPIN_MUTATION`):
    /// the policy the two crown-jewel manifest-rollback gates open the torn store with. Clean path (env
    /// unset) ⇒ `SelfHeal` (the shipped default) ⇒ F2 rolls back to the last-good generation and the
    /// gate PASSES. Under `BOATRAMP_KVMANIFEST_MUTATION=skip_lastgood` ⇒ `Strict` — modeling "the F2
    /// last-good-generation recovery was NOT applied": Strict fails LOUD on a torn manifest, so the
    /// gate's `.expect(...)` is unreachable and the test FAILS RED. That red is the proof F2 is
    /// load-bearing (without it a crown-jewel write is lost / a tombstone cannot be preserved — the
    /// store simply does not open). A pure branch on the policy value; NO production code, NO weakened
    /// assertion. The release owner wires this env into the CI host-lane mutation loop.
    fn manifest_rollback_open_policy() -> KvOpenPolicy {
        if std::env::var("BOATRAMP_KVMANIFEST_MUTATION").unwrap_or_default() == "skip_lastgood" {
            KvOpenPolicy::Strict
        } else {
            KvOpenPolicy::SelfHeal
        }
    }

    /// **F2 SUPPORT GATE (v0.11.0)** — the self-heal-on-open DEFAULT auto-recovers an empty/torn LATEST
    /// manifest by rolling back to the last-good generation, and the acked crown-jewel SURVIVES
    /// byte-equal. (The mutation-verified MF5 linchpin — crown-jewel survival + non-resurrection, both
    /// directions — is wired by the release owner; this is the in-tree behavioral support proof.)
    /// InMemory, non-`#[ignore]`d.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn self_heal_recovers_a_torn_latest_manifest_by_rollback() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        // A real store with an acked crown-jewel frozen to L0 under a good generation, then a clean close.
        {
            let kv = SlateKv::open_with(
                store.clone(),
                "kv",
                test_settings(Some(Duration::from_millis(5))),
            )
            .await
            .unwrap();
            kv.put("secret/acme/idp", b"sealed-crown-jewel".to_vec())
                .await
                .unwrap();
            kv.checkpoint().await.unwrap();
            kv.close().await.unwrap();
        }
        let good = highest_manifest_id(&store, "kv").await;
        let torn_id = tear_latest_manifest(&store, "kv").await;

        // The self-heal DEFAULT opens the store by rolling back to the last-good generation. (Under the
        // `skip_lastgood` mutation this is `Strict`, which fails loud → this `.expect` is RED, proving F2
        // is load-bearing for crown-jewel SURVIVAL.)
        let opened = SlateKv::open_with_policy(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
            manifest_rollback_open_policy(),
        )
        .await
        .expect(
            "SelfHeal must recover an empty/torn latest manifest by last-good-generation rollback",
        );
        assert_eq!(
            opened.get("secret/acme/idp").await.unwrap(),
            Some(b"sealed-crown-jewel".to_vec()),
            "F2: the acked crown-jewel MUST survive the manifest rollback byte-equal"
        );

        // A durable manifest-rollback breadcrumb was written (the manifest-rollback shape).
        let marker = read_degraded_marker(&store, "kv")
            .await
            .unwrap()
            .expect("a manifest rollback writes DEGRADED.json");
        assert_eq!(marker.frontier_source, "manifest_gen_rollback");
        assert_eq!(marker.rolled_back_to_generation, Some(good));
        assert_eq!(marker.quarantined_manifest_ids, vec![torn_id]);
        assert_eq!(
            marker.loss_window, "none",
            "a pure last-good-generation rollback is lossless-for-acked"
        );
        opened.close().await.unwrap();
    }

    /// List the `{root}/compacted/` SST filenames currently present (the set a checkpoint's L0 flush
    /// adds to) — used to identify the exact L0 SST a given write was frozen into.
    async fn list_compacted_names(
        store: &Arc<dyn ObjectStore>,
        root: &str,
    ) -> std::collections::BTreeSet<String> {
        use futures::StreamExt;
        let prefix = ObjPath::from(format!("{root}/compacted"));
        let mut stream = store.list(Some(&prefix));
        let mut out = std::collections::BTreeSet::new();
        while let Some(item) = stream.next().await {
            if let Some(name) = item
                .ok()
                .and_then(|m| m.location.filename().map(str::to_string))
                && name.ends_with(".sst")
            {
                out.insert(name);
            }
        }
        out
    }

    /// **v0.11.1 AUTO-PATH GATE (mutation-verified) — the self-heal walk adopts the newest generation
    /// that OPENS CLEAN.** The store has a crown-jewel generation (crown in L0), a newer generation that
    /// DECODES but references a REMOVED compacted SST (the invalid-compaction / mid-compaction shape),
    /// and a torn LATEST manifest (so the cold open genuinely fails → `open_self_heal` routes into the
    /// last-good-generation walk). The self-heal must SKIP the decodable-but-unopenable generation and
    /// adopt the older crown generation, and the acked crown-jewel (and the WAL-replayed junk write)
    /// survive byte-equal.
    ///
    /// This is the auto-path proof of watch-item #3: a cold open that fails with a torn/unbootable
    /// signature reaches the generation walk, and the walk no longer stops at a generation that merely
    /// DECODES. MUTATION `stop_at_first_decodable()` (v0.11.0 behavior): the walk adopts the
    /// decodable-but-unopenable generation, whose real open + full-scan verify fails → `open_self_heal`
    /// returns `Err` → the `.expect(...)` below is RED. (The existing `skip_lastgood` policy mutation
    /// also reds this gate, as it does every self-heal gate.)
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn self_heal_walk_skips_a_decodable_but_unopenable_generation() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        // Crown → L0 under an older generation; junk → a SECOND L0 under a newer generation.
        let junk_sst;
        {
            let kv = SlateKv::open_with(
                store.clone(),
                "kv",
                test_settings(Some(Duration::from_millis(5))),
            )
            .await
            .unwrap();
            kv.put("secret/acme/idp", b"sealed-crown-jewel".to_vec())
                .await
                .unwrap();
            kv.checkpoint().await.unwrap();
            let s1 = list_compacted_names(&store, "kv").await;
            kv.put("zzz/junk", b"junk-value".to_vec()).await.unwrap();
            kv.checkpoint().await.unwrap();
            kv.close().await.unwrap();
            let s2 = list_compacted_names(&store, "kv").await;
            let added: Vec<String> = s2.difference(&s1).cloned().collect();
            assert_eq!(
                added.len(),
                1,
                "the second checkpoint must add exactly one L0 SST: s1={s1:?} s2={s2:?}"
            );
            junk_sst = added.into_iter().next().unwrap();
        }
        // DELETE the junk L0 SST → the newer generation(s) DECODE but reference a REMOVED compacted SST.
        store
            .delete(&ObjPath::from(format!("kv/compacted/{junk_sst}")))
            .await
            .unwrap();
        let highest_before_tear = highest_manifest_id(&store, "kv").await;
        // TEAR the latest manifest so the cold open genuinely fails and routes into recovery (a missing
        // L0 SST alone is lazy — the open would otherwise succeed and only fail on the first serve).
        tear_latest_manifest(&store, "kv").await;

        // Self-heal: the cold open fails → walk → SKIP the decodable-but-unopenable generation → adopt
        // the older crown generation that opens clean. (Under `stop_at_first_decodable()` the walk adopts
        // the unopenable generation, whose open+scan verify fails → this `.expect` is RED.)
        let opened = SlateKv::open_with_policy(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
            manifest_rollback_open_policy(),
        )
        .await
        .expect(
            "SelfHeal must SKIP a decodable-but-unopenable generation and adopt the newest that opens clean",
        );
        // The acked crown-jewel survives byte-equal, and the junk write is replayed from the WAL
        // (lossless-for-acked: the deleted SST's data lived in a surviving WAL object below the frontier).
        assert_eq!(
            opened.get("secret/acme/idp").await.unwrap(),
            Some(b"sealed-crown-jewel".to_vec()),
            "the acked crown-jewel MUST survive the invalid-compaction generation walk byte-equal"
        );
        assert_eq!(
            opened.get("zzz/junk").await.unwrap(),
            Some(b"junk-value".to_vec()),
            "the junk write MUST be replayed from the WAL (lossless-for-acked)"
        );

        // A manifest-rollback breadcrumb records the adoption of an OLDER generation than the latest.
        let marker = read_degraded_marker(&store, "kv")
            .await
            .unwrap()
            .expect("the manifest-generation walk writes DEGRADED.json");
        assert_eq!(marker.frontier_source, "manifest_gen_rollback");
        assert!(
            marker.rolled_back_to_generation.unwrap() < highest_before_tear,
            "the walk must adopt an OLDER generation ({:?}) than the pre-tear latest ({highest_before_tear})",
            marker.rolled_back_to_generation
        );
        opened.close().await.unwrap();
    }

    /// **v0.11.1 AUTO-PATH GATE (mutation-verified) — the self-heal resets a corrupt `.compactions`
    /// object.** The manifest + SSTs are intact but the `.compactions` bookkeeping is corrupt, so a
    /// compactor-ON cold open fails `Invalid error: invalid compaction`. `open_self_heal` must route that
    /// into the `.compactions`-reset recovery (DISTINCT from the manifest walk), reopen, and SERVE with
    /// the crown-jewel byte-equal. MUTATIONS (env `BOATRAMP_KVMANIFEST_MUTATION`): `skip_compactions_reset`
    /// and `keep_compactions_boundary` each make the reset's verify fail → the SelfHeal open returns `Err`
    /// → the `.expect(...)` is RED; `skip_lastgood` forces Strict → also RED.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn self_heal_resets_a_corrupt_compactions_object() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        // Seed the crown into L0 (compactor OFF for a deterministic seed), clean close.
        {
            let kv = SlateKv::open_with(
                store.clone(),
                "kv",
                test_settings(Some(Duration::from_millis(5))),
            )
            .await
            .unwrap();
            kv.put("secret/acme/idp", b"sealed-crown-jewel".to_vec())
                .await
                .unwrap();
            kv.checkpoint().await.unwrap();
            kv.close().await.unwrap();
        }
        // Inject a CORRUPT `.compactions` object (1 byte ⇒ InvalidCompaction) + a STALE compactions GC
        // boundary (so leaving it would reject the fresh id-1 create).
        store
            .put(
                &ObjPath::from("kv/compactions/00000000000000000001.compactions"),
                bytes::Bytes::from_static(&[0x00]).into(),
            )
            .await
            .unwrap();
        store
            .put(
                &ObjPath::from("kv/gc/compactions.boundary"),
                bytes::Bytes::from_static(b"1").into(),
            )
            .await
            .unwrap();

        // Compactor-ON SelfHeal: the fast-path open fails `InvalidCompaction` → routed into the
        // `.compactions`-reset recovery → reopen SERVES. (Under the mutations this `.expect` is RED.)
        let opened = SlateKv::open_with_policy(
            store.clone(),
            "kv",
            test_settings_compactor_on(Some(Duration::from_millis(5))),
            manifest_rollback_open_policy(),
        )
        .await
        .expect("SelfHeal must reset a corrupt `.compactions` object and open");
        assert_eq!(
            opened.get("secret/acme/idp").await.unwrap(),
            Some(b"sealed-crown-jewel".to_vec()),
            "the crown-jewel MUST survive the `.compactions` reset byte-equal"
        );

        // A compactions-reset breadcrumb was written (the distinct shape).
        let marker = read_degraded_marker(&store, "kv")
            .await
            .unwrap()
            .expect("a `.compactions` reset writes DEGRADED.json");
        assert_eq!(marker.frontier_source, "compactions_reset");
        assert_eq!(marker.quarantined_compactions_ids, vec![1]);
        assert_eq!(
            marker.loss_window, "none",
            "a `.compactions` reset is lossless-for-acked"
        );
        opened.close().await.unwrap();

        // The corrupt bytes were preserved under compactions-quarantine/ before removal (forensics).
        // (We do NOT assert the id-1 path is absent: the compactor-ON reopen fresh-creates a VALID
        // `.compactions` at the reused id 1 — the point is it DECODES again, not that the path is gone.)
        assert!(
            !marker.quarantine_dir.is_empty(),
            "the compactions-reset marker records the quarantine dir"
        );
        let qcopy = ObjPath::from(format!(
            "{}/00000000000000000001.compactions",
            marker.quarantine_dir
        ));
        assert!(
            store.head(&qcopy).await.is_ok(),
            "the corrupt `.compactions` bytes must be preserved under compactions-quarantine/ (forensic copy)"
        );
        let admin = slatedb::admin::Admin::builder("kv".to_string(), store.clone()).build();
        assert!(
            admin.read_compactions(None).await.unwrap().is_some(),
            "`.compactions` must DECODE again after the compactor-ON reopen fresh-created it"
        );
    }

    /// **MF3 GATE** — STRICT does NOT auto-recover a torn latest manifest (the cluster/opt-out posture):
    /// it fails LOUD and mutates nothing (no rollback, no DEGRADED.json). This is the policy split that
    /// keeps the cluster node-local Raft store (always Strict) from ever manifest-recovering.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn strict_does_not_manifest_recover_a_torn_latest_manifest() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        {
            let kv = SlateKv::open_with(
                store.clone(),
                "kv",
                test_settings(Some(Duration::from_millis(5))),
            )
            .await
            .unwrap();
            kv.put("secret/acme/idp", b"sealed".to_vec()).await.unwrap();
            kv.close().await.unwrap();
        }
        let torn_id = tear_latest_manifest(&store, "kv").await;

        let opened = SlateKv::open_with_policy(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
            KvOpenPolicy::Strict,
        )
        .await;
        assert!(
            opened.is_err(),
            "STRICT must fail loud on a torn latest manifest (no auto-recovery)"
        );
        // Mutated nothing: the torn manifest is still present, and no DEGRADED.json was written.
        assert!(
            store
                .head(&ObjPath::from(format!(
                    "kv/manifest/{torn_id:020}.manifest"
                )))
                .await
                .is_ok(),
            "STRICT must not quarantine the torn manifest"
        );
        assert!(
            read_degraded_marker(&store, "kv").await.unwrap().is_none(),
            "STRICT writes no DEGRADED.json"
        );
    }

    /// **F3 — MF5 non-resurrection (the symmetric tombstone direction).** An acked tombstone (a
    /// crown-jewel `delete_checkpointed` — a secret DELETE / token revoke that advances the frontier) is
    /// NOT resurrected by the manifest-rollback recovery: after the self-heal rollback the deleted key
    /// stays ABSENT, while a co-resident live key survives (the rollback is not a wipe). The survival
    /// direction is `self_heal_recovers_a_torn_latest_manifest_by_rollback`; this is its mirror, so MF5
    /// is proven in BOTH directions in-tree.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn mf5_acked_tombstone_is_not_resurrected_after_manifest_rollback() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        {
            let kv = SlateKv::open_with(
                store.clone(),
                "kv",
                test_settings(Some(Duration::from_millis(5))),
            )
            .await
            .unwrap();
            kv.put("project/acme", b"live".to_vec()).await.unwrap();
            kv.put("secret/acme/idp", b"sealed".to_vec()).await.unwrap();
            kv.checkpoint().await.unwrap(); // both frozen to L0 under a good generation
            // The acked tombstone via the crown-jewel delete path (durable delete + frontier-sync
            // checkpoint), advancing the frontier UNDER what will become the torn generation.
            KvStore::delete_checkpointed(&kv, "secret/acme/idp")
                .await
                .unwrap();
            drop(kv); // acked, NO clean close (a hard crash follows)
        }
        // The crash tears the latest manifest; recovery must roll back to the generation that HOLDS the
        // tombstone (the highest decodable), never a generation before the delete.
        let _torn = tear_latest_manifest(&store, "kv").await;

        // (Under the `skip_lastgood` mutation this is `Strict`, which fails loud → this `.expect` is RED,
        // proving F2 is load-bearing for tombstone NON-RESURRECTION: without the rollback the store does
        // not open at all, so the tombstone could not be preserved.)
        let kv = SlateKv::open_with_policy(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
            manifest_rollback_open_policy(),
        )
        .await
        .expect("self-heal must recover a torn latest manifest by rollback");
        assert_eq!(
            kv.get("secret/acme/idp").await.unwrap(),
            None,
            "MF5: an acked tombstone MUST NOT be resurrected by the manifest rollback (stays deleted)"
        );
        assert_eq!(
            kv.get("project/acme").await.unwrap(),
            Some(b"live".to_vec()),
            "the co-resident live key survives — the rollback is not a wipe"
        );
        let marker = read_degraded_marker(&store, "kv")
            .await
            .unwrap()
            .expect("a manifest rollback writes DEGRADED.json");
        assert_eq!(marker.frontier_source, "manifest_gen_rollback");
        kv.close().await.unwrap();
    }

    /// **C3/C7 GATE** — SelfHeal recovers a sole safe trailing torn WAL tail: it quarantines +
    /// OPENS, every committed key (incl. the sealed secret) survives, and a durable DEGRADED.json
    /// breadcrumb is written naming the quarantined id.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn self_heal_opens_after_quarantining_a_safe_torn_tail() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let frontier = seed_and_frontier(&store, "kv").await;
        let torn_id = frontier + 1;
        put_torn_wal(&store, "kv", torn_id).await;

        let kv = SlateKv::open_with_policy(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
            KvOpenPolicy::SelfHeal,
        )
        .await
        .expect("SelfHeal must recover a sole safe trailing torn tail and OPEN");
        assert_eq!(
            kv.get("secret/acme/idp").await.unwrap(),
            Some(b"sealed-oauth".to_vec()),
            "the sealed secret (below the frontier) MUST survive the self-heal"
        );
        // C6: a non-empty self-heal wrote the durable breadcrumb naming the quarantined id.
        let marker = read_degraded_marker(&store, "kv")
            .await
            .unwrap()
            .expect("a non-empty self-heal must write DEGRADED.json");
        assert_eq!(marker.quarantined_ids, vec![torn_id]);
        assert!(!marker.loss_window.is_empty());
        kv.close().await.unwrap();
    }

    /// **C11 GATE** — Strict does NOT self-heal the same safe tail: it fails LOUD (the opt-out
    /// restores today's behavior) and mutates nothing (no DEGRADED.json).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn strict_policy_fails_loud_on_a_safe_torn_tail() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let frontier = seed_and_frontier(&store, "kv").await;
        put_torn_wal(&store, "kv", frontier + 1).await;

        let opened = SlateKv::open_with_policy(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
            KvOpenPolicy::Strict,
        )
        .await;
        let Err(err) = opened else {
            panic!("Strict must FAIL LOUD on a torn tail (never self-heal)");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("kv recover") || msg.contains("kv repair"),
            "the strict loud error must name a recovery path: {msg}"
        );
        assert!(
            read_degraded_marker(&store, "kv").await.unwrap().is_none(),
            "Strict must mutate nothing (no DEGRADED.json)"
        );
    }

    /// **C3/C7 GATE** — an UNSAFE shape (a torn COMPACTED/L0 SST, manifest-referenced) makes SelfHeal
    /// FAIL LOUD (naming the object) and mutate NOTHING under the DEFAULT — never quarantine the WAL
    /// tail then die, never remove the compacted SST. This is the ordering-bug fix + the data-loss guard.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn self_heal_refuses_and_preserves_on_an_unsafe_compacted_tear() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let frontier = seed_and_frontier(&store, "kv").await;
        put_torn_wal(&store, "kv", frontier + 1).await; // a safe trailing tail…
        // …AND an out-of-scope torn compacted/L0 SST (version 0) — the unsafe shape.
        let mut body = vec![0xCDu8; 128];
        let n = body.len();
        body[n - 2..n].copy_from_slice(&0u16.to_be_bytes());
        let torn_compacted = ObjPath::from("kv/compacted/01J79C21YKR31J2BS1EFXJZ7MZ.sst");
        store.put(&torn_compacted, body.into()).await.unwrap();

        let opened = SlateKv::open_with_policy(
            store.clone(),
            "kv",
            test_settings(Some(Duration::from_millis(5))),
            KvOpenPolicy::SelfHeal,
        )
        .await;
        let Err(err) = opened else {
            panic!("SelfHeal must FAIL LOUD on an out-of-scope torn compacted SST");
        };
        let msg = err.to_string();
        assert!(
            msg.contains("REFUSED") && msg.contains(&torn_compacted.to_string()),
            "the refusal must name the torn compacted SST: {msg}"
        );
        // Data-loss guard: the compacted SST was NEVER removed, and the safe WAL tail was NOT
        // quarantined either (C3 dry-run-first: an unsafe shape mutates NOTHING).
        assert!(
            store.head(&torn_compacted).await.is_ok(),
            "the torn compacted SST must NOT be mutated"
        );
        assert!(
            store
                .head(&ObjPath::from(format!("kv/wal/{:020}.sst", frontier + 1)))
                .await
                .is_ok(),
            "C3: an unsafe shape must NOT quarantine the safe WAL tail either (dry-run-first, mutate nothing)"
        );
        assert!(
            read_degraded_marker(&store, "kv").await.unwrap().is_none(),
            "a refused self-heal writes no DEGRADED.json"
        );
    }

    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn read_replica_sees_writer_and_refuses_writes() {
        with_fresh_slatedb_dir("replica", |dir| async move {
            // The writer process commits config, then flushes/closes so the manifest
            // reflects it (a real replica polls the manifest; here we close to make
            // the committed state visible to a freshly-opened reader).
            let writer =
                SlateKv::open_local_settings(&dir, test_settings(Some(Duration::from_millis(5))))
                    .await
                    .unwrap();
            writer.put("site/blog", b"hash-1".to_vec()).await.unwrap();
            writer
                .write_batch(vec![
                    WriteOp::Put("siteconfig/hash-1".into(), b"{}".to_vec()),
                    WriteOp::Put("current/blog".into(), b"dep-1".to_vec()),
                ])
                .await
                .unwrap();
            writer.close().await.unwrap();

            // A read replica over the same store serves the writer's data…
            let replica = SlateKv::open_local_reader(&dir).await.unwrap();
            assert_eq!(
                replica.get("site/blog").await.unwrap(),
                Some(b"hash-1".to_vec())
            );
            let mut keys = replica.list_prefix("siteconfig/").await.unwrap();
            keys.sort();
            assert_eq!(keys, vec!["siteconfig/hash-1"]);

            // …and refuses writes (control-plane writes go to the writer process).
            assert!(replica.put("x", b"y".to_vec()).await.is_err());
            assert!(
                replica
                    .write_batch(vec![WriteOp::Delete("site/blog".into())])
                    .await
                    .is_err()
            );
        })
        .await;
    }

    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    async fn slatedb_write_batch_commits_group() {
        with_fresh_slatedb_dir("batch", |dir| async move {
            let kv =
                SlateKv::open_local_settings(&dir, test_settings(Some(Duration::from_millis(5))))
                    .await
                    .unwrap();

            kv.put("manifests/dep-1", b"old".to_vec()).await.unwrap();
            kv.write_batch(vec![
                WriteOp::Put("manifests/dep-2".into(), b"new".to_vec()),
                WriteOp::Put("current/blog".into(), b"dep-2".to_vec()),
                WriteOp::Delete("manifests/dep-1".into()),
            ])
            .await
            .unwrap();

            assert_eq!(
                kv.get("manifests/dep-2").await.unwrap(),
                Some(b"new".to_vec())
            );
            assert_eq!(
                kv.get("current/blog").await.unwrap(),
                Some(b"dep-2".to_vec())
            );
            assert_eq!(kv.get("manifests/dep-1").await.unwrap(), None);

            kv.close().await.unwrap();
        })
        .await;
    }

    /// Incident regression (v0.5.5 — the `slatedb` 0.13.1 → 0.16.0 upgrade): a control-plane store whose
    /// **tail WAL object was frozen at 0 bytes** — a crash, or a crash-consistent fly volume snapshot of
    /// a *live* store, freezing a just-opened WAL object before its data blocks reached the device — must
    /// still **open**, skipping only that never-durable empty tail, instead of failing fatally with
    /// `Data error: empty SSTable` on *every* cold open (the production-down incident). Every committed
    /// key (projects/sites/**sealed secrets**) must survive. SlateDB 0.16 tolerates it natively (an
    /// object ≤ the SST footer is a fence marker with zero committed entries, so replay skips it); 0.13.1
    /// (as v0.5.4 shipped) did NOT — this test fails against 0.13.1 and passes on 0.16.
    ///
    /// Setup uses `test_settings` (compactor + GC OFF) so the WAL objects linger on disk after close,
    /// letting us inject a realistic empty tail object at `max_id + 1`. The injected object is > the
    /// manifest's `replay_after_wal_id`, so it lands in the reopen's WAL replay range — exactly where a
    /// frozen tail object sits. The reopen therefore reads the empty object during replay; only the
    /// upstream tolerance makes it non-fatal.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk close→reopen stalls under the static-musl test harness (see test-orm-tenancy); \
                the CI `test (slatedb WAL recovery)` job runs it unignored on the host toolchain"]
    async fn empty_tail_wal_object_is_tolerated_and_data_survives() {
        with_fresh_slatedb_dir("emptytail", |dir| async move {
            // 1. A few durable control-plane writes, then a clean flush + close.
            {
                let kv = SlateKv::open_local_settings(
                    &dir,
                    test_settings(Some(Duration::from_millis(5))),
                )
                .await
                .unwrap();
                kv.write_batch(vec![
                    WriteOp::Put("project/acme".into(), b"seed".to_vec()),
                    WriteOp::Put("secret/acme/idp".into(), b"sealed".to_vec()),
                ])
                .await
                .unwrap();
                kv.put("current/console", b"deploy-7".to_vec())
                    .await
                    .unwrap();
                kv.flush().await.unwrap();
                kv.close().await.unwrap();
            }

            // 2. Inject the frozen tail: a 0-byte WAL object at (highest existing WAL id) + 1.
            let wal_dir = dir.join("kv").join("wal");
            let mut ids: Vec<u64> = std::fs::read_dir(&wal_dir)
                .expect("wal/ dir should exist after writes")
                .filter_map(Result::ok)
                .filter_map(|e| {
                    e.path()
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .and_then(|s| s.parse::<u64>().ok())
                })
                .collect();
            ids.sort_unstable();
            let max_id = *ids
                .last()
                .expect("expected WAL objects on disk (compactor/GC are off in test_settings)");
            let empty = wal_dir.join(format!("{:020}.sst", max_id + 1));
            std::fs::write(&empty, b"").unwrap();
            assert_eq!(
                std::fs::metadata(&empty).unwrap().len(),
                0,
                "the injected tail WAL object must be 0 bytes"
            );

            // 3. Reopen: the empty tail is tolerated and every committed key survives.
            {
                let kv = SlateKv::open_local_settings(
                    &dir,
                    test_settings(Some(Duration::from_millis(5))),
                )
                .await
                .expect(
                    "EMPTY WAL TAIL: reopen must tolerate the frozen 0-byte tail WAL object, not \
                     fail with `empty SSTable`",
                );
                assert_eq!(
                    kv.get("current/console").await.unwrap(),
                    Some(b"deploy-7".to_vec())
                );
                assert_eq!(
                    kv.get("project/acme").await.unwrap(),
                    Some(b"seed".to_vec())
                );
                assert_eq!(
                    kv.get("secret/acme/idp").await.unwrap(),
                    Some(b"sealed".to_vec()),
                    "the sealed secret must survive the recovery"
                );
                kv.close().await.unwrap();
            }
            eprintln!("EMPTY WAL TAIL RECOVERED OK");
        })
        .await;
    }

    // ===================================================================================
    // WAL-repair gate battery (Part A close-not-flush + Part B store-backed gates).
    //
    // These open a REAL SlateDB store over `LocalFileSystem` and close/reopen it, so — like
    // `empty_tail_wal_object_is_tolerated_and_data_survives` above — they are `#[ignore]`d for
    // the static-musl harness (close→reopen stalls there) and run UNIGNORED on the host toolchain
    // via the CI `test (slatedb WAL recovery)` job. Each is WALL-CLOCK bound by
    // `with_fresh_slatedb_dir`'s timeout (per the #499/#500 lesson), not iteration-count.
    // ===================================================================================

    /// Discover the highest WAL SST id currently on disk under `dir/kv/wal/`.
    fn max_wal_id(dir: &std::path::Path) -> u64 {
        let wal_dir = dir.join("kv").join("wal");
        std::fs::read_dir(&wal_dir)
            .expect("wal/ dir should exist after writes")
            .filter_map(Result::ok)
            .filter_map(|e| {
                e.path()
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse::<u64>().ok())
            })
            .max()
            .expect("expected WAL objects on disk (compactor/GC are off in test_settings)")
    }

    /// Inject a **>10-byte torn** WAL object (version word 0 — the production `InvalidVersion`
    /// signature) at `dir/kv/wal/{id:020}.sst`. Distinct from the existing `empty_tail` test,
    /// which injects a 0-byte object (the ALREADY-tolerated fence case): this is the >10-byte
    /// partial that HARD-FAILS a default cold open (the coverage gap B1 closes).
    fn inject_torn_tail(dir: &std::path::Path, id: u64) {
        let wal_dir = dir.join("kv").join("wal");
        // 64 bytes of filler ending in an 8-byte offset + a 2-byte BE version word of 0.
        let mut body = vec![0xABu8; 64];
        let n = body.len();
        body[n - 2..n].copy_from_slice(&0u16.to_be_bytes());
        std::fs::write(wal_dir.join(format!("{id:020}.sst")), &body).unwrap();
    }

    /// Build the same `LocalFileSystem`-over-`kv` store the opener uses, as an
    /// `Arc<dyn ObjectStore>` the repair takes.
    fn fs_store(dir: &std::path::Path) -> Arc<dyn ObjectStore> {
        Arc::new(local_object_store(dir).unwrap())
    }

    /// **A1** — close-not-flush advances the durable frontier: after a graceful `close()`, the
    /// reopen's WAL replay range is EMPTY (all acked data is in L0, not the WAL), and every key
    /// survives. The mutation this guards: reverting `close()` to `flush()` on shutdown leaves the
    /// frontier un-advanced, so the WAL objects for the writes stay beyond the frontier — this
    /// asserts ZERO candidates beyond the frontier after close, which a flush-only shutdown fails.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk close→reopen; the CI `test (slatedb WAL recovery)` job runs it unignored"]
    async fn a1_close_advances_frontier_empty_wal_replay() {
        with_fresh_slatedb_dir("a1-close-frontier", |dir| async move {
            {
                let kv = SlateKv::open_local_settings(
                    &dir,
                    test_settings(Some(Duration::from_millis(5))),
                )
                .await
                .unwrap();
                kv.write_batch(vec![
                    WriteOp::Put("project/acme".into(), b"seed".to_vec()),
                    WriteOp::Put("secret/acme/idp".into(), b"sealed".to_vec()),
                    WriteOp::Put("current/console".into(), b"deploy-9".to_vec()),
                ])
                .await
                .unwrap();
                // The graceful shutdown primitive under test: `close()` (freeze memtables → L0,
                // advance the durable frontier), NOT the old bare `flush()`.
                KvStore::close(&kv).await.unwrap();
            }

            // After close, NO WAL object should sit beyond the durable frontier — a dry-run repair
            // reports the frontier + candidates; the candidate list beyond it must be empty.
            let store = fs_store(&dir);
            let report = crate::wal_repair::repair_wal_tail(&store, "kv", RepairMode::DryRun)
                .await
                .unwrap();
            assert!(
                report.candidates.is_empty(),
                "A1: after close() the durable frontier (replay_after_wal_id={}) must cover every \
                 WAL object — a flush-only shutdown would leave the write WAL objects beyond it; \
                 got candidates {:?}",
                report.frontier,
                report.candidates,
            );

            // And the reopen still sees every key (close was lossless).
            let kv = SlateKv::open_local_settings(&dir, test_settings(None))
                .await
                .unwrap();
            assert_eq!(
                kv.get("project/acme").await.unwrap(),
                Some(b"seed".to_vec())
            );
            assert_eq!(
                kv.get("secret/acme/idp").await.unwrap(),
                Some(b"sealed".to_vec())
            );
            assert_eq!(
                kv.get("current/console").await.unwrap(),
                Some(b"deploy-9".to_vec())
            );
            KvStore::close(&kv).await.unwrap();
            eprintln!("A1 CLOSE-ADVANCES-FRONTIER OK");
        })
        .await;
    }

    /// **B1** — the DEFAULT cold open stays LOUD on the >10-byte version-0 torn tail (the
    /// coverage gap: the existing empty-tail test only injects a 0-byte tail), and the error names
    /// the repair. Mutation guarded: silently tolerating the torn tail on the default open would
    /// make this `Ok(...)`, failing the `is_err()` assertion.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk close→reopen; the CI `test (slatedb WAL recovery)` job runs it unignored"]
    async fn b1_default_open_is_loud_on_torn_version0_tail() {
        with_fresh_slatedb_dir("b1-loud", |dir| async move {
            {
                let kv = SlateKv::open_local_settings(
                    &dir,
                    test_settings(Some(Duration::from_millis(5))),
                )
                .await
                .unwrap();
                kv.put("project/acme", b"seed".to_vec()).await.unwrap();
                kv.flush().await.unwrap(); // WAL durable, frontier NOT advanced (no close)
            }
            // Inject a >10-byte version-0 torn object at max_id+1 — beyond the frontier, so it
            // lands in the reopen's WAL replay range and fails the default open.
            inject_torn_tail(&dir, max_wal_id(&dir) + 1);

            // DEFAULT open (no repair) must FAIL LOUD and name the repair. `repair = None` is the
            // identical default cold open; compactor + GC OFF (see `open_local_repair_test`) does
            // not affect torn-tail detection in WAL replay, and keeps this test on the stall-safe
            // profile shared by the rest of the suite.
            let msg = match open_local_repair_test(&dir, None).await {
                Ok(_) => panic!("B1: default cold open MUST fail loud on a torn version-0 tail"),
                Err(err) => err.to_string(),
            };
            assert!(
                msg.contains("boatramp kv repair") && msg.contains("BOATRAMP_KV_REPAIR"),
                "B1: the loud error must name the opt-in repair; got: {msg}"
            );
            eprintln!("B1 DEFAULT-LOUD-ON-TORN-TAIL OK");
        })
        .await;
    }

    /// **B2** — the repair recovers the store AND every committed key (projects / sites / **sealed
    /// secrets** / current pointers) survives. This is the load-bearing gate.
    ///
    /// Anti-hollow mutation: the guard is that the reopen after `--apply` returns the exact bytes
    /// for EVERY key, incl. the sealed secret. If the repair over-quarantined (dropped a readable
    /// WAL object holding an acked write) the reopen would miss a key and the assert fails; if it
    /// under-quarantined (left the torn tail) the reopen would fail to open at all.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk close→reopen; the CI `test (slatedb WAL recovery)` job runs it unignored"]
    async fn b2_repair_recovers_and_all_keys_survive() {
        with_fresh_slatedb_dir("b2-recover", |dir| async move {
            {
                let kv = SlateKv::open_local_settings(&dir, test_settings(Some(Duration::from_millis(5))))
                    .await
                    .unwrap();
                kv.write_batch(vec![
                    WriteOp::Put("project/acme".into(), b"seed".to_vec()),
                    WriteOp::Put("site/blog".into(), b"hash-1".to_vec()),
                    WriteOp::Put("secret/acme/idp".into(), b"sealed-oauth".to_vec()),
                    WriteOp::Put("current/console".into(), b"deploy-11".to_vec()),
                ])
                .await
                .unwrap();
                kv.flush().await.unwrap(); // real WAL objects, durable; frontier NOT advanced
            }
            // A torn version-0 tail beyond the readable WAL objects (the trailing tear).
            inject_torn_tail(&dir, max_wal_id(&dir) + 1);

            // Repair-then-open (the `serve --repair-wal` path). Compactor + GC OFF for the test
            // open (see `open_local_repair_test`): this test `close()`s the store below, and the
            // production profile's close-drain is the kv_slatedb stall. The repair runs before
            // `build()`, so key survival is unaffected.
            let kv = open_local_repair_test(&dir, Some(RepairMode::Apply))
                .await
                .expect("B2: repair-then-open must succeed after quarantining the torn trailing tail");

            // EVERY committed key must survive — especially the sealed secret.
            assert_eq!(kv.get("project/acme").await.unwrap(), Some(b"seed".to_vec()));
            assert_eq!(kv.get("site/blog").await.unwrap(), Some(b"hash-1".to_vec()));
            assert_eq!(
                kv.get("secret/acme/idp").await.unwrap(),
                Some(b"sealed-oauth".to_vec()),
                "B2: the sealed secret MUST survive the repair (the repair only touched the torn tail)"
            );
            assert_eq!(kv.get("current/console").await.unwrap(), Some(b"deploy-11".to_vec()));
            KvStore::close(&kv).await.unwrap();
            eprintln!("B2 REPAIR-RECOVERS-ALL-KEYS OK");
        })
        .await;
    }

    /// **B4 (beyond-frontier half)** — the repair NEVER quarantines a WAL object at or below the
    /// durable frontier. After a clean `close()` (frontier advanced past every WAL object), even
    /// injecting a torn object AT an at-or-below-frontier id leaves the dry-run with nothing to do
    /// beyond the frontier — the beyond-frontier filter excludes it. (The unreadable-manifest half
    /// of B4 is `wal_repair::tests::repair_refuses_when_the_manifest_is_unreadable`.)
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk close→reopen; the CI `test (slatedb WAL recovery)` job runs it unignored"]
    async fn b4_repair_never_touches_at_or_below_frontier() {
        with_fresh_slatedb_dir("b4-frontier", |dir| async move {
            {
                let kv = SlateKv::open_local_settings(
                    &dir,
                    test_settings(Some(Duration::from_millis(5))),
                )
                .await
                .unwrap();
                kv.write_batch(vec![
                    WriteOp::Put("project/acme".into(), b"seed".to_vec()),
                    WriteOp::Put("secret/acme/idp".into(), b"sealed".to_vec()),
                ])
                .await
                .unwrap();
                KvStore::close(&kv).await.unwrap(); // advances the frontier past every WAL object
            }
            let store = fs_store(&dir);
            let report = crate::wal_repair::repair_wal_tail(&store, "kv", RepairMode::DryRun)
                .await
                .unwrap();
            // The frontier now covers every WAL object, so the candidate set (strictly beyond it)
            // is empty and nothing is quarantined — the repair cannot touch acked-into-L0 data.
            assert!(
                report.candidates.is_empty() && report.quarantined.is_empty(),
                "B4: nothing at or below the durable frontier ({}) may be considered/quarantined; \
                 got candidates {:?}, quarantined {:?}",
                report.frontier,
                report.candidates,
                report.quarantined,
            );
            eprintln!("B4 BEYOND-FRONTIER-ONLY OK");
        })
        .await;
    }

    /// **B5** — quarantined bytes are preserved: the offending object is byte-identical under
    /// `wal-quarantine/{stamp}/` and ABSENT from `wal/` after `--apply`.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk close→reopen; the CI `test (slatedb WAL recovery)` job runs it unignored"]
    async fn b5_quarantined_bytes_preserved_and_removed_from_wal() {
        with_fresh_slatedb_dir("b5-bytes", |dir| async move {
            {
                let kv = SlateKv::open_local_settings(
                    &dir,
                    test_settings(Some(Duration::from_millis(5))),
                )
                .await
                .unwrap();
                kv.put("project/acme", b"seed".to_vec()).await.unwrap();
                kv.flush().await.unwrap();
            }
            let torn_id = max_wal_id(&dir) + 1;
            inject_torn_tail(&dir, torn_id);
            let torn_path = dir
                .join("kv")
                .join("wal")
                .join(format!("{torn_id:020}.sst"));
            let original_bytes = std::fs::read(&torn_path).unwrap();

            let store = fs_store(&dir);
            let report = crate::wal_repair::repair_wal_tail(&store, "kv", RepairMode::Apply)
                .await
                .unwrap();
            assert!(report.applied && report.quarantined == vec![torn_id]);

            // The TORN object's bytes are gone from wal/. The v0.9.0 post-quarantine verify
            // (`verify_opens`, C4) opens the store as a real writer to prove it boots; slatedb may
            // re-use the just-freed WAL id for a FRESH, VALID object, so the invariant is that the
            // torn BYTES are no longer at the path (preserved only in wal-quarantine/), not that the
            // path is absent. A same-bytes file still present would mean the delete never happened
            // (the real bug this guards).
            if let Ok(now) = std::fs::read(&torn_path) {
                assert_ne!(
                    now, original_bytes,
                    "B5: the torn object's bytes must be gone from wal/ (a fresh valid object at the \
                     reused id is fine; the torn bytes live only under wal-quarantine/)"
                );
            }
            // A byte-identical copy exists under wal-quarantine/<stamp>/.
            let qdir = dir.join("kv").join("wal-quarantine");
            let mut found = None;
            for stamp_entry in std::fs::read_dir(&qdir).unwrap().filter_map(Result::ok) {
                let candidate = stamp_entry.path().join(format!("{torn_id:020}.sst"));
                if candidate.exists() {
                    found = Some(candidate);
                }
            }
            let quarantined_path = found.expect("B5: a quarantine copy must exist");
            assert_eq!(
                std::fs::read(&quarantined_path).unwrap(),
                original_bytes,
                "B5: the quarantined object must be byte-identical to the original"
            );
            eprintln!("B5 QUARANTINED-BYTES-PRESERVED OK");
        })
        .await;
    }

    /// **B6** — dry-run purity: a `DryRun` mutates NOTHING (the torn object stays in `wal/`, no
    /// `wal-quarantine/` dir is created). Mutation guarded: a repair that copied/deleted under
    /// `DryRun` would leave the object gone from `wal/` and this asserts it is still there.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk close→reopen; the CI `test (slatedb WAL recovery)` job runs it unignored"]
    async fn b6_dry_run_mutates_nothing() {
        with_fresh_slatedb_dir("b6-dryrun", |dir| async move {
            {
                let kv = SlateKv::open_local_settings(
                    &dir,
                    test_settings(Some(Duration::from_millis(5))),
                )
                .await
                .unwrap();
                kv.put("project/acme", b"seed".to_vec()).await.unwrap();
                kv.flush().await.unwrap();
            }
            let torn_id = max_wal_id(&dir) + 1;
            inject_torn_tail(&dir, torn_id);
            let torn_path = dir
                .join("kv")
                .join("wal")
                .join(format!("{torn_id:020}.sst"));

            let store = fs_store(&dir);
            let report = crate::wal_repair::repair_wal_tail(&store, "kv", RepairMode::DryRun)
                .await
                .unwrap();
            // The plan identifies the tail…
            assert_eq!(
                report.quarantined,
                vec![torn_id],
                "B6: the dry-run still plans the tail"
            );
            assert!(!report.applied, "B6: a dry-run must report applied=false");
            // …but mutates NOTHING.
            assert!(
                torn_path.exists(),
                "B6: the torn object must still be in wal/ after a dry-run"
            );
            assert!(
                !dir.join("kv").join("wal-quarantine").exists(),
                "B6: a dry-run must not create the wal-quarantine/ dir"
            );
            eprintln!("B6 DRY-RUN-PURITY OK");
        })
        .await;
    }

    /// **B3 (store-backed)** — the trailing-only refusal over a REAL store: a torn object with a
    /// READABLE WAL object at a higher id (a mid-range gap) makes the repair REFUSE + fail loud,
    /// mutating nothing. This complements the pure-logic `plan_refuses_torn_below_readable_mid_range_gap`
    /// with an end-to-end store fixture. Anti-hollow mutation (in `plan_trailing_tail`): relaxing to
    /// "quarantine any torn" turns this refusal into a silent quarantine of the mid object → the acked
    /// data in the higher readable object is dropped, and this `MidRangeGap` assertion fails.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk close→reopen; the CI `test (slatedb WAL recovery)` job runs it unignored"]
    async fn b3_refuses_mid_range_gap_over_real_store() {
        with_fresh_slatedb_dir("b3-midgap", |dir| async move {
            {
                let kv = SlateKv::open_local_settings(
                    &dir,
                    test_settings(Some(Duration::from_millis(5))),
                )
                .await
                .unwrap();
                kv.put("project/acme", b"seed".to_vec()).await.unwrap();
                kv.flush().await.unwrap();
            }
            // Inject a torn object at max+1, THEN a readable-looking object at max+2 (a higher id).
            // The torn object is now MID-range (a readable object sits above it) → REFUSE.
            let top = max_wal_id(&dir);
            inject_torn_tail(&dir, top + 1);
            // A well-formed (version-1) object at the higher id — the "later acked data" that must
            // not be gapped. Footer bytes[0..8] = a valid metadata offset (<= size-10) so it passes
            // the C4 offset-sanity probe and reads Readable; bytes[8..10] = version 1 BE.
            let wal_dir = dir.join("kv").join("wal");
            let mut readable = vec![0xCDu8; 64];
            let n = readable.len();
            let meta_offset = (64u64 - 10) / 2;
            readable[n - 10..n - 2].copy_from_slice(&meta_offset.to_be_bytes());
            readable[n - 2..n].copy_from_slice(&1u16.to_be_bytes());
            std::fs::write(wal_dir.join(format!("{:020}.sst", top + 2)), &readable).unwrap();

            let store = fs_store(&dir);
            let err = crate::wal_repair::repair_wal_tail(&store, "kv", RepairMode::Apply)
                .await
                .expect_err("B3: a torn object below a readable one must REFUSE (mid-range gap)");
            assert!(
                matches!(err, crate::wal_repair::WalRepairError::MidRangeGap { .. }),
                "B3: got {err:?}"
            );
            // And it mutated nothing (the torn object is still in wal/, no quarantine dir).
            assert!(
                wal_dir.join(format!("{:020}.sst", top + 1)).exists(),
                "B3: a refused repair must not delete the torn object"
            );
            assert!(
                !dir.join("kv").join("wal-quarantine").exists(),
                "B3: a refused repair must not create a quarantine dir"
            );
            eprintln!("B3 MID-RANGE-GAP-REFUSAL OK");
        })
        .await;
    }

    /// **B7** — `await_durable` characterization guardrail: a durable `put` (the control-plane
    /// path awaits `await_durable()`) is genuinely durable — it survives a reopen with NO explicit
    /// `flush()` and NO `close()` between the write and the reopen. The whole repair's safety rests
    /// on this "await_durable = the write is in the WAL/durable" contract; a future slatedb bump
    /// that changed durable-seq semantics (making an awaited put non-durable, or advancing the
    /// frontier differently) trips this guardrail. Uses a SHARED `InMemory` store across both opens
    /// (so the reopen reads exactly what the first handle persisted) — deterministic, no timeout.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk close→reopen; the CI `test (slatedb WAL recovery)` job runs it unignored"]
    async fn b7_await_durable_write_survives_reopen_without_flush_or_close() {
        use slatedb::object_store::memory::InMemory;
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        {
            let kv = SlateKv::open_with(
                store.clone(),
                "kv",
                test_settings(Some(Duration::from_millis(5))),
            )
            .await
            .unwrap();
            // A durable `put` — the KvStore impl awaits `await_durable()` before returning. We then
            // DROP the handle with NO flush() and NO close(): only the await_durable contract makes
            // the write survive.
            kv.put("current/console", b"deploy-durable".to_vec())
                .await
                .unwrap();
            drop(kv);
        }
        // Reopen a fresh handle over the SAME store: the awaited write must be present.
        let reopened = SlateKv::open_with(store.clone(), "kv", test_settings(None))
            .await
            .expect("B7: reopen of a store with a durable-but-unclosed write must succeed");
        assert_eq!(
            reopened.get("current/console").await.unwrap(),
            Some(b"deploy-durable".to_vec()),
            "B7: an `await_durable` put MUST survive a reopen with no flush/close — if this fails, \
             a slatedb bump changed the durable-seq semantics the WAL repair relies on"
        );
        KvStore::close(&reopened).await.unwrap();
        eprintln!("B7 AWAIT-DURABLE-CHARACTERIZATION OK");
    }

    /// **Live** (ignored): open a control-plane SlateKv over Cloudflare R2, write,
    /// then close and reopen a fresh handle over the same R2 path and confirm the
    /// data survived — the durability contract a scale-to-zero container relies
    /// on. Needs `BR_R2_TEST_BUCKET` + `BR_R2_TEST_ENDPOINT` and ambient
    /// `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`.
    #[tokio::test]
    #[ignore = "needs live R2 credentials (BR_R2_TEST_BUCKET/ENDPOINT + AWS creds)"]
    async fn slatedb_over_r2_survives_reopen() {
        let Ok(bucket) = std::env::var("BR_R2_TEST_BUCKET") else {
            eprintln!("skipping: BR_R2_TEST_BUCKET not set");
            return;
        };
        let cfg = S3StoreConfig {
            bucket,
            endpoint: std::env::var("BR_R2_TEST_ENDPOINT").ok(),
            region: std::env::var("BR_R2_TEST_REGION").ok(),
            path_style: true,
        };
        let path = "boatramp-kv-livetest";
        let flush = Duration::from_millis(5);
        {
            let kv = SlateKv::open_s3_with_flush(&cfg, path, flush)
                .await
                .unwrap();
            kv.put("current/site", b"deploy-42".to_vec()).await.unwrap();
            assert_eq!(
                kv.get("current/site").await.unwrap(),
                Some(b"deploy-42".to_vec())
            );
            kv.close().await.unwrap();
        }
        // A fresh handle over the same R2 path must observe the persisted write.
        let kv = SlateKv::open_s3_with_flush(&cfg, path, flush)
            .await
            .unwrap();
        assert_eq!(
            kv.get("current/site").await.unwrap(),
            Some(b"deploy-42".to_vec())
        );
        kv.close().await.unwrap();
    }

    /// **KV-DATA-OBSERVABILITY GATE** — the offline compaction + GC lever actually reclaims PHYSICAL
    /// garbage, and the stats report the gap. Reproduces the 17.2 GB-ENOSPC incident shape in
    /// miniature: with the embedded compactor + GC OFF (and the L0 cap raised so overwrites pile up
    /// rather than back-pressure), 16 rounds of overwriting the same 24 keys — each `checkpoint()`
    /// freezing a fresh L0 SST — leave ~16 superseded L0 SSTs the manifest still references.
    /// [`kv_compact`] then full-merges them into ONE sorted run (the old L0s become UNREFERENCED
    /// garbage, still physically on disk), and [`kv_gc`] reclaims it.
    ///
    /// Anti-hollow: it asserts REAL byte-level movement on disk — the reclaimable delta
    /// (physical − logical) DOMINATES the live set after the merge and collapses toward 0 after GC,
    /// and the physical total drops to within a small multiple of logical. A no-op compaction/GC or
    /// a stats function that returned a constant would fail these. Runs WITHOUT Docker (SlateDB is
    /// embedded). On-disk close/reopen ⇒ `#[ignore]`d for the static-musl harness; run unignored on
    /// the host toolchain (`cargo test -p boatramp-storage --features slatedb compact_gc -- --ignored`).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk compaction/GC; run unignored on the host toolchain"]
    async fn offline_compact_gc_reclaims_superseded_sst_garbage() {
        with_fresh_slatedb_dir("compact-gc-reclaim", |dir| async move {
            // 1. GENERATE GARBAGE: compactor + GC OFF, L0 caps raised so overwrites pile up L0 SSTs
            //    instead of back-pressuring. One checkpoint-freeze per round ⇒ one L0 SST + a new
            //    manifest version — the high checkpoint-per-write churn the incident hit.
            // `test_settings` already turns the compactor + GC OFF and sets a low flush interval; raise
            // the L0 caps so overwrites pile up L0 SSTs instead of back-pressuring (compactor is off).
            let mut settings = test_settings(Some(Duration::from_millis(5)));
            settings.l0_max_ssts = 100_000;
            settings.l0_max_ssts_per_key = 100_000;

            const KEYS: usize = 24;
            const ROUNDS: usize = 16;
            {
                let kv = SlateKv::open_local_settings(&dir, settings).await.unwrap();
                for round in 0..ROUNDS {
                    for k in 0..KEYS {
                        // A fresh ~1.5 KiB value each round ⇒ every prior version is superseded.
                        let val = vec![(round as u8).wrapping_add(k as u8); 1536];
                        kv.put(&format!("current/site-{k:03}"), val).await.unwrap();
                    }
                    // Exercise deletes (tombstones) too — the ask's "write + overwrite/delete".
                    if round % 4 == 3 {
                        kv.delete(&format!("current/site-{round:03}")).await.unwrap();
                    }
                    kv.checkpoint().await.unwrap();
                }
                KvStore::close(&kv).await.unwrap();
            }

            let store = fs_store(&dir);
            let root = "kv";

            // 2. COMPACT (full merge, no GC yet): the superseded L0 SSTs merge into ONE sorted run;
            //    the old L0 inputs become UNREFERENCED garbage still physically on disk.
            let outcome = kv_compact(&store, root, Duration::from_secs(15)).await.unwrap();
            assert!(
                outcome.runs_before >= 2,
                "expected ≥2 runs of garbage to merge; got {outcome:?}"
            );
            assert!(
                outcome.merged && outcome.runs_after == 1,
                "the full merge must land into a single sorted run; got {outcome:?}"
            );

            let phys_pre_gc = kv_physical_stats(&store, root).await.unwrap();
            let logi_pre_gc = kv_logical_stats(&store, root).await.unwrap();
            let reclaimable_pre = phys_pre_gc.total_bytes.saturating_sub(logi_pre_gc.live_bytes);
            // The superseded L0 SSTs (plus old manifests / WAL) are now unreferenced: a large delta
            // that DOMINATES the (deduplicated, single-run) live set.
            assert!(
                reclaimable_pre > logi_pre_gc.live_bytes,
                "post-merge reclaimable garbage ({reclaimable_pre} B) must dominate the live set \
                 ({} B); phys={phys_pre_gc:?} logi={logi_pre_gc:?}",
                logi_pre_gc.live_bytes,
            );

            // 3. GC (apply, min_age 0) reclaims the unreferenced garbage. Its apply path also drops
            //    the compactor's 15-min protective checkpoint that pins the pre-merge manifest + old
            //    L0 SSTs (safe offline — no in-flight reader scans), without which the just-superseded
            //    SSTs would survive GC for 15 minutes.
            let gc = kv_gc(&store, root, false, Duration::ZERO).await.unwrap();
            assert!(
                gc.dropped_checkpoints >= 1,
                "GC apply must drop the compactor's protective checkpoint; got {gc:?}"
            );

            let phys_post = kv_physical_stats(&store, root).await.unwrap();
            let logi_post = kv_logical_stats(&store, root).await.unwrap();
            let reclaimable_post = phys_post.total_bytes.saturating_sub(logi_post.live_bytes);

            // REAL shrink: physical dropped by more than half and now sits near logical.
            assert!(
                phys_post.total_bytes < phys_pre_gc.total_bytes / 2,
                "GC must reclaim a large fraction of the physical footprint: {} B → {} B",
                phys_pre_gc.total_bytes,
                phys_post.total_bytes,
            );
            assert!(
                reclaimable_post.saturating_mul(4) < reclaimable_pre,
                "post-GC reclaimable ({reclaimable_post} B) must be far below pre-GC \
                 ({reclaimable_pre} B)",
            );
            assert!(
                phys_post.total_bytes <= logi_post.live_bytes.saturating_mul(3) + 64 * 1024,
                "post-GC physical ({} B) should sit near logical ({} B); phys={phys_post:?}",
                phys_post.total_bytes,
                logi_post.live_bytes,
            );

            // Compaction + GC is lossless for live keys.
            let kv = SlateKv::open_local_settings(&dir, test_settings(None))
                .await
                .unwrap();
            assert!(
                kv.get("current/site-000").await.unwrap().is_some(),
                "a live key must survive compaction + GC"
            );
            KvStore::close(&kv).await.unwrap();

            eprintln!(
                "KV COMPACT+GC RECLAIM OK: physical {} → {} B (logical {} B); reclaimable {} → {} B",
                phys_pre_gc.total_bytes,
                phys_post.total_bytes,
                logi_post.live_bytes,
                reclaimable_pre,
                reclaimable_post,
            );
        })
        .await;
    }

    /// The `manifest/` subdir object count + bytes from a physical-stats walk (0 if absent).
    async fn manifest_dir(store: &Arc<dyn ObjectStore>, root: &str) -> KvDirStat {
        kv_physical_stats(store, root)
            .await
            .unwrap()
            .dirs
            .into_iter()
            .find(|d| d.name == "manifest")
            .unwrap_or(KvDirStat {
                name: "manifest".into(),
                objects: 0,
                bytes: 0,
            })
    }

    /// GATE (durable fix — reproduces the PROD leak + proves the online fix). With the compactor +
    /// GC OFF — exactly the prod state once the unsupervised embedded GC task has died — every
    /// `checkpoint()` freeze writes a NEW manifest version that nothing prunes, so `manifest/` grows
    /// unbounded (the 16.5 GB incident in miniature). [`kv_gc_online`] — a plain `run_gc_once`, NO
    /// checkpoint-drop and NO compaction — then reclaims the stale manifest versions down toward the
    /// single live one, and the store reopens with every key intact (the online GC only deletes
    /// manifests the latest no longer references; the live L0 SSTs are untouched → lossless).
    ///
    /// Anti-hollow: it asserts the failure shape FIRST (≥N accumulated manifests) so a no-op GC would
    /// fail the reclaim assertion, and REAL byte/object movement after. On-disk close/reopen ⇒
    /// `#[ignore]`d for the static-musl harness; run unignored on the host toolchain
    /// (`cargo test -p boatramp-storage --features slatedb online_gc -- --ignored`).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk GC; run unignored on the host toolchain"]
    async fn online_gc_reclaims_stale_manifests_without_checkpoint_drop() {
        with_fresh_slatedb_dir("online-gc-manifests", |dir| async move {
            // Compactor + GC OFF (test_settings). Raise the L0 caps so the per-round L0 SSTs pile up
            // instead of back-pressuring `put` (with the compactor off nothing would drain them).
            let mut settings = test_settings(Some(Duration::from_millis(5)));
            settings.l0_max_ssts = 100_000;
            settings.l0_max_ssts_per_key = 100_000;
            const ROUNDS: usize = 20;
            {
                let kv = SlateKv::open_local_settings(&dir, settings).await.unwrap();
                for round in 0..ROUNDS {
                    kv.put(
                        &format!("current/site-{:03}", round % 8),
                        vec![round as u8; 256],
                    )
                    .await
                    .unwrap();
                    // Each freeze writes a fresh manifest version; with GC off they pile up.
                    kv.checkpoint().await.unwrap();
                }
                KvStore::close(&kv).await.unwrap();
            }

            let store = fs_store(&dir);
            let root = "kv";

            // FAILURE SHAPE: many manifest versions accumulated, nothing pruned them.
            let man_pre = manifest_dir(&store, root).await;
            assert!(
                man_pre.objects >= 12,
                "expected many accumulated manifest versions (the leak) over {ROUNDS} rounds; \
                 got {man_pre:?}"
            );

            // THE FIX: a plain online GC (no checkpoint-drop, no compaction) reclaims them.
            kv_gc_online(&store, root, Duration::ZERO).await.unwrap();

            let man_post = manifest_dir(&store, root).await;
            assert!(
                man_post.objects >= 1,
                "the latest manifest is always kept; got {man_post:?}"
            );
            assert!(
                man_post.objects * 2 <= man_pre.objects,
                "online GC must reclaim the stale manifests: {} → {} objects",
                man_pre.objects,
                man_post.objects
            );
            assert!(
                man_post.bytes < man_pre.bytes / 2,
                "manifest bytes must drop by more than half: {} → {} B",
                man_pre.bytes,
                man_post.bytes
            );

            // LOSSLESS: the live data (referenced L0 SSTs) was untouched — every key reopens intact.
            let kv = SlateKv::open_local_settings(&dir, test_settings(None))
                .await
                .unwrap();
            for site in 0..8usize {
                assert!(
                    kv.get(&format!("current/site-{site:03}"))
                        .await
                        .unwrap()
                        .is_some(),
                    "live key site-{site:03} must survive the manifest GC"
                );
            }
            KvStore::close(&kv).await.unwrap();

            eprintln!(
                "KV ONLINE-GC MANIFEST RECLAIM OK: manifest {} → {} objects ({} → {} B)",
                man_pre.objects, man_post.objects, man_pre.bytes, man_post.bytes
            );
        })
        .await;
    }

    /// GATE (reproduces the PROD leak that v0.33.0 shipped —
    /// `boatramp-kv-compact-manifest-gc-gap.md`). The existing test above runs GC exactly ONCE, which
    /// on a local filesystem takes SlateDB's boundary `PutMode::Create` path and succeeds — so it never
    /// caught the real bug. In prod, GC always runs a SECOND+ time: once a `gc/manifest.boundary` file
    /// exists, SlateDB's manifest + compactions GC advance it via `PutMode::Update`, which
    /// `object_store`'s `LocalFileSystem` returns `NotImplemented` for; that error aborts `collect()`
    /// BEFORE the delete pass and SlateDB SWALLOWS it — so every later GC silently deletes ZERO
    /// manifests (the 202k-object / 16.8 GiB backlog that `kv compact --apply` "reclaimed" 5.7 MiB of).
    ///
    /// This runs the reclaim TWICE — the 2nd run is the one prod always hit — and asserts the 2nd run
    /// STILL collapses `manifest/`. With the bug the 2nd GC reclaims nothing (assertion fails); with the
    /// fix (`boundary_files_enabled: false`, so the delete pass never depends on the broken Update
    /// path) both runs reclaim. Exercises the OFFLINE `kv compact --apply` GC (`kv_gc`, min_age=0,
    /// checkpoint-drop); the online `kv_gc_online` shares the same `gc_options`, so the fix covers both.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk GC; run unignored on the host toolchain"]
    async fn compact_gc_reclaims_manifests_on_the_second_run_local_fs() {
        with_fresh_slatedb_dir("compact-gc-second-run", |dir| async move {
            // Compactor + GC OFF; raised L0 caps so per-round SSTs pile up (nothing drains L0).
            let mk = || {
                let mut s = test_settings(Some(Duration::from_millis(5)));
                s.l0_max_ssts = 100_000;
                s.l0_max_ssts_per_key = 100_000;
                s
            };
            const ROUNDS: usize = 20;
            let churn = |dir: std::path::PathBuf, tag: u8| async move {
                let kv = SlateKv::open_local_settings(&dir, mk()).await.unwrap();
                for round in 0..ROUNDS {
                    kv.put(
                        &format!("current/site-{:03}", round % 8),
                        vec![tag.wrapping_add(round as u8); 256],
                    )
                    .await
                    .unwrap();
                    kv.checkpoint().await.unwrap(); // each freeze writes a fresh manifest version
                }
                KvStore::close(&kv).await.unwrap();
            };

            // Round 1: churn manifests, then the FIRST offline reclaim (this is the run that worked in
            // the old test — it takes the boundary Create path under the bug).
            churn(dir.clone(), 0).await;
            let store = fs_store(&dir);
            let root = "kv";
            let pre1 = manifest_dir(&store, root).await;
            assert!(pre1.objects >= 12, "leak shape (round 1): {pre1:?}");
            kv_gc(&store, root, false, Duration::ZERO).await.unwrap();
            let mid = manifest_dir(&store, root).await;
            assert!(
                mid.objects * 2 <= pre1.objects,
                "first reclaim must shrink manifest/: {} → {}",
                pre1.objects,
                mid.objects
            );

            // Round 2: churn a SECOND batch, then reclaim AGAIN — the run prod always reached.
            churn(dir.clone(), 100).await;
            let pre2 = manifest_dir(&store, root).await;
            assert!(pre2.objects >= 12, "leak shape (round 2): {pre2:?}");
            kv_gc(&store, root, false, Duration::ZERO).await.unwrap();
            let post = manifest_dir(&store, root).await;
            assert!(
                post.objects * 2 <= pre2.objects,
                "REGRESSION: the SECOND reclaim must still shrink manifest/ (prod left all 202k here): \
                 {} → {} objects",
                pre2.objects,
                post.objects
            );
            assert!(
                post.bytes < pre2.bytes / 2,
                "second reclaim must drop manifest bytes by more than half: {} → {} B",
                pre2.bytes,
                post.bytes
            );

            // LOSSLESS: the live data survives both reclaims.
            let kv = SlateKv::open_local_settings(&dir, test_settings(None))
                .await
                .unwrap();
            for site in 0..8usize {
                assert!(
                    kv.get(&format!("current/site-{site:03}"))
                        .await
                        .unwrap()
                        .is_some(),
                    "live key site-{site:03} must survive repeated manifest GC"
                );
            }
            KvStore::close(&kv).await.unwrap();
            eprintln!(
                "KV COMPACT-GC SECOND-RUN RECLAIM OK: round-2 manifest {} → {} objects",
                pre2.objects, post.objects
            );
        })
        .await;
    }

    /// GATE (online safety — the daemon use). The periodic GC runs against the daemon's OWN live
    /// store while it is still serving. This opens a writer, piles up manifests, then runs
    /// [`kv_gc_online`] against the SAME store WHILE the writer is open, and asserts the writer is
    /// undisturbed (prior reads still resolve, new writes still commit) AND stale manifests were
    /// reclaimed — i.e. the GC is non-fencing and never deletes a manifest the live writer needs.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk GC; run unignored on the host toolchain"]
    async fn online_gc_is_safe_concurrent_with_a_live_writer() {
        with_fresh_slatedb_dir("online-gc-live", |dir| async move {
            // Compactor + GC OFF; raise the L0 caps so the per-round SSTs pile up without
            // back-pressuring `put` (nothing drains L0 with the compactor off).
            let mut settings = test_settings(Some(Duration::from_millis(5)));
            settings.l0_max_ssts = 100_000;
            settings.l0_max_ssts_per_key = 100_000;
            let kv = SlateKv::open_local_settings(&dir, settings).await.unwrap();
            for round in 0..20usize {
                kv.put(&format!("k/{}", round % 8), vec![round as u8; 256])
                    .await
                    .unwrap();
                kv.checkpoint().await.unwrap();
            }

            let store = fs_store(&dir);
            let man_pre = manifest_dir(&store, "kv").await;
            assert!(
                man_pre.objects >= 12,
                "expected accumulated manifests; got {man_pre:?}"
            );

            // Reclaim WHILE the writer is open + serving.
            kv_gc_online(&store, "kv", Duration::ZERO).await.unwrap();

            // The live writer is undisturbed — prior reads resolve, new writes commit.
            assert!(
                kv.get("k/0").await.unwrap().is_some(),
                "a concurrent online GC must not disturb the live writer's reads"
            );
            kv.put("k/after-gc", vec![1, 2, 3]).await.unwrap();
            kv.checkpoint().await.unwrap();
            assert_eq!(
                kv.get("k/after-gc").await.unwrap(),
                Some(vec![1, 2, 3]),
                "the writer keeps committing after a concurrent GC"
            );

            let man_post = manifest_dir(&store, "kv").await;
            assert!(
                man_post.objects < man_pre.objects,
                "online GC reclaimed stale manifests even with a live writer: {} → {}",
                man_pre.objects,
                man_post.objects
            );
            KvStore::close(&kv).await.unwrap();
        })
        .await;
    }

    /// GATE (durable-fix WIRING — distinct from the reclaim gates above, which call [`kv_gc_online`]
    /// DIRECTLY). This exercises the NEW seam the daemon actually uses: the
    /// [`KvStore::maintenance_gc`] OVERRIDE on `SlateKv`, which must (a) be WRITER-GATED — a reader
    /// replica is a no-op, never deleting from a store it does not own — and (b) reclaim via the
    /// RETAINED `store` + `root` fields (a wiring bug there would pass every direct-primitive gate yet
    /// break the daemon). The supervised loop calls exactly this method, so this proves the end-to-end
    /// wiring. Anti-hollow: asserts the leak shape FIRST, then real manifest reclaim through the trait.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "on-disk GC; run unignored on the host toolchain"]
    async fn maintenance_gc_override_is_writer_gated_and_reclaims_via_retained_store() {
        with_fresh_slatedb_dir("maintenance-gc-override", |dir| async move {
            // Compactor + GC OFF; raise the L0 caps so the per-round SSTs pile up without
            // back-pressuring `put` (nothing drains L0 with the compactor off).
            let mut settings = test_settings(Some(Duration::from_millis(5)));
            settings.l0_max_ssts = 100_000;
            settings.l0_max_ssts_per_key = 100_000;
            let kv = SlateKv::open_local_settings(&dir, settings).await.unwrap();
            for round in 0..20usize {
                kv.put(&format!("current/site-{:03}", round % 8), vec![round as u8; 256])
                    .await
                    .unwrap();
                kv.checkpoint().await.unwrap();
            }

            let store = fs_store(&dir);
            let man_pre = manifest_dir(&store, "kv").await;
            assert!(
                man_pre.objects >= 12,
                "expected accumulated manifests (the leak); got {man_pre:?}"
            );

            // (b) The WRITER's trait override reclaims — through the retained `self.store`/`self.root`,
            // NOT a re-opened store or an externally-threaded object store. `Duration::ZERO` so the
            // test's just-written objects are all eligible (there are no concurrent readers here).
            KvStore::maintenance_gc(&kv, Duration::ZERO).await.unwrap();
            let man_post = manifest_dir(&store, "kv").await;
            assert!(
                man_post.objects < man_pre.objects,
                "the SlateKv maintenance_gc override must reclaim stale manifests via its retained \
                 store+root: {} → {}",
                man_pre.objects,
                man_post.objects
            );

            // Live writer undisturbed — every key still resolves after the self-GC (lossless).
            assert!(
                kv.get("current/site-000").await.unwrap().is_some(),
                "a live key must survive the writer's own maintenance GC"
            );
            KvStore::close(&kv).await.unwrap();

            // (a) A READER replica's override is a NO-OP: it returns Ok and deletes nothing (the
            // manifest count is unchanged by the reader call).
            let reader = SlateKv::open_local_reader(&dir).await.unwrap();
            let before = manifest_dir(&store, "kv").await;
            KvStore::maintenance_gc(&reader, Duration::ZERO).await.unwrap();
            let after = manifest_dir(&store, "kv").await;
            assert_eq!(
                after.objects, before.objects,
                "a reader replica's maintenance_gc must be a no-op (reclamation is the writer's job)"
            );
            KvStore::close(&reader).await.unwrap();
        })
        .await;
    }
}
