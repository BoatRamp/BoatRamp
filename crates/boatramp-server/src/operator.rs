//! The operator / metrics endpoints: consumer + DLQ queue health, the dead-letter
//! redrive/purge actions, the operator log tail (poll + SSE), and the Prometheus
//! `/metrics` scrape. All handler-runtime introspection, so the whole module is
//! `handlers`-gated; it pulls the serve-pipeline scope in via `use super::*`.

use super::*;
#[cfg(feature = "handlers")]
use boatramp_core::project::ProjectRef;

#[cfg(feature = "handlers")]
impl HandlerRuntimeInner {
    /// Live SSE connection count attributable to `site` — its live scope plus
    /// any preview/alias sub-scopes (`{site}/…`).
    fn stream_connections_for_site(&self, site: &str) -> usize {
        let counts = self.stream_ip_counts.lock().unwrap();
        let sub_prefix = format!("{site}/");
        counts
            .iter()
            .filter(|((scope, _), _)| scope == site || scope.starts_with(&sub_prefix))
            .map(|(_, n)| *n as usize)
            .sum()
    }
}

/// One consumer's queue health for the operator view.
#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct ConsumerStat {
    /// The deployment scope the consumer runs under (site, or `{site}/{alias}`).
    scope: String,
    /// The consumer's declared (scope-relative) topic.
    topic: String,
    /// Messages still queued (claimable or leased) — the consumer lag.
    backlog: usize,
    /// Messages parked in the dead-letter store (exhausted retries).
    dead_letters: usize,
    /// In-flight (leased-but-unacked) messages — a subset of `backlog`. Lets an operator tell
    /// "queued and draining" from "queued and wedged". (Additive; older clients ignore it.)
    in_flight: usize,
    /// Age in ms of the oldest still-pending message (the work-queue frontier), or `null` if empty
    /// — "how stale is my backlog". (Additive.)
    #[serde(skip_serializing_if = "Option::is_none")]
    oldest_pending_ms: Option<u64>,
    /// For a fan-out (grouped) consumer: retained messages this group has not yet leased ("who's
    /// lagging"). `0` for the default work-queue (there `backlog` is the lag). (Additive.)
    lag: usize,
    /// Which node currently DRAINS this topic (event-driven delivery, B15) — so `stats` answers
    /// "which node owns delivery for this topic". Single-node: this one node (or omitted). In a
    /// sharded cluster (Phase D) it is the topic's shard owner; a `null`/absent owner + rising
    /// backlog is the shard-gap diagnostic (B16). (Additive.)
    #[serde(skip_serializing_if = "Option::is_none")]
    owning_node: Option<String>,
}

/// The delivery-plane block on the operator response (B14/B16): ready-set size, due-heap depth,
/// last-rebuild age, and this node's delivery identity — so "why is a topic backed up" is answerable
/// from `stats` with no server logs. Absent when the backend has no ready-set (a poll-only backend).
#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct DeliveryStatsWire {
    /// Topics currently flagged with claimable work (the drainer's work list). `0` = idle.
    ready_set_size: usize,
    /// Leased messages this node tracks for lease-expiry redelivery (the due-heap depth).
    due_heap_depth: usize,
    /// Ms since this node last completed a ready-set rebuild; `null` = not yet since start. A stale
    /// age + rising backlog is the "reconcile wedged" signal.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_rebuild_age_ms: Option<u64>,
    /// This node's delivery identity (the `owning_node` a consumer maps to on a single node).
    #[serde(skip_serializing_if = "String::is_empty")]
    this_node: String,
}

/// The `/_boatramp/handlers` operator response: per-`(trigger, route)`
/// invocation stats, per-consumer queue health, and the live stream count.
#[cfg(feature = "handlers")]
#[derive(Serialize, Default)]
struct OperatorStats {
    handlers: Vec<metrics::HandlerStat>,
    consumers: Vec<ConsumerStat>,
    stream_connections: usize,
    /// The delivery-plane health block (B14) — `None` on a backend without a ready-set.
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery: Option<DeliveryStatsWire>,
    /// The async-lane shard block (B10/B14/B15): which functions THIS node drains + the safety-net-only
    /// drain counter. `None` on a no-runtime build. Node-scoped (not site-scoped) — a function is a
    /// top-level, project-scoped entity, so the same block appears whichever site's stats are queried.
    #[serde(skip_serializing_if = "Option::is_none")]
    async_shards: Option<crate::AsyncShardStats>,
    /// Orphaned ready topics (v0.7.1): concrete topics with claimable work that NO active consumer
    /// subscription covers (exact OR `{tenant}`-match), keyed topic -> claimable count — the single
    /// signal for a declared-but-un-routable consumer / a producer with no consumer. Node-scoped
    /// (like `async_shards`): the scheduler's maintenance pass computes it fleet-wide, so it appears
    /// whichever site's stats are queried. Empty (omitted) in the healthy steady state.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    orphaned: std::collections::BTreeMap<String, u64>,
}

/// Authenticated per-site operator stats (`site:<site>` scope via the API auth
/// middleware). Reports handler invocation counters, consumer backlog +
/// dead-letter counts across the site's active deployments, and live SSE
/// connections.
#[cfg(feature = "handlers")]
pub(super) async fn operator_handler_stats(
    State(deploy): State<DeployStore>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Path(site): Path<String>,
) -> Response {
    let Some(inner) = handlers.inner.as_ref() else {
        // Handlers compiled in but no runtime configured: empty stats.
        return Json(OperatorStats::default()).into_response();
    };
    let handler_stats = inner.metrics.snapshot_site(&site);
    let mut consumers = Vec::new();
    // The delivery-plane block (B14/B16): this node's ready-set/due-heap/rebuild-age view + its
    // delivery identity. `None` when the backend has no ready-set (a poll-only backend reports no
    // block rather than a fabricated zero — the `Unsupported` default). The `owning_node` stamped on
    // each consumer below is this same `this_node` (single node / Phase A: this node drains all).
    let mut delivery = None;
    let mut owning_node = None;
    if let Some(messaging) = &inner.messaging {
        if let Ok(stats) = messaging.delivery_stats("").await {
            owning_node = (!stats.this_node.is_empty()).then(|| stats.this_node.clone());
            delivery = Some(DeliveryStatsWire {
                ready_set_size: stats.ready_set_size,
                due_heap_depth: stats.due_heap_depth,
                last_rebuild_age_ms: stats.last_rebuild_age_ms,
                this_node: stats.this_node,
            });
        }
        match collect_consumer_stats(&deploy, messaging.as_ref(), &site, owning_node.as_deref())
            .await
        {
            Ok(stats) => consumers = stats,
            Err(err) => return deploy_error_response(err),
        }
    }
    // The async-lane shard block (B10): which functions this node drains + the shard-gap counter.
    let async_shards = handlers.async_shard_stats(&deploy).await;
    Json(OperatorStats {
        handlers: handler_stats,
        consumers,
        stream_connections: inner.stream_connections_for_site(&site),
        delivery,
        async_shards,
        // Orphaned-work signal (v0.7.1): the scheduler's maintenance pass populates this fleet-wide.
        orphaned: inner.metrics.orphaned_topics(),
    })
    .into_response()
}

/// Node-global wasm **instance-lifecycle + memory** stats (an instance-observability request):
/// per-lane warm-hit / cold-miss / eviction / instantiation counters + compile & instantiate
/// durations, the live warm set + capacity, in-flight vs ceiling, and process RSS vs the per-instance
/// limit — so an operator can see, from DATA, whether components stay warm (and why not) and whether a
/// slow request paid a cold compile. Read-only; the authz table gates `/api/instance-stats`
/// `System·Read` (a NODE-global read — the engine is shared across every site/project, so this is
/// deliberately not a per-site endpoint). `handlers: false` when no runtime is configured.
#[cfg(feature = "handlers")]
pub(super) async fn node_instance_stats(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
) -> Response {
    match handlers.instance_stats() {
        Some(stats) => {
            // Additively merge the node `/data` filesystem headroom + per-category composition
            // (a node-health-alerting + kv-data-observability request): console back-compat preserved
            // — existing fields are unchanged and the new `data_*` keys + `data_breakdown` object are
            // ignored by older clients; `boatramp stats --instances` (a raw-Value passthrough) surfaces
            // them automatically.
            let mut v = serde_json::to_value(&stats).unwrap_or_else(|_| serde_json::json!({}));
            if let (Some(obj), Some(dir)) = (v.as_object_mut(), handlers.data_dir()) {
                merge_data_usage(obj, dir).await;
            }
            Json(v).into_response()
        }
        None => Json(serde_json::json!({ "handlers": false })).into_response(),
    }
}

/// `/data` filesystem headroom for the node's data volume (SlateDB KV + managed PGDATA + secrets KEK).
/// THE signal the disk-full incident needed: a silently-100%-full `/data` stopped managed PG from
/// creating its sandbox, failing every DB-backed request with no alert.
#[cfg(feature = "handlers")]
pub(super) struct DataFsUsage {
    bytes_total: u64,
    bytes_used: u64,
    used_pct: f64,
}

#[cfg(feature = "handlers")]
impl DataFsUsage {
    /// Insert the flat `data_bytes_total` / `data_bytes_used` / `data_used_pct` keys into `obj`
    /// (`used_pct` rounded to 2 dp; `null` only if non-finite).
    fn merge_into(&self, obj: &mut serde_json::Map<String, serde_json::Value>) {
        obj.insert("data_bytes_total".into(), self.bytes_total.into());
        obj.insert("data_bytes_used".into(), self.bytes_used.into());
        obj.insert(
            "data_used_pct".into(),
            serde_json::Number::from_f64((self.used_pct * 100.0).round() / 100.0)
                .map_or(serde_json::Value::Null, serde_json::Value::Number),
        );
    }
}

/// Read `/data` usage via POSIX `libc::statvfs` (any unix — Linux prod + macOS dev). `None` on a
/// non-unix target or on ANY statvfs error — never panics. `used_pct` = (total − free)/total, i.e.
/// "how full the disk is" (what the disk-full alert cares about), not df's reserved-block-excluding
/// Use%. The `as u64` casts are width-safe across platforms (`fsblkcnt_t` is u32 or u64).
#[cfg(all(feature = "handlers", unix))]
pub(super) fn data_fs_usage(dir: &std::path::Path) -> Option<DataFsUsage> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: a zeroed `statvfs` is a valid initial state; `path` is a valid NUL-terminated C string;
    // `statvfs` only reads `path` and writes `stat`.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let frsize = stat.f_frsize as u64;
    let bytes_total = frsize.checked_mul(stat.f_blocks as u64)?;
    let bytes_free = frsize.checked_mul(stat.f_bfree as u64)?;
    let bytes_used = bytes_total.saturating_sub(bytes_free);
    let used_pct = if bytes_total > 0 {
        bytes_used as f64 / bytes_total as f64 * 100.0
    } else {
        0.0
    };
    Some(DataFsUsage {
        bytes_total,
        bytes_used,
        used_pct,
    })
}

#[cfg(all(feature = "handlers", not(unix)))]
pub(super) fn data_fs_usage(_dir: &std::path::Path) -> Option<DataFsUsage> {
    None
}

/// Merge the `/data` usage signals into a node-global response object: the flat statvfs keys
/// (`data_bytes_total` / `data_bytes_used` / `data_used_pct`, console back-compat — see
/// [`DataFsUsage::merge_into`]) PLUS the additive `data_breakdown` per-category object (the
/// disk-full incident's missing "WHICH subtree is eating /data" signal). Both are best-effort: a
/// statvfs error drops only the flat keys, an unreadable data dir drops only the breakdown, and an
/// older client that knows neither key is unaffected. Used by BOTH `/api/node-health` and
/// `/api/instance-stats`, so the two surfaces report the same composition.
/// How long a computed `/data` composition breakdown is reused before a fresh walk. The headroom
/// signal does not need per-request freshness, and these endpoints are polled by the console
/// monitoring UI — on the very-large store this feature targets a per-request full tree walk would
/// stall a worker on every poll, so cache it briefly.
#[cfg(feature = "handlers")]
const DATA_BREAKDOWN_TTL: std::time::Duration = std::time::Duration::from_secs(60);

/// The cached `/data` breakdown payload: when it was computed, for which data dir, and the
/// per-category byte map. Aliased to keep the cache static's type under clippy's complexity bar.
#[cfg(feature = "handlers")]
type CachedDataBreakdown = (
    std::time::Instant,
    std::path::PathBuf,
    serde_json::Map<String, serde_json::Value>,
);

/// Process-global cache of the last `/data` breakdown. The node has a single data dir, but the dir
/// is part of the key so a path change invalidates the entry.
#[cfg(feature = "handlers")]
static DATA_BREAKDOWN_CACHE: std::sync::OnceLock<std::sync::Mutex<Option<CachedDataBreakdown>>> =
    std::sync::OnceLock::new();

/// The `/data` per-category breakdown, cached for [`DATA_BREAKDOWN_TTL`] and computed OFF the async
/// worker. [`data_dir_breakdown`] is a blocking recursive `std::fs` walk that can take seconds on a
/// multi-gigabyte / many-object store (exactly the store node-health is polled against during a
/// disk-full incident), so running it inline on a tokio worker would stall the runtime; `spawn_blocking`
/// keeps it off the async threads and the TTL keeps frequent polls from re-walking.
#[cfg(feature = "handlers")]
async fn cached_data_breakdown(
    dir: &std::path::Path,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let cache = DATA_BREAKDOWN_CACHE.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some((at, cached_dir, map)) = guard.as_ref()
        && cached_dir == dir
        && at.elapsed() < DATA_BREAKDOWN_TTL
    {
        return Some(map.clone());
    }
    let owned = dir.to_path_buf();
    let computed = tokio::task::spawn_blocking(move || data_dir_breakdown(&owned))
        .await
        .ok()
        .flatten()?;
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((
            std::time::Instant::now(),
            dir.to_path_buf(),
            computed.clone(),
        ));
    }
    Some(computed)
}

#[cfg(feature = "handlers")]
async fn merge_data_usage(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    dir: &std::path::Path,
) {
    if let Some(fs) = data_fs_usage(dir) {
        fs.merge_into(obj);
    }
    if let Some(breakdown) = cached_data_breakdown(dir).await {
        obj.insert(
            "data_breakdown".into(),
            serde_json::Value::Object(breakdown),
        );
    }
}

/// `du`-style per-category byte totals of the node's data dir: one entry per TOP-LEVEL subdirectory
/// (`kv-slate`, `blobs`, `handlers-sql` + the managed-PG PGDATA, `wasmtime-cache`, `.cache`,
/// `secrets`, `mesh`/`raft`, `compute`, any `kv-slate.crashed-*`, …), keyed by the subdir name with
/// its recursive byte total. THE signal the 17.2 GB ENOSPC incident lacked: the flat `data_used_pct`
/// said "/data is full" but not that `kv-slate/` was 87% of it. Pure read-only (never deletes); the
/// per-file detail is summed away so the walk is bounded to top-level-subdir totals (an on-demand
/// admin read). `None` when the data dir cannot be listed (never panics); loose top-level files and
/// symlinks are skipped (a symlinked subtree is not followed — no loops, no double counting).
#[cfg(feature = "handlers")]
fn data_dir_breakdown(dir: &std::path::Path) -> Option<serde_json::Map<String, serde_json::Value>> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut out = serde_json::Map::new();
    for entry in entries.flatten() {
        // `DirEntry::metadata()` does NOT traverse a symlink (unlike `fs::metadata`), so a symlinked
        // subdir reports `is_symlink()` here and is skipped rather than followed.
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let bytes = dir_size_recursive(&entry.path(), 0);
        out.insert(name, serde_json::Value::from(bytes));
    }
    Some(out)
}

/// Recursive byte total of `dir` (files only; symlinks skipped so no loop can run away), depth-capped
/// as a belt-and-braces guard against a pathologically deep tree. Every I/O error is swallowed to a
/// partial sum — a breakdown is a best-effort headroom signal, never a request that can fail.
#[cfg(feature = "handlers")]
fn dir_size_recursive(dir: &std::path::Path, depth: u32) -> u64 {
    const MAX_DEPTH: u32 = 64;
    if depth >= MAX_DEPTH {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            total = total.saturating_add(dir_size_recursive(&entry.path(), depth + 1));
        } else if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
        // Symlinks (meta.is_symlink()) are neither followed nor counted.
    }
    total
}

/// `GET /api/node-health` (a node-health-alerting request): the NODE-global health snapshot. Surfaces
/// `/data` filesystem headroom — the disk-full incident signal (a silently-full `/data` bricked managed
/// PG with no alert) — and, as of Stage 2 (v0.49.0), the `replicas_unhealthy` managed-SQL/desired-replica
/// health section; the Stage-2 alerting loop + sealed-secret webhook/email channels live daemon-side
/// (`[serve.alerts]`), not here. Read-only; the authz table gates it `System·Read` (a NODE-global read — disk/health are node
/// faults, never a per-project right). The `data_*` figures are absent when the data dir is unknown or
/// statvfs is unavailable (off-Linux); the additive `data_breakdown` object (per-top-level-subdir byte
/// totals — kv-data-observability) is absent when the data dir cannot be listed.
#[cfg(feature = "handlers")]
pub(super) async fn node_health(
    State(deploy): State<DeployStore>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(auth): Extension<crate::auth::Auth>,
    principal: Option<Extension<crate::auth::VerifiedPrincipal>>,
) -> Response {
    let mut obj = serde_json::Map::new();
    if let Some(dir) = handlers.data_dir() {
        merge_data_usage(&mut obj, dir).await;
    }
    // Stage 2: managed-SQL / compute replica health — the "the database is down" signal
    // the disk-full incident never surfaced. Lists every replica currently `phase=running`
    // but `HEALTHY=NO` (the reachable-but-not-served / wedged-DB signature), node-wide, so
    // an external monitor can scrape the SAME signal the alerting loop pages on. Best-effort
    // (a store read failure drops only this section). READ-ONLY.
    if let Ok(states) = deploy.list_all_replica_states().await {
        let now = boatramp_core::time::now_unix();
        let unhealthy: Vec<serde_json::Value> = states
            .iter()
            .filter(|o| o.phase == boatramp_core::compute::ReplicaPhase::Running && !o.healthy)
            .map(|o| {
                serde_json::json!({
                    "project": o.handle.project,
                    "workload": o.handle.workload,
                    "replica": o.handle.replica,
                    "age_secs": o.started_at.map(|s| now.saturating_sub(s)),
                })
            })
            .collect();
        obj.insert(
            "replicas_unhealthy".into(),
            serde_json::Value::Array(unhealthy),
        );
    }
    let names = may_see_instance_names(&auth, principal.as_ref().map(|Extension(p)| p)).await;
    obj.insert("foreign_instances".into(), foreign_instances_section(names));
    Json(serde_json::Value::Object(obj)).into_response()
}

/// Whether the caller may see per-instance names (`<project>/<workload>/<replica>`) in node
/// health: System·Admin only. The route itself is System·Read — a right broad monitoring roles
/// hold — and another installation's project and workload names are not theirs to read. Fails
/// CLOSED (counts only) when the policy store is unreachable or no principal was verified; open in
/// dev mode (auth disabled), like every other control-plane gate.
#[cfg(feature = "handlers")]
async fn may_see_instance_names(
    auth: &crate::auth::Auth,
    principal: Option<&crate::auth::VerifiedPrincipal>,
) -> bool {
    if auth.is_disabled() {
        return true;
    }
    let admin = boatramp_core::authz::Right::new(
        boatramp_core::authz::Resource::System,
        None,
        boatramp_core::authz::Action::Admin,
    );
    match principal {
        Some(p) => auth
            .authorize_roles(&p.roles, &admin, false)
            .await
            .unwrap_or(false),
        None => false,
    }
}

/// The `foreign_instances` node-health section: per backend, how many instances on this host
/// ANOTHER installation labelled as its own (a docker daemon shared by several installations), at
/// `info` severity — for visibility only; this node never removes them. The instances themselves
/// are listed only when `names` (a System·Admin caller).
#[cfg(feature = "handlers")]
fn foreign_instances_section(names: bool) -> serde_json::Value {
    serde_json::Value::Array(
        boatramp_core::compute::isolation_metrics::foreign_instances()
            .into_iter()
            .map(|(backend, instances)| {
                let mut entry = serde_json::json!({
                    "backend": backend,
                    "count": instances.len(),
                    "severity": "info",
                });
                if names {
                    entry["instances"] = serde_json::json!(instances);
                }
                entry
            })
            .collect(),
    )
}

/// The versioned DLQ view schema (UX5): bumped only on a breaking shape change, so a client can
/// detect an incompatible server.
#[cfg(feature = "handlers")]
const DLQ_VIEW_VERSION: u32 = 1;

/// Which dead-letter operation `POST …/_boatramp/dlq` should run (all mutating → operator-auth,
/// site-scoped). Reads (`ls`/`show`) go through the GET endpoint.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum DlqAction {
    /// Drop the dead-lettered messages (records + payloads).
    Purge,
    /// Requeue them onto the live topic with a fresh attempt count.
    Redrive,
    /// Selectively drop only the filter-matching dead-letters (never re-queued).
    Discard,
}

/// An AND-composed dead-letter filter as sent over the wire (mirrors
/// [`boatramp_core::messaging::DeadLetterFilter`], flattened into the request/query).
#[cfg(feature = "handlers")]
#[derive(Deserialize, Default)]
pub(super) struct DlqFilterWire {
    /// Exact message id.
    #[serde(default)]
    id: Option<String>,
    /// Lane: `""` = work-queue, else a group; omitted = all lanes.
    #[serde(default)]
    group: Option<String>,
    /// Only messages older than this many ms (age from the time-ordered id).
    #[serde(default)]
    older_than_ms: Option<u64>,
    /// Substring match on the host `last_error`.
    #[serde(default, rename = "match")]
    match_last_error: Option<String>,
    /// Cap the number listed/acted on.
    #[serde(default)]
    limit: Option<usize>,
}

#[cfg(feature = "handlers")]
impl DlqFilterWire {
    fn into_core(self) -> boatramp_core::messaging::DeadLetterFilter {
        boatramp_core::messaging::DeadLetterFilter {
            id: self.id,
            group: self.group,
            older_than_ms: self.older_than_ms,
            match_last_error: self.match_last_error,
            limit: self.limit,
        }
    }

    fn is_empty(&self) -> bool {
        self.id.is_none()
            && self.group.is_none()
            && self.older_than_ms.is_none()
            && self.match_last_error.is_none()
            && self.limit.is_none()
    }
}

/// `POST …/_boatramp/dlq` request: which consumer topic, and what to do.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct DlqRequest {
    /// The consumer's topic (scope-relative, as declared in the deploy config).
    topic: String,
    /// Background-alias scope (`{site}/{alias}`); omitted = the live site.
    #[serde(default)]
    alias: Option<String>,
    /// `purge`, `redrive`, or `discard`.
    action: DlqAction,
    /// The selective filter (P1). Absent/empty ⇒ the WHOLE-DLQ op (back-compat): `purge`/`redrive`
    /// over everything. A `discard` with an empty filter still acts on all (explicit intent).
    #[serde(default)]
    filter: DlqFilterWire,
    /// Preview only: return the matching set WITHOUT acting (`--dry-run`). No mutation is proposed.
    #[serde(default)]
    dry_run: bool,
}

/// One dead-letter in an operator DLQ view. `payload_b64` is present only in a `show`; the
/// producer's signed-context is exposed as PRESENCE only (never the tenant-bearing envelope value).
#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct DlqEntry {
    id: String,
    group: String,
    attempts: u32,
    last_error: Option<String>,
    signed_context_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_b64: Option<String>,
}

#[cfg(feature = "handlers")]
impl DlqEntry {
    fn from_dead(dl: boatramp_core::messaging::DeadLetter) -> Self {
        use base64::Engine as _;
        Self {
            id: dl.id,
            group: dl.group,
            attempts: dl.attempts,
            last_error: dl.last_error,
            signed_context_present: dl.signed_context.is_some(),
            payload_b64: dl
                .payload
                .map(|p| base64::engine::general_purpose::STANDARD.encode(p)),
        }
    }
}

#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct DlqResponse {
    /// Number of dead-lettered messages affected (or that WOULD be, for `dry_run`).
    affected: usize,
    /// The matching dead-letters — metadata only, populated for a `dry_run` (a preview) so an
    /// operator can see exactly what a `redrive`/`discard` would touch before confirming.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    matched: Vec<DlqEntry>,
}

#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct DlqListResponse {
    /// The DLQ view schema version (UX5).
    version: u32,
    dead_letters: Vec<DlqEntry>,
}

/// `GET …/_boatramp/dlq` query: list (metadata) or show one (with payload). Site-scoped, read-only.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct DlqListQuery {
    topic: String,
    #[serde(default)]
    alias: Option<String>,
    /// Return one dead-letter IN FULL (with payload) instead of a list — requires `id`.
    #[serde(default)]
    show: bool,
    #[serde(flatten)]
    filter: DlqFilterWire,
}

/// Namespace a scope-relative topic exactly as the dispatcher does
/// ([`consumer_dispatch_scope`](crate::scheduler)): `{qualified-site}/{topic}`, or
/// `{qualified-site}/{alias}/{topic}` for a background-alias consumer — so an operator only touches
/// their own site's queues, in the SAME keyspace the consumer dead-letters into. The site is
/// project-qualified via [`ProjectRef::qualified`] for EVERY project, including the reserved
/// `default` (v0.31.0 Finding 8: `default/{site}/…`); pre-fix this special-cased `default` to the
/// bare site, which silently diverged from the (unchanged-raw) dispatcher only because the two then
/// coincided. Threading the `ProjectContext` closes that divergence for the default project AND the
/// previously-unqualified named-project case.
#[cfg(feature = "handlers")]
fn dlq_namespace(
    project: &crate::project_scope::ProjectContext,
    site: &str,
    alias: &Option<String>,
    topic: &str,
) -> String {
    let scope = project.as_ref().qualified(site);
    match alias {
        Some(alias) => format!("{scope}/{alias}/{topic}"),
        None => format!("{scope}/{topic}"),
    }
}

/// Namespace a project-bus topic exactly as the dispatcher does for a `bus:<topic>` publish:
/// `{project}/bus/{topic}` (bare `bus/{topic}` for the reserved `default` project, matching
/// [`ProjectRef::qualified`]) — the shared, project-scoped bus keyspace common to every site in
/// the project (see `handler_dispatch`'s `project.qualified("bus")`). An operator token scoped to
/// project P thus only ever touches P's bus.
#[cfg(feature = "handlers")]
pub(crate) fn bus_namespace(project: &ProjectRef<'_>, topic: &str) -> String {
    project.qualified(&format!("bus/{topic}"))
}

/// The `messaging` backend, or the shared "not configured" 503 the DLQ/queue endpoints all return
/// when no bus is wired — hoisted so the site, project-bus operator, and external bus-consumer
/// ([`crate::bus_consumer`]) handlers share one guard.
#[cfg(feature = "handlers")]
pub(crate) fn messaging_or_unavailable(
    handlers: &HandlerRuntime,
) -> Result<&std::sync::Arc<dyn boatramp_core::messaging::Messaging>, Response> {
    let Some(inner) = handlers.inner.as_ref() else {
        return Err(not_found());
    };
    inner.messaging.as_ref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "messaging backend not configured\n",
        )
            .into_response()
    })
}

/// Operator dead-letter INSPECTION (`GET …/_boatramp/dlq`, read): `ls` (filter-matching metadata) or
/// `show` (one dead-letter in full, incl. payload). Site-scoped like the mutating POST.
#[cfg(feature = "handlers")]
pub(super) async fn operator_dlq_list(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(site): Path<String>,
    axum::extract::Query(q): axum::extract::Query<DlqListQuery>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = dlq_namespace(&project, &site, &q.alias, &q.topic);
    dlq_list_core(messaging.as_ref(), &namespaced, q.show, q.filter).await
}

/// Shared inner logic of the DLQ INSPECTION endpoint (`ls`/`show`), over an
/// already-namespaced topic — so the site (`{site}/{topic}`) and project-bus
/// (`{project}/bus/{topic}`) endpoints share one implementation and one response shape.
#[cfg(feature = "handlers")]
async fn dlq_list_core(
    messaging: &dyn boatramp_core::messaging::Messaging,
    namespaced: &str,
    show: bool,
    filter: DlqFilterWire,
) -> Response {
    if show {
        let Some(id) = filter.id.clone() else {
            return (StatusCode::BAD_REQUEST, "show requires ?id=<id>\n").into_response();
        };
        let group = filter.group.clone().unwrap_or_default();
        return match messaging.show_dead_letter(namespaced, &group, &id).await {
            Ok(Some(dl)) => Json(DlqListResponse {
                version: DLQ_VIEW_VERSION,
                dead_letters: vec![DlqEntry::from_dead(dl)],
            })
            .into_response(),
            Ok(None) => not_found(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("dead-letter show failed: {err}\n"),
            )
                .into_response(),
        };
    }
    match messaging
        .list_dead_letters(namespaced, &filter.into_core())
        .await
    {
        Ok(list) => Json(DlqListResponse {
            version: DLQ_VIEW_VERSION,
            dead_letters: list.into_iter().map(DlqEntry::from_dead).collect(),
        })
        .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("dead-letter list failed: {err}\n"),
        )
            .into_response(),
    }
}

/// `GET …/_boatramp/queue/peek` query: inspect the head of a LIVE work-queue without consuming.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct QueuePeekQuery {
    topic: String,
    #[serde(default)]
    alias: Option<String>,
    /// How many messages to peek (head of the queue, delivery order). Defaults to 10; hard-capped.
    #[serde(default)]
    limit: Option<usize>,
}

/// One peeked live message in the operator view (payload base64; signed-context as presence only).
#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct QueuePeekEntry {
    id: String,
    attempts: u32,
    leased: bool,
    signed_context_present: bool,
    payload_b64: String,
}

#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct QueuePeekResponse {
    version: u32,
    messages: Vec<QueuePeekEntry>,
}

/// The most messages one `queue peek` returns — bounds the payload bytes a single read can pull.
#[cfg(feature = "handlers")]
const QUEUE_PEEK_MAX: usize = 100;

/// Operator live-queue INSPECTION (`GET …/_boatramp/queue/peek`, read): the head of a topic's
/// work-queue WITHOUT consuming (no lease, no attempt charge). Site-scoped like the DLQ endpoints.
#[cfg(feature = "handlers")]
pub(super) async fn operator_queue_peek(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(site): Path<String>,
    axum::extract::Query(q): axum::extract::Query<QueuePeekQuery>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = dlq_namespace(&project, &site, &q.alias, &q.topic);
    queue_peek_core(messaging.as_ref(), &namespaced, q.limit).await
}

/// Shared inner logic of the live-queue PEEK endpoint, over an already-namespaced topic.
#[cfg(feature = "handlers")]
async fn queue_peek_core(
    messaging: &dyn boatramp_core::messaging::Messaging,
    namespaced: &str,
    limit: Option<usize>,
) -> Response {
    let limit = limit.unwrap_or(10).min(QUEUE_PEEK_MAX);
    match messaging.peek(namespaced, limit).await {
        Ok(msgs) => {
            use base64::Engine as _;
            let messages = msgs
                .into_iter()
                .map(|m| QueuePeekEntry {
                    id: m.id,
                    attempts: m.attempts,
                    leased: m.leased,
                    signed_context_present: m.signed_context.is_some(),
                    payload_b64: base64::engine::general_purpose::STANDARD.encode(m.payload),
                })
                .collect();
            Json(QueuePeekResponse {
                version: DLQ_VIEW_VERSION,
                messages,
            })
            .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("queue peek failed: {err}\n"),
        )
            .into_response(),
    }
}

/// `GET …/_boatramp/queue/replay` query: re-read a GROUPED topic's retained history from an offset,
/// without consuming or touching any group's cursor (P2 durable replay).
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct QueueReplayQuery {
    topic: String,
    #[serde(default)]
    alias: Option<String>,
    /// Exclusive start offset (a prior message id); omit to replay from the beginning.
    #[serde(default)]
    after: Option<String>,
    /// How many messages to return (publish order). Defaults to 10; hard-capped at `QUEUE_PEEK_MAX`.
    #[serde(default)]
    limit: Option<usize>,
}

#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct QueueReplayResponse {
    version: u32,
    messages: Vec<QueuePeekEntry>,
    /// The last id returned — the caller passes it back as `after` to page forward (absent = no more).
    #[serde(skip_serializing_if = "Option::is_none")]
    next_after: Option<String>,
}

/// Operator durable REPLAY (`GET …/_boatramp/queue/replay`, read): re-read a grouped topic's retained
/// history from an offset WITHOUT consuming (no lease, no attempt, no cursor touch). Site-scoped like
/// the other queue endpoints. Grouped-only — a work-queue deletes on ack (use `queue peek` there).
#[cfg(feature = "handlers")]
pub(super) async fn operator_queue_replay(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(site): Path<String>,
    axum::extract::Query(q): axum::extract::Query<QueueReplayQuery>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = dlq_namespace(&project, &site, &q.alias, &q.topic);
    queue_replay_core(messaging.as_ref(), &namespaced, q.after.as_deref(), q.limit).await
}

/// Shared inner logic of the durable-REPLAY endpoint, over an already-namespaced topic.
#[cfg(feature = "handlers")]
async fn queue_replay_core(
    messaging: &dyn boatramp_core::messaging::Messaging,
    namespaced: &str,
    after: Option<&str>,
    limit: Option<usize>,
) -> Response {
    let limit = limit.unwrap_or(10).min(QUEUE_PEEK_MAX);
    match messaging.replay(namespaced, after, limit).await {
        Ok(msgs) => {
            use base64::Engine as _;
            let next_after = msgs.last().map(|m| m.id.clone());
            let messages = msgs
                .into_iter()
                .map(|m| QueuePeekEntry {
                    id: m.id,
                    attempts: m.attempts,
                    leased: m.leased,
                    signed_context_present: m.signed_context.is_some(),
                    payload_b64: base64::engine::general_purpose::STANDARD.encode(m.payload),
                })
                .collect();
            Json(QueueReplayResponse {
                version: DLQ_VIEW_VERSION,
                messages,
                next_after,
            })
            .into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("queue replay failed: {err}\n"),
        )
            .into_response(),
    }
}

/// `GET …/_boatramp/queue/groups` query: list the consumer groups on a topic.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct QueueGroupsQuery {
    topic: String,
    #[serde(default)]
    alias: Option<String>,
}

#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct GroupEntry {
    group: String,
    hwm: String,
    in_flight: usize,
    lag: usize,
    /// Which node currently drains this topic's group (event-driven delivery, B15) — so
    /// `queue groups` answers "which node owns delivery". Single-node / Phase A = this node; omitted
    /// on a backend without a delivery identity. (Additive.)
    #[serde(skip_serializing_if = "Option::is_none")]
    owning_node: Option<String>,
}

#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct QueueGroupsResponse {
    version: u32,
    groups: Vec<GroupEntry>,
}

/// Operator consumer-group LISTING (`GET …/_boatramp/queue/groups`, read). Site-scoped.
#[cfg(feature = "handlers")]
pub(super) async fn operator_queue_groups(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(site): Path<String>,
    axum::extract::Query(q): axum::extract::Query<QueueGroupsQuery>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = dlq_namespace(&project, &site, &q.alias, &q.topic);
    queue_groups_core(messaging.as_ref(), &namespaced).await
}

/// Shared inner logic of the consumer-group LISTING endpoint, over an already-namespaced topic.
#[cfg(feature = "handlers")]
async fn queue_groups_core(
    messaging: &dyn boatramp_core::messaging::Messaging,
    namespaced: &str,
) -> Response {
    // The node draining this topic (B15): single-node / Phase A = this node's delivery identity.
    let owning_node = messaging
        .delivery_stats("")
        .await
        .ok()
        .and_then(|s| (!s.this_node.is_empty()).then_some(s.this_node));
    match messaging.list_groups(namespaced).await {
        Ok(groups) => Json(QueueGroupsResponse {
            version: DLQ_VIEW_VERSION,
            groups: groups
                .into_iter()
                .map(|g| GroupEntry {
                    group: g.group,
                    hwm: g.hwm,
                    in_flight: g.in_flight,
                    lag: g.lag,
                    owning_node: owning_node.clone(),
                })
                .collect(),
        })
        .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("group list failed: {err}\n"),
        )
            .into_response(),
    }
}

/// `POST …/_boatramp/queue/pause` request: pause or resume a topic (P2 flow control).
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct QueuePauseRequest {
    topic: String,
    #[serde(default)]
    alias: Option<String>,
    /// `true` = pause (suppress delivery), `false` = resume.
    paused: bool,
}

/// Operator flow-control MUTATION (`POST …/_boatramp/queue/pause`, write): pause/resume a topic.
/// Site-scoped so an operator only controls their own site's topics.
#[cfg(feature = "handlers")]
pub(super) async fn operator_queue_pause(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(site): Path<String>,
    Json(req): Json<QueuePauseRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = dlq_namespace(&project, &site, &req.alias, &req.topic);
    queue_pause_core(messaging.as_ref(), &namespaced, req.paused).await
}

/// Shared inner logic of the pause/resume MUTATION, over an already-namespaced topic.
#[cfg(feature = "handlers")]
async fn queue_pause_core(
    messaging: &dyn boatramp_core::messaging::Messaging,
    namespaced: &str,
    paused: bool,
) -> Response {
    match messaging.set_paused(namespaced, paused).await {
        Ok(()) => Json(serde_json::json!({ "ok": true, "paused": paused })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("pause/resume failed: {err}\n"),
        )
            .into_response(),
    }
}

/// `POST …/_boatramp/queue/policy` request: set a per-topic operator flow-control policy (v0.4.24).
/// Each policy field is optional (omit = no cap on that axis); the request carries the topic + the
/// [`TopicPolicy`](boatramp_core::messaging::TopicPolicy) fields flattened.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct QueuePolicyRequest {
    topic: String,
    #[serde(default)]
    alias: Option<String>,
    /// Reject a publish once the backlog is at/above this (fail-closed).
    #[serde(default)]
    max_depth: Option<usize>,
    /// Per-node publish rate cap (tokens/sec, best-effort).
    #[serde(default)]
    max_rate_per_sec: Option<u32>,
    /// Per-topic relaxed-durability budget override (single-node only; inert on the cluster).
    #[serde(default)]
    max_unflushed: Option<usize>,
    /// Per-topic work-queue retention window (ms, time axis) override of the node default — a
    /// never-claimed orphan record older than this is dead-lettered. `Some(0)` disables for the topic.
    #[serde(default)]
    retention_ms: Option<u64>,
    /// Per-topic work-queue retention cap (bytes, size axis) override of the node default — an orphan
    /// topic over this has its oldest records hard-dropped. `Some(0)` disables for the topic.
    #[serde(default)]
    retention_bytes: Option<u64>,
}

/// Operator flow-control MUTATION (`POST …/_boatramp/queue/policy`, write → `Site·Write`): set a
/// topic's per-topic policy. Site-scoped so an operator only controls their own site's topics.
#[cfg(feature = "handlers")]
pub(super) async fn operator_queue_policy(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(site): Path<String>,
    Json(req): Json<QueuePolicyRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = dlq_namespace(&project, &site, &req.alias, &req.topic);
    queue_policy_core(messaging.as_ref(), &namespaced, &req).await
}

/// Overlay a `queue policy` request's SET fields onto the stored policy (Security F-A — a MERGE, not
/// a full replace): a field the operator omitted keeps its existing value, so a partial edit never
/// silently resets a prior per-topic opt-out (e.g. `--retention-ms 0`) back to the default. A pure
/// function so the merge is unit-tested without a live backend.
#[cfg(feature = "handlers")]
fn merged_policy(
    existing: &boatramp_core::messaging::TopicPolicy,
    req: &QueuePolicyRequest,
) -> boatramp_core::messaging::TopicPolicy {
    boatramp_core::messaging::TopicPolicy::new()
        .with_max_depth(req.max_depth.or(existing.max_depth))
        .with_max_rate_per_sec(req.max_rate_per_sec.or(existing.max_rate_per_sec))
        .with_max_unflushed(req.max_unflushed.or(existing.max_unflushed))
        .with_retention_ms(req.retention_ms.or(existing.retention_ms))
        .with_retention_bytes(req.retention_bytes.or(existing.retention_bytes))
}

/// Shared inner logic of the policy MUTATION, over an already-namespaced topic. Refuses (fail-closed)
/// on any backend that doesn't support per-topic policy — surfaced as a `501 Not Implemented` so an
/// operator's cap is never silently dropped.
#[cfg(feature = "handlers")]
async fn queue_policy_core(
    messaging: &dyn boatramp_core::messaging::Messaging,
    namespaced: &str,
    req: &QueuePolicyRequest,
) -> Response {
    // MERGE, not replace (Security F-A): a partial `queue policy` edit preserves the stored value of
    // any axis the operator did NOT specify — so omitting `--retention-ms` never silently resets a
    // prior `--retention-ms 0` opt-out back to the default-on window (surprise dead-lettering of
    // backlog the operator meant to keep). The whole default-on safety story rests on a durable
    // per-topic opt-out, so the update overlays only the request's set fields onto the stored policy.
    let existing = messaging
        .topic_policy(namespaced)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let policy = merged_policy(&existing, req);
    // Report the EFFECTIVE (merged) policy, so the operator sees the resulting state, not just the
    // fields this request named.
    let (max_depth, max_rate_per_sec, max_unflushed, retention_ms, retention_bytes) = (
        policy.max_depth,
        policy.max_rate_per_sec,
        policy.max_unflushed,
        policy.retention_ms,
        policy.retention_bytes,
    );
    match messaging.set_topic_policy(namespaced, policy).await {
        Ok(()) => Json(serde_json::json!({
            "ok": true,
            "max_depth": max_depth,
            "max_rate_per_sec": max_rate_per_sec,
            "max_unflushed": max_unflushed,
            "retention_ms": retention_ms,
            "retention_bytes": retention_bytes,
        }))
        .into_response(),
        Err(boatramp_core::messaging::MessagingError::Unsupported(msg)) => {
            (StatusCode::NOT_IMPLEMENTED, format!("{msg}\n")).into_response()
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("set policy failed: {err}\n"),
        )
            .into_response(),
    }
}

/// `POST …/_boatramp/queue/purge` request: purge an ungrouped WORK-QUEUE topic (recovery primitive).
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct QueuePurgeRequest {
    topic: String,
    #[serde(default)]
    alias: Option<String>,
}

/// `POST …/_boatramp/queue/purge` response: the number of work-queue records dropped.
#[cfg(feature = "handlers")]
#[derive(Serialize)]
struct QueuePurgeResponse {
    ok: bool,
    /// How many live work-queue index records (`mq/{topic}/{id}`) were deleted.
    purged: usize,
}

/// Operator work-queue RECOVERY (`POST …/_boatramp/queue/purge`, write → `Site·Write`): DESTRUCTIVELY
/// drop every live record on an ungrouped work-queue topic + its payloads + the ready marker — the
/// only way to reclaim the otherwise-unbounded backlog of a work-queue topic that has NO consumer
/// (nothing claims⇒acks it, and there is no age-GC). Site-scoped so an operator only ever purges
/// their own site's queues. Does NOT touch the dead-letter store (that is `dlq`) nor any grouped
/// (fan-out) state. Gated `Site·Write` by the `_boatramp` + `queue` POST arm of
/// [`authz::Right::required`](boatramp_types::authz::Right::required) — the SAME right as pause/policy.
#[cfg(feature = "handlers")]
pub(super) async fn operator_queue_purge(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(site): Path<String>,
    Json(req): Json<QueuePurgeRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = dlq_namespace(&project, &site, &req.alias, &req.topic);
    queue_purge_core(messaging.as_ref(), &namespaced).await
}

/// Shared inner logic of the work-queue purge MUTATION, over an already-namespaced topic — so the
/// site (`{site}/{topic}`) and project-bus (`{project}/bus/{topic}`) endpoints share one
/// implementation and one typed response shape.
#[cfg(feature = "handlers")]
async fn queue_purge_core(
    messaging: &dyn boatramp_core::messaging::Messaging,
    namespaced: &str,
) -> Response {
    match messaging.purge_work_queue(namespaced).await {
        Ok(purged) => Json(QueuePurgeResponse { ok: true, purged }).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("work-queue purge failed: {err}\n"),
        )
            .into_response(),
    }
}

/// Which group-lifecycle mutation `POST …/_boatramp/queue/group` runs.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum GroupAction {
    /// Reset the group's cursor (re-consume from earliest / skip to latest) + drop in-flight.
    Reset,
    /// Delete the group (state + its dead-letters).
    Delete,
}

#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct QueueGroupRequest {
    topic: String,
    #[serde(default)]
    alias: Option<String>,
    group: String,
    action: GroupAction,
    /// For `reset`: `earliest` (re-consume the backlog) or `latest` (skip to the head). Defaults
    /// `earliest`. Ignored for `delete`.
    #[serde(default)]
    start: Option<boatramp_core::messaging::StartPosition>,
}

/// Operator consumer-group MUTATION (`POST …/_boatramp/queue/group`, write): reset or delete a group.
/// Site-scoped so an operator only touches their own site's groups.
#[cfg(feature = "handlers")]
pub(super) async fn operator_queue_group(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(site): Path<String>,
    Json(req): Json<QueueGroupRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = dlq_namespace(&project, &site, &req.alias, &req.topic);
    queue_group_core(
        messaging.as_ref(),
        &namespaced,
        req.group,
        req.action,
        req.start,
    )
    .await
}

/// Shared inner logic of the consumer-group MUTATION (reset/delete), over an
/// already-namespaced topic.
#[cfg(feature = "handlers")]
async fn queue_group_core(
    messaging: &dyn boatramp_core::messaging::Messaging,
    namespaced: &str,
    group: String,
    action: GroupAction,
    start: Option<boatramp_core::messaging::StartPosition>,
) -> Response {
    let result = match action {
        GroupAction::Reset => {
            let start = start.unwrap_or(boatramp_core::messaging::StartPosition::Earliest);
            messaging.reset_group(namespaced, &group, start).await
        }
        GroupAction::Delete => messaging.delete_group(namespaced, &group).await,
    };
    match result {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("group operation failed: {err}\n"),
        )
            .into_response(),
    }
}

/// Operator dead-letter MUTATION (`POST …/_boatramp/dlq`, write): purge / redrive / discard, whole
/// or filter-selective, with a `dry_run` preview. Site-scoped so an operator only touches their own
/// site's queues.
#[cfg(feature = "handlers")]
pub(super) async fn operator_dlq(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(site): Path<String>,
    Json(req): Json<DlqRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = dlq_namespace(&project, &site, &req.alias, &req.topic);
    dlq_mutate_core(
        messaging.as_ref(),
        &namespaced,
        req.action,
        req.filter,
        req.dry_run,
    )
    .await
}

/// Shared inner logic of the DLQ MUTATION endpoint (purge/redrive/discard, whole-or-selective,
/// with a `dry_run` preview), over an already-namespaced topic.
#[cfg(feature = "handlers")]
async fn dlq_mutate_core(
    messaging: &dyn boatramp_core::messaging::Messaging,
    namespaced: &str,
    action: DlqAction,
    filter: DlqFilterWire,
    dry_run: bool,
) -> Response {
    let selective = !filter.is_empty();

    // `--dry-run`: return exactly the matching set (never mutate), so an operator can confirm a
    // redrive/discard before it runs. A whole-DLQ dry-run lists everything.
    if dry_run {
        let filter = filter.into_core();
        return match messaging.list_dead_letters(namespaced, &filter).await {
            Ok(list) => {
                let matched: Vec<DlqEntry> = list.into_iter().map(DlqEntry::from_dead).collect();
                Json(DlqResponse {
                    affected: matched.len(),
                    matched,
                })
                .into_response()
            }
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("dead-letter dry-run failed: {err}\n"),
            )
                .into_response(),
        };
    }

    let result = match action {
        DlqAction::Purge => {
            // Purge is whole-DLQ; if a filter was supplied, honor it as a selective discard instead.
            if selective {
                messaging
                    .discard_dead_letters(namespaced, &filter.into_core())
                    .await
            } else {
                messaging.purge_dead_letters(namespaced).await
            }
        }
        DlqAction::Discard => {
            messaging
                .discard_dead_letters(namespaced, &filter.into_core())
                .await
        }
        DlqAction::Redrive => {
            if selective {
                messaging
                    .redrive_dead_letters_filtered(namespaced, &filter.into_core())
                    .await
            } else {
                messaging.redrive_dead_letters(namespaced).await
            }
        }
    };
    match result {
        Ok(affected) => Json(DlqResponse {
            affected,
            matched: Vec::new(),
        })
        .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("dead-letter operation failed: {err}\n"),
        )
            .into_response(),
    }
}

// ---------------------------------------------------------------------------
// Project-bus operator surface (`/api/projects/<proj>/_boatramp/bus/…`).
//
// The SITE surface above manages a site's own per-site queues (`{site}/…`). This
// mirror manages the SHARED PROJECT BUS — the `{project}/bus/{topic}` keyspace a
// `bus:<topic>` publish routes to (see `handler_dispatch`'s `project.qualified("bus")`),
// common to every site in the project. The tenant boundary is the request path's
// `<proj>` segment: these handlers read it from the injected [`ProjectContext`] (set
// by the `project_scope` middleware) and namespace via [`bus_namespace`], so a token
// authorized (via `authz::Right::required`) for project P can only ever touch P's bus.
// There is no `alias` axis — the bus is not per-deployment. Each handler is thin: it
// resolves the messaging backend + namespace, then delegates to the same `*_core`
// helper the site handler uses, for an identical response shape (`DLQ_VIEW_VERSION`).
// ---------------------------------------------------------------------------

/// `GET …/bus/dlq` query: list (metadata) or show one (with payload) on the project bus.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct BusDlqListQuery {
    topic: String,
    #[serde(default)]
    show: bool,
    #[serde(flatten)]
    filter: DlqFilterWire,
}

/// Project-bus dead-letter INSPECTION (`GET …/bus/dlq`, read → `Project·Read`).
#[cfg(feature = "handlers")]
pub(super) async fn operator_bus_dlq_list(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    axum::extract::Query(q): axum::extract::Query<BusDlqListQuery>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = bus_namespace(&project.as_ref(), &q.topic);
    dlq_list_core(messaging.as_ref(), &namespaced, q.show, q.filter).await
}

/// `POST …/bus/dlq` request: purge/redrive/discard on the project bus (destructive → `Project·Admin`).
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct BusDlqRequest {
    topic: String,
    action: DlqAction,
    #[serde(default)]
    filter: DlqFilterWire,
    #[serde(default)]
    dry_run: bool,
}

/// Project-bus dead-letter MUTATION (`POST …/bus/dlq`, write → `Project·Admin`).
#[cfg(feature = "handlers")]
pub(super) async fn operator_bus_dlq(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Json(req): Json<BusDlqRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = bus_namespace(&project.as_ref(), &req.topic);
    dlq_mutate_core(
        messaging.as_ref(),
        &namespaced,
        req.action,
        req.filter,
        req.dry_run,
    )
    .await
}

/// `GET …/bus/queue/peek` query on the project bus.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct BusQueuePeekQuery {
    topic: String,
    #[serde(default)]
    limit: Option<usize>,
}

/// Project-bus live-queue PEEK (`GET …/bus/queue/peek`, read → `Project·Read`).
#[cfg(feature = "handlers")]
pub(super) async fn operator_bus_queue_peek(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    axum::extract::Query(q): axum::extract::Query<BusQueuePeekQuery>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = bus_namespace(&project.as_ref(), &q.topic);
    queue_peek_core(messaging.as_ref(), &namespaced, q.limit).await
}

/// `GET …/bus/queue/replay` query on the project bus.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct BusQueueReplayQuery {
    topic: String,
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

/// Project-bus durable REPLAY (`GET …/bus/queue/replay`, read → `Project·Read`).
#[cfg(feature = "handlers")]
pub(super) async fn operator_bus_queue_replay(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    axum::extract::Query(q): axum::extract::Query<BusQueueReplayQuery>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = bus_namespace(&project.as_ref(), &q.topic);
    queue_replay_core(messaging.as_ref(), &namespaced, q.after.as_deref(), q.limit).await
}

/// `GET …/bus/queue/groups` query on the project bus.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct BusQueueGroupsQuery {
    topic: String,
}

/// Project-bus consumer-group LISTING (`GET …/bus/queue/groups`, read → `Project·Read`).
#[cfg(feature = "handlers")]
pub(super) async fn operator_bus_queue_groups(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    axum::extract::Query(q): axum::extract::Query<BusQueueGroupsQuery>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = bus_namespace(&project.as_ref(), &q.topic);
    queue_groups_core(messaging.as_ref(), &namespaced).await
}

/// `POST …/bus/queue/pause` request on the project bus.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct BusQueuePauseRequest {
    topic: String,
    paused: bool,
}

/// Project-bus flow-control MUTATION (`POST …/bus/queue/pause`, write → `Project·Admin`).
#[cfg(feature = "handlers")]
pub(super) async fn operator_bus_queue_pause(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Json(req): Json<BusQueuePauseRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = bus_namespace(&project.as_ref(), &req.topic);
    queue_pause_core(messaging.as_ref(), &namespaced, req.paused).await
}

/// `POST …/bus/queue/policy` request on the project bus (no `alias` — the bus has no per-deployment
/// scope). Carries the topic + the flattened [`TopicPolicy`](boatramp_core::messaging::TopicPolicy)
/// fields.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct BusQueuePolicyRequest {
    topic: String,
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    max_rate_per_sec: Option<u32>,
    #[serde(default)]
    max_unflushed: Option<usize>,
    /// Per-bus-topic work-queue retention window (ms, time axis) override of the node default.
    #[serde(default)]
    retention_ms: Option<u64>,
    /// Per-bus-topic work-queue retention cap (bytes, size axis) override of the node default.
    #[serde(default)]
    retention_bytes: Option<u64>,
}

/// Project-bus flow-control MUTATION (`POST …/bus/queue/policy`, write → `Project·Admin`): set a
/// bus topic's per-topic policy for the shared project bus.
#[cfg(feature = "handlers")]
pub(super) async fn operator_bus_queue_policy(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Json(req): Json<BusQueuePolicyRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = bus_namespace(&project.as_ref(), &req.topic);
    // Reuse the shared core over a synthesized site-shaped request (no alias on the bus).
    let site_req = QueuePolicyRequest {
        topic: req.topic.clone(),
        alias: None,
        max_depth: req.max_depth,
        max_rate_per_sec: req.max_rate_per_sec,
        max_unflushed: req.max_unflushed,
        retention_ms: req.retention_ms,
        retention_bytes: req.retention_bytes,
    };
    queue_policy_core(messaging.as_ref(), &namespaced, &site_req).await
}

/// `POST …/bus/queue/purge` request on the project bus (no `alias` — the bus has no per-deployment
/// scope).
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct BusQueuePurgeRequest {
    topic: String,
}

/// Project-bus work-queue RECOVERY (`POST …/bus/queue/purge`, write → `Project·Admin`): DESTRUCTIVELY
/// purge an ungrouped bus work-queue topic for the SHARED project bus. Gated at `Project·Admin` (the
/// `_boatramp` project arm) — stronger than the per-site surface's `Site·Write`, because the bus is a
/// project-wide shared resource one operator's purge affects across every site. Never satisfied by a
/// `project_publisher`.
#[cfg(feature = "handlers")]
pub(super) async fn operator_bus_queue_purge(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Json(req): Json<BusQueuePurgeRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = bus_namespace(&project.as_ref(), &req.topic);
    queue_purge_core(messaging.as_ref(), &namespaced).await
}

/// `POST …/bus/queue/group` request on the project bus.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct BusQueueGroupRequest {
    topic: String,
    group: String,
    action: GroupAction,
    #[serde(default)]
    start: Option<boatramp_core::messaging::StartPosition>,
}

/// Project-bus consumer-group MUTATION (`POST …/bus/queue/group`, write → `Project·Admin`).
#[cfg(feature = "handlers")]
pub(super) async fn operator_bus_queue_group(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Json(req): Json<BusQueueGroupRequest>,
) -> Response {
    let messaging = match messaging_or_unavailable(&handlers) {
        Ok(m) => m,
        Err(resp) => return resp,
    };
    let namespaced = bus_namespace(&project.as_ref(), &req.topic);
    queue_group_core(
        messaging.as_ref(),
        &namespaced,
        req.group,
        req.action,
        req.start,
    )
    .await
}

/// Gather consumer backlog + dead-letter counts for every consumer across a
/// site's active deployments (current + background aliases), mirroring the
/// scheduler's activation policy (previews are never background-active).
#[cfg(feature = "handlers")]
async fn collect_consumer_stats(
    deploy: &DeployStore,
    messaging: &dyn boatramp_core::messaging::Messaging,
    site: &str,
    // The node currently draining these topics (B15): single-node / Phase A = this node, so every
    // consumer maps to it; `None` on a backend without a delivery identity (omitted from the view).
    owning_node: Option<&str>,
) -> Result<Vec<ConsumerStat>, DeployError> {
    let mut out = Vec::new();
    let Some(site_config) = deploy.get_site_config(ProjectRef::DEFAULT, site).await? else {
        return Ok(out);
    };
    let Some(site_handlers) = site_config.handlers.as_ref().filter(|h| h.enabled) else {
        return Ok(out);
    };
    // The dispatch scope is PROJECT-QUALIFIED, identical to the scheduler's
    // `consumer_dispatch_scope` (and the DLQ namespace): `default/{site}` for the
    // reserved default project (v0.31.0 Finding 8 — `ProjectRef::qualified` is two-
    // segment for EVERY project). The backlog MUST be read on the SAME namespaced
    // topic the drainer consumes, else operator stats under-report to 0 for every
    // default-project consumer. Pre-Finding-8 the bare site coincided with the
    // (then also bare) dispatch scope; the two-segment change split them, so this
    // mirrors the dispatcher's qualification here too.
    let mut active: Vec<(String, String)> = Vec::new();
    if let Some(id) = deploy.current_id(ProjectRef::DEFAULT, site).await? {
        active.push((id, ProjectRef::DEFAULT.qualified(site)));
    }
    for alias in &site_handlers.background_aliases {
        if let Some(id) = deploy.get_alias(ProjectRef::DEFAULT, site, alias).await? {
            active.push((
                id,
                ProjectRef::DEFAULT.qualified(&format!("{site}/{alias}")),
            ));
        }
    }
    for (id, scope) in active {
        let Some(manifest) = deploy.get_manifest(&id).await? else {
            continue;
        };
        for consumer in &manifest.config.consumers {
            let namespaced = format!("{scope}/{}", consumer.topic);
            out.push(ConsumerStat {
                scope: scope.clone(),
                topic: consumer.topic.clone(),
                backlog: messaging.backlog(&namespaced).await.unwrap_or(0),
                dead_letters: messaging.dead_letter_count(&namespaced).await.unwrap_or(0),
                in_flight: messaging.in_flight_count(&namespaced).await.unwrap_or(0),
                oldest_pending_ms: messaging
                    .oldest_pending_ms(&namespaced)
                    .await
                    .unwrap_or(None),
                lag: if consumer.group.is_empty() {
                    0
                } else {
                    messaging
                        .group_lag(&namespaced, &consumer.group)
                        .await
                        .unwrap_or(0)
                },
                owning_node: owning_node.map(str::to_owned),
            });
        }
    }
    Ok(out)
}

/// Query params for the logs endpoint:
/// `?limit=<n>&after=<seq>&stream=stdout|stderr`.
#[cfg(feature = "handlers")]
#[derive(Deserialize)]
pub(super) struct LogsQuery {
    limit: Option<usize>,
    after: Option<u64>,
    stream: Option<String>,
}

/// The logs endpoint response: recent captured lines + the rate-cap drop count
/// (the shared `boatramp_types::logs::LogsResponse`).
#[cfg(feature = "handlers")]
use boatramp_core::logs::LogsResponse;

/// Authenticated per-site captured guest logs (`site:<site>` scope). Returns the
/// most recent lines (newest last), optionally filtered to one stream, plus the
/// count dropped by the per-site rate cap.
#[cfg(feature = "handlers")]
pub(super) async fn operator_logs(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Path(site): Path<String>,
    Query(query): Query<LogsQuery>,
) -> Response {
    let Some(inner) = handlers.inner.as_ref() else {
        return Json(LogsResponse {
            entries: Vec::new(),
            dropped: 0,
        })
        .into_response();
    };
    let stream = match query.stream.as_deref() {
        Some("stdout") => Some(boatramp_handlers::LogStream::Stdout),
        Some("stderr") => Some(boatramp_handlers::LogStream::Stderr),
        _ => None,
    };
    let limit = query.limit.unwrap_or(200).min(1000);
    let (entries, dropped) = inner
        .logs
        .tail(&site, limit, query.after.unwrap_or(0), stream);
    Json(LogsResponse { entries, dropped }).into_response()
}

/// Authenticated captured guest logs for a **function** (`GET
/// /api/functions/{name}/_boatramp/logs`) — the symmetric counterpart to
/// [`operator_logs`] for standalone functions (GraphQL subgraphs, auth functions,
/// workers) whose `println!`/`eprintln!` output is otherwise unreadable. Reads the
/// SAME [`LogStore`] the capture already writes to (see
/// `function_runtime::build_function_bindings`), under the function's project-qualified
/// scope `<project>/fn/<name>` (bare `fn/<name>` for the default project) — so this is
/// pure exposure, no new capture. Project-owned + operator-gated by the surrounding
/// `/api/functions/*` authz (Project·Read); multi-tenant safe (the scope is
/// project-qualified, and the token must hold read on that project).
#[cfg(feature = "handlers")]
pub(super) async fn operator_function_logs(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(name): Path<String>,
    Query(query): Query<LogsQuery>,
) -> Response {
    let Some(inner) = handlers.inner.as_ref() else {
        return Json(LogsResponse {
            entries: Vec::new(),
            dropped: 0,
        })
        .into_response();
    };
    let stream = match query.stream.as_deref() {
        Some("stdout") => Some(boatramp_handlers::LogStream::Stdout),
        Some("stderr") => Some(boatramp_handlers::LogStream::Stderr),
        _ => None,
    };
    let limit = query.limit.unwrap_or(200).min(1000);
    // The exact scope the function runtime tags its guest lines with — must match
    // `function_runtime`'s `project.qualified("fn/<name>")` or the tail finds nothing.
    let scope = project.as_ref().qualified(&format!("fn/{name}"));
    let (entries, dropped) = inner
        .logs
        .tail(&scope, limit, query.after.unwrap_or(0), stream);
    Json(LogsResponse { entries, dropped }).into_response()
}

/// Live log tail over SSE (`GET …/_boatramp/logs/stream`): subscribe to the
/// capture feed, filter to this site, and emit each line as an SSE `log` event
/// (the `id` is the line seq, so a reconnect can resume). The console uses this
/// instead of polling. Same `site·read` gating as the poll endpoint.
#[cfg(feature = "handlers")]
pub(super) async fn operator_logs_stream(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Path(site): Path<String>,
) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    let Some(inner) = handlers.inner.as_ref() else {
        return (StatusCode::NOT_FOUND, "handlers disabled\n").into_response();
    };
    let rx = inner.logs.subscribe();
    let stream = futures::stream::unfold(rx, move |mut rx| {
        let site = site.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok((scope, entry)) if scope == site => {
                        let data = serde_json::to_string(&entry).unwrap_or_default();
                        let event = Event::default()
                            .id(entry.seq.to_string())
                            .event("log")
                            .data(data);
                        return Some((Ok::<_, std::convert::Infallible>(event), rx));
                    }
                    // Another site's line — keep waiting.
                    Ok(_) => continue,
                    // Fell behind: skip the gap and resume.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Live function-log tail over SSE (`GET /api/functions/{name}/_boatramp/logs/stream`)
/// — the counterpart to [`operator_logs_stream`] for the web console's function view.
/// Subscribes to the same capture feed and filters to the function's project-qualified
/// scope (`<project>/fn/<name>`; bare `fn/<name>` for the default project), matching
/// what [`operator_function_logs`] tails and what the function runtime writes. Same
/// `/api/functions/*` project-owned read gating.
#[cfg(feature = "handlers")]
pub(super) async fn operator_function_logs_stream(
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(project): Extension<crate::project_scope::ProjectContext>,
    Path(name): Path<String>,
) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    let Some(inner) = handlers.inner.as_ref() else {
        return (StatusCode::NOT_FOUND, "handlers disabled\n").into_response();
    };
    let want = project.as_ref().qualified(&format!("fn/{name}"));
    let rx = inner.logs.subscribe();
    let stream = futures::stream::unfold(rx, move |mut rx| {
        let want = want.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok((scope, entry)) if scope == want => {
                        let data = serde_json::to_string(&entry).unwrap_or_default();
                        let event = Event::default()
                            .id(entry.seq.to_string())
                            .event("log")
                            .data(data);
                        return Some((Ok::<_, std::convert::Infallible>(event), rx));
                    }
                    // Another scope's line — keep waiting.
                    Ok(_) => continue,
                    // Fell behind: skip the gap and resume.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

/// Admin-scoped Prometheus text exporter (`*` scope via the API auth
/// middleware). Always renders the process-wide serving + lifecycle counters
/// (request status classes / cache results / bytes, deploys, activations, cert
/// renewals); with the handlers feature it also renders the
/// per-`(site, trigger, route)` invocation counters plus, sampled at scrape
/// time, per-consumer queue-depth + dead-letter gauges across every site
/// (queue depth / consumer lag / DLQ).
#[cfg_attr(not(feature = "handlers"), allow(unused_variables))]
pub(super) async fn prometheus_metrics(
    State(deploy): State<DeployStore>,
    Extension(handlers): Extension<Arc<HandlerRuntime>>,
    Extension(daemon): Extension<Arc<DaemonRuntime>>,
) -> Response {
    let mut body = srvmetrics::server_metrics().render_prometheus();
    body.push_str(&boatramp_core::compute::isolation_metrics::render_prometheus());
    body.push_str(&boatramp_core::compute::db_relay_metrics::render_prometheus());
    body.push_str(&boatramp_core::messaging::ephemeral_metrics::render_prometheus());
    // The active dynamic-config generation, as an info gauge whose `generation`
    // label is the `daemon/current` content address (`none` on the pure file
    // baseline). Scraping it across a cluster shows whether every node converged.
    let generation = daemon.generation().unwrap_or_else(|| "none".to_string());
    body.push_str(
        "# HELP boatramp_daemon_config_info Active dynamic daemon-config generation.\n\
         # TYPE boatramp_daemon_config_info gauge\n",
    );
    body.push_str(&format!(
        "boatramp_daemon_config_info{{generation=\"{generation}\"}} 1\n"
    ));
    #[cfg(feature = "handlers")]
    if let Some(inner) = handlers.inner.as_ref() {
        body.push_str(&inner.metrics.render_prometheus());
        if let Some(messaging) = &inner.messaging {
            let mut rows = Vec::new();
            // Best-effort: a deploy-store error just omits the gauges rather
            // than failing the whole scrape.
            if let Ok(sites) = deploy.list_sites(ProjectRef::DEFAULT).await {
                for site in sites {
                    // The Prometheus consumer gauges need only backlog/dlq, not the owning node.
                    if let Ok(stats) =
                        collect_consumer_stats(&deploy, messaging.as_ref(), &site, None).await
                    {
                        for s in stats {
                            rows.push(metrics::ConsumerGauge {
                                site: site.clone(),
                                scope: s.scope,
                                topic: s.topic,
                                backlog: s.backlog,
                                dead_letters: s.dead_letters,
                            });
                        }
                    }
                }
            }
            body.push_str(&metrics::render_consumer_gauges(&rows));
        }
        // Orphaned-work gauges (v0.7.1): concrete topics with claimable work no active consumer
        // covers, computed by the scheduler's maintenance pass. Empty (no series) in the healthy
        // steady state.
        body.push_str(&inner.metrics.render_orphaned_gauges());
        // Function usage series (FA-4), from the persisted metering aggregates.
        // Best-effort: a store error omits the block rather than failing the scrape.
        if let Ok(mut usage) = deploy.list_metering(ProjectRef::DEFAULT).await
            && !usage.is_empty()
        {
            usage.sort_by(|a, b| a.function.cmp(&b.function));
            body.push_str(
                "# HELP boatramp_function_invocations_total Function invocations metered.\n\
                     # TYPE boatramp_function_invocations_total counter\n",
            );
            for m in &usage {
                let f = metrics::escape_label(&m.function);
                body.push_str(&format!(
                    "boatramp_function_invocations_total{{function=\"{f}\"}} {}\n",
                    m.invocations
                ));
            }
            body.push_str(
                    "# HELP boatramp_function_failures_total Function invocations that failed to deliver.\n\
                     # TYPE boatramp_function_failures_total counter\n",
                );
            for m in &usage {
                let f = metrics::escape_label(&m.function);
                body.push_str(&format!(
                    "boatramp_function_failures_total{{function=\"{f}\"}} {}\n",
                    m.failures
                ));
            }
            body.push_str(
                    "# HELP boatramp_function_duration_ms_total Summed function wall-clock duration, ms.\n\
                     # TYPE boatramp_function_duration_ms_total counter\n",
                );
            for m in &usage {
                let f = metrics::escape_label(&m.function);
                body.push_str(&format!(
                    "boatramp_function_duration_ms_total{{function=\"{f}\"}} {}\n",
                    m.duration_ms_total
                ));
            }
        }
    }
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response()
}

#[cfg(all(test, feature = "handlers"))]
mod retention_merge_tests {
    use super::*;
    use boatramp_core::messaging::TopicPolicy;

    /// Security F-A: a partial `queue policy` edit MERGES — an omitted axis keeps its stored value,
    /// so it never silently resets a prior `--retention-ms 0` opt-out back to the default-on window.
    #[test]
    fn partial_policy_update_preserves_an_omitted_retention_optout() {
        // The operator first opts the topic OUT of time-based retention and sets a depth cap.
        let existing = TopicPolicy::new()
            .with_retention_ms(Some(0))
            .with_max_depth(Some(5));
        // A LATER edit that touches only the rate cap (omits every other axis).
        let req = QueuePolicyRequest {
            topic: "t".into(),
            alias: None,
            max_depth: None,
            max_rate_per_sec: Some(10),
            max_unflushed: None,
            retention_ms: None,
            retention_bytes: None,
        };
        let merged = merged_policy(&existing, &req);
        assert_eq!(
            merged.retention_ms,
            Some(0),
            "the retention opt-out is PRESERVED, not reset to the default-on window (F-A)"
        );
        assert_eq!(
            merged.max_depth,
            Some(5),
            "the pre-existing depth cap is preserved by the partial edit"
        );
        assert_eq!(
            merged.max_rate_per_sec,
            Some(10),
            "the newly-specified axis is applied"
        );
    }
}

#[cfg(all(test, feature = "handlers"))]
mod foreign_tests {
    use boatramp_core::authz::GrantedRole;
    use boatramp_core::cose::{LocalSigner, Signer, TokenAlg};

    fn principal(role: &str) -> crate::auth::VerifiedPrincipal {
        crate::auth::VerifiedPrincipal {
            subject: "t".into(),
            roles: vec![GrantedRole::global(role)],
        }
    }

    /// Node health shows every backend's foreign-instance COUNT to a System·Read caller (a broad
    /// monitoring role), and the instance NAMES only to System·Admin.
    #[tokio::test]
    async fn foreign_instance_names_are_system_admin_only() {
        boatramp_core::compute::isolation_metrics::set_foreign_instances(
            "docker-nh-test",
            vec!["acme/web/0".into()],
        );
        let root = LocalSigner::generate(TokenAlg::Es256);
        let auth = crate::auth::Auth::with_key(
            root.public_key(),
            std::sync::Arc::new(boatramp_core::kv::MemoryKv::new()),
        );
        // `operator`: the built-in node-level read role (System·Read, no System·Admin).
        let reader = principal("operator");
        let read = boatramp_core::authz::Right::new(
            boatramp_core::authz::Resource::System,
            None,
            boatramp_core::authz::Action::Read,
        );
        assert!(
            auth.authorize_roles(&reader.roles, &read, false)
                .await
                .unwrap(),
            "the test's reader holds System·Read (it can reach /api/node-health)"
        );
        let entry = |names: bool| {
            super::foreign_instances_section(names)
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["backend"] == "docker-nh-test")
                .cloned()
                .expect("listed")
        };
        // System·Read: the count, never the names.
        let shown = super::may_see_instance_names(&auth, Some(&reader)).await;
        assert!(!shown, "a System·Read caller sees instance names");
        let e = entry(shown);
        assert_eq!(
            (e["count"].as_u64(), e["severity"].as_str()),
            (Some(1), Some("info"))
        );
        assert!(e.get("instances").is_none(), "{e}");
        // No verified principal: counts only (fail closed).
        assert!(!super::may_see_instance_names(&auth, None).await);
        // System·Admin: the names too.
        let shown = super::may_see_instance_names(&auth, Some(&principal("admin"))).await;
        assert!(shown, "System·Admin does not see instance names");
        assert_eq!(entry(shown)["instances"], serde_json::json!(["acme/web/0"]));
    }
}
