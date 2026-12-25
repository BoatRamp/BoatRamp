//! The background scheduler: the per-tick loop that drives each active
//! deployment's consumers, crons, and blob-change watchers, plus the shared
//! per-site limit/permit/error helpers the request path also uses.
//! `handlers`-gated; pulls the serve-pipeline scope in via `use super::*`.

use super::*;
use boatramp_core::project::ProjectRef;

/// How often the scheduler polls each active consumer for messages.
#[cfg(feature = "handlers")]
const SCHEDULER_TICK: Duration = Duration::from_millis(500);
/// Visibility-timeout lease per consumer delivery.
#[cfg(feature = "handlers")]
pub(super) const CONSUMER_LEASE: Duration = Duration::from_secs(30);
/// Deliveries before a message is dead-lettered.
#[cfg(feature = "handlers")]
pub(super) const CONSUMER_MAX_ATTEMPTS: u32 = 5;
/// Messages claimed per consumer per tick.
#[cfg(feature = "handlers")]
pub(super) const CONSUMER_BATCH: usize = 16;
/// How often the orphan maintenance pass runs: the orphaned-topic detection (a full scan of the
/// indexed topics), the orphan retention sweep, the orphan gauges and the orphan WARN. It used to run
/// on every 500 ms maintenance tick, so one orphaned topic cost two full scans a second. Also the cap
/// on an uncovered ready topic's drainer backoff (see [`UncoveredPark`]), and the cadence of each
/// function's / workflow's full invocation / run scan (between them the drain reads only the pending
/// index — see `DeployStore::list_pending_invocations`).
#[cfg(feature = "handlers")]
pub(crate) const ORPHAN_MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

/// What the active consumers cover, as found by one complete maintenance walk: every active
/// consumer's namespaced subscription (exact, or a `{tenant}` template) and every declared stream's
/// namespaced topic pattern. Sorted and deduplicated, so two walks over the same deployments compare
/// equal.
#[cfg(feature = "handlers")]
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ConsumerCoverage {
    pub(crate) subscriptions: Vec<String>,
    pub(crate) stream_topics: Vec<String>,
}

#[cfg(feature = "handlers")]
impl ConsumerCoverage {
    fn new(mut subscriptions: Vec<String>, mut stream_topics: Vec<String>) -> Self {
        subscriptions.sort();
        subscriptions.dedup();
        stream_topics.sort();
        stream_topics.dedup();
        Self {
            subscriptions,
            stream_topics,
        }
    }

    /// Whether an active consumer subscription matches this concrete topic, using the same matcher
    /// the dispatch uses (so "covered" here and "dispatched" in a drain agree).
    pub(crate) fn covers(&self, topic: &str) -> bool {
        self.subscriptions
            .iter()
            .any(|sub| boatramp_core::messaging::tenant_tmpl_matches(sub, topic).is_some())
    }
}

/// The latest [`ConsumerCoverage`] and a generation that advances each time it changes. `None` until
/// the first complete maintenance walk (the drainer then parks nothing).
#[cfg(feature = "handlers")]
#[derive(Debug, Default)]
pub(crate) struct CoverageState {
    generation: u64,
    current: Option<Arc<ConsumerCoverage>>,
}

/// Record this walk's coverage. Returns `true` when it differs from the previous one (a consumer or
/// stream appeared or went away), so the caller can wake the drainer to re-probe parked topics now.
#[cfg(feature = "handlers")]
fn publish_coverage(inner: &HandlerRuntimeInner, coverage: ConsumerCoverage) -> bool {
    let mut state = inner.consumer_coverage.lock().unwrap();
    if state.current.as_deref() == Some(&coverage) {
        return false;
    }
    state.generation = state.generation.wrapping_add(1);
    state.current = Some(Arc::new(coverage));
    true
}

/// Forget the coverage (a walk failed part-way): the drainer then parks nothing and re-probes
/// every topic until the next complete walk publishes coverage again.
#[cfg(feature = "handlers")]
pub(crate) fn invalidate_coverage(inner: &HandlerRuntimeInner) {
    let mut state = inner.consumer_coverage.lock().unwrap();
    if state.current.take().is_some() {
        state.generation = state.generation.wrapping_add(1);
    }
}

/// The latest coverage and its generation.
#[cfg(feature = "handlers")]
pub(crate) fn coverage_snapshot(
    inner: &HandlerRuntimeInner,
) -> (u64, Option<Arc<ConsumerCoverage>>) {
    let state = inner.consumer_coverage.lock().unwrap();
    (state.generation, state.current.clone())
}

/// How often the scheduler loops actually did work. Read by tests; never a correctness input.
#[cfg(feature = "handlers")]
#[derive(Debug, Default)]
pub(crate) struct SchedulerCounters {
    /// Delivery-drainer passes that dispatched a non-empty topic set.
    pub(crate) drain_passes: std::sync::atomic::AtomicU64,
    /// Orphan maintenance passes that scanned the indexed topics.
    pub(crate) orphan_scans: std::sync::atomic::AtomicU64,
}

/// The drainer's parking lot for ready topics no active consumer covers.
///
/// Such a topic keeps its ready marker forever: only a claim prunes a marker, and nothing claims a
/// topic without a consumer. Without parking, every drainer cycle (each safety-net tick, and each
/// publish anywhere on the node) dispatched it again: a full walk of every project, site and
/// deployment manifest that found no consumer. Parked, the topic is left out of the drain and
/// re-probed with an exponential backoff (from the safety-net interval up to the orphan maintenance
/// interval). A change in coverage (a consumer or stream deployed or removed) clears every park, so a
/// new consumer is served at once; a topic that leaves the ready set (drained, purged) is forgotten.
///
/// New records on a parked topic do not unpark it: nothing can claim them until a consumer covers
/// the topic, and that is a coverage change.
#[cfg(feature = "handlers")]
#[derive(Debug, Default)]
pub(crate) struct UncoveredPark {
    coverage_generation: u64,
    /// topic -> (next probe, current backoff)
    parked: std::collections::HashMap<String, (std::time::Instant, Duration)>,
}

#[cfg(feature = "handlers")]
impl UncoveredPark {
    /// Filter this cycle's candidate topics: keep every covered topic, and an uncovered one only when
    /// its probe is due (then back it off further). With no coverage yet, keep everything.
    pub(crate) fn select(
        &mut self,
        candidates: Vec<String>,
        coverage_generation: u64,
        coverage: Option<&ConsumerCoverage>,
        now: std::time::Instant,
        base: Duration,
        cap: Duration,
    ) -> Vec<String> {
        if coverage_generation != self.coverage_generation {
            self.parked.clear();
            self.coverage_generation = coverage_generation;
        }
        let Some(coverage) = coverage else {
            return candidates;
        };
        let base = base.max(Duration::from_millis(1)).min(cap);
        let candidates: std::collections::HashSet<String> = candidates.into_iter().collect();
        // Forget a parked topic that is no longer a candidate (drained or purged).
        self.parked.retain(|topic, _| candidates.contains(topic));
        let mut keep = Vec::with_capacity(candidates.len());
        for topic in candidates {
            if coverage.covers(&topic) {
                self.parked.remove(&topic);
                keep.push(topic);
                continue;
            }
            match self.parked.get_mut(&topic) {
                Some((next, _)) if now < *next => {}
                Some((next, backoff)) => {
                    *backoff = backoff.saturating_mul(2).min(cap);
                    *next = now + *backoff;
                    keep.push(topic);
                }
                None => {
                    self.parked.insert(topic.clone(), (now + base, base));
                    keep.push(topic);
                }
            }
        }
        keep
    }

    /// How many topics are parked right now.
    #[cfg(test)]
    pub(crate) fn parked(&self) -> usize {
        self.parked.len()
    }
}

/// Which consumers a scheduler pass drives (event-driven delivery). Selects the topic set only — the
/// binding-build + claim + dispatch body is identical whichever is chosen.
#[cfg(feature = "handlers")]
#[derive(Clone, Copy)]
pub(super) enum ConsumerFilter<'a> {
    /// Drive EVERY active consumer (the fallback full poll for a backend without a ready-set, and the
    /// legacy path every existing caller/test uses). Also runs crons + the async lane + retention.
    All,
    /// Drive NO consumers this pass — the event-driven drainer owns delivery — but still run the
    /// maintenance work (crons, async lane, retention sweep, session reap). The maintenance-loop pass
    /// when the ready-set drainer is active.
    Skip,
    /// Drive exactly the consumers whose namespaced topic is in this set (the ready topics). Skips
    /// crons/async/retention (those are the maintenance loop's job) — a pure delivery drain.
    Topics(&'a std::collections::HashSet<String>),
}

/// How a maintenance pass treats the async lane / crons / blob watchers under Phase-D sharding (B10).
/// Orthogonal to [`ConsumerFilter`] (which selects the *delivery* topics): this selects the *async*
/// work. Only meaningful on a maintenance pass (`All`/`Skip`); a `Topics` delivery drain ignores it.
#[cfg(feature = "handlers")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AsyncPass {
    /// The legacy leader-gate (pre-B10, and every existing caller/test): crons, the async drain, and
    /// blob watchers run iff this node passes `cron_leader_gate` (single node ⇒ always). Byte-for-byte
    /// the pre-sharding behavior — no shard gate is consulted. Used where sharding isn't wired.
    Legacy,
    /// The **sharded fast path** (B10 common case): drain/fire/watch only the function/cron identities
    /// this node HRW-OWNS (`async_shard_owns`). Each node does its ~1/N share; the leader is no longer
    /// the single async funnel. Crons + blob watchers fire ONLY here (owner-only single-fire).
    Sharded,
    /// The **unsharded safety-net** (B10 backstop, B7 no-owner window): drain EVERY function's async
    /// invocations regardless of ownership, so a function orphaned during a membership transition still
    /// gets drained by some node within one safety-net interval. Safe because the claim is a CAS
    /// (redundant scans are idempotent — Invariant 2). Crons + blob watchers are NOT run on this pass
    /// (they have no cross-node dedup for *firing/watching*, so a non-owner must not fire/watch them).
    UnshardedSafetyNet,
}

/// The dispatch scope for a consumer / cron on `(project, base)` where `base` is the site (or
/// `{site}/{alias}`). PROJECT-QUALIFIED, identical to the handler path (`project_ref.qualified`) and
/// the function path, so a consumer/cron's `wasi:blobstore` (`hblob/{scope}/…`) and its plain-topic
/// namespace resolve to the SAME namespace this project's handlers use, isolated across projects that
/// share a site name. `qualified` is two-segment for EVERY project including the reserved `default`
/// (v0.31.0 Finding 8: `default` ⇒ `default/{base}`, disjoint from every named project), closing the
/// bug where a project's consumer addressed an empty, cross-project-colliding `hblob/{site}/…`.
#[cfg(feature = "handlers")]
fn consumer_dispatch_scope(project: ProjectRef<'_>, base: &str) -> String {
    // MUTATION SEAM (gate `bare_scope`): drop the project qualification, reproducing the bug (the
    // consumer scope diverges from the handler's). Compiled out of shipped builds; the gate then goes
    // RED because the consumer scope no longer equals the handler's `qualified` scope.
    if consumerscope_mutation().as_deref() == Some("bare_scope") {
        return base.to_string();
    }
    project.qualified(base)
}

/// The active consumer-scope mutation (anti-hollow gate), or `None`. Present ONLY under `cfg(test)`
/// or the `consumer-scope-gate-mutation` feature; a shipped build has neither, so
/// [`consumer_dispatch_scope`] always project-qualifies and this is a dead `None`.
#[cfg(all(
    feature = "handlers",
    any(test, feature = "consumer-scope-gate-mutation")
))]
fn consumerscope_mutation() -> Option<String> {
    std::env::var("BOATRAMP_CONSUMERSCOPE_MUTATION").ok()
}
#[cfg(all(
    feature = "handlers",
    not(any(test, feature = "consumer-scope-gate-mutation"))
))]
#[inline]
fn consumerscope_mutation() -> Option<String> {
    None
}

/// Per-invocation limits from the site's caps only (consumers have no
/// per-component limit config), clamped to the engine ceiling downstream.
#[cfg(feature = "handlers")]
fn site_limits(
    site_handlers: &boatramp_core::config::HandlersSiteConfig,
) -> boatramp_handlers::Limits {
    // Unset memory ⇒ inherit the lane ceiling (sentinel `usize::MAX`; the engine clamps down). This
    // is how a consumer on a lane with a raised `async_max_memory_mb` gets the headroom — a
    // `max_memory_mb` on the site only ever clamps the consumer DOWN from the ceiling. In the struct
    // initializer (not a post-`default()` reassignment) to satisfy `field_reassign_with_default`.
    let mut limits = boatramp_handlers::Limits {
        memory_bytes: site_handlers
            .max_memory_mb
            .map(|mb| (mb as usize).saturating_mul(1024 * 1024))
            .unwrap_or(usize::MAX),
        ..boatramp_handlers::Limits::default()
    };
    if let Some(ms) = site_handlers.max_timeout_ms {
        limits.timeout_ms = ms as u64;
    }
    limits
}

/// Current wall-clock decomposed into cron fields (+ a monotonic minute stamp
/// for once-per-minute dedup).
#[cfg(feature = "handlers")]
#[derive(Clone, Copy)]
pub(super) struct CronNow {
    pub(super) minute: u32,
    pub(super) hour: u32,
    pub(super) dom: u32,
    pub(super) month: u32,
    pub(super) dow: u32,
    pub(super) minute_stamp: i64,
}

#[cfg(feature = "handlers")]
impl CronNow {
    fn now() -> Self {
        use chrono::{Datelike, Timelike, Utc};
        let t = Utc::now();
        Self {
            minute: t.minute(),
            hour: t.hour(),
            dom: t.day(),
            month: t.month(),
            dow: t.weekday().num_days_from_sunday(),
            minute_stamp: t.timestamp().div_euclid(60),
        }
    }
}

/// Per-cron scheduler state: the minute we last fired in (dedup across the
/// sub-minute ticks) and whether a fire is still running (for `overlap: Skip`).
#[cfg(feature = "handlers")]
pub(super) struct CronEntry {
    last_minute: i64,
    pub(super) running: Arc<std::sync::atomic::AtomicBool>,
}

/// A handle to the background scheduler that can **fully quiesce** it on shutdown — not just
/// abort the outer loop, but stop it spawning new work and abort+await its DETACHED children
/// (the delivery drainer, the per-site blob watchers) so NONE of them can issue a KV write after
/// the store is closed. This is the Part-A prerequisite for a lossless quiesce-then-`close()`:
/// aborting a tokio task then AWAITING it is the only way to be sure it issues no further write.
///
/// The old contract (a bare [`abort`](tokio::task::JoinHandle::abort) on the outer handle) left
/// the drainer + blob watchers running detached — they kept writing right up to (and past) the
/// store close, which is exactly what produced a fresh WAL segment on shutdown.
#[cfg(feature = "handlers")]
pub struct SchedulerHandle {
    /// The outer scheduler task. On [`quiesce`](Self::quiesce) it observes the cancel signal,
    /// aborts+awaits its children, then returns — so awaiting it means the whole scheduler tree
    /// has stopped writing.
    handle: tokio::task::JoinHandle<()>,
    /// Signals the scheduler loop to stop: flips to `true` on [`quiesce`](Self::quiesce).
    cancel: tokio::sync::watch::Sender<bool>,
}

#[cfg(feature = "handlers")]
impl SchedulerHandle {
    /// Signal the scheduler to stop and **await** its full quiescence — the outer loop breaks,
    /// aborts+awaits the drainer + every blob watcher + any in-flight cron fire, then returns.
    /// After this resolves NO scheduler task can issue another KV write, so the caller may safely
    /// `close()` the store. Bounded by the caller's `close` timeout (a slow child is abandoned by
    /// the outer timeout, fail-safe).
    pub async fn quiesce(self) {
        // Ask the loop to stop; a send error just means the task already exited (fine).
        let _ = self.cancel.send(true);
        // Await the outer task: it runs the child abort+await on the cancel path before returning.
        // A JoinError (the task panicked/was cancelled) is not actionable at shutdown — log-free.
        let _ = self.handle.await;
    }

    /// Abort the scheduler without awaiting quiescence (the legacy best-effort stop). Used only
    /// where the caller cannot await (a non-async drop path); prefer [`quiesce`](Self::quiesce).
    pub fn abort(&self) {
        let _ = self.cancel.send(true);
        self.handle.abort();
    }
}

impl HandlerRuntime {
    /// Spawn the **background scheduler**: a loop that drives each *active*
    /// deployment's consumers and crons. "Active" = a site's
    /// current (production) deployment plus any site-configured background
    /// aliases; previews are never enumerated, so a preview deployment runs
    /// request handlers but **no background work**. Returns `None` when handlers
    /// are disabled (or no runtime). The caller calls
    /// [`SchedulerHandle::quiesce`] on shutdown to fully stop it (drainer + blob
    /// watchers + in-flight crons) BEFORE closing the KV store.
    #[cfg(feature = "handlers")]
    pub fn spawn_scheduler(&self, deploy: DeployStore) -> Option<SchedulerHandle> {
        let inner = self.inner.clone()?;
        // The shutdown cancel signal: the loop selects on this and stops on `true`, then aborts+
        // awaits its detached children so none can write after the store closes (Part A).
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        // Event-driven delivery: is a durable ready-set available? If the messaging backend supports
        // it (an atomic `write_batch` — B2), delivery is driven by the ready-set DRAINER and the
        // maintenance tick skips the per-consumer poll. Otherwise (no messaging, or a non-atomic
        // backend) the maintenance tick keeps the legacy full poll — never losing a message, just
        // paying the old O(#topics) cost. Decided once at spawn (the backend doesn't change).
        let ready_set = inner
            .messaging
            .as_ref()
            .is_some_and(|m| m.supports_ready_set());

        let handle = tokio::spawn(async move {
            // --- the delivery drainer (event-driven), spawned only when the ready-set is available.
            // It reacts to the durable ready-set (∪ the due-heap) instead of polling every topic. On a
            // non-ready-set backend this is not spawned and the maintenance tick below does the full
            // poll (fallback), so delivery is never lost — only the idle-scaling win is forgone.
            let drainer = ready_set.then(|| {
                let inner = inner.clone();
                let deploy = deploy.clone();
                tokio::spawn(async move { run_delivery_drainer(inner, deploy).await })
            });
            // The maintenance pass's state across ticks (caches, cron/sweep throttles, the blob
            // watchers and in-flight cron fires — the last two held so shutdown can stop them).
            let mut state = MaintenanceState::default();
            let mut interval = tokio::time::interval(SCHEDULER_TICK);
            // A pass that takes longer than the tick must not be followed by catch-up ticks. The
            // default (`Burst`) fires every missed tick at once, so once a pass costs ≥ 500 ms the
            // loop runs back to back and pins a core (seen live: ~1.2 passes/s, 106% CPU). `Delay`
            // always leaves a full tick of idle between passes.
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The orphan maintenance pass (orphan scan, its retention sweep, gauges, WARN) runs on
            // its own coarse cadence, not every tick. First run: right after the first tick's walk.
            let orphan_interval = inner.orphan_maintenance_interval();
            let mut last_orphan_scan: Option<tokio::time::Instant> = None;
            let shard_active = deploy.supports_invocation_cas() && inner.messaging.is_some();
            // The unsharded safety-net cadence (B7 no-owner backstop) reuses the delivery safety-net
            // interval (B17: no new knob) — a coarse periodic full drain that re-derives every
            // function's queue so a function orphaned by a membership transition drains within one
            // interval. Only meaningful on a live shard; skipped entirely when sharding is inactive.
            let safetynet_interval = inner.delivery_config().safetynet_interval;
            let mut last_safetynet = tokio::time::Instant::now();
            loop {
                // Wait for the next tick OR the shutdown cancel. On cancel we break to the quiesce
                // tail below — stop spawning new work and abort+await the detached children so none
                // can write after the store is closed (Part A).
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        if *cancel_rx.borrow_and_update() {
                            break;
                        }
                    }
                    _ = interval.tick() => {}
                }
                // (1) The maintenance pass (crons, async lane, workflows, sweeps, blob watchers), plus
                // the orphan maintenance pass at its own cadence.
                let orphan_due = last_orphan_scan.is_none_or(|at| at.elapsed() >= orphan_interval);
                // Not yet run successfully (no complete walk so far) ⇒ try again next tick.
                if run_maintenance_pass(&inner, &deploy, &mut state, orphan_due).await {
                    last_orphan_scan = Some(tokio::time::Instant::now());
                }
                // (2) The unsharded safety-net pass (B7): every `safetynet_interval`, on a live shard,
                // drain EVERY function's queue regardless of ownership so a no-owner window can't
                // strand work. Safe by the CAS claim (redundant scans are no-ops — Invariant 2). Crons
                // + blob watchers are NOT touched here (`UnshardedSafetyNet` skips them — no cross-node
                // firing dedup). Never runs on single node / a non-CAS backend (nothing to back up).
                if shard_active && last_safetynet.elapsed() >= safetynet_interval {
                    last_safetynet = tokio::time::Instant::now();
                    match run_scheduler_tick(
                        &inner,
                        &deploy,
                        &mut state.wasm_cache,
                        &mut state.cron_state,
                        &mut state.sweep_state,
                        CronNow::now(),
                        // The safety net is an async-only backstop; it drives no consumer delivery
                        // (the drainer / the fast pass own that) — `Skip` keeps it maintenance-only.
                        ConsumerFilter::Skip,
                        AsyncPass::UnshardedSafetyNet,
                    )
                    .await
                    {
                        Ok((_, fired)) => state.cron_handles.extend(fired),
                        Err(err) => {
                            tracing::warn!(%err, "async safety-net pass failed");
                            invalidate_coverage(&inner);
                        }
                    }
                }
            }

            // --- Shutdown quiescence (Part A): the loop broke on the cancel signal. Stop the
            // detached children so NONE can issue a KV write after the store is closed. Abort THEN
            // await each — an abort alone only *requests* cancellation; awaiting is what guarantees
            // the task has stopped at its next await point and will run no further code.
            if let Some(drainer) = drainer {
                drainer.abort();
                let _ = drainer.await;
            }
            for (_, watcher) in state.blob_watchers.drain() {
                watcher.abort();
                let _ = watcher.await;
            }
            // In-flight cron fires: await the ones already running (bounded — the loop stopped
            // spawning new ones). A fire that has not finished is aborted+awaited so it cannot land
            // a late enqueue write. The outer `close` timeout bounds a wedged fire (fail-safe).
            for fire in state.cron_handles.drain(..) {
                fire.abort();
                let _ = fire.await;
            }
        });
        Some(SchedulerHandle {
            handle,
            cancel: cancel_tx,
        })
    }
}

/// The maintenance loop's state across passes.
#[cfg(feature = "handlers")]
#[derive(Default)]
pub(crate) struct MaintenanceState {
    pub(super) wasm_cache: std::collections::HashMap<String, Vec<u8>>,
    pub(super) cron_state: std::collections::HashMap<String, CronEntry>,
    pub(super) sweep_state: std::collections::HashMap<String, i64>,
    pub(super) blob_watchers: std::collections::HashMap<String, tokio::task::JoinHandle<()>>,
    /// In-flight cron fires (a fire can enqueue an async invocation — a KV write), held so shutdown
    /// can await them; pruned of finished ones each pass.
    pub(super) cron_handles: Vec<tokio::task::JoinHandle<()>>,
}

/// One **maintenance pass**, as the scheduler loop runs it every tick: the walk (crons, the async
/// lane, workflows, sweeps, session reap; the per-consumer poll too on a backend without a
/// ready-set), the blob-watcher reconcile, and — when `orphan_due` — the orphan maintenance pass.
/// Returns whether the orphan pass ran (it can't before a walk has completed).
#[cfg(feature = "handlers")]
pub(crate) async fn run_maintenance_pass(
    inner: &Arc<HandlerRuntimeInner>,
    deploy: &DeployStore,
    state: &mut MaintenanceState,
    orphan_due: bool,
) -> bool {
    // When the ready-set drainer owns delivery the walk skips the per-consumer poll (`Skip`);
    // without a ready-set it keeps the legacy full poll (`All`, the fallback).
    let consumers = if inner
        .messaging
        .as_ref()
        .is_some_and(|m| m.supports_ready_set())
    {
        ConsumerFilter::Skip
    } else {
        ConsumerFilter::All
    };
    // Phase-D async sharding (B10) is ACTIVE only when the async claim can be made race-safe: a
    // linearizable-CAS KV backend AND a messaging substrate to derive the HRW assignment from.
    // Otherwise the legacy leader-gate (owns-all) — on single node both resolve to "own all".
    let fast_pass = if deploy.supports_invocation_cas() && inner.messaging.is_some() {
        AsyncPass::Sharded
    } else {
        AsyncPass::Legacy
    };
    // Prune finished cron fires so the held set stays bounded on a long-running node.
    state.cron_handles.retain(|h| !h.is_finished());
    match run_scheduler_tick(
        inner,
        deploy,
        &mut state.wasm_cache,
        &mut state.cron_state,
        &mut state.sweep_state,
        CronNow::now(),
        consumers,
        fast_pass,
    )
    .await
    {
        Ok((_, fired)) => state.cron_handles.extend(fired),
        Err(err) => {
            tracing::warn!(%err, "scheduler tick failed");
            // The walk stopped part-way, so the coverage it would have published is unknown: drop
            // the last one rather than let the drainer keep parking topics on stale coverage (a
            // consumer deployed since would wait out a backoff). Re-published by the next walk.
            invalidate_coverage(inner);
        }
    }
    reconcile_blob_watchers(inner, deploy, &mut state.blob_watchers, fast_pass).await;
    orphan_due && run_orphan_maintenance(inner, deploy).await
}

/// The **event-driven delivery drainer** (Phase A): react to the durable ready-set + due-heap instead
/// of polling every topic. It (1) waits on the fast-path wake OR the safety-net timer (whichever
/// first), (2) drains the ready-set — mapping each ready topic to its consumer(s) and dispatching —
/// (3) fires lease-expiry redelivery from a per-message-deadline due-heap, and (4) periodically
/// rebuilds the ready-set from the authoritative index (the lost-marker / fresh-node self-heal). An
/// idle topic costs nothing: it is absent from the ready-set, so 10 000 idle topics cost the same as
/// 10 (the headline win). The durable ready-set is the AUTHORITY for *where* to look; the wake is a
/// pure latency optimization (a dropped wake ⇒ the safety-net still delivers, B12).
#[cfg(feature = "handlers")]
async fn run_delivery_drainer(inner: Arc<HandlerRuntimeInner>, deploy: DeployStore) {
    let Some(messaging) = inner.messaging.clone() else {
        return; // no messaging backend — nothing to drain (defensive; spawn already checked)
    };
    let cfg = inner.delivery_config();
    // The fast-path wake, if the backend offers one (a publish/nack fires it post-commit). Absent ⇒
    // the drainer relies on the safety-net timer alone (still correct, just higher latency).
    let wake = messaging.wake_handle();
    // Component-byte cache, shared across drains (content-addressed, never changes).
    let mut wasm_cache: std::collections::HashMap<String, Vec<u8>> =
        std::collections::HashMap::new();
    // A throwaway cron/sweep state — the drainer never fires crons/sweeps (it passes `Topics`), so
    // these are never touched; they satisfy `run_scheduler_tick`'s signature only.
    let mut cron_state: std::collections::HashMap<String, CronEntry> =
        std::collections::HashMap::new();
    let mut sweep_state: std::collections::HashMap<String, i64> = std::collections::HashMap::new();

    // The redelivery **due-heap** (B6): a pure rebuild-from-durable-state cache of per-topic next
    // lease-expiry deadlines. NEVER the authority — rebuilt from the index on start (below) and on a
    // periodic cadence, so a lost heap costs bounded latency, never a lost redelivery.
    let mut due_heap: std::collections::BinaryHeap<std::cmp::Reverse<(u64, String)>> =
        std::collections::BinaryHeap::new();

    // Startup safety-net (B6): before trusting the wake/heap, do a full ready-set rebuild AND a full
    // due-heap rebuild once, so a marker/heap lost across a restart is recovered before we rely on
    // the fast path. A fresh/upgraded node self-populates its ready-set here (B18).
    let leader = || inner.cron_leader_gate.get().is_none_or(|gate| gate());
    if leader()
        && let Err(err) = messaging.rebuild_ready_set().await
    {
        tracing::warn!(%err, "initial ready-set rebuild failed");
    }
    rebuild_due_heap(messaging.as_ref(), &mut due_heap).await;
    let mut last_rebuild = tokio::time::Instant::now();
    let mut last_heap_rebuild = tokio::time::Instant::now();
    // Phase D: when this node last did an UNSHARDED safety-net drain (B7 no-owner backstop). Start in
    // the past so the FIRST drain after spawn is unsharded — a node joining/restarting immediately
    // picks up any orphaned topic rather than waiting a full interval.
    let mut last_unsharded =
        tokio::time::Instant::now() - cfg.safetynet_interval.min(Duration::from_secs(60));
    // Ready topics no active consumer covers, parked on a backoff (see [`UncoveredPark`]).
    let mut uncovered = UncoveredPark::default();

    loop {
        // (1) Drain everything ready right now: the durable ready-set ∪ the topics whose lease-expiry
        // deadline has passed (popped from the due-heap). Both map to the same dispatch.
        let now_ms = boatramp_core::time::now_unix_ms();
        let ready = match messaging.ready_topics().await {
            Ok(t) => t,
            Err(err) => {
                // A backend that lost ready-set support at runtime (shouldn't happen) — fall back to
                // a full rebuild next cycle rather than silently delivering nothing.
                tracing::warn!(%err, "ready_topics failed; will rely on rebuild");
                Vec::new()
            }
        };
        // Phase D topic sharding (B8/B9): the per-wake fast path drives only the topics THIS node
        // OWNS under the applied-membership HRW assignment — so each node scans its ~1/N share and the
        // leader is no longer the single funnel. Single-node / LogMessaging owns everything
        // (`shard_owns` defaults true), so the filter is a no-op there.
        //
        // BUT the periodic safety-net pass is UNSHARDED (B7): every `safetynet_interval` this node
        // drains the WHOLE ready-set regardless of ownership. This closes the sharding **no-owner
        // window** — when a node dies, its owned topics have no surviving owner until the membership
        // change applies; the unsharded pass means SOME node still drains them within one safety-net
        // interval. Redundant claims across the old+new owner during a rebalance are SAFE (the
        // leader-serialized atomic claim delivers each message exactly once, C4/B9), so the worst case
        // is a cheap redundant empty claim — never a double-delivery, never a stranding.
        let unsharded_pass = last_unsharded.elapsed() >= cfg.safetynet_interval;
        // Candidate topics = the ready-set ∪ the topics whose lease-expiry deadline has passed (popped
        // off the due-heap — a leased message whose lease expired is claimable again, even if its
        // marker was pruned). The whole set is shard-filtered together against ONE membership snapshot.
        let mut candidates: Vec<String> = ready;
        while let Some(std::cmp::Reverse((deadline, topic))) = due_heap.peek().cloned() {
            if deadline > now_ms {
                break; // the heap is min-ordered — nothing else is due yet
            }
            due_heap.pop();
            candidates.push(topic);
        }
        // Leave out a ready topic no active consumer covers, re-probing it on a backoff (see
        // [`UncoveredPark`]): it keeps its ready marker forever, so without this every cycle walked
        // every deployment again to find no consumer for it.
        let (coverage_generation, coverage) = coverage_snapshot(&inner);
        let candidates = uncovered.select(
            candidates,
            coverage_generation,
            coverage.as_deref(),
            std::time::Instant::now(),
            cfg.safetynet_interval,
            inner.orphan_maintenance_interval(),
        );
        let topics: std::collections::HashSet<String> = if unsharded_pass {
            // Unsharded backstop (B7): drain the WHOLE candidate set regardless of ownership, closing
            // the sharding no-owner window (a dead node's orphaned topics get picked up here). Also
            // the single-node/degenerate path (`shard_owned` would return everything anyway).
            last_unsharded = tokio::time::Instant::now();
            candidates.into_iter().collect()
        } else {
            // Sharded per-wake fast path: only the topics this node OWNS under the applied-membership
            // HRW assignment — filtered as one batch against a single snapshot (B8: recompute once per
            // drain cycle). Single-node / LogMessaging owns all, so this is a no-op there.
            messaging
                .shard_owned(candidates)
                .await
                .into_iter()
                .collect()
        };

        if !topics.is_empty() {
            inner
                .scheduler_counters
                .drain_passes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Dispatch exactly the ready/due topics (the drainer's `Topics` filter): no cron/async/
            // sweep, no full walk — just the consumers whose topic is ready. Re-add the just-drained
            // topics' new deadlines to the due-heap afterward (below).
            if let Err(err) = run_scheduler_tick(
                &inner,
                &deploy,
                &mut wasm_cache,
                &mut cron_state,
                &mut sweep_state,
                CronNow::now(),
                ConsumerFilter::Topics(&topics),
                // A `Topics` delivery drain never touches the async lane / crons / watchers (it's a
                // pure per-ready-topic dispatch — `maintenance` is false), so the async pass is
                // irrelevant here; `Legacy` is the inert choice.
                AsyncPass::Legacy,
            )
            .await
            {
                tracing::warn!(%err, "delivery drain failed");
            }
        }

        // (2) Periodic ready-set rebuild (B6/B18) — the lost-marker / stale-marker / fresh-node
        // self-heal, on a LONG cadence (the one full-ish scan). Leader-gated in Phase A (it proposes
        // reconciling writes; a follower rebuild would be redundant, though safe — B7).
        if last_rebuild.elapsed() >= cfg.rebuild_interval {
            if leader()
                && let Err(err) = messaging.rebuild_ready_set().await
            {
                tracing::warn!(%err, "ready-set rebuild failed");
            }
            last_rebuild = tokio::time::Instant::now();
        }
        // (3) Periodic due-heap rebuild from durable lease state (B6) — cheaper than the ready-set
        // rebuild (bounded by leased records), on the safety-net cadence, so a lease taken on another
        // node (cluster) or a heap gap is reflected.
        if last_heap_rebuild.elapsed() >= cfg.safetynet_interval {
            rebuild_due_heap(messaging.as_ref(), &mut due_heap).await;
            last_heap_rebuild = tokio::time::Instant::now();
        }

        // (4) Sleep until the NEXT of: a fast-path wake, the safety-net timer, or the next due
        // deadline. The safety-net timer is the backstop for a dropped wake and for time-based
        // visibility; it never scans idle topics (an absent ready-set entry costs nothing).
        let until_due = due_heap
            .peek()
            .map(|std::cmp::Reverse((deadline, _))| {
                Duration::from_millis(deadline.saturating_sub(now_ms))
            })
            .unwrap_or(cfg.safetynet_interval);
        let sleep_for = until_due.min(cfg.safetynet_interval);
        match &wake {
            Some(w) => {
                // Wake OR timer, whichever first. A wake resolves immediately if one is pending
                // (coalesced), so a burst of publishes drains in one pass.
                tokio::select! {
                    _ = w.notified() => {}
                    _ = tokio::time::sleep(sleep_for) => {}
                }
            }
            None => tokio::time::sleep(sleep_for).await,
        }
    }
}

/// Rebuild the redelivery due-heap from the messaging backend's durable lease state (B6): replace the
/// heap with one entry per topic that has a future lease deadline, min-ordered by deadline. A pure
/// cache refresh — the durable records are the authority. A backend without `due_topics` support
/// yields an empty heap (redelivery then rides the safety-net's ready-set drain + lease-expiry claim).
#[cfg(feature = "handlers")]
async fn rebuild_due_heap(
    messaging: &dyn boatramp_core::messaging::Messaging,
    heap: &mut std::collections::BinaryHeap<std::cmp::Reverse<(u64, String)>>,
) {
    heap.clear();
    match messaging.due_topics().await {
        Ok(due) => {
            for (topic, deadline) in due {
                heap.push(std::cmp::Reverse((deadline, topic)));
            }
        }
        Err(err) => tracing::warn!(%err, "due-heap rebuild failed"),
    }
}

/// Reconcile the live blob-change watchers against the stored `Blob` triggers:
/// spawn a watcher for each new trigger, abort + drop watchers whose trigger was
/// removed. Single-fire cluster-wide (shared-FS clusters would otherwise fire per-node).
///
/// Pre-B10 this was strictly leader-gated (only the leader watched). Under Phase-D sharding
/// (`AsyncPass::Sharded`) a function's watchers run on the ONE node that HRW-OWNS the function
/// identity — so exactly one node watches ⇒ exactly one enqueue per change (Invariant 4), and the
/// watch load spreads off the leader. Ownership is folded into the `desired` set, so the `retain`
/// step below AUTOMATICALLY aborts a watcher this node no longer owns after a membership change
/// (rebuild-on-change, mirroring B11's rebuild-on-deploy-change) — re-covering the no-owner window.
/// A change that slips through during a transition is caught by the content-hash-idempotent enqueue
/// (the blob change body is deterministic) + the periodic re-reconcile.
#[cfg(feature = "handlers")]
async fn reconcile_blob_watchers(
    inner: &Arc<HandlerRuntimeInner>,
    deploy: &DeployStore,
    watchers: &mut std::collections::HashMap<String, tokio::task::JoinHandle<()>>,
    async_pass: AsyncPass,
) {
    use boatramp_core::function::TriggerKind;
    // The unsharded safety-net pass never (re)spawns watchers — a non-owner watching would double-
    // enqueue every change. Watchers are owner-only, reconciled on the sharded/legacy pass; the
    // safety net's job is the CAS-idempotent invocation drain, not watching.
    if async_pass == AsyncPass::UnshardedSafetyNet {
        return;
    }
    // Legacy leader-gate (single node ⇒ always): the pre-B10 behavior for the `Legacy` pass.
    let legacy_gated =
        async_pass == AsyncPass::Legacy && inner.cron_leader_gate.get().is_some_and(|gate| !gate());
    if legacy_gated {
        for (_, handle) in watchers.drain() {
            handle.abort();
        }
        return;
    }
    // Reconcile every project's blob triggers; a same-named function in two
    // projects gets two independent watchers (the watch id is project-qualified).
    let projects = deploy.discover_projects().await.unwrap_or_default();
    let mut desired = std::collections::HashSet::new();
    for project_name in projects {
        let project = ProjectRef::new(&project_name);
        // Lossy on purpose: keep watching every DECODABLE function's blobs; a record this build
        // cannot decode (written by a newer version) cannot be run here anyway, and is logged.
        let functions = match deploy.list_stored_functions_lossy(project).await {
            Ok((f, undecodable)) => {
                for key in &undecodable {
                    tracing::warn!(%key, "blob triggers: a stored function record this build cannot decode — not watched");
                }
                f
            }
            Err(_) => continue,
        };
        for function in functions {
            // Sharded (B10): only the node that owns this function's identity watches its blobs, so
            // exactly one node enqueues per change. Owns-all on single node / non-CAS backend (no-op).
            // A function this node doesn't own is simply left OUT of `desired`, so any watcher it had
            // is aborted by the `retain` below on the next reconcile after a membership change.
            if async_pass == AsyncPass::Sharded {
                let key = crate::async_shard_key_function(&project_name, &function.name);
                if !inner.async_shard_owns(deploy, &key).await {
                    continue;
                }
            }
            let triggers = deploy
                .list_triggers(project, &function.name)
                .await
                .unwrap_or_default();
            for trigger in triggers {
                let TriggerKind::Blob { prefix } = &trigger.kind else {
                    continue;
                };
                let watch_id = format!("{project_name}|{}|{}", function.name, trigger.id);
                desired.insert(watch_id.clone());
                if let std::collections::hash_map::Entry::Vacant(slot) = watchers.entry(watch_id)
                    && let Some(handle) = spawn_blob_watcher(
                        inner.clone(),
                        deploy.clone(),
                        project_name.clone(),
                        function.clone(),
                        prefix,
                    )
                    .await
                {
                    slot.insert(handle);
                }
            }
        }
    }
    // Drop watchers whose trigger no longer exists.
    watchers.retain(|id, handle| {
        if desired.contains(id) {
            true
        } else {
            handle.abort();
            false
        }
    });
}

/// Spawn a task that watches the function's blob prefix and enqueues an async
/// invocation on each change. Returns `None` if the backend can't watch (the
/// activation gate should already have refused, so this is defensive).
#[cfg(feature = "handlers")]
pub(super) async fn spawn_blob_watcher(
    inner: Arc<HandlerRuntimeInner>,
    deploy: DeployStore,
    project: String,
    function: boatramp_core::function::Function,
    prefix: &str,
) -> Option<tokio::task::JoinHandle<()>> {
    // The function's blobstore lives under its **project-qualified** namespace
    // (`hblob/fn/<name>/` for `default`, `hblob/{project}/fn/<name>/` otherwise);
    // the trigger prefix is relative to it (same key the provisioner + ledger
    // use, so a watcher and the ledger/provisioner agree).
    let project_ref = ProjectRef::new(&project);
    let storage_prefix = blob_storage_prefix(project_ref, &function.name, prefix);
    // Watch the PROJECT's own backend (PLAN-per-project-blob-backend): the function's blobs live under
    // its project-qualified namespace on ITS backend (host-resolved project, never guest input); an
    // unconfigured project resolves the global default (byte-identical to the pre-per-project watch).
    let project_storage = inner.blob_backends.backend(project_ref);
    let mut stream = match project_storage.watch(&storage_prefix).await {
        Ok(Some(stream)) => stream,
        Ok(None) => return None,
        Err(err) => {
            tracing::warn!(function = %function.name, %err, "starting blob watch failed");
            return None;
        }
    };
    let namespace = format!(
        "hblob/{}/",
        project_ref.qualified(&format!("fn/{}", function.name))
    );
    Some(tokio::spawn(async move {
        use futures::StreamExt;
        while let Some(change) = stream.next().await {
            enqueue_blob_invocation(
                &deploy,
                ProjectRef::new(&project),
                &function,
                &change,
                &namespace,
            )
            .await;
        }
    }))
}

/// The **deterministic** invocation id for a blob change (B10 Invariant 4): a SHA-256 over the
/// change's identity — project, function, pinned version, changed key, and change kind — so two
/// watchers that both observe the same change (the double-owner window of a membership transition)
/// mint the IDENTICAL id and thus enqueue exactly one logical invocation (the second write overwrites
/// an identical `Queued` record). Folding the version in means a genuinely new deploy re-fires.
#[cfg(feature = "handlers")]
fn blob_change_invocation_id(
    project: &str,
    function: &str,
    version: &str,
    key: &str,
    kind: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    // Length-prefix each field so distinct tuples can never collide by concatenation.
    for field in [project, function, version, key, kind] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    format!("blob-{}", hex::encode(hasher.finalize()))
}

/// Enqueue a durable async invocation for a blob change, with the changed key +
/// kind as the JSON request body (the function-relative key, `hblob/fn/<name>/`
/// stripped).
#[cfg(feature = "handlers")]
pub(super) async fn enqueue_blob_invocation(
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    function: &boatramp_core::function::Function,
    change: &boatramp_core::BlobChange,
    namespace: &str,
) {
    use boatramp_core::BlobChangeKind;
    let key = change.key.strip_prefix(namespace).unwrap_or(&change.key);
    let kind = match change.kind {
        BlobChangeKind::Created => "created",
        BlobChangeKind::Modified => "modified",
        BlobChangeKind::Removed => "removed",
    };
    let body = serde_json::json!({ "key": key, "kind": kind });
    let payload = serde_json::to_vec(&body).unwrap_or_default();
    let now = now_unix();
    // Content-hash-idempotent id (B10 Invariant 4): derive the invocation id from the CHANGE itself
    // (project + function + version + changed key + kind), NOT a random nonce. During the double-owner
    // window of a membership transition the old and new owner may both observe the same change; a
    // deterministic id means both enqueue the SAME record key, so the second write overwrites an
    // identical `Queued` record instead of creating a duplicate invocation — exactly one logical
    // enqueue per change, cluster-wide. (A settled record with this id is not resurrected: the drain
    // only claims `Queued`/expired-`Running`, and a re-observed change after settlement is a genuinely
    // new event only if the version advanced, which the id folds in.)
    let id = blob_change_invocation_id(
        project.as_str(),
        &function.name,
        &function.active,
        key,
        kind,
    );
    let inv = boatramp_core::function::Invocation {
        id,
        function: function.name.clone(),
        version: function.active.clone(),
        mode: boatramp_core::function::InvokeMode::Async,
        status: boatramp_core::function::InvocationStatus::Queued,
        idempotency_key: None,
        attempts: 0,
        lease_expires: None,
        request_b64: (!payload.is_empty()).then(|| b64_encode(&payload)),
        request_content_type: Some("application/json".to_string()),
        result: None,
        created: now,
        updated: now,
    };
    // Create-if-absent-or-terminal (B10): never overwrite a `Queued`/`Running` record, so a second
    // observation of this change (the double-owner window, or a duplicate watcher event) coalesces
    // into the in-flight invocation instead of resurrecting it into a second run; a change after the
    // previous run settled re-fires. (The blind `put_invocation` here reset an in-flight record to
    // `Queued`, re-arming a second execution.)
    if let Err(err) = deploy.refire_invocation(project, &inv).await {
        tracing::warn!(function = %function.name, %err, "enqueuing blob invocation failed");
    }
}

/// One scheduler pass: for every site, drive the consumers and crons of its
/// active deployments. Consumers are processed inline (claim+dispatch); crons
/// that are due are fired as detached tasks (loopback dispatch). Returns the
/// number of messages acked and the spawned cron-fire handles (for tests).
// The tick threads the delivery topic-selection (`consumers`) AND the async-lane pass mode
// (`async_pass`, B10) alongside its four mutable state maps — over the 7-arg clippy soft cap, but
// each is load-bearing and grouping them into a struct would only move the noise. Same allow as the
// other wide scheduler/binding builders in this crate.
#[cfg(feature = "handlers")]
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_scheduler_tick(
    inner: &Arc<HandlerRuntimeInner>,
    deploy: &DeployStore,
    wasm_cache: &mut std::collections::HashMap<String, Vec<u8>>,
    cron_state: &mut std::collections::HashMap<String, CronEntry>,
    sweep_state: &mut std::collections::HashMap<String, i64>,
    now: CronNow,
    // Event-driven delivery: which consumers this pass drives (see [`ConsumerFilter`]). The legacy
    // full poll is `All`; the maintenance loop passes `Skip` (drainer owns delivery); the drainer
    // passes `Topics(ready)`. Crons + the async lane run only on a maintenance pass (`All`/`Skip`),
    // never on a per-ready-topic drain (`Topics`).
    consumers: ConsumerFilter<'_>,
    // Phase-D async-lane sharding (B10): how this maintenance pass treats the async drain / crons /
    // blob watchers (see [`AsyncPass`]). `Legacy` = the pre-B10 leader-gate (every existing caller).
    async_pass: AsyncPass,
) -> Result<(usize, Vec<tokio::task::JoinHandle<()>>), DeployError> {
    use std::sync::atomic::Ordering;
    let mut acked = 0;
    let mut cron_handles = Vec::new();
    // Crons, the async lane, workflows, blob watchers, and the session reap are MAINTENANCE work,
    // never part of a per-ready-topic delivery drain — so they run only when this is a maintenance
    // pass (`All` or `Skip`), not the drainer's `Topics(..)` pass. `All` keeps every existing
    // caller/test byte-identical (it is a maintenance pass that also drives all consumers).
    let maintenance = !matches!(consumers, ConsumerFilter::Topics(_));
    // v0.7.1 orphaned-work signal (Item 7): accumulate every ACTIVE consumer's namespaced
    // subscription (exact OR `{tenant}` template) seen this maintenance pass, so after the walk we
    // can set-difference the backend's concrete indexed topics against these matchers and flag a
    // topic with claimable work that NO consumer covers. Only collected on a maintenance pass (`All`/
    // `Skip`); a per-ready-topic drain (`Topics`) does not touch it (the maintenance loop owns this
    // signal). Cheap: one string per active consumer.
    let mut active_subscriptions: Vec<String> = Vec::new();
    // The namespaced topic patterns of every declared `streams:` endpoint (any `{param}` segment a
    // wildcard): a topic that backs a stream legitimately queues while no client is attached, so it
    // is reported at DEBUG (and in the gauges), never warned about as a producer/consumer mismatch.
    let mut declared_stream_topics: Vec<String> = Vec::new();
    // Active deployments (production + background aliases) this walk visited, so the decoded-
    // manifest cache can be sized to hold every one of them.
    let mut active_deployments = 0usize;
    // Fan out over every project: a same-named site/function/workflow in two
    // projects is scheduled independently (its background jobs run under its own
    // tenant, never `default`). For a single default-only store this is one pass.
    let projects = deploy.discover_projects().await?;
    for project_name in &projects {
        let project = ProjectRef::new(project_name);
        // Session GC: reap this project's idle/closed session records, at most once per minute — the
        // enforcement side of the idle-TTL (paired with the per-project open cap), so the KV can't
        // accumulate dead session records. Throttled via `sweep_state` like the retention sweep.
        // Maintenance-only (never on a per-ready-topic drain pass — B13).
        #[cfg(feature = "session")]
        if maintenance {
            let reap_key = format!("__session_reap/{project_name}");
            if sweep_state
                .get(&reap_key)
                .is_none_or(|stamp| *stamp != now.minute_stamp)
            {
                sweep_state.insert(reap_key, now.minute_stamp);
                match crate::session_serve::session_store(inner)
                    .reap_expired(project.as_str(), boatramp_core::time::now_unix_ms())
                    .await
                {
                    Ok(n) if n > 0 => {
                        tracing::debug!(project = %project_name, reaped = n, "session reap");
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(project = %project_name, %err, "session reap failed");
                    }
                }
            }
        }
        // Run TTL / idle sweep (PLAN-run-streaming enable-precondition): reclaim this project's
        // TERMINAL runs past their retention TTL and IDLE/ABANDONED runs (Active, no emit past the
        // idle TTL, no live attacher → cancel + reclaim). This is the HARD precondition for enabling
        // `allow_guest_run_streaming`: a never-advanced `ret` retention group pins a terminal run's log
        // for life, and drop-cancel is best-effort (an abrupt teardown leaves a run Active + pinned).
        // Once a minute, leader-only, off the hot path — the same cadence/gating as the consumer-group
        // retention sweep + session reap (maintenance pass only — never on a per-ready-topic drain).
        // Cheap when no runs exist (an empty prefix scan), and reclaims runs left behind even while the
        // capability is posture-OFF. Host-internal + per-run within each scope — never cross-tenant.
        #[cfg(feature = "run-streaming")]
        if maintenance
            && inner.cron_leader_gate.get().is_none_or(|gate| gate())
            && let Some(messaging) = inner.messaging.clone()
        {
            let sweep_key = format!("__run_sweep/{project_name}");
            if sweep_state
                .get(&sweep_key)
                .is_none_or(|stamp| *stamp != now.minute_stamp)
            {
                sweep_state.insert(sweep_key, now.minute_stamp);
                let ttls = inner.run_sweep_ttls();
                match crate::run_stream::sweep_runs(
                    &messaging,
                    &inner.kv,
                    project.as_str(),
                    ttls,
                    boatramp_core::time::now_unix_ms(),
                )
                .await
                {
                    Ok(n) if n > 0 => {
                        tracing::debug!(project = %project_name, reclaimed = n, "run sweep");
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(project = %project_name, %err, "run sweep failed");
                    }
                }
            }
        }
        for site in deploy.list_sites(project).await? {
            // The cached read (keyed by the immutable config-body hash): the walk needs only the
            // handlers block, never the contexts overlay the uncached read adds.
            let Some(site_config) = deploy.get_site_config_cached(project, &site).await? else {
                continue;
            };
            let Some(site_handlers) = site_config.handlers.as_ref().filter(|h| h.enabled) else {
                continue;
            };
            // Active deployments: the current one (production, namespace `{site}`)
            // plus each background alias (namespace `{site}/{alias}`). Never previews.
            // The binding scope is PROJECT-QUALIFIED (`consumer_dispatch_scope`), exactly like the
            // handler path (`handler_dispatch.rs` `project_ref.qualified(&base)`) and the function
            // path (`project_ref.qualified("fn/…")`) — so a consumer/cron's `wasi:blobstore`
            // (`hblob/{scope}/…`) and its plain-topic namespace resolve to the SAME namespace this
            // project's handlers use, and are isolated across projects that share a site name. A BARE
            // scope (the pre-fix bug) pointed a non-default project's consumer at an empty,
            // cross-project-colliding `hblob/{site}/…`.
            // The third tuple element (PLAN-system-principal P2): whether the VERIFIED actor who
            // ACTIVATED this active deployment was a System·Admin — the per-(project, site) activation
            // authority a `run_as: deployer` cron consults. Production reads the activation record;
            // a background ALIAS has no such per-alias capture, so it is `false` (fail closed — an
            // alias cron never inherits the production activation's class).
            let mut active: Vec<(String, String, bool)> = Vec::new();
            if let Some(id) = deploy.current_id(project, &site).await? {
                // The class is checked for THIS exact id (bound in the record as `system:<id>`), so a
                // concurrent activation that moved the pointer/class to another id reads as non-system
                // (fail closed) — closing the one-tick pointer-vs-class TOCTOU (Security review N1).
                let activator_is_system = deploy
                    .current_activator_is_system(project, &site, &id)
                    .await?;
                active.push((
                    id,
                    consumer_dispatch_scope(project, &site),
                    activator_is_system,
                ));
            }
            for alias in &site_handlers.background_aliases {
                if let Some(id) = deploy.get_alias(project, &site, alias).await? {
                    active.push((
                        id,
                        consumer_dispatch_scope(project, &format!("{site}/{alias}")),
                        false,
                    ));
                }
            }
            active_deployments += active.len();
            for (deploy_id, scope, activator_is_system) in active {
                // Decoded once per deployment id (a manifest is immutable under its id), not on
                // every tick.
                let Some(manifest) = deploy.get_manifest_cached(&deploy_id).await? else {
                    continue;
                };
                if maintenance {
                    for stream in &manifest.config.streams {
                        for topic in &stream.topics {
                            declared_stream_topics.push(namespaced_topic(project, &scope, topic));
                        }
                    }
                }
                // --- consumers (only with a messaging backend) ---
                // Event-driven delivery: `consumers` selects WHICH topics to drive this pass.
                // `ConsumerFilter::All` = the full walk (the fallback poll for a non-ready-set backend,
                // and every existing caller/test); `Skip` = the ready-set drainer owns delivery, so this
                // maintenance pass only does the retention sweep; `Topics(set)` = drive exactly the
                // ready topics (the drainer). The retention sweep + binding-build + dispatch body are
                // unchanged — only the topic selection is new.
                if let Some(messaging) = inner.messaging.clone() {
                    for consumer in &manifest.config.consumers {
                        // `bus:<topic>` consumes the shared project bus; a plain topic its site scope.
                        let consumer_topic = namespaced_topic(project, &scope, &consumer.topic);
                        let consumer_prefix = if consumer
                            .topic
                            .starts_with(boatramp_handlers::BUS_TOPIC_SELECTOR)
                        {
                            format!("{}/", project.qualified("bus"))
                        } else {
                            format!("{scope}/")
                        };
                        // Orphaned-work signal (Item 7): record this active consumer's namespaced
                        // subscription (exact OR `{tenant}` template) on a maintenance pass, so the
                        // post-walk set-difference knows this topic/template IS covered.
                        if maintenance {
                            active_subscriptions.push(consumer_topic.clone());
                        }
                        // Which CONCRETE topics should this pass DISPATCH for this consumer (v0.7.1)?
                        // A non-templated `consumer_topic` (no `{tenant}` segment) degenerates to at
                        // most one exact target (today's behavior, unchanged); a `{tenant}`-templated
                        // subscription fans in over every matching concrete ready/indexed topic — once
                        // per concrete (preserving per-tenant group/DLQ). Each target carries its
                        // `TenantMatch`, so the dispatch can bind+verify the concrete `{tenant}` segment
                        // against the drained message's sealed context (the security crux).
                        //
                        // * `All`   — enumerate the backend's concrete indexed topics and match each
                        //   (the fallback poll for a non-ready-set backend + every existing caller/test).
                        // * `Skip`  — none (the ready-set drainer owns delivery).
                        // * `Topics(set)` — filter the ready set (the drainer already narrowed to due
                        //   topics; a template segment never appears there, so match each concrete).
                        use boatramp_core::messaging::{TenantMatch, tenant_tmpl_matches};
                        let targets: Vec<(String, TenantMatch)> = match consumers {
                            ConsumerFilter::Skip => Vec::new(),
                            ConsumerFilter::Topics(set) => set
                                .iter()
                                .filter_map(|t| {
                                    tenant_tmpl_matches(&consumer_topic, t).map(|m| (t.clone(), m))
                                })
                                .collect(),
                            ConsumerFilter::All => {
                                // Non-templated: keep the exact single fast path (no enumeration) —
                                // byte-identical to the pre-v0.7.1 `All`-pass dispatch of the literal
                                // topic. Templated: enumerate concrete indexed topics + match each.
                                if !consumer_topic
                                    .contains(boatramp_core::messaging::TENANT_TEMPLATE)
                                {
                                    vec![(consumer_topic.clone(), TenantMatch::Exact)]
                                } else {
                                    match messaging.indexed_topics().await {
                                        Ok(all) => all
                                            .into_iter()
                                            .filter_map(|t| {
                                                tenant_tmpl_matches(&consumer_topic, &t)
                                                    .map(|m| (t, m))
                                            })
                                            .collect(),
                                        Err(err) => {
                                            tracing::warn!(site, topic = %consumer.topic, %err, "enumerating concrete topics for a templated consumer failed");
                                            Vec::new()
                                        }
                                    }
                                }
                            }
                        };
                        if !targets.is_empty() {
                            let Some(entry) = manifest.files.get(&consumer.component) else {
                                tracing::warn!(site, component = %consumer.component, "consumer component missing");
                                continue;
                            };
                            // PERF (v0.20.0 warm-skip, consumer lane): the messaging consumer serves
                            // via `dispatch_message` → `consumer_pre` → the engine's SEPARATE
                            // `consumer_cache`. On a warm hit that cache serves the compiled
                            // `ConsumerPre` and never looks at the bytes, so re-reading the component
                            // blob each drain cycle — a remote GET on an S3/Tigris backend just to
                            // discard it — is pure latency. Skip the read when warm and pass an empty
                            // slice; a stale warm-skip (evicted in the window) fails that one message
                            // with a clear retryable error (`consumer_pre`'s empty-bytes guard), never
                            // a wrong result.
                            let wasm: &[u8] = if inner.engine.request_consumer_warm(&entry.hash) {
                                &[]
                            } else {
                                if !wasm_cache.contains_key(&entry.hash) {
                                    match read_blob_bytes(deploy, &entry.hash).await {
                                        Ok(bytes) => {
                                            wasm_cache.insert(entry.hash.clone(), bytes);
                                        }
                                        Err(err) => {
                                            tracing::warn!(site, %err, "reading consumer component failed");
                                            continue;
                                        }
                                    }
                                }
                                &wasm_cache[&entry.hash]
                            };
                            // PLAN-egress-runtime-authz (#12): UNION this consumer's runtime egress
                            // overlay (keyed by its `topic`, set via the authenticated site-config
                            // PUT — host-authoritative) onto its DEPLOY-time static allowlist before
                            // the UNCHANGED dial-time gate. This is the lane mailroom's fetch runs on
                            // as a consumer. Additive-only; empty overlay ⇒ byte-identical.
                            let effective_egress = site_handlers.effective_egress_allowlist(
                                &consumer.topic,
                                &consumer.egress_allowlist,
                            );
                            let bindings = match build_bindings(
                                inner,
                                project,
                                &site,
                                &scope,
                                None,
                                &consumer.imports,
                                site_handlers,
                                // Consumers have no deploy `env`; site secrets still apply.
                                &std::collections::BTreeMap::new(),
                                // Consumers do not get the invoke capability (no allowlist field).
                                &[],
                                // The consumer's declared `bus:` stats-topic templates (messaging-stats).
                                &consumer.stats_topics,
                                // The consumer's tenant-secret name allowlist (task #493): empty ⇒ deny-all.
                                &consumer.tenant_secret_names,
                                // The consumer's blob-upload container allowlist (S3 ingress): empty ⇒ deny-all.
                                &consumer.upload_containers,
                                // The consumer's plain-`wasi:blobstore` allowlist (host-enforced tenant confinement).
                                &consumer.blobstore_containers,
                                // The consumer's outbound-TCP allowlist (gated `wasi:sockets`): the DEPLOY
                                // slice unioned with the runtime egress overlay for this topic (#12); empty ⇒ deny-all.
                                &effective_egress,
                                // The consumer's DYNAMIC egress host allowlist (runtime-resolved host, BR-REQ-2).
                                &consumer.dynamic_egress_hosts,
                                // The consumer's `dns-publish` writable-zone allowlist (cap-req #24 WS3): empty ⇒ deny-all.
                                &consumer.dns_publish_zones,
                                // The consumer's runtime-registerable zone-root allowlist (cap-req #31): empty ⇒ deny-all.
                                &consumer.dynamic_dns_zones,
                                // The consumer's `dns-publish` NS-target allowlist (MEDIUM-3): empty ⇒ deny-all under `allowlist`.
                                &consumer.dns_publish_ns_targets,
                                // Per-guest secret allowlist (task #492): empty ⇒ the whole site pool.
                                &consumer.secrets,
                                // Consumers resolve their secrets as before (no `no_secrets` opt-out).
                                false,
                                0,
                                // Background consumers have no request context to correlate with.
                                None,
                                // No HTTP request ⇒ no token/domain tenant source; an `own` scope
                                // fails closed (a consumer uses `null`/`all`, or signed-context once
                                // wired).
                                None,
                                None,
                                // No request cookie ⇒ no R3 session fact on a background trigger.
                                None,
                                // No HTTP request ⇒ no `?handle=` slug (a background trigger is never a
                                // handle-sourced target route).
                                None,
                                // Per-consumer tenancy (Gap 2). This once-per-tick build has no message,
                                // so `signed_context` is `None` here; a consumer declaring that source is
                                // rebuilt PER MESSAGE in `dispatch_consumer_batch` with the drained
                                // envelope (below), and this prebuilt binding is used only for
                                // non-signed-context consumers.
                                consumer.tenancy.as_ref(),
                                consumer.token_claims.as_ref(),
                                None,
                                // A consumer resolves any system class from the drained seal, not here.
                                false,
                                // Ask-1 blob timing is request-lane only; background triggers pass None.
                                None,
                                // Ask B-1 bindings sub-timing is request-lane only; background triggers pass None.
                                None,
                                // Background trigger (cron tick) carries no HTTP request ⇒ no `sealed-state`.
                                None,
                                // ...and no buffered request body ⇒ no `pre_auth_request` `body` source.
                                None,
                                super::handler_dispatch::InvocationOrigin::consumer(),
                            )
                            .await
                            {
                                Ok(bindings) => bindings,
                                // A refused secret ref (host-env ref under the multi-tenant
                                // posture, or an unsupported scheme) fails the consumer
                                // closed — skip dispatch rather than run with a leaked value.
                                Err(err) => {
                                    tracing::warn!(site, topic = %consumer.topic, %err, "consumer bindings refused");
                                    continue;
                                }
                            };
                            // PLAN-egress-runtime-authz (#12, Surface 2): attach the guest
                            // `egress-register` self-register binding when granted, BAKED to
                            // `consumer.topic` — the SAME per-workload key `effective_egress` above
                            // unioned (one source ⇒ no drift). mailroom's fetch runs on this consumer
                            // lane. (A `signed_context` per-message rebuild below is a parity follow-up.)
                            #[cfg(feature = "egress-register")]
                            let bindings = crate::egress_register::maybe_attach(
                                bindings,
                                inner,
                                project,
                                &site,
                                &consumer.topic,
                                &consumer.imports,
                                &site_handlers.allow_imports,
                            );
                            // R1 async lane: a consumer declaring `sources: [signed_context]` must resolve
                            // EACH message's sealed originator tenant, so its bindings are rebuilt per
                            // message from that message's envelope (the built-once `bindings` above can't
                            // carry a per-message context). A consumer that does not declare it reuses the
                            // built-once binding (`rebuild = None`), unchanged.
                            let rebuild = consumer
                                .tenancy
                                .as_ref()
                                .filter(|t| t.declares_signed_context())
                                .map(|_| crate::handler_dispatch::ConsumerRebuild {
                                    inner,
                                    project,
                                    site: &site,
                                    scope: &scope,
                                    imports: &consumer.imports,
                                    site_handlers,
                                    tenancy: consumer.tenancy.as_ref(),
                                    token_claims: consumer.token_claims.as_ref(),
                                    stats_topics: &consumer.stats_topics,
                                    tenant_secret_names: &consumer.tenant_secret_names,
                                    upload_containers: &consumer.upload_containers,
                                    blobstore_containers: &consumer.blobstore_containers,
                                    egress_allowlist: &consumer.egress_allowlist,
                                    dns_publish_zones: &consumer.dns_publish_zones,
                                    dynamic_dns_zones: &consumer.dynamic_dns_zones,
                                    dns_publish_ns_targets: &consumer.dns_publish_ns_targets,
                                    secret_allowlist: &consumer.secrets,
                                });
                            // Dispatch ONCE per matching concrete topic (v0.7.1 fan-in). For a
                            // non-templated consumer this loops exactly once over the exact topic
                            // (`TenantMatch::Exact`, `expected_tenant = None` ⇒ no bind-verify —
                            // unchanged). For a `{tenant}` template each concrete match carries its
                            // captured tenant as `expected_tenant`, so a per-message sealed-context
                            // mismatch is quarantined (bind-verify). `claim_grouped(concrete, group)`
                            // keys the group cursor + DLQ + lag per concrete topic, so per-tenant
                            // operability is preserved for free (Item 4).
                            // The fleet anchor (the signer's public half) the durable signed-context
                            // envelope is verified against — resolved once per consumer for the
                            // bind-verify. Absent (no signer wired) ⇒ a templated topic can verify no
                            // envelope, so every message on it quarantines (fail-closed).
                            let context_anchor = inner.session_signer.get().map(|s| s.public_key());
                            for (concrete, matched) in &targets {
                                let expected_tenant = match matched {
                                    TenantMatch::Exact => None,
                                    TenantMatch::Tenant(t) => Some(t.as_str()),
                                };
                                acked += dispatch_consumer_batch(
                                    &inner.engine,
                                    messaging.as_ref(),
                                    &inner.metrics,
                                    &site,
                                    concrete,
                                    &consumer_prefix,
                                    &consumer.group,
                                    consumer.start,
                                    &entry.hash,
                                    wasm,
                                    &bindings,
                                    rebuild.as_ref(),
                                    // The concrete topic's bound `{tenant}` segment (templated), or
                                    // `None` (non-templated ⇒ no check). SECURITY CRUX (Item 3).
                                    expected_tenant,
                                    context_anchor.as_ref(),
                                    site_limits(site_handlers),
                                    // Per-consumer overrides (≈ JetStream AckWait/MaxDeliver/batch),
                                    // each falling back to the server default when unset (back-compat).
                                    consumer
                                        .lease_ms
                                        .map(Duration::from_millis)
                                        .unwrap_or(CONSUMER_LEASE),
                                    consumer.max_attempts.unwrap_or(CONSUMER_MAX_ATTEMPTS),
                                    consumer.max_batch.unwrap_or(CONSUMER_BATCH),
                                    consumer.max_ack_pending,
                                    consumer.backoff_ms.unwrap_or(0),
                                    // P2 resource isolation: cap THIS consumer's node-wide
                                    // concurrency (clamped to the async lane); unset ⇒ shares the lane.
                                    consumer.max_concurrency,
                                )
                                .await;
                            }
                        }
                        // A grouped (fan-out) topic keeps a retained log; reclaim fully-consumed
                        // messages once a minute per topic, off the hot claim path, on the leader only
                        // (single node = always). Runs on the FULL/maintenance pass regardless of the
                        // dispatch filter (B13: an idle grouped topic must still be swept), but never on
                        // a per-ready-topic drain pass (`Topics`) — that would re-introduce per-tick
                        // sweep work. `All` and `Skip` are the maintenance passes; `Topics` is the drainer.
                        let sweep_this_pass = !matches!(consumers, ConsumerFilter::Topics(_));
                        if sweep_this_pass
                            && !consumer.group.is_empty()
                            && inner.cron_leader_gate.get().is_none_or(|gate| gate())
                        {
                            // v0.7.1: a `{tenant}`-templated grouped consumer must sweep EACH matching
                            // concrete topic (sweeping the literal template is a no-op — no group state
                            // is keyed under the template string). A non-templated consumer sweeps its
                            // one literal topic (unchanged). The maintenance pass's `targets` above is
                            // empty on the `Skip` pass (the drainer owns delivery), so enumerate the
                            // concrete sweep set here independently of `targets`.
                            let templated =
                                consumer_topic.contains(boatramp_core::messaging::TENANT_TEMPLATE);
                            // A templated consumer enumerates every indexed topic (a full scan) to
                            // find its concrete topics; do that once a minute, not on every tick
                            // (each concrete topic is throttled to once a minute below anyway).
                            let enumerate_key =
                                format!("__gsweep_enum/{consumer_topic}#{}", consumer.group);
                            let enumerate_due = !templated
                                || sweep_state
                                    .get(&enumerate_key)
                                    .is_none_or(|stamp| *stamp != now.minute_stamp);
                            if templated && enumerate_due {
                                sweep_state.insert(enumerate_key, now.minute_stamp);
                            }
                            let sweep_topics: Vec<String> = if !templated {
                                vec![consumer_topic.clone()]
                            } else if !enumerate_due {
                                Vec::new()
                            } else {
                                match messaging.indexed_topics().await {
                                    Ok(all) => all
                                        .into_iter()
                                        .filter(|t| {
                                            boatramp_core::messaging::tenant_tmpl_matches(
                                                &consumer_topic,
                                                t,
                                            )
                                            .is_some()
                                        })
                                        .collect(),
                                    Err(err) => {
                                        tracing::warn!(site, topic = %consumer.topic, %err, "enumerating concrete topics for a templated retention sweep failed");
                                        Vec::new()
                                    }
                                }
                            };
                            let retention_ms = consumer
                                .retention_ms
                                .unwrap_or(boatramp_core::messaging::GROUP_RETENTION_MS);
                            for sweep_topic in sweep_topics {
                                // Per-concrete once-a-minute throttle (each concrete topic has its own
                                // group cursor, so it sweeps independently).
                                if sweep_state
                                    .get(&sweep_topic)
                                    .is_some_and(|stamp| *stamp == now.minute_stamp)
                                {
                                    continue;
                                }
                                sweep_state.insert(sweep_topic.clone(), now.minute_stamp);
                                match messaging.retention_sweep(&sweep_topic, retention_ms).await {
                                    Ok(n) if n > 0 => tracing::debug!(
                                        topic = %sweep_topic,
                                        reclaimed = n,
                                        "consumer-group retention sweep"
                                    ),
                                    Ok(_) => {}
                                    Err(err) => tracing::warn!(
                                        topic = %sweep_topic, %err,
                                        "consumer-group retention sweep failed"
                                    ),
                                }
                            }
                        }
                    }
                }
                // --- crons (single-fire cluster-wide) ---
                // A cron fires on exactly ONE node so a scheduled job runs once cluster-wide.
                // Pre-B10 that node was the Raft leader (`cron_leader_gate`); under Phase-D sharding
                // (B10, `AsyncPass::Sharded`) it is the node that HRW-OWNS the cron's identity, so
                // crons spread across the fleet instead of all landing on the leader. Crons NEVER fire
                // on the unsharded safety-net pass (Invariant 5: a cron has no cross-node dedup for
                // *firing* — only the per-node `cron_state` within-minute guard — so a non-owner firing
                // would double-fire; a tick missed during a rare membership transition is bounded/
                // acceptable). Consumers above run on every node (leased dispatch distributes them).
                let cron_maintenance = match async_pass {
                    // Legacy leader-gate (single node ⇒ always) — byte-for-byte the pre-B10 behavior.
                    AsyncPass::Legacy => {
                        maintenance && inner.cron_leader_gate.get().is_none_or(|gate| gate())
                    }
                    // Sharded: owner-only, checked per-cron on its identity below.
                    AsyncPass::Sharded => maintenance,
                    // Safety-net: crons never fire here (would double-fire on a non-owner).
                    AsyncPass::UnshardedSafetyNet => false,
                };
                for (idx, cron) in manifest.config.crons.iter().enumerate() {
                    if !cron_maintenance {
                        break;
                    }
                    // Sharded pass: fire only if THIS node owns the cron's identity
                    // (`{project}/{site}#cron:{idx}`). Owns-all on single node / non-CAS backend, so
                    // this is a no-op there. Skip a cron this node doesn't own (its owner fires it).
                    if async_pass == AsyncPass::Sharded {
                        let cron_key = crate::async_shard_key_site_cron(project_name, &scope, idx);
                        if !inner.async_shard_owns(deploy, &cron_key).await {
                            continue;
                        }
                    }
                    let Ok(schedule) = boatramp_core::cron::CronSchedule::parse(&cron.schedule)
                    else {
                        continue;
                    };
                    if !schedule.fires_at(now.minute, now.hour, now.dom, now.month, now.dow) {
                        continue;
                    }
                    let key = format!("{project_name}|{scope}|cron|{idx}");
                    let entry = cron_state.entry(key).or_insert_with(|| CronEntry {
                        last_minute: -1,
                        running: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                    });
                    if entry.last_minute == now.minute_stamp {
                        continue; // already fired this minute
                    }
                    if matches!(cron.overlap, boatramp_core::config::Overlap::Skip)
                        && entry.running.load(Ordering::Acquire)
                    {
                        tracing::info!(site, route = %cron.route, "cron skipped (previous run still in flight)");
                        continue;
                    }
                    entry.last_minute = now.minute_stamp;
                    let running = entry.running.clone();
                    running.store(true, Ordering::Release);
                    let (inner, deploy, manifest, project_owned, site, scope, site_handlers, cron) = (
                        inner.clone(),
                        deploy.clone(),
                        manifest.clone(),
                        project_name.clone(),
                        site.clone(),
                        scope.clone(),
                        site_handlers.clone(),
                        cron.clone(),
                    );
                    cron_handles.push(tokio::spawn(async move {
                        fire_cron(
                            &inner,
                            &deploy,
                            ProjectRef::new(&project_owned),
                            &manifest,
                            &site,
                            &scope,
                            &site_handlers,
                            &cron,
                            activator_is_system,
                        )
                        .await;
                        running.store(false, Ordering::Release);
                    }));
                }
            }
        }
    }
    // The walk completed: publish what the active consumers cover, for the drainer (to park an
    // uncovered ready topic) and the orphan maintenance pass. A change (a consumer or stream deployed
    // or removed) wakes the drainer so it re-probes its parked topics now, not on their backoff.
    if maintenance {
        deploy.reserve_manifest_cache(active_deployments);
    }
    if maintenance
        && publish_coverage(
            inner,
            ConsumerCoverage::new(
                std::mem::take(&mut active_subscriptions),
                std::mem::take(&mut declared_stream_topics),
            ),
        )
        && let Some(wake) = inner.messaging.as_ref().and_then(|m| m.wake_handle())
    {
        wake.notify();
    }
    // --- async function invocations (FA-3) + function triggers + workflow runs ---
    // Phase-D sharding (B10) partitions this the same way as crons above:
    //   * `Legacy`  — leader-gated (single node ⇒ always), byte-for-byte the pre-B10 behavior.
    //   * `Sharded` — this node handles only the FUNCTIONS it HRW-OWNS (`{project}/{function}`), so
    //                 each node does its ~1/N share and the leader is no longer the async funnel.
    //   * `UnshardedSafetyNet` — DRAIN every function's queue regardless of ownership (the B7 no-owner
    //                 backstop): a function orphaned during a membership transition still drains within
    //                 one safety-net interval. Safe because `drain_function_invocations` now claims via
    //                 a CAS (Invariant 1), so a redundant scan on the owner + a safety-net node can
    //                 never double-execute — the loser's CAS is a no-op (Invariant 2).
    //
    // Split by race-safety:
    //   * `drain_function_invocations` — CAS-claimed ⇒ runs on the owner (Sharded) AND on the safety
    //     net (idempotent). This is the guarantee that no invocation is ever stranded.
    //   * `dispatch_function_triggers` — fires FUNCTION-level crons (each enqueues an invocation) and
    //     queue triggers; the cron enqueue has NO cross-node dedup, so it runs ONLY on the owner /
    //     leader, NEVER on the safety-net pass (else a non-owner double-enqueues the cron). A queue
    //     trigger skipped on the safety-net pass is fine (owner ticks drive it; the messaging claim is
    //     idempotent regardless).
    //   * `drain_workflow_runs` — OUT OF B10 SCOPE (its run record has no CAS-safe claim), so it stays
    //     strictly leader-gated and is never sharded — a documented residual for the review panel.
    if maintenance {
        let leader = inner.cron_leader_gate.get().is_none_or(|gate| gate());
        for project_name in &projects {
            let project = ProjectRef::new(project_name);
            // Lossy on purpose: drain every DECODABLE function's queue (one undecodable record —
            // e.g. written by a newer version — must not stall the whole project), and log it.
            let (functions, undecodable) = deploy.list_stored_functions_lossy(project).await?;
            for key in &undecodable {
                tracing::warn!(%key, "async drain: a stored function record this build cannot decode — not drained");
            }
            for function in functions {
                let owns = match async_pass {
                    AsyncPass::Legacy => leader,
                    AsyncPass::Sharded => {
                        let key = crate::async_shard_key_function(project_name, &function.name);
                        inner.async_shard_owns(deploy, &key).await
                    }
                    // The safety net drains everyone's queues (owner or not); the CAS makes it safe.
                    AsyncPass::UnshardedSafetyNet => true,
                };
                if !owns {
                    continue;
                }
                // Fire due triggers first (a function cron enqueues an invocation this tick), then
                // drain the queue so a just-enqueued call runs without waiting. Triggers fire only on
                // the OWNER/LEADER (single-fire, no CAS dedup for the enqueue) — never on the safety
                // net; the queue drain runs everywhere it's reached (CAS-idempotent).
                if async_pass != AsyncPass::UnshardedSafetyNet {
                    // Self-heal the deploy-managed (declared) triggers against the ACTIVE version +
                    // current config before firing any (owner-only, like the firing itself).
                    crate::declared_triggers::resync(inner, deploy, project, &function).await;
                    dispatch_function_triggers(inner, deploy, project, &function, &now).await;
                }
                drain_function_invocations(
                    inner,
                    deploy,
                    project,
                    &function,
                    async_pass == AsyncPass::UnshardedSafetyNet,
                )
                .await;
            }
            // --- workflow runs (FA-6): strictly leader-gated, NOT sharded (B10 residual) ---
            if leader && async_pass != AsyncPass::UnshardedSafetyNet {
                for workflow in deploy.list_workflows(project).await? {
                    drain_workflow_runs(inner, deploy, project, &workflow).await;
                }
            }
        }
    }
    Ok((acked, cron_handles))
}

/// The **orphan maintenance pass**: find the topics with claimable work that no active consumer
/// covers, bound their backlog with the retention sweep, and publish the orphan gauges and WARN.
/// Runs every [`ORPHAN_MAINTENANCE_INTERVAL`] from the scheduler loop (it used to run on every
/// 500 ms tick), over the coverage the last complete maintenance walk published. Returns `false`
/// when no walk has completed yet (nothing ran; the caller retries next tick).
#[cfg(feature = "handlers")]
pub(super) async fn run_orphan_maintenance(
    inner: &Arc<HandlerRuntimeInner>,
    deploy: &DeployStore,
) -> bool {
    // v0.7.1 orphaned-work signal (Item 7): set-difference the backend's concrete indexed topics
    // against the active consumer subscriptions the last maintenance walk collected — a concrete
    // topic with claimable work that NO consumer covers (exact OR `{tenant}`-match) is ORPHANED
    // (a declared-but-un-routable consumer, or a producer with no consumer). Emit a `warn` + record
    // it into the metrics registry (`orphaned_ready_topic{topic}` gauge + the operator `stats`
    // block), so the silent stuck-backlog defect surfaces in minutes. Leader-gated (single node =
    // always) so a cluster raises it once, not per-node. Cheap: one `indexed_topics` scan + a
    // per-orphan `backlog` count (only for the — normally empty — uncovered set).
    let Some(coverage) = coverage_snapshot(inner).1 else {
        return false; // no complete walk yet — nothing to compare against
    };
    let is_leader = inner.cron_leader_gate.get().is_none_or(|gate| gate());
    if is_leader && let Some(messaging) = inner.messaging.clone() {
        inner
            .scheduler_counters
            .orphan_scans
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let declared_stream_topics = &coverage.stream_topics;
        match messaging.indexed_topics().await {
            Ok(indexed) => {
                // v0.31.0 Finding 8 soak (polish #6): during the default-scope dual soak the OLD
                // bare-spelling topics linger alongside their re-homed `default/…` twins. The old
                // topic is no longer covered (consumers now subscribe to `default/…`), so it would
                // falsely read as orphaned. Suppress an uncovered bare topic whose `default/<topic>`
                // twin is ALSO indexed — but ONLY while migration 2 is in its `dual` soak, so the
                // suppression can never mask a genuine orphan post-finalize. (A genuinely-bare topic
                // with a live consumer is COVERED and never reaches this branch.)
                let in_default_scope_soak = boatramp_core::migrate::read_state(inner.kv.as_ref())
                    .await
                    .map(|s| {
                        s.unfinalized
                            .contains(&boatramp_core::migrate::DEFAULT_SCOPE_REHOME_VERSION)
                    })
                    .unwrap_or(false);
                // Subscriber-aware coverage (beyond manifest consumers): a `bus:` work-queue topic can
                // be drained by an EXTERNALLY-registered consumer — a webhook sink (a host-run
                // pseudo-consumer claiming the work-queue) or a durable SSE/WS group subscriber — NONE
                // of which appear in `manifest.config.consumers`. Fold both in so the orphaned signal
                // does not false-flag a topic that genuinely HAS a consumer, just not a manifest one.
                // DIAGNOSTIC-only: this changes the warn + the `boatramp_orphaned_ready_topic` gauge,
                // never delivery. The webhook-sink set (the drainer's OWN enumeration, so signal and
                // delivery agree) is gathered once per pass; the registered-group probe (`list_groups`)
                // is deferred below to only a would-be-orphan topic (the normally-empty set).
                let sink_topics =
                    crate::bus_webhook::active_sink_bus_topics(&inner.kv, deploy).await;
                let indexed_set: std::collections::HashSet<&String> = indexed.iter().collect();
                let mut orphaned = std::collections::BTreeMap::new();
                // v0.77.0 retention (ROADMAP #15/#17b): the node-default work-queue retention policy
                // (default-on), resolved per topic below over any per-topic `TopicPolicy` override.
                // The reclaim runs over EXACTLY this true-orphan set — a live/slow-consumer topic
                // never reaches here (it was `covered`/grouped above), so the sweep can never touch
                // live work. Accumulated across the set for ONE summary line (the #17c WARN throttle)
                // plus a reclaim total.
                let node_retention = inner.messaging_retention();
                let mut swept = boatramp_core::messaging::RetentionOutcome::default();
                let mut sweep_failures = 0usize;
                for topic in &indexed {
                    // Covered if ANY active subscription matches this concrete topic (an exact
                    // literal or a `{tenant}` template) — reuse the SAME matcher the dispatch uses,
                    // so the orphaned signal and the delivery path agree exactly — OR a webhook sink
                    // drains this exact (already-namespaced) bus topic (a host-run pseudo-consumer the
                    // manifest-consumer walk never sees).
                    let covered = sink_topics.contains(topic) || coverage.covers(topic);
                    if covered {
                        continue;
                    }
                    // Suppress a default-scope soak leftover (an un-finalized old bare spelling) —
                    // only during the soak (gated above), never after `--finalize`.
                    if in_default_scope_soak
                        && !topic.starts_with("default/")
                        && indexed_set.contains(&format!("default/{topic}"))
                    {
                        continue;
                    }
                    // Uncovered: count its claimable backlog (an uncovered topic is never claimed,
                    // so its whole backlog is never-attempted `attempts=0` work). A topic with zero
                    // backlog is not orphaned work — skip it (idle/drained).
                    let backlog = messaging.backlog(topic).await.unwrap_or(0);
                    if backlog == 0 {
                        continue;
                    }
                    // A live registered consumer GROUP (a durable external SSE/WS subscriber on this
                    // topic) covers it: the operator intends consumption via the grouped lane, so the
                    // work-queue backlog is not an orphaned producer-with-no-consumer. Probed LAST (the
                    // most expensive check — a per-topic `mqgstate`/`mqglog` scan) and ONLY for a
                    // would-be-orphan topic, so the common idle/covered path never pays it. Diagnostic
                    // only (a group registered but not actively claiming the work-queue still drains it
                    // on its own cursor — never the competing-consumer `mq/` lane this backlog counts;
                    // suppressing the warn matches operator intent and never changes delivery).
                    if messaging
                        .list_groups(topic)
                        .await
                        .map(|groups| !groups.is_empty())
                        .unwrap_or(false)
                    {
                        continue;
                    }
                    // Retention reclaim (v0.77.0 — ROADMAP #15/#17b): bound this true-orphan topic's
                    // no-consumer backlog. The effective policy is the per-topic `TopicPolicy` override
                    // (if any) over the node default; both default-on. Continue-on-failure — one
                    // topic's sweep error never aborts the rest ([[consolidate-duplicates]] note: the
                    // sweep itself lives in the `Messaging` backend, single/cluster parity).
                    let policy = messaging.topic_policy(topic).await.ok().flatten();
                    let (ret_ms, ret_bytes) = node_retention.effective_for(policy.as_ref());
                    match messaging
                        .work_queue_retention_sweep(topic, ret_ms, ret_bytes)
                        .await
                    {
                        Ok(o) => {
                            swept.dead_lettered += o.dead_lettered;
                            swept.dropped += o.dropped;
                        }
                        Err(err) => {
                            sweep_failures += 1;
                            tracing::debug!(topic = %topic, %err, "orphan retention sweep failed");
                        }
                    }
                    orphaned.insert(topic.clone(), backlog as u64);
                }
                // Log throttle (toliman: one orphan logged ~2/s): a topic that backs a declared stream
                // is normal (it queues while no client is attached) — DEBUG only. Any other orphan is a
                // real producer/consumer mismatch: WARN when it first appears, again at most every
                // `ORPHAN_REPEAT` while it stays (with its current backlog), INFO when it clears. The
                // full set lives in the gauges (per topic, and per project + kind).
                let (stream_backed, unmatched) =
                    split_stream_backed(&orphaned, declared_stream_topics);
                if !stream_backed.is_empty() {
                    tracing::debug!(
                        topics = stream_backed.len(),
                        claimable = stream_backed.values().sum::<u64>(),
                        sample = ?stream_backed.keys().take(5).collect::<Vec<_>>(),
                        "stream-backed topics queueing with no client attached"
                    );
                }
                for event in inner
                    .metrics
                    .orphan_log_events(std::time::Instant::now(), &unmatched)
                {
                    match event {
                        crate::metrics::OrphanEvent::Became { topic, backlog } => tracing::warn!(
                            topic = %topic,
                            claimable = backlog,
                            "orphaned topic: claimable work that no declared consumer or stream \
                             matches (a producer with no consumer, or an un-routable consumer); \
                             reported again every 15 minutes while it lasts"
                        ),
                        crate::metrics::OrphanEvent::Still { topic, backlog } => tracing::warn!(
                            topic = %topic,
                            claimable = backlog,
                            "orphaned topic still has no consumer"
                        ),
                        crate::metrics::OrphanEvent::Cleared { topic } => {
                            tracing::info!(topic = %topic, "orphaned topic cleared");
                        }
                    }
                }
                // Retention reclaim totals: a non-zero `dropped` is lossy (size cap engaged), so it
                // stays visible — but once per pass only when something was actually reclaimed.
                if swept.dropped > 0 || sweep_failures > 0 {
                    tracing::warn!(
                        dead_lettered = swept.dead_lettered,
                        dropped = swept.dropped,
                        sweep_failures,
                        "orphan retention: hard-dropped the oldest no-consumer records under size \
                         pressure"
                    );
                } else if swept.dead_lettered > 0 {
                    tracing::debug!(
                        dead_lettered = swept.dead_lettered,
                        "orphan retention dead-lettered aged records"
                    );
                }
                inner
                    .metrics
                    .set_orphaned_summary(orphan_summary(&unmatched, &stream_backed));
                inner.metrics.set_orphaned_topics(orphaned);
            }
            // A backend without `indexed_topics` (poll-only) can't enumerate — clear the signal
            // (no false positives) rather than erroring the tick.
            Err(_) => {
                inner
                    .metrics
                    .set_orphaned_topics(std::collections::BTreeMap::new());
                inner
                    .metrics
                    .set_orphaned_summary(std::collections::BTreeMap::new());
            }
        }
    }
    true
}

/// A declared topic (a consumer's or a stream's) namespaced the way the host publishes it: a
/// `bus:<topic>` selector names the project bus, anything else the deployment's scope.
#[cfg(feature = "handlers")]
fn namespaced_topic(project: ProjectRef<'_>, scope: &str, topic: &str) -> String {
    match topic.strip_prefix(boatramp_handlers::BUS_TOPIC_SELECTOR) {
        Some(bus_topic) => format!("{}/{bus_topic}", project.qualified("bus")),
        None => format!("{scope}/{topic}"),
    }
}

/// Split the orphaned topics into (stream-backed, unmatched): a topic one of the declared stream
/// patterns matches is the backing topic of a `streams:` endpoint (normal while no client is
/// attached); the rest match no declared consumer or stream at all.
type TopicBacklog = std::collections::BTreeMap<String, u64>;
fn split_stream_backed(
    orphaned: &TopicBacklog,
    stream_patterns: &[String],
) -> (TopicBacklog, TopicBacklog) {
    orphaned
        .iter()
        .map(|(t, b)| (t.clone(), *b))
        .partition(|(topic, _)| {
            stream_patterns
                .iter()
                .any(|pattern| declared_topic_matches(pattern, topic))
        })
}

/// The orphan gauges' per-(project, kind) summary: (topics, claimable backlog). The project is a
/// namespaced topic's first segment.
fn orphan_summary(
    unmatched: &TopicBacklog,
    stream_backed: &TopicBacklog,
) -> crate::metrics::OrphanSummary {
    let mut summary = crate::metrics::OrphanSummary::new();
    for (set, kind) in [(unmatched, "unmatched"), (stream_backed, "stream")] {
        for (topic, backlog) in set {
            let project = topic.split('/').next().unwrap_or_default().to_string();
            let entry: &mut (u64, u64) = summary.entry((project, kind)).or_default();
            entry.0 += 1;
            entry.1 += backlog;
        }
    }
    summary
}

/// Whether a declared (namespaced) topic pattern matches a concrete topic: same segment count,
/// each segment equal or a whole-segment `{param}` placeholder (which matches one non-empty segment).
fn declared_topic_matches(pattern: &str, concrete: &str) -> bool {
    let (mut p, mut c) = (pattern.split('/'), concrete.split('/'));
    loop {
        match (p.next(), c.next()) {
            (None, None) => return true,
            (Some(ps), Some(cs)) => {
                let placeholder = ps.len() > 2 && ps.starts_with('{') && ps.ends_with('}');
                if !(ps == cs || (placeholder && !cs.is_empty())) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// The handler a cron fires: the GET handler matching `route`, only when `route` is a canonical
/// path (the runtime backstop of the apply-time refusal in `DeployConfig::check_handlers`, so the
/// host's canonical-path invariant holds on the cron lane too).
#[cfg(feature = "handlers")]
fn cron_handler<'a>(
    handlers: &'a [boatramp_core::config::HandlerConfig],
    route: &str,
) -> Option<&'a boatramp_core::config::HandlerConfig> {
    if !route::handler_path_is_canonical(route) {
        return None;
    }
    route::match_handler(handlers, "GET", route)
}

/// The synthetic request a cron fire serves: `GET <route>` carrying the HOST-asserted provenance
/// `x-boatramp-trigger: cron` over the trusted [`HostAssertions`](boatramp_handlers::host_headers::HostAssertions)
/// channel — never a raw header — so a guest can trust the marker: the engine's guest-boundary `seal`
/// strips a client-forged `x-boatramp-trigger` on every other lane. `None` on an unbuildable URI.
#[cfg(feature = "handlers")]
fn cron_request(
    route: &str,
) -> Option<axum::http::Request<http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>>> {
    use boatramp_handlers::host_headers::{HostAssertions, HostHeader};
    let mut request = axum::http::Request::builder()
        .method("GET")
        .uri(format!("http://localhost{route}"))
        .body(boatramp_handlers::empty_body())
        .ok()?;
    HostAssertions::new()
        .with(
            HostHeader::Trigger,
            axum::http::HeaderValue::from_static("cron"),
        )
        .attach_to(&mut request);
    Some(request)
}

/// Fire one cron: dispatch the declared handler route in-process (loopback,
/// never a network hop) with a synthetic `GET`, scoped to the deployment's
/// namespace. The response is drained and discarded — a cron has no caller.
#[cfg(feature = "handlers")]
#[allow(clippy::too_many_arguments)]
async fn fire_cron(
    inner: &HandlerRuntimeInner,
    deploy: &DeployStore,
    project: ProjectRef<'_>,
    manifest: &Manifest,
    site: &str,
    scope: &str,
    site_handlers: &boatramp_core::config::HandlersSiteConfig,
    cron: &boatramp_core::config::CronConfig,
    // PLAN-system-principal P2: whether the VERIFIED actor who ACTIVATED the deployment serving THIS
    // (project, scope) was a System·Admin — resolved by the caller from the per-(project, site)
    // activation record (NOT the global, content-addressed `DeployMeta`), and `false` for a background
    // alias (fail closed). The sole input that can let a `run_as: deployer` cron fire as system.
    activator_is_system: bool,
) {
    let Some(handler) = cron_handler(&manifest.config.handlers, &cron.route) else {
        tracing::warn!(
            site,
            route = %cron.route,
            "cron route matches no GET handler (or is not a canonical path)"
        );
        return;
    };
    let Some(entry) = manifest.files.get(&handler.component) else {
        return;
    };
    // PERF (v0.14.0 warm-skip, cron-route lane): this serves via `serve_with_limits` (the request
    // ProxyPre cache `request_component_warm` peeks), so a warm component needs no bytes — skip the
    // blob read on a warm hit; read only on a cold miss.
    let wasm = if inner.engine.request_component_warm(&entry.hash) {
        Vec::new()
    } else {
        match read_blob_bytes(deploy, &entry.hash).await {
            Ok(wasm) => wasm,
            Err(err) => {
                tracing::warn!(site, %err, "reading cron handler component failed");
                return;
            }
        }
    };
    // PLAN-system-principal P2: a `run_as: deployer` cron fires as the system principal ONLY when the
    // VERIFIED actor who ACTIVATED this (project, site) was a System·Admin (`activator_is_system`,
    // bound per-site by `activate_with_principal` — never the global content meta). A deploy identity
    // carries no in-site tenant, so a non-system (or unknown / alias) activator's deployer-cron is
    // REFUSED (fail closed), never faked. A system fire coerces the handler to the system class + seals
    // a system `signed_context` on `emit` (so the downstream `signed_context` consumer resolves system).
    let run_as_system = match cron.run_as {
        boatramp_core::config::CronRunAs::Unauthenticated => false,
        boatramp_core::config::CronRunAs::Deployer => {
            if !activator_is_system {
                tracing::warn!(
                    site,
                    route = %cron.route,
                    "cron run_as:deployer refused — this site's current deployment was not activated by a System·Admin (fail closed); a deploy identity has no tenant to run as"
                );
                return;
            }
            true
        }
    };
    // PLAN-egress-runtime-authz (#12): a cron-fired handler inherits the SAME per-route runtime egress
    // overlay as its HTTP dispatch (keyed by `handler.route`), unioned onto the deploy allowlist before
    // the UNCHANGED dial-time gate. Additive-only; empty overlay ⇒ byte-identical.
    let effective_egress =
        site_handlers.effective_egress_allowlist(&handler.route, &handler.egress_allowlist);
    let bindings = match build_bindings(
        inner,
        project,
        site,
        scope,
        None,
        &handler.imports,
        site_handlers,
        &handler.env,
        // A cron-triggered handler is also the root of a call chain (depth 0); its
        // invoke allowlist applies the same as on the HTTP path.
        &handler.invoke_targets,
        &handler.stats_topics,
        // A cron-triggered handler inherits the matched handler's tenant-secret allowlist (#493).
        &handler.tenant_secret_names,
        // A cron-triggered handler inherits the matched handler's blob-upload allowlist (S3 ingress).
        &handler.upload_containers,
        // A cron-triggered handler inherits the matched handler's plain-`wasi:blobstore` allowlist.
        &handler.blobstore_containers,
        // A cron-triggered handler's outbound-TCP allowlist: the DEPLOY slice unioned with the runtime
        // egress overlay for this route (#12); empty ⇒ deny-all.
        &effective_egress,
        // …and its DYNAMIC egress host allowlist for the runtime-resolved-host dial (BR-REQ-2).
        &handler.dynamic_egress_hosts,
        // …and its `dns-publish` writable-zone allowlist (cap-req #24 WS3): empty ⇒ deny-all.
        &handler.dns_publish_zones,
        // …and its runtime-registerable zone-root allowlist (cap-req #31): empty ⇒ deny-all.
        &handler.dynamic_dns_zones,
        // …and its `dns-publish` NS-target allowlist (MEDIUM-3): empty ⇒ deny-all under `allowlist`.
        &handler.dns_publish_ns_targets,
        // A cron-triggered handler inherits the matched handler's per-guest secret allowlist (#492).
        &handler.secrets,
        // …and its `no_secrets` opt-out (Ask B-3 B).
        handler.no_secrets,
        0,
        // A cron trigger has no inbound request to correlate with.
        None,
        // No HTTP request ⇒ no token/domain tenant source (an `own` scope fails closed).
        None,
        None,
        // No request cookie ⇒ no R3 session fact on a cron trigger.
        None,
        // No HTTP request ⇒ no `?handle=` slug on a cron trigger.
        None,
        // Per-handler tenancy (Gap 2) for a cron-triggered handler, narrowing within the site.
        handler.tenancy.as_ref(),
        handler.token_claims.as_ref(),
        // A cron trigger is not a messaging drain — no signed-context envelope.
        None,
        // PLAN-system-principal P2: fire as system iff this cron's deployer was a System·Admin.
        run_as_system,
        // Ask-1 blob timing is request-lane only; the cron trigger passes None (bare storage).
        None,
        // Ask B-1 bindings sub-timing is request-lane only; the cron trigger passes None.
        None,
        // The cron trigger carries no HTTP request ⇒ no `sealed-state` source.
        None,
        // ...and no buffered request body ⇒ no `pre_auth_request` `body` source (fail closed).
        None,
        super::handler_dispatch::InvocationOrigin::cron(),
    )
    .await
    {
        Ok(bindings) => bindings,
        // A refused secret ref fails the cron closed — skip firing rather than run
        // with a leaked (multi-tenant host-env) or unsupported value.
        Err(err) => {
            tracing::warn!(site, route = %cron.route, %err, "cron bindings refused");
            return;
        }
    };
    // PLAN-egress-runtime-authz (#12, Surface 2): a cron-fired handler gets the guest
    // `egress-register` binding BAKED to `handler.route` — the SAME per-workload key `effective_egress`
    // above unioned (NOT the tenant, which is `None` for a cron fire), so a cron-fired fetch handler's
    // self-register and its own dial read the identical overlay key (drift-proof).
    #[cfg(feature = "egress-register")]
    let bindings = crate::egress_register::maybe_attach(
        bindings,
        inner,
        project,
        site,
        &handler.route,
        &handler.imports,
        &site_handlers.allow_imports,
    );
    let limits = effective_limits(site_handlers, handler);
    let Some(request) = cron_request(&cron.route) else {
        return;
    };
    let start = std::time::Instant::now();
    let result = inner
        .engine
        .serve_with_limits(&entry.hash, &wasm, request, bindings, limits)
        .await;
    inner.metrics.observe(
        site,
        metrics::Trigger::Cron,
        &cron.route,
        &entry.hash,
        metrics::Outcome::from_result(&result),
        start.elapsed(),
        // Cron-route serve goes via `serve_with_limits` (not the timed `serve_lane`); the
        // request-lane cold/instantiate cost is in the per-lane + per-component stats.
        None,
        None,
    );
    match result {
        Ok(response) => {
            // Drive the (possibly streamed) body to completion so the guest's
            // side effects finish, then discard it.
            let _ = http_body_util::BodyExt::collect(response.into_body()).await;
            tracing::info!(site, route = %cron.route, "cron fired");
        }
        Err(err) => tracing::warn!(site, route = %cron.route, %err, "cron invocation failed"),
    }
}

/// `503` for a handler that cannot run (e.g. its component is missing).
#[cfg(feature = "handlers")]
pub(super) fn handler_unavailable() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, "handler unavailable\n").into_response()
}

/// A **retryable** `503` for a component whose required host-managed database is still starting —
/// the managed-dependency readiness gate. Carries `Retry-After` so a client / a migration or health
/// probe re-polls instead of the guest running into a confusing "not granted"; the guest never runs.
#[cfg(feature = "handlers")]
pub(super) fn sql_starting_response(retry_after_secs: u32) -> Response {
    let mut headers = axum::http::HeaderMap::new();
    let secs = retry_after_secs.clamp(1, 3600);
    if let Ok(v) = axum::http::HeaderValue::from_str(&secs.to_string()) {
        headers.insert(axum::http::header::RETRY_AFTER, v);
    }
    (
        StatusCode::SERVICE_UNAVAILABLE,
        headers,
        "database starting; retry shortly\n",
    )
        .into_response()
}

/// The per-invocation limits for a handler: the site's caps and any per-handler
/// caps (the lower of the two for each dimension). Memory, when neither cap is
/// set, inherits the lane ceiling (so raising `*_max_memory_mb` lifts every
/// component on that lane); the other dimensions are left at the engine default.
/// The engine then clamps everything to its own lane ceiling.
#[cfg(feature = "handlers")]
pub(super) fn effective_limits(
    site_handlers: &boatramp_core::config::HandlersSiteConfig,
    handler: &boatramp_core::config::HandlerConfig,
) -> boatramp_handlers::Limits {
    let mut limits = boatramp_handlers::Limits::default();
    let handler_limits = handler.limits.as_ref();
    // Memory: the lower of the site/handler caps. With NEITHER set, inherit the lane ceiling via the
    // `usize::MAX` sentinel — the engine's `min(requested, ceiling)` then yields the ceiling, so a
    // component on a lane whose `*_max_memory_mb` was raised gets that headroom without having to
    // restate it per component. A set cap only ever clamps DOWN from the ceiling (never raises it).
    limits.memory_bytes = [
        site_handlers.max_memory_mb,
        handler_limits.and_then(|l| l.memory_mb),
    ]
    .into_iter()
    .flatten()
    .min()
    .map(|mb| (mb as usize).saturating_mul(1024 * 1024))
    .unwrap_or(usize::MAX);
    if let Some(ms) = [
        site_handlers.max_timeout_ms,
        handler_limits.and_then(|l| l.timeout_ms),
    ]
    .into_iter()
    .flatten()
    .min()
    {
        limits.timeout_ms = ms as u64;
    }
    // CPU fuel cap: the smaller of the site ceiling and any per-handler budget
    // (a handler may only lower it). Absent on both → unmetered.
    limits.fuel = [site_handlers.max_fuel, handler_limits.and_then(|l| l.fuel)]
        .into_iter()
        .flatten()
        .min();
    limits
}

/// Acquire a permit from the site's concurrency semaphore (created on first use)
/// when the site sets `maxConcurrency`; `Ok(None)` if uncapped, `Err(())` when
/// the site is at its limit (the caller turns that into a 503).
#[cfg(feature = "handlers")]
pub(super) fn acquire_site_permit(
    inner: &HandlerRuntimeInner,
    site: &str,
    site_handlers: &boatramp_core::config::HandlersSiteConfig,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, ()> {
    let Some(max) = site_handlers.max_concurrency else {
        return Ok(None);
    };
    // `KeyedSemaphores::gate` re-sizes the gate if `max` changed since last use, so a `maxConcurrency`
    // reload takes effect without a restart. `try_acquire` keeps the shed-to-503 semantics unchanged.
    inner
        .site_semaphores
        .gate(site, max as usize)
        .try_acquire_owned()
        .map(Some)
        .map_err(|_| ())
}

/// Acquire a permit from the per-COMPONENT serve-admission gate (image-serve-latency Ask B), keyed by
/// component blob `hash`, created on first use and sized to the effective
/// [`serve_admission_cap`](crate::HandlerRuntimeInner::serve_admission_cap). `Ok(None)` when the gate
/// is disabled (cap `0`) — byte-for-byte the legacy unbounded path.
///
/// Unlike [`acquire_site_permit`] (a `try_acquire` that 503s a site over its own declared cap), this
/// **waits** (`acquire_owned().await`): a request over the per-component budget parks cheaply on the
/// semaphore (no polling, so it does not add to the tokio-worker thrash that causes the `bindgap`
/// park) and is admitted in turn. It is acquired BEFORE `build_bindings` and held through serve-to-head
/// (dropped once the head is produced; the body streams afterward on its own task), so at most `cap`
/// requests are ever inside the expensive region per component. The queue depth is bounded upstream by
/// the edge/site concurrency caps, so the wait cannot pile up without limit. On a cancelled request
/// (client hangup) the future is dropped and the permit is never acquired / is released — no leak.
#[cfg(feature = "handlers")]
pub(super) async fn acquire_component_admission(
    inner: &HandlerRuntimeInner,
    hash: &str,
) -> Option<boatramp_handlers::KeyedPermit> {
    let cap = inner.serve_admission_cap();
    if cap == 0 {
        return None;
    }
    // The per-component gate lives in the engine (co-located with the other per-component state); it is
    // re-sized if the cap changed and REAPED once its last permit/waiter is gone, so the map does not
    // grow with every deployed component version. A cancelled wait (client hangup) deregisters cleanly.
    Some(inner.engine.serve_admission(hash, cap).await)
}

/// Map a handler engine error to an HTTP status.
#[cfg(feature = "handlers")]
pub(super) fn handler_error_response(err: &boatramp_handlers::HandlerError) -> Response {
    use boatramp_handlers::HandlerError;
    let (status, body) = match err {
        HandlerError::Timeout => (StatusCode::GATEWAY_TIMEOUT, "handler timed out\n"),
        HandlerError::OutOfFuel => (
            StatusCode::GATEWAY_TIMEOUT,
            "handler exhausted its CPU budget\n",
        ),
        // A deterministic per-invocation fault (the guest asked for more linear memory than its
        // ceiling), so a retry would fail identically — a 500-class crash, not transient capacity.
        HandlerError::OutOfMemory => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "handler exhausted its memory budget\n",
        ),
        HandlerError::Overloaded => (
            StatusCode::SERVICE_UNAVAILABLE,
            "handler engine at capacity\n",
        ),
        HandlerError::Compile(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "handler failed to compile\n",
        ),
        // `ConsumerError` / `CommitFailed` are produced only on the consumer/async (and session/tcp)
        // lanes, never here on the sync HTTP path, but the match must be exhaustive: a clean guest
        // error or a lost-commit is still a 500-class outcome.
        HandlerError::Trap(_)
        | HandlerError::ConsumerError(_)
        | HandlerError::CommitFailed(_)
        | HandlerError::NoResponse
        | HandlerError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "handler error\n"),
        // `HandlerError` is `#[non_exhaustive]`: a future variant we do not yet handle maps to the
        // same 500-class generic error — never a success status.
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "handler error\n"),
    };
    (status, body).into_response()
}

#[cfg(all(test, feature = "handlers"))]
mod consumer_scope_gate {
    use super::consumer_dispatch_scope;
    use boatramp_core::project::ProjectRef;

    /// A cron never fires a non-canonical route, even when a handler pattern matches it.
    #[test]
    fn a_cron_fires_only_a_canonical_route() {
        let handlers: Vec<boatramp_core::config::HandlerConfig> = vec![
            serde_json::from_value(serde_json::json!({ "route": "/**", "component": "a.wasm" }))
                .unwrap(),
        ];
        assert!(super::cron_handler(&handlers, "/tasks/x").is_some());
        for bad in ["/tasks/../x", "/tasks/%2E%2e/x", "/tasks/./x", "/tasks\\x"] {
            assert!(super::cron_handler(&handlers, bad).is_none(), "{bad}");
        }
    }

    /// GATE (boatramp-consumer-blob-scope-bug) — a consumer/cron dispatch scope is PROJECT-QUALIFIED,
    /// identical to the handler path, so its `wasi:blobstore` (`hblob/{scope}/…`) and plain-topic
    /// namespace resolve to the SAME namespace this project's handlers use, isolated across projects.
    /// Mutation-verified: `BOATRAMP_CONSUMERSCOPE_MUTATION=bare_scope` drops the qualification (the
    /// pre-fix bug) → the "equals the handler's qualified scope" assertion goes RED. Marker
    /// `CONSUMER BLOB SCOPE OK`.
    #[test]
    fn consumer_scope_is_project_qualified_and_isolated() {
        let p = ProjectRef::new("exampleorg-preview");
        // The invariant: a consumer's scope EQUALS what the handler path computes for the same
        // (project, site) — `project_ref.qualified(site)`. This is the exact bug: they must match.
        assert_eq!(
            consumer_dispatch_scope(p, "console"),
            p.qualified("console"),
            "consumer scope must equal the handler's project-qualified scope"
        );
        assert_eq!(
            consumer_dispatch_scope(p, "console"),
            "exampleorg-preview/console"
        );
        // Background alias is qualified too.
        assert_eq!(
            consumer_dispatch_scope(p, "console/thumbs"),
            "exampleorg-preview/console/thumbs"
        );
        // Default project: now the two-segment `default/{site}` (v0.31.0 Finding 8), DISJOINT from
        // every named project's scope.
        assert_eq!(
            consumer_dispatch_scope(ProjectRef::DEFAULT, "console"),
            "default/console"
        );
        // Cross-project isolation: two projects' `console` consumers get DISTINCT scopes, so one can
        // never address the other's `hblob/.../console/...` namespace.
        assert_ne!(
            consumer_dispatch_scope(ProjectRef::new("alpha"), "console"),
            consumer_dispatch_scope(ProjectRef::new("beta"), "console"),
        );
        println!("CONSUMER BLOB SCOPE OK");
    }

    /// GATE (boatramp-13-consumer-site-blob) — a `routing.consumers` bus consumer addresses the SAME
    /// site blob container that a same-site HTTP handler (JMAP/IMAP) and a `compute bind-blob --site`
    /// producer do: `hblob/{project-qualified-site}/{container}/`. Its `wasi:blobstore` is bound at
    /// the consumer dispatch scope, which equals `project.qualified(site)` — so a consumer importing
    /// `wasi:blobstore` + `blobstore_containers: ["mail"]` reads the body the edge wrote and JMAP/IMAP
    /// read (the blob analog of `--bind sql`, delivered by the site-scoped dispatch — NOT the
    /// function-private `fn/<name>` scope of the queue-triggered *function* path). Mutation-verified:
    /// `BOATRAMP_CONSUMERSCOPE_MUTATION=bare_scope` drops the qualification → the consumer's container
    /// prefix diverges from the producer/handler → RED. Marker `CONSUMER SITE BLOB CONTAINER OK`.
    #[test]
    fn consumer_blob_container_matches_handler_and_producer() {
        let p = ProjectRef::new("mailroom-prod");
        let (site, container) = ("mailroom", "mail");
        // `with_blobstore(scope, …)` (boatramp-handlers) confines a container to
        // `hblob/{scope}/{container}/` — the exact prefix `BlobBinding::resolve_blob_ref` resolves.
        let container_prefix = |scope: &str| format!("hblob/{scope}/{container}/");
        // The site HTTP handler binds blobstore at `project.qualified(site)`.
        let handler = container_prefix(&p.qualified(site));
        // A `compute bind-blob --site mailroom --container mail` producer (blob_shim `BlobScope`) writes
        // under `hblob/{project-qualified-site}/{container}/`.
        let producer = format!("hblob/{}/{container}/", p.qualified(site));
        // The `routing.consumers` consumer is dispatched at `consumer_dispatch_scope(project, site)`.
        let consumer = container_prefix(&consumer_dispatch_scope(p, site));
        assert_eq!(
            consumer, handler,
            "a consumer must address the SAME site container an HTTP handler does"
        );
        assert_eq!(
            consumer, producer,
            "a consumer must read the SAME bytes a `compute bind-blob --site` producer wrote"
        );
        assert_eq!(consumer, "hblob/mailroom-prod/mailroom/mail/");
        println!("CONSUMER SITE BLOB CONTAINER OK");
    }
}

/// HOST-AUTHORITY HEADER GATE — the cron lane asserts `x-boatramp-trigger: cron` over the TRUSTED
/// channel: a REAL guest (`http-200` `/echo-header`) served the production [`cron_request`] sees
/// `trigger=cron`, while the same guest served a client-built request forging the header sees it
/// ABSENT (the engine's guest-boundary seal). Pre-fix the cron set a raw header and a client could
/// forge it on the HTTP lane. Mutation: drop the assertion in `cron_request` ⇒ `trigger=ABSENT` ⇒ RED.
#[cfg(all(test, feature = "handlers"))]
mod cron_trigger_gate {
    use http_body_util::BodyExt;

    const HTTP_200: &[u8] = include_bytes!("../../boatramp-handlers/tests/fixtures/http-200.wasm");

    async fn echo(
        engine: &boatramp_handlers::HandlerEngine,
        req: axum::http::Request<http_body_util::combinators::BoxBody<bytes::Bytes, hyper::Error>>,
    ) -> String {
        let resp = engine
            .serve(
                "http-200",
                HTTP_200,
                req,
                boatramp_handlers::Bindings::new("t"),
            )
            .await
            .expect("serves");
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cron_trigger_is_host_asserted_and_unforgeable() {
        let engine =
            boatramp_handlers::HandlerEngine::new(boatramp_handlers::Limits::default(), 4).unwrap();
        let cron = super::cron_request("/echo-header").expect("builds");
        assert!(
            cron.headers().get("x-boatramp-trigger").is_none(),
            "the cron marker rides the trusted extension, not a raw header"
        );
        let body = echo(&engine, cron).await;
        assert!(
            body.contains("trigger=cron"),
            "a cron fire is marked cron: {body}"
        );

        let forged = axum::http::Request::builder()
            .uri("http://localhost/echo-header")
            .header("x-boatramp-trigger", "cron")
            .body(boatramp_handlers::empty_body())
            .unwrap();
        let body = echo(&engine, forged).await;
        assert!(
            body.contains("trigger=ABSENT"),
            "a client-forged trigger never reaches the guest: {body}"
        );
        println!("CRON TRIGGER HOST-ASSERTED OK");
    }
}

#[cfg(all(test, feature = "handlers"))]
mod orphan_signal_gate {
    use super::{declared_topic_matches, namespaced_topic, orphan_summary, split_stream_backed};
    use boatramp_core::project::ProjectRef;

    /// A declared stream/consumer topic is namespaced exactly as the host publishes it.
    #[test]
    fn declared_topics_are_namespaced_like_the_host_publishes() {
        let p = ProjectRef::new("plm");
        assert_eq!(
            namespaced_topic(p, "plm/app", "{tenant}/events"),
            "plm/app/{tenant}/events"
        );
        assert_eq!(
            namespaced_topic(p, "plm/app", "bus:orders"),
            "plm/bus/orders"
        );
    }

    /// `{param}` segments match exactly one non-empty segment; everything else is literal.
    #[test]
    fn declared_topic_patterns_match_one_segment_per_placeholder() {
        assert!(declared_topic_matches(
            "plm/app/{tenant}/events",
            "plm/app/acme/events"
        ));
        assert!(declared_topic_matches(
            "shop/s/{mailbox}/events",
            "shop/s/m1/events"
        ));
        assert!(!declared_topic_matches(
            "plm/app/{tenant}/events",
            "plm/app/acme/x/events"
        ));
        assert!(!declared_topic_matches(
            "plm/app/{tenant}/events",
            "plm/app//events"
        ));
        assert!(!declared_topic_matches(
            "plm/app/{tenant}/events",
            "plm/app/acme/other"
        ));
        assert!(declared_topic_matches("plm/bus/orders", "plm/bus/orders"));
        assert!(!declared_topic_matches(
            "plm/bus/orders",
            "plm/bus/orders/x"
        ));
    }

    /// A stream-backed orphan is told apart from a real mismatch, and both are summarised per
    /// project + kind for the gauges.
    #[test]
    fn stream_backed_topics_are_not_mismatches() {
        let orphaned: std::collections::BTreeMap<String, u64> = [
            ("plm/app/acme/events".to_string(), 4),
            ("plm/app/beta/events".to_string(), 1),
            ("plm/bus/nobody".to_string(), 7),
        ]
        .into();
        let (stream, unmatched) =
            split_stream_backed(&orphaned, &["plm/app/{tenant}/events".to_string()]);
        assert_eq!(stream.len(), 2);
        assert_eq!(unmatched.keys().collect::<Vec<_>>(), vec!["plm/bus/nobody"]);
        let summary = orphan_summary(&unmatched, &stream);
        assert_eq!(summary[&("plm".to_string(), "stream")], (2, 5));
        assert_eq!(summary[&("plm".to_string(), "unmatched")], (1, 7));
    }
}

#[cfg(all(test, feature = "handlers"))]
mod uncovered_park_tests {
    use super::{ConsumerCoverage, UncoveredPark};
    use std::time::{Duration, Instant};

    const BASE: Duration = Duration::from_millis(100);
    const CAP: Duration = Duration::from_millis(800);

    fn coverage(subs: &[&str]) -> ConsumerCoverage {
        ConsumerCoverage::new(subs.iter().map(ToString::to_string).collect(), Vec::new())
    }

    /// An uncovered ready topic is probed once, then left out of the drain until its backoff expires;
    /// the backoff doubles up to the cap. A covered topic is always kept.
    #[test]
    fn an_uncovered_topic_is_parked_with_a_capped_exponential_backoff() {
        let cov = coverage(&["p/site/orders", "p/bus/sync/{tenant}/import"]);
        let mut park = UncoveredPark::default();
        let t0 = Instant::now();
        let ready = || {
            vec![
                "p/site/orders".to_string(),
                "p/bus/sync/acme/import".to_string(),
                "p/site/plm/ws_1/events".to_string(),
            ]
        };
        let sorted = |mut v: Vec<String>| {
            v.sort();
            v
        };
        // First sight: probed (kept) and parked.
        assert_eq!(park.select(ready(), 1, Some(&cov), t0, BASE, CAP).len(), 3);
        assert_eq!(park.parked(), 1);
        // Every cycle inside the backoff leaves it out; covered topics stay.
        for ms in [0, 10, 50, 99] {
            assert_eq!(
                sorted(park.select(
                    ready(),
                    1,
                    Some(&cov),
                    t0 + Duration::from_millis(ms),
                    BASE,
                    CAP
                )),
                vec![
                    "p/bus/sync/acme/import".to_string(),
                    "p/site/orders".to_string()
                ]
            );
        }
        // Probes happen at 100, then +200, +400, +800, +800 (capped).
        let mut at = t0;
        let mut probes = Vec::new();
        for ms in (0..=4000).step_by(10) {
            let now = t0 + Duration::from_millis(ms);
            if park
                .select(ready(), 1, Some(&cov), now, BASE, CAP)
                .iter()
                .any(|t| t == "p/site/plm/ws_1/events")
            {
                probes.push(now.duration_since(at).as_millis());
                at = now;
            }
        }
        assert_eq!(&probes[..5], &[100, 200, 400, 800, 800], "{probes:?}");
        assert!(probes.iter().skip(1).all(|gap| *gap <= 800), "{probes:?}");
    }

    /// A coverage change (a consumer deployed) clears every park at once; a covered topic is never
    /// parked; a topic that leaves the ready set is forgotten; no coverage yet ⇒ nothing filtered.
    #[test]
    fn a_coverage_change_unparks_at_once_and_a_drained_topic_is_forgotten() {
        let t0 = Instant::now();
        let orphan = "p/site/plm/ws_1/events".to_string();
        let mut park = UncoveredPark::default();
        // No coverage published yet: everything passes, nothing parked.
        assert_eq!(
            park.select(vec![orphan.clone()], 0, None, t0, BASE, CAP)
                .len(),
            1
        );
        assert_eq!(park.parked(), 0);
        let before = coverage(&["p/site/orders"]);
        assert_eq!(
            park.select(vec![orphan.clone()], 1, Some(&before), t0, BASE, CAP)
                .len(),
            1
        );
        assert!(
            park.select(vec![orphan.clone()], 1, Some(&before), t0, BASE, CAP)
                .is_empty()
        );
        // Any coverage change (some other consumer deployed) re-probes a parked topic at once,
        // instead of waiting out its backoff.
        let other = coverage(&["p/site/orders", "p/site/billing"]);
        assert_eq!(
            park.select(vec![orphan.clone()], 10, Some(&other), t0, BASE, CAP),
            vec![orphan.clone()]
        );
        assert!(
            park.select(vec![orphan.clone()], 10, Some(&other), t0, BASE, CAP)
                .is_empty()
        );
        // A consumer for it appears (new generation): kept immediately, and no longer parked.
        let after = coverage(&["p/site/orders", "p/site/plm/{tenant}/events"]);
        assert_eq!(
            park.select(vec![orphan.clone()], 2, Some(&after), t0, BASE, CAP),
            vec![orphan.clone()]
        );
        assert_eq!(park.parked(), 0);
        // Back to uncovered, then the topic drains (leaves the ready set): forgotten.
        park.select(vec![orphan.clone()], 3, Some(&before), t0, BASE, CAP);
        assert_eq!(park.parked(), 1);
        park.select(Vec::new(), 3, Some(&before), t0, BASE, CAP);
        assert_eq!(park.parked(), 0);
        // Re-published later: probed at once again.
        assert_eq!(
            park.select(vec![orphan.clone()], 3, Some(&before), t0, BASE, CAP)
                .len(),
            1
        );
    }
}
