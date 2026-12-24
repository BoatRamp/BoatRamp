//! In-memory handler observability: per-`(site, trigger,
//! route)` invocation counters plus a structured per-invocation log line. Cheap
//! enough to update on every invocation (a short critical section under one
//! mutex); read by the operator endpoint and the Prometheus exporter.
//!
//! Fuel/CPU metering is intentionally absent — the engine bounds invocations by
//! a wall-clock epoch deadline, and per-handler CPU fuel is an explicit
//! hardening item — so the recorded cost dimension is wall-clock `duration_ms`.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;

/// What triggered an invocation (the `trigger` field of the log line).
#[derive(Clone, Copy, Debug)]
pub enum Trigger {
    /// A public request matched a handler route.
    Http,
    /// The scheduler fired a due cron.
    Cron,
    /// The scheduler delivered a message to a consumer.
    Consumer,
    /// A direct `POST /api/functions/<name>/invoke` (sync or drained async).
    Invoke,
}

impl Trigger {
    fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Cron => "cron",
            Self::Consumer => "consumer",
            Self::Invoke => "invoke",
        }
    }
}

/// The bucket a finished invocation falls into.
#[derive(Clone, Copy, Debug)]
pub enum Outcome {
    Ok,
    Timeout,
    OutOfFuel,
    /// The guest exhausted its linear-memory budget (a denied `memory.grow` then a trap). Distinct
    /// from [`Trap`](Self::Trap) so the DLQ / stats read `out-of-memory` — an operator can tell memory
    /// exhaustion from a generic crash (an async-lane-memory-budget request #4).
    OutOfMemory,
    Overloaded,
    Trap,
    /// A consumer returned a clean `Err` (a downstream denial/validation failure) — NOT a wasm trap.
    /// Distinct from [`Trap`](Self::Trap) so the DLQ reason reads `consumer-error`, legible as a guest
    /// -returned error rather than a crash (PLAN-async-persona legible-terminal-outcome taxonomy).
    ConsumerError,
    /// A per-invocation SQL COMMIT failed after an otherwise-clean invocation — the guest's writes
    /// were LOST. Distinct from [`Error`](Self::Error) so the DLQ reason + stats read `commit-failed`:
    /// a silent lost-write is a data-integrity incident an operator must tell apart from a generic
    /// crash (a consumer delivery redelivers/dead-letters on it).
    CommitFailed,
    Error,
}

impl Outcome {
    /// Classify an engine result into an outcome bucket.
    pub fn from_result<T>(result: &Result<T, boatramp_handlers::HandlerError>) -> Self {
        use boatramp_handlers::HandlerError;
        match result {
            Ok(_) => Self::Ok,
            Err(HandlerError::Timeout) => Self::Timeout,
            Err(HandlerError::OutOfFuel) => Self::OutOfFuel,
            Err(HandlerError::OutOfMemory) => Self::OutOfMemory,
            Err(HandlerError::Overloaded) => Self::Overloaded,
            Err(HandlerError::Trap(_)) => Self::Trap,
            Err(HandlerError::ConsumerError(_)) => Self::ConsumerError,
            Err(HandlerError::CommitFailed(_)) => Self::CommitFailed,
            Err(HandlerError::Compile(_))
            | Err(HandlerError::NoResponse)
            | Err(HandlerError::Internal(_)) => Self::Error,
            // `HandlerError` is `#[non_exhaustive]`: an unknown future variant classifies as the
            // generic error bucket (a 500-class failure), never as `Ok`.
            Err(_) => Self::Error,
        }
    }

    /// The stable host-classification label. Also used as the dead-letter `last_error` (SEC6:
    /// host-reason-only), so the DLQ reason aligns with the operator's invocation-outcome buckets.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Timeout => "timeout",
            Self::OutOfFuel => "out-of-fuel",
            Self::OutOfMemory => "out-of-memory",
            Self::Overloaded => "overloaded",
            Self::Trap => "trap",
            Self::ConsumerError => "consumer-error",
            Self::CommitFailed => "commit-failed",
            Self::Error => "error",
        }
    }
}

/// Aggregated counters for one `(site, trigger, route)` cell.
#[derive(Default, Clone, Serialize)]
pub struct Counters {
    pub invocations: u64,
    pub ok: u64,
    pub timeout: u64,
    pub out_of_fuel: u64,
    /// Guest linear-memory-budget exhaustion (distinct from `trap`) — async-lane budget request #4.
    pub out_of_memory: u64,
    pub overloaded: u64,
    pub trap: u64,
    /// Clean consumer-returned errors (distinct from `trap`) — PLAN-async-persona taxonomy.
    pub consumer_error: u64,
    /// Per-invocation SQL commit failures (lost writes) — distinct from `error` so an operator can
    /// alert on silent data loss. A data-integrity signal.
    #[serde(default)]
    pub commit_failed: u64,
    pub error: u64,
    /// Sum of wall-clock durations (for computing a mean in the UI).
    pub total_duration_ms: u64,
}

impl Counters {
    fn bump(&mut self, outcome: Outcome, duration: Duration) {
        self.invocations += 1;
        self.total_duration_ms += duration.as_millis() as u64;
        match outcome {
            Outcome::Ok => self.ok += 1,
            Outcome::Timeout => self.timeout += 1,
            Outcome::OutOfFuel => self.out_of_fuel += 1,
            Outcome::OutOfMemory => self.out_of_memory += 1,
            Outcome::Overloaded => self.overloaded += 1,
            Outcome::Trap => self.trap += 1,
            Outcome::ConsumerError => self.consumer_error += 1,
            Outcome::CommitFailed => self.commit_failed += 1,
            Outcome::Error => self.error += 1,
        }
    }
}

/// One row of the operator stats response: a `(trigger, route)` and its counters.
#[derive(Serialize)]
pub struct HandlerStat {
    pub trigger: String,
    pub route: String,
    #[serde(flatten)]
    pub counters: Counters,
}

/// The process-wide handler metrics registry.
#[derive(Default)]
pub struct Metrics {
    // (site, trigger, route) -> counters. A `BTreeMap` so snapshots/exports are
    // deterministically ordered.
    inner: Mutex<BTreeMap<(String, &'static str, String), Counters>>,
    // Orphaned ready/indexed topics (v0.7.1): concrete topics with claimable work that NO active
    // consumer subscription covers (exact OR `{tenant}`-match), keyed topic -> claimable-message
    // count. Replaced wholesale each scheduler maintenance pass (a topic that gains a consumer, or
    // drains, simply drops out on the next pass). A `BTreeMap` so the export is deterministically
    // ordered. This is the single signal that surfaces the "declared-but-un-routable consumer /
    // producer-with-no-consumer" silent stuck-backlog defect.
    orphaned: Mutex<BTreeMap<String, u64>>,
    // The same orphaned set summarised per (project, kind) — `kind` is `unmatched` (no declared
    // consumer or stream matches the topic: a real producer/consumer mismatch, the alertable one) or
    // `stream` (the backing topic of a declared `streams:` endpoint with no client attached right
    // now: normal). Value: (topics, claimable backlog).
    orphaned_summary: Mutex<OrphanSummary>,
    // The orphaned-topic log throttle (see [`OrphanLog`]).
    orphan_log: Mutex<OrphanLog>,
}

/// The orphan gauges' summary: (project, kind) -> (topics, claimable backlog).
pub(crate) type OrphanSummary = BTreeMap<(String, &'static str), (u64, u64)>;

/// How often a topic that STAYS orphaned is re-reported (with its current backlog).
pub(crate) const ORPHAN_REPEAT: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// One orphaned-topic log event (see [`OrphanLog::observe`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OrphanEvent {
    /// The topic just became orphaned (WARN).
    Became { topic: String, backlog: u64 },
    /// The topic is still orphaned, [`ORPHAN_REPEAT`] after it was last reported (WARN).
    Still { topic: String, backlog: u64 },
    /// The topic is no longer orphaned (INFO).
    Cleared { topic: String },
}

/// The orphaned-topic log throttle: a topic is reported when it first becomes orphaned, then at most
/// once per [`ORPHAN_REPEAT`] while it stays orphaned, and once more when it clears — instead of on
/// every scheduler pass (a single orphan used to log twice a second).
#[derive(Debug, Default)]
pub(crate) struct OrphanLog {
    last_reported: std::collections::HashMap<String, std::time::Instant>,
}

impl OrphanLog {
    /// Fold in this pass's UNMATCHED orphans (topic -> backlog) at `now`; returns what to log.
    pub(crate) fn observe(
        &mut self,
        now: std::time::Instant,
        unmatched: &BTreeMap<String, u64>,
    ) -> Vec<OrphanEvent> {
        let mut events = Vec::new();
        for (topic, backlog) in unmatched {
            match self.last_reported.get(topic) {
                None => {
                    events.push(OrphanEvent::Became {
                        topic: topic.clone(),
                        backlog: *backlog,
                    });
                    self.last_reported.insert(topic.clone(), now);
                }
                Some(at) if now.duration_since(*at) >= ORPHAN_REPEAT => {
                    events.push(OrphanEvent::Still {
                        topic: topic.clone(),
                        backlog: *backlog,
                    });
                    self.last_reported.insert(topic.clone(), now);
                }
                Some(_) => {}
            }
        }
        let cleared: Vec<String> = self
            .last_reported
            .keys()
            .filter(|t| !unmatched.contains_key(*t))
            .cloned()
            .collect();
        for topic in cleared {
            self.last_reported.remove(&topic);
            events.push(OrphanEvent::Cleared { topic });
        }
        events
    }
}

impl Metrics {
    /// Fold this pass's unmatched orphans into the log throttle; returns the events to log.
    pub(crate) fn orphan_log_events(
        &self,
        now: std::time::Instant,
        unmatched: &BTreeMap<String, u64>,
    ) -> Vec<OrphanEvent> {
        self.orphan_log.lock().unwrap().observe(now, unmatched)
    }

    /// Replace the per-(project, kind) orphan summary (see the field).
    pub(crate) fn set_orphaned_summary(
        &self,
        summary: BTreeMap<(String, &'static str), (u64, u64)>,
    ) {
        *self.orphaned_summary.lock().unwrap() = summary;
    }
    /// Replace the set of **orphaned ready topics** (v0.7.1): concrete topics with claimable work
    /// that no active consumer subscription covers. The scheduler recomputes this cheaply each
    /// maintenance pass (a set-difference over the already-enumerated indexed topics vs the active
    /// consumers' matchers) and replaces the whole map, so a topic that gains a consumer or drains
    /// drops out on the next pass. Read by [`render_orphaned_gauges`](Self::render_orphaned_gauges)
    /// (Prometheus `orphaned_ready_topic{topic}`) and [`orphaned_topics`](Self::orphaned_topics)
    /// (the operator `stats` block).
    pub fn set_orphaned_topics(&self, topics: BTreeMap<String, u64>) {
        *self.orphaned.lock().unwrap() = topics;
    }

    /// A snapshot of the current orphaned ready topics (topic -> claimable count) for the operator
    /// `stats` view.
    pub fn orphaned_topics(&self) -> BTreeMap<String, u64> {
        self.orphaned.lock().unwrap().clone()
    }

    /// Render the orphaned-ready-topic gauges in Prometheus text format (v0.7.1): one
    /// `orphaned_ready_topic{topic="…"}` series per orphaned topic carrying its claimable-message
    /// count. Empty (no series) when nothing is orphaned — the healthy steady state.
    pub fn render_orphaned_gauges(&self) -> String {
        let mut out = String::new();
        {
            let summary = self.orphaned_summary.lock().unwrap();
            out.push_str(
                "# HELP boatramp_orphaned_topics Topics with claimable work no active consumer covers, per project and kind (unmatched = no declared consumer or stream matches; stream = a declared stream's topic with no client attached).\n\
                 # TYPE boatramp_orphaned_topics gauge\n",
            );
            for ((project, kind), (topics, _)) in summary.iter() {
                out.push_str(&format!(
                    "boatramp_orphaned_topics{{project=\"{}\",kind=\"{kind}\"}} {topics}\n",
                    escape(project)
                ));
            }
            out.push_str(
                "# HELP boatramp_orphaned_backlog Claimable messages on those topics, per project and kind.\n\
                 # TYPE boatramp_orphaned_backlog gauge\n",
            );
            for ((project, kind), (_, backlog)) in summary.iter() {
                out.push_str(&format!(
                    "boatramp_orphaned_backlog{{project=\"{}\",kind=\"{kind}\"}} {backlog}\n",
                    escape(project)
                ));
            }
        }
        let map = self.orphaned.lock().unwrap();
        out.push_str(
            "# HELP boatramp_orphaned_ready_topic Claimable messages on a topic no active consumer covers.\n\
             # TYPE boatramp_orphaned_ready_topic gauge\n",
        );
        for (topic, count) in map.iter() {
            out.push_str(&format!(
                "boatramp_orphaned_ready_topic{{topic=\"{}\"}} {}\n",
                escape(topic),
                count,
            ));
        }
        out
    }
    /// Record a finished invocation **and** emit the structured log line.
    // A telemetry sink: each argument is an orthogonal dimension of the `handler invocation` signal
    // (site/trigger/route/component/outcome/duration + the instance cold/instantiate timing), so
    // bundling them into a struct would only move the fan-out, not reduce it.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &self,
        site: &str,
        trigger: Trigger,
        route: &str,
        component_hash: &str,
        outcome: Outcome,
        duration: Duration,
        // Per-invocation instance timing (an observability request, ask #3), when this invocation drove a serve:
        // `cold` = it paid a (re)compile; `instantiate_ms` = the per-invocation instantiate cost.
        // `None` on a path with no serve (e.g. a pre-serve refusal / the consumer lane) → logged as
        // `cold=false, instantiate_ms=0` so the line's schema is stable; the `outcome` disambiguates.
        cold: Option<bool>,
        instantiate_ms: Option<u64>,
    ) {
        {
            let mut map = self.inner.lock().unwrap();
            map.entry((site.to_string(), trigger.as_str(), route.to_string()))
                .or_default()
                .bump(outcome, duration);
        }
        tracing::info!(
            target: "boatramp::handler",
            site,
            trigger = trigger.as_str(),
            route,
            component = component_hash,
            outcome = outcome.as_str(),
            duration_ms = duration.as_millis() as u64,
            cold = cold.unwrap_or(false),
            instantiate_ms = instantiate_ms.unwrap_or(0),
            "handler invocation"
        );
    }

    /// Per-`(trigger, route)` stats for one site (operator endpoint).
    pub fn snapshot_site(&self, site: &str) -> Vec<HandlerStat> {
        let map = self.inner.lock().unwrap();
        map.iter()
            .filter(|((s, _, _), _)| s == site)
            .map(|((_, trigger, route), counters)| HandlerStat {
                trigger: (*trigger).to_string(),
                route: route.clone(),
                counters: counters.clone(),
            })
            .collect()
    }

    /// Render all counters in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> String {
        let map = self.inner.lock().unwrap();
        let mut out = String::new();
        out.push_str(
            "# HELP boatramp_handler_invocations_total Handler invocations by site, trigger, route, outcome.\n\
             # TYPE boatramp_handler_invocations_total counter\n",
        );
        for ((site, trigger, route), c) in map.iter() {
            for (outcome, value) in [
                ("ok", c.ok),
                ("timeout", c.timeout),
                ("out-of-fuel", c.out_of_fuel),
                ("out-of-memory", c.out_of_memory),
                ("overloaded", c.overloaded),
                ("trap", c.trap),
                ("consumer-error", c.consumer_error),
                ("error", c.error),
            ] {
                out.push_str(&format!(
                    "boatramp_handler_invocations_total{{site=\"{}\",trigger=\"{}\",route=\"{}\",outcome=\"{}\"}} {}\n",
                    escape(site),
                    trigger,
                    escape(route),
                    outcome,
                    value,
                ));
            }
        }
        out.push_str(
            "# HELP boatramp_handler_duration_ms_total Summed wall-clock invocation duration (ms).\n\
             # TYPE boatramp_handler_duration_ms_total counter\n",
        );
        for ((site, trigger, route), c) in map.iter() {
            out.push_str(&format!(
                "boatramp_handler_duration_ms_total{{site=\"{}\",trigger=\"{}\",route=\"{}\"}} {}\n",
                escape(site),
                trigger,
                escape(route),
                c.total_duration_ms,
            ));
        }
        out
    }
}

/// One consumer's live queue gauges for the Prometheus exporter (queue depth /
/// consumer lag / DLQ). Gathered from the messaging backend at
/// scrape time (not a running counter), so it reflects current state.
pub struct ConsumerGauge {
    /// The site the consumer belongs to.
    pub site: String,
    /// The deployment scope (site, or `{site}/{alias}`).
    pub scope: String,
    /// The consumer's scope-relative topic.
    pub topic: String,
    /// Messages still queued (claimable or leased) — depth / consumer lag.
    pub backlog: usize,
    /// Messages parked in the dead-letter store.
    pub dead_letters: usize,
}

/// Render consumer queue depth + dead-letter gauges in Prometheus text format.
/// Separate from [`Metrics::render_prometheus`] because these are sampled from
/// the messaging backend at scrape time rather than accumulated per invocation.
pub fn render_consumer_gauges(rows: &[ConsumerGauge]) -> String {
    let mut out = String::new();
    out.push_str(
        "# HELP boatramp_consumer_backlog Messages queued (claimable or leased) per consumer.\n\
         # TYPE boatramp_consumer_backlog gauge\n",
    );
    for r in rows {
        out.push_str(&format!(
            "boatramp_consumer_backlog{{site=\"{}\",scope=\"{}\",topic=\"{}\"}} {}\n",
            escape(&r.site),
            escape(&r.scope),
            escape(&r.topic),
            r.backlog,
        ));
    }
    out.push_str(
        "# HELP boatramp_consumer_dead_letters Dead-lettered messages per consumer.\n\
         # TYPE boatramp_consumer_dead_letters gauge\n",
    );
    for r in rows {
        out.push_str(&format!(
            "boatramp_consumer_dead_letters{{site=\"{}\",scope=\"{}\",topic=\"{}\"}} {}\n",
            escape(&r.site),
            escape(&r.scope),
            escape(&r.topic),
            r.dead_letters,
        ));
    }
    out
}

/// Escape a Prometheus label value (`\`, `"`, newline).
fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Public wrapper over [`escape`] for callers rendering their own series (e.g. the
/// FA-4 function-usage gauges).
pub fn escape_label(value: &str) -> String {
    escape(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The orphan log throttle: WARN once when a topic becomes orphaned, again only every
    /// `ORPHAN_REPEAT` while it stays (with the current backlog), INFO once when it clears — never
    /// once per scheduler pass.
    #[test]
    fn an_orphan_is_reported_when_it_appears_every_15_minutes_and_when_it_clears() {
        let mut log = OrphanLog::default();
        let t0 = std::time::Instant::now();
        let one: BTreeMap<String, u64> = [("p/bus/x".to_string(), 4)].into();
        assert_eq!(
            log.observe(t0, &one),
            vec![OrphanEvent::Became {
                topic: "p/bus/x".into(),
                backlog: 4
            }]
        );
        // Every following pass inside the window is silent (toliman: ~2 passes a second).
        for s in 1..900 {
            assert!(
                log.observe(t0 + std::time::Duration::from_secs(s), &one)
                    .is_empty()
            );
        }
        let grown: BTreeMap<String, u64> = [("p/bus/x".to_string(), 9)].into();
        assert_eq!(
            log.observe(t0 + ORPHAN_REPEAT, &grown),
            vec![OrphanEvent::Still {
                topic: "p/bus/x".into(),
                backlog: 9
            }]
        );
        assert!(
            log.observe(
                t0 + ORPHAN_REPEAT + std::time::Duration::from_secs(1),
                &grown
            )
            .is_empty()
        );
        assert_eq!(
            log.observe(t0 + ORPHAN_REPEAT * 2, &BTreeMap::new()),
            vec![OrphanEvent::Cleared {
                topic: "p/bus/x".into()
            }]
        );
        assert!(
            log.observe(t0 + ORPHAN_REPEAT * 3, &BTreeMap::new())
                .is_empty()
        );
    }

    /// The per-project + kind gauges render alongside the per-topic ones.
    #[test]
    fn orphan_summary_gauges_render_per_project_and_kind() {
        let m = Metrics::default();
        m.set_orphaned_summary(
            [
                (("plm".to_string(), "unmatched"), (1, 7)),
                (("plm".to_string(), "stream"), (2, 5)),
            ]
            .into(),
        );
        let out = m.render_orphaned_gauges();
        assert!(
            out.contains("boatramp_orphaned_topics{project=\"plm\",kind=\"unmatched\"} 1"),
            "{out}"
        );
        assert!(
            out.contains("boatramp_orphaned_backlog{project=\"plm\",kind=\"stream\"} 5"),
            "{out}"
        );
    }

    #[test]
    fn consumer_gauges_render_depth_and_dlq() {
        let rows = [
            ConsumerGauge {
                site: "blog".into(),
                scope: "blog".into(),
                topic: "orders/created".into(),
                backlog: 5,
                dead_letters: 2,
            },
            ConsumerGauge {
                site: "shop".into(),
                scope: "shop/staging".into(),
                topic: "events".into(),
                backlog: 0,
                dead_letters: 0,
            },
        ];
        let out = render_consumer_gauges(&rows);
        assert!(out.contains("# TYPE boatramp_consumer_backlog gauge"));
        assert!(out.contains(
            "boatramp_consumer_backlog{site=\"blog\",scope=\"blog\",topic=\"orders/created\"} 5"
        ));
        assert!(out.contains("# TYPE boatramp_consumer_dead_letters gauge"));
        assert!(out.contains(
            "boatramp_consumer_dead_letters{site=\"blog\",scope=\"blog\",topic=\"orders/created\"} 2"
        ));
        assert!(out.contains(
            "boatramp_consumer_backlog{site=\"shop\",scope=\"shop/staging\",topic=\"events\"} 0"
        ));
    }
}
