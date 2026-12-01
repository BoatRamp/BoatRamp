# DESIGN — default-on retention/reclaim sweep (work-queue + run-logs + orphaned topics)

Status: **DECIDED — owner call 2026-12-01: default-on, configurable by time AND size.**
Supersedes the earlier "SCOPE ONLY / recommended opt-in" framing (preserved below under *Original
scoping*). Targeted for the **v0.77.0** cut. Unifies three leak classes under one leader-gated
maintenance sweep:

- the ungrouped **work-queue** orphan (the #15 class this note first scoped);
- **ended/idle run event logs** (ROADMAP #17a — the `run/run_<ID>` topics, ~64k orphaned lines on
  tf-dev/api-dev; this is the terminal-run TTL-sweep the run-streaming security review already
  flagged as a deferred follow-up); and
- **orphaned (no-consumer) changefeed / bus topics** (ROADMAP #17b — the pre-TTL `plm/*/events`
  backlog; deploying the sweep to api-dev auto-reclaims it, no manual op).

Run logs are themselves indexed `run/run_<ID>` topics on the messaging substrate, so a single sweep
over all indexed topics covers all three classes — the differences are only in *what counts as
reclaimable* (below) and the run tombstone.

## The owner decision (2026-12-01)

The scoping below recommended **opt-in** because a default age-GC makes at-least-once **lossy** for
the no-consumer / produce-now-consume-later window. The owner chose **default-on, configurable by
time and size** — accepting bounded, *recoverable* reclamation as the default posture because the
unbounded-leak class (#15/#17) is the more pressing real-world failure. The design honors that while
keeping the loss **recoverable and scoped**, via four guards:

1. **Reclaim only the reclaimable class — never live work.** A topic with an **active/registered
   consumer** is NEVER swept; its backlog is legitimate pending work (a slow/behind consumer is not
   an orphan). The sweep targets only (a) **true orphans** — no consumer ever registered, per the
   subscriber-aware orphan signal (fix #2) — and (b) **terminal/ended runs** whose event log is
   complete (status terminal + no active attach). This is the line that keeps default-on safe: the
   reclaimed thing is garbage-after-a-window, not undelivered work someone is about to consume.
2. **Dead-letter, never hard-drop (default).** A reclaimed work-queue record is re-homed to the DLQ
   (`retention-expired`), inspectable + redrivable via the shipped DLQ surface — strictly safer than
   a silent drop, consistent with `ttl-expired`. An ended run's log is reclaimed to a **tombstone**
   (run id + terminal status + ended-at retained) so `run status` still answers after the body is
   gone. A true hard-drop tier, if ever wanted, is a distinct explicit policy value, never default.
3. **Generous defaults.** The default time window is days, not minutes — only LONG-orphaned records
   age out; the size cap is a high-water backstop. An operator running produce-now/consume-later
   past the generous window raises the window or disables it per-topic.
4. **Configurable, two axes × two tiers** (next).

## Config: two axes (time AND size), two tiers

The owner's "configurable as a matter of time and size" = two independent reclaim triggers; a record
is reclaimed when **EITHER** fires:

- **Time (age):** reclaim records older than a retention window — `id_millis(id) + retention_ms < now`
  (the SAME test `gc_grouped` uses for the retained log; run topics use the run's terminal timestamp).
- **Size (high-water):** reclaim **oldest-first** within the reclaimable class to bring a topic (and
  the node's total reclaimable footprint) back under a byte cap. Size bounds the leak even when
  accumulation outruns the time window. It **never** evicts live-consumer or non-terminal-run state
  to make room — the cap applies to the reclaimable class only; if reclaiming the entire reclaimable
  class still can't get under the cap, it reclaims all of it and logs, rather than touching live work.

Two tiers for each axis:

- a node/operator **default** (`messaging.retention_ms` / `messaging.retention_bytes`, and the
  run-log equivalents), **default-on with generous values**; and
- a **per-topic override** on the existing persisted `TopicPolicy` (`retention_ms` /
  `retention_bytes: Option<u64>`, `None` ⇒ inherit the node default). Reuses the shipped
  `mqpolicy/{topic}` keyspace + `queue policy` — no new keyspace.
  **Caveat (hard):** `TopicPolicy` is a published-crate public struct — add the fields
  `#[serde(default)]`, keep the `#[non_exhaustive]`/builder seal, and fold into the versioned
  v0.77.0 cut (see the `non_exhaustive` memory). Breaking otherwise.

## Where the sweep hooks in

The scheduler's **orphan-detection block** (`crates/boatramp-server/src/scheduler.rs`, the
`maintenance && is_leader` arm that already iterates `messaging.indexed_topics()`), NOT the hot claim
path. That block already is **leader-gated** (a cluster sweeps once), runs on the **maintenance
cadence** (not per-message), enumerates every **indexed** topic, and reads each topic's (cached)
`TopicPolicy` cheaply.

Critically, the sweep runs over **all indexed/orphaned-ready topics, not just grouped ones** — that
is the whole gap. For each indexed topic that is reclaimable (true orphan or terminal run) and has a
window/cap in force, it reclaims `mq/{topic}/{id}` records whose age or cumulative size crosses the
threshold (dead-lettering / tombstoning), mirroring `gc_grouped`'s structure over the work-queue
keyspace. A new `Messaging` trait method — `retention_sweep(topic, retention_ms, retention_bytes) ->
count` (single-node deletes locally) — is the clean seam, called from the same block that computes
the orphan signal. Size accounting: a cheap per-topic running byte tally maintained on
publish/ack/delete (preferred) over an on-sweep full scan — the fork picks based on what the index
already tracks.

## The cluster replicated-delete requirement (hard constraint)

Exactly as `purge_work_queue` and `gc_grouped`: on a cluster the index IS the Raft state machine, so
the sweep **must** reclaim via an **explicit replicated delete proposal routed through the leader**
(`WriteOp::Batch` of `Delete`/`MqAck`-shaped ops + the dead-letter re-home), **never** a raw local KV
delete. And — per `retention_sweep`'s precedent — it must propose **explicit deletes**, not "a sweep
with a retention param the apply re-evaluates": a per-proposal retention/size the apply reads would
**diverge a mixed-version cluster** (an old replica ignoring the field reclaims a different set). The
leader computes the victim set from its applied state and proposes version-independent explicit
deletes that apply identically on every replica. This holds for BOTH the time and size triggers and
for the run-log reclaim. (This is the same structural-not-reinterpreted discipline as the SQL-tenancy
rule — the decision is made once, by the leader, and replicated as a concrete op set.)

## Siblings in the same cut

- **#17c — orphan-ready WARN throttle.** The per-sweep orphan-ready warn (the ~100/sec journal churn)
  is throttled/summarized — one summary line per topic per interval, not per-record — in the same
  maintenance block.

## Resolved / remaining

- Default posture: **default-on** (decided).
- Dead-letter vs hard-drop: **dead-letter** default (hard-drop only as an explicit non-default policy).
- TTL interaction: keep both; a per-message TTL (producer deadline) takes precedence when shorter
  than the retention window (operator backstop).
- Policy update is a **MERGE**, not a replace (Security F-A): a partial `queue policy` edit preserves
  the stored value of any axis the operator omitted, so it can never silently reset a prior
  `--retention-ms 0` opt-out back to the default-on window. The whole default-on safety story rests on
  a durable per-topic opt-out, so the update must not clobber it. (Tradeoff: you can no longer *clear*
  an axis to "inherit" by omission — set it explicitly; omission preserves.)
- **Size accounting is inline-accurate** (Security caveat, non-blocking — under-reclaim, never
  over-drop): the footprint counts an inline payload exactly but approximates a non-inline
  (object-store) payload by its index-record size. The cap bounds the inline event-leak case (the
  `plm` target) tightly; it under-reclaims a topic of large object-store payloads. Follow-up: a real
  per-topic byte tally + delete the dead-letter's payload object (today a dead-letter keeps its
  payload for redrive, so only a size-axis hard-drop frees a non-inline payload).
- `TopicPolicy` is now `#[non_exhaustive]` + builder (v0.77.0 — the last unsealed `TopicPolicy`
  break; the 2 retention fields were taken with the seal). External crates construct via `::new()` +
  `with_*`.
- LOW / noted, not changed: a malformed record id → `id_millis` 0 → treated as ancient → dead-lettered
  (recoverable, not dropped — F-C); the lease re-check between scan and act is orphan-gated (no
  consumer ⇒ no new lease — F-D).
- Still open for the build: the run tombstone shape; the run-sweep SIZE axis (time-only today);
  sensible generous default values (7d / 256 MiB proposed — owner/Security to sign off).
- Security review (done — SHIP-WITH-FIXES, F-A/F-B folded in) covered: the never-sweep-live-consumer
  invariant (test-proven), the size-drop-never-evicts-live guard (test-proven), tenancy (per-topic,
  no cross-tenant victim set), and the cluster replicated-explicit-delete / mixed-version constraint.

---

## Original scoping (pre-decision, retained for context)

The earlier note framed this as an **owner decision** and recommended **opt-in**, because a default
age-GC silently changes the competing-consumer durability contract: the work-queue is today
produce-now / consume-later with no deadline (a producer may enqueue hours before any consumer
exists; every message is retained until claimed+acked), and an unconditional age-GC makes that lossy
and can mask the very orphan the fix #2 signal surfaces. The owner's default-on decision overrides
that recommendation; the four guards above are how the implementation keeps default-on from dropping
legitimate pending work. The engineering hook-point and the cluster replicated-delete constraint are
unchanged from that scoping — they were correct independent of the opt-in/default call.
