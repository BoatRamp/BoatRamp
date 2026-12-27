//! boatramp's internal messaging substrate: durable topics with at-least-once
//! consumer delivery, built on the existing [`Storage`] + [`kv::KvStore`]
//! backends — **no external broker**.
//!
//! It factors into three parts, only one of which is mode-specific:
//!
//! 1. a **durable append-only log** — message payloads in [`Storage`], the
//!    per-topic index/state in [`kv::KvStore`]. Publish touches a distinct key
//!    per message, so it needs **no coordination** and works on any backend.
//! 2. a **single-writer coordinator** over the one operation that needs
//!    atomicity — **claim** (never deliver one message to two consumers) — plus
//!    the ack / lease / visibility-timeout / dead-letter transitions. This is
//!    the thin per-mode piece; [`LogMessaging`] is the **single-node** one (an
//!    in-process mutex; cluster/Cloudflare coordinators plug in later behind the
//!    [`Messaging`] trait).
//! 3. a **dispatcher** (the server) that claims messages and runs consumer
//!    components under the handler limits regime.
//!
//! Guarantees: **at-least-once** with a visibility-timeout lease, redelivery on
//! lease expiry, **dead-letter after N attempts**, best-effort per-topic FIFO
//! (redelivery may reorder — documented). State lives in `KvStore`, so the
//! queue **survives restart** (a leased-but-expired message is simply
//! re-claimable). Topic strings are already namespaced by the caller (per
//! site/alias, with preview isolation).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::time::now_unix_ms;

use async_trait::async_trait;
use futures::StreamExt;
use serde::{Deserialize, Serialize};

use crate::kv::{KvStore, WriteOp};
use crate::{PutMeta, Storage};

/// The host-resolved `{tenant}` placeholder — the SINGLE topic-subscription template segment (v0.7.1
/// per-tenant fan-in). Mirrors `blob_upload.rs`'s `TENANT_TEMPLATE` so the consumer-topic template
/// reuses the exact same convention the stats-topic / upload-container / tenant-secret paths use.
/// It is the ONLY placeholder — there is no generic `+` wildcard.
pub const TENANT_TEMPLATE: &str = "{tenant}";

/// The outcome of matching a consumer's subscription `pattern` against one concrete ready/indexed
/// `topic` ([`tenant_tmpl_matches`]).
///
/// A caller MUST distinguish these two arms because they carry different security obligations:
/// * [`TenantMatch::Exact`] — the pattern carried NO `{tenant}` segment and equalled the concrete
///   topic verbatim (today's exact-string behavior). There is NO bound tenant, so the per-message
///   sealed-context bind-verify is SKIPPED (nothing to compare against) — unchanged.
/// * [`TenantMatch::Tenant`] — the pattern carried a `{tenant}` segment which captured this concrete
///   topic's tenant value. The bound value MUST be verified against each drained message's sealed
///   `signed_context` tenant (the security crux): a mismatch is quarantined (dead-lettered),
///   never delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantMatch {
    /// A non-templated exact match — no `{tenant}` segment, no bound tenant (skip the bind-verify).
    Exact,
    /// A templated match — the concrete topic's captured `{tenant}` segment (the bound tenant that
    /// each drained message's sealed context MUST equal).
    Tenant(String),
}

/// Match a consumer's subscription `pattern` against one `concrete` ready/indexed topic, segment-wise
/// on `/` (v0.7.1 per-tenant fan-in). Returns:
///
/// * `Some(TenantMatch::Exact)` — `pattern` carried NO [`TENANT_TEMPLATE`] segment and is byte-equal
///   to `concrete` (today's exact-string dispatch, unchanged). A pattern with no `{tenant}` matches
///   ONLY its literal self.
/// * `Some(TenantMatch::Tenant(t))` — `pattern` carried one or more `{tenant}` segments; every one
///   matched exactly one non-empty concrete segment, every OTHER segment was byte-equal, and the
///   segment counts were equal. `t` is the captured tenant value (all `{tenant}` segments must
///   capture the SAME value — a producer stamps one tenant per topic, so `sync/{tenant}/{tenant}`
///   binds a single tenant; a topic whose two positions disagree does not match, fail-closed).
/// * `None` — no match (a differing literal segment, a segment-count mismatch, or an empty concrete
///   segment against a `{tenant}` slot).
///
/// A `{tenant}` is a SINGLE segment: it matches exactly one non-`/` concrete segment and never
/// crosses `/`, so `sync/{tenant}/import` does NOT match `sync/a/b/import` (4 segments vs 3).
pub fn tenant_tmpl_matches(pattern: &str, concrete: &str) -> Option<TenantMatch> {
    // Fast path: a pattern with no template segment matches ONLY its literal self (exact string,
    // the unchanged behavior). Checking the whole string avoids splitting the common case.
    if !pattern.contains(TENANT_TEMPLATE) {
        return (pattern == concrete).then_some(TenantMatch::Exact);
    }
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let con_segs: Vec<&str> = concrete.split('/').collect();
    // Equal segment counts required — a `{tenant}` slot binds exactly one segment (single-segment
    // semantics: it never absorbs a `/`).
    if pat_segs.len() != con_segs.len() {
        return None;
    }
    let mut bound: Option<String> = None;
    for (p, c) in pat_segs.iter().zip(con_segs.iter()) {
        if *p == TENANT_TEMPLATE {
            // The captured concrete segment must be a real, non-empty tenant value.
            if c.is_empty() {
                return None;
            }
            match &bound {
                // Every `{tenant}` slot must capture the SAME value (one tenant per message/topic).
                Some(prev) if prev != c => return None,
                Some(_) => {}
                None => bound = Some((*c).to_string()),
            }
        } else if p != c {
            // A literal segment must equal its concrete counterpart.
            return None;
        }
    }
    // The pattern contained `{tenant}` (checked above), so `bound` is always `Some` here — every
    // `{tenant}` slot captured a value. Map to the templated arm.
    bound.map(TenantMatch::Tenant)
}

/// A message claimed for delivery to a consumer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedMessage {
    /// Unique, roughly time-ordered message id.
    pub id: String,
    /// The topic it was published to.
    pub topic: String,
    /// The message body.
    pub payload: Vec<u8>,
    /// Delivery attempts so far, including this one (starts at 1).
    pub attempts: u32,
    /// The consumer group this was claimed for. Empty (`""`) is the default
    /// work-queue (competing consumers, delete-on-ack); a non-empty group is a
    /// durable fan-out subscriber with its own cursor. `ack`/`nack` branch on it.
    pub group: String,
    /// The host-minted **durable signed-context** envelope stamped at publish from the producer's
    /// own-tenant principal (R1), or `None` when the producer had no resolved tenant. Opaque here —
    /// the consumer's tenant resolver verifies it (signature + expiry) against the fleet anchor and
    /// resolves the `signed_context` source; a forged/absent envelope fails an "own" op closed.
    pub signed_context: Option<String>,
    /// Whether this message's payload was **inlined** in its index record (A3) rather than stored
    /// as a separate object — so `ack` can skip the object-store delete (there is no object to
    /// delete). Set by the claim path from the record; internal bookkeeping, not guest-visible.
    pub inline: bool,
}

// A new consumer group's start position — defined in `boatramp-types` (so the
// deploy config can carry it) and re-exported here for the messaging API.
pub use boatramp_types::config::StartPosition;

/// Why a messaging operation failed.
///
/// `#[non_exhaustive]` (0.81): match it with a `_` arm, so a future refusal reason is not a
/// breaking change.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum MessagingError {
    /// A backend (storage/KV) or transport failure.
    #[error("messaging backend error: {0}")]
    Backend(String),
    /// A stored record could not be decoded.
    #[error("messaging decode error: {0}")]
    Decode(String),
    /// The backend does not support the requested operator control (e.g. a per-topic policy on a
    /// backend that can't persist/enforce one). A **fail-closed** refusal: an operator's cap is
    /// rejected loudly rather than silently dropped.
    #[error("messaging operation not supported by this backend: {0}")]
    Unsupported(String),
    /// A publish was rejected because the topic's backlog is already at its operator-configured
    /// `max_depth` (Feature B, fail-closed): nothing was enqueued. The producer must back off / retry.
    #[error("publish rejected: topic {0:?} backlog is at its configured max_depth")]
    DepthExceeded(String),
    /// A publish was rejected because the topic's per-node publish rate exceeded its
    /// operator-configured `max_rate_per_sec` (Feature B, best-effort token bucket): nothing was
    /// enqueued. The producer must back off / retry.
    #[error("publish rejected: topic {0:?} exceeded its configured max_rate_per_sec")]
    RateExceeded(String),
    /// An **ephemeral** publish was refused because its payload is larger than the node's ephemeral
    /// payload cap ([`EphemeralLimits::max_payload_bytes`]): nothing was delivered.
    #[error(
        "ephemeral publish rejected: a {len}-byte payload on topic {topic:?} exceeds the {max}-byte cap"
    )]
    PayloadTooLarge {
        /// The topic.
        topic: String,
        /// The payload's size in bytes.
        len: usize,
        /// The cap in bytes.
        max: usize,
    },
}

impl MessagingError {
    fn backend<E: std::fmt::Display>(err: E) -> Self {
        Self::Backend(err.to_string())
    }
}

/// A per-topic operator flow-control policy (v0.4.24), stored in the KV under [`mqpolicy_key`] as
/// JSON (mirroring the [`pause_key`] marker pattern — a tiny per-topic KV record). Every field is
/// optional: a `None` field means "no cap on that axis", so an all-`None` policy (or no policy at
/// all) is exactly the pre-v0.4.24 behavior. Set via [`Messaging::set_topic_policy`], read (cached)
/// on the publish hot path via [`Messaging::topic_policy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct TopicPolicy {
    /// **Backlog cap (fail-closed).** When set, a publish is rejected with
    /// [`MessagingError::DepthExceeded`] if the topic's current [`backlog`](Messaging::backlog) is
    /// already `>= max_depth` — nothing is enqueued. `None` ⇒ unbounded (and the hot path never even
    /// calls `backlog`, so an uncapped topic pays nothing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    /// **Per-node publish rate cap (best-effort).** When set, a per-node per-topic token bucket
    /// refilling at this many tokens/sec gates publishes; a publish with no token is rejected with
    /// [`MessagingError::RateExceeded`]. Deliberately **per-node** (each node enforces its own bucket
    /// independently) — a cluster-wide exact rate would need a replicated counter on the hot path.
    /// `None` ⇒ unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rate_per_sec: Option<u32>,
    /// **Per-topic relaxed-durability budget (single-node only).** Overrides the node-wide
    /// [`LogMessaging::with_max_unflushed`] budget FOR THIS TOPIC: how many of this topic's messages
    /// may fast-ack on the memtable before a durable checkpoint is forced. `None` ⇒ inherit the node
    /// default. Inert on the cluster (its durability is replication, a different axis).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_unflushed: Option<usize>,
    /// **Per-topic work-queue retention window, time axis (v0.77.0).** Overrides the node default
    /// [`messaging.retention_ms`](crate) FOR THIS TOPIC: a never-claimed work-queue record on an
    /// ORPHANED topic (no consumer covers it) older than this is **dead-lettered** (`retention-expired`)
    /// by the leader's maintenance retention sweep — recoverable/redrivable via the DLQ, never a silent
    /// drop. Bounds the unbounded no-consumer backlog leak without touching a live-consumer topic (the
    /// sweep only ever runs over the true-orphan set). `None` ⇒ inherit the node default; `Some(0)` ⇒
    /// disable the time axis for this topic (opt a produce-now/consume-later topic out). A per-message
    /// TTL ([`publish_with_ttl_ctx`](Messaging::publish_with_ttl_ctx)) takes precedence when shorter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_ms: Option<u64>,
    /// **Per-topic work-queue retention cap, size axis (v0.77.0).** Overrides the node default
    /// [`messaging.retention_bytes`](crate) FOR THIS TOPIC: when an ORPHANED topic's reclaimable
    /// footprint exceeds this, the retention sweep **hard-drops oldest-first** until back under the cap
    /// (the size axis bounds storage even when the time window has not elapsed — it reclaims real bytes,
    /// so unlike the time axis it drops rather than dead-letters; logged, never silent). `None` ⇒
    /// inherit the node default; `Some(0)` ⇒ disable the size axis for this topic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention_bytes: Option<u64>,
}

impl TopicPolicy {
    /// Start from an empty (all-`None`, inherit-everything) policy — the builder entry point.
    /// `TopicPolicy` is `#[non_exhaustive]` (it grows as new per-topic axes are added — this was its
    /// last unsealed break, v0.77.0), so external crates construct it through this builder + the
    /// `with_*` setters rather than a struct literal.
    pub fn new() -> Self {
        Self::default()
    }
    /// Set the backlog cap (fail-closed publish reject at/above this depth). `None` ⇒ unbounded.
    pub fn with_max_depth(mut self, v: Option<usize>) -> Self {
        self.max_depth = v;
        self
    }
    /// Set the per-node publish rate cap (tokens/sec). `None` ⇒ unlimited.
    pub fn with_max_rate_per_sec(mut self, v: Option<u32>) -> Self {
        self.max_rate_per_sec = v;
        self
    }
    /// Set the per-topic relaxed-durability budget (single-node). `None` ⇒ inherit the node default.
    pub fn with_max_unflushed(mut self, v: Option<usize>) -> Self {
        self.max_unflushed = v;
        self
    }
    /// Set the work-queue retention window, time axis (ms). `None` ⇒ inherit; `Some(0)` ⇒ disable.
    pub fn with_retention_ms(mut self, v: Option<u64>) -> Self {
        self.retention_ms = v;
        self
    }
    /// Set the work-queue retention cap, size axis (bytes). `None` ⇒ inherit; `Some(0)` ⇒ disable.
    pub fn with_retention_bytes(mut self, v: Option<u64>) -> Self {
        self.retention_bytes = v;
        self
    }
}

/// What a [`Messaging::work_queue_retention_sweep`] pass reclaimed on one topic (v0.77.0): how many
/// records it **dead-lettered** (the time axis — recoverable via the DLQ) versus **hard-dropped** (the
/// size axis — real bytes reclaimed). Kept distinct so the scheduler can log/meter the two
/// dispositions separately (a non-zero `dropped` is the visible "size cap engaged, data reclaimed"
/// signal; `dead_lettered` is the gentler recoverable path). `is_empty()` ⇒ the topic was within both
/// windows (the common idle/covered case) and nothing was touched.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionOutcome {
    /// Records moved to the DLQ (`retention-expired` / `ttl-expired`) — recoverable/redrivable.
    pub dead_lettered: usize,
    /// Records hard-dropped (payload + index) under size-cap pressure — storage reclaimed, lossy.
    pub dropped: usize,
}

impl RetentionOutcome {
    /// Nothing was reclaimed (the topic was within both the time and size windows).
    pub fn is_empty(&self) -> bool {
        self.dead_lettered == 0 && self.dropped == 0
    }
    /// Total records reclaimed on either axis.
    pub fn total(&self) -> usize {
        self.dead_lettered + self.dropped
    }
}

/// Node-default work-queue retention policy (v0.77.0 — ROADMAP #15/#17b, owner decision 2026-12-01:
/// **default-on, configurable by time and size**). The leader's maintenance retention sweep applies
/// these to a TRUE-ORPHAN topic (no consumer covers it), overridable per-topic via [`TopicPolicy`]
/// (`retention_ms`/`retention_bytes`). Default-on with **generous** windows so a produce-now /
/// consume-later topic consumed within the window is never touched; an operator tightens or disables
/// (`Some(0)` an axis, or `None`) per node or per topic. Never applies to a live-consumer topic — the
/// sweep only ever runs over the orphan set the scheduler already computes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessagingRetention {
    /// **Time axis.** Dead-letter (`retention-expired`, recoverable) a never-claimed orphan record
    /// older than this. `None`/`Some(0)` ⇒ time axis off.
    pub retention_ms: Option<u64>,
    /// **Size axis.** Hard-drop oldest orphan records once a topic's reclaimable footprint exceeds
    /// this (bounds the leak even before the time window elapses — reclaims real bytes). `None`/
    /// `Some(0)` ⇒ size axis off.
    pub retention_bytes: Option<u64>,
}

impl Default for MessagingRetention {
    fn default() -> Self {
        Self {
            // 7 days: only LONG-orphaned work ages out; a topic consumed within a week is untouched.
            // Dead-lettered (recoverable via the DLQ), never silently dropped. (Generous default —
            // flagged for owner/Security sign-off on the exact figure.)
            retention_ms: Some(7 * 24 * 60 * 60 * 1000),
            // 256 MiB/topic: a hard storage backstop for a runaway no-consumer backlog, bounding the
            // leak even when the time window has not elapsed. Hard-drops oldest-first. (Generous
            // default — flagged for owner/Security sign-off.)
            retention_bytes: Some(256 * 1024 * 1024),
        }
    }
}

impl MessagingRetention {
    /// Resolve the EFFECTIVE policy for a topic: a per-topic [`TopicPolicy`] override wins field-wise,
    /// else the node default. `Some(0)` in the policy disables that axis for the topic (distinct from
    /// `None` = inherit). Returns the `(retention_ms, retention_bytes)` the sweep should apply.
    pub fn effective_for(&self, policy: Option<&TopicPolicy>) -> (Option<u64>, Option<u64>) {
        let ms = policy.and_then(|p| p.retention_ms).or(self.retention_ms);
        let bytes = policy
            .and_then(|p| p.retention_bytes)
            .or(self.retention_bytes);
        (ms, bytes)
    }
}

/// Max records ONE [`Messaging::work_queue_retention_sweep`] pass reclaims for a topic (v0.77.0):
/// bounds a single maintenance tick's work AND — critically — the size of the one replicated Raft
/// batch on the cluster, so a huge pre-existing backlog (e.g. the tf-dev `plm` leak) drains over
/// several ticks rather than one enormous proposal. The remainder reclaims on later ticks (the sweep
/// runs ~once a minute). Oldest-first, so progress is monotonic.
pub const WORK_QUEUE_RETENTION_MAX_PER_SWEEP: usize = 5_000;

/// A durable pub/sub topic substrate with at-least-once consumer delivery. The
/// concrete coordinator (single-node mutex, cluster Raft leader, Cloudflare
/// Durable Object) lives behind this trait, so the queue logic and the guest
/// `wasi:messaging` interface stay identical across deployment modes.
#[async_trait]
pub trait Messaging: Send + Sync {
    /// Append a message to `topic`. Coordination-free (a distinct key per
    /// message), so concurrent publishers never contend.
    async fn publish(&self, topic: &str, payload: &[u8]) -> Result<(), MessagingError>;

    /// Append a message to `topic`, stamping the host-minted **durable signed-context** envelope
    /// (R1) onto its index record so a consumer declaring `sources: [signed_context]` resolves the
    /// producer's own-tenant (Stage 4). The envelope is host-issued from the producer's principal —
    /// the guest never names a tenant. The default drops the context and delegates to
    /// [`publish`](Self::publish) (backends that don't persist a per-message record); the durable
    /// backends override it. `None` ⇒ identical to `publish` (an unscoped producer).
    async fn publish_ctx(
        &self,
        topic: &str,
        payload: &[u8],
        _signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        self.publish(topic, payload).await
    }

    /// Publish a **batch** of messages in ONE durable commit — the guest-facing pipelined-publish
    /// primitive (A4). Each entry is `(topic, payload)`; entries may target different topics. Every
    /// message shares the one host-minted `signed_context`: a batch comes from a single producer
    /// invocation, so there is exactly one producer principal and no cross-tenant mixing. Returns
    /// only after the WHOLE batch is durably committed (at-least-once); on failure NONE are
    /// acknowledged as published (fail-all, symmetric to the group-commit contract). An empty batch
    /// is a no-op `Ok`. The default impl publishes sequentially (correct but uncoalesced); the
    /// durable backends override it to coalesce every message's index write into a single
    /// `write_batch` / one Raft entry — the whole point of the primitive.
    async fn publish_batch_ctx(
        &self,
        messages: &[(String, Vec<u8>)],
        signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        for (topic, payload) in messages {
            self.publish_ctx(topic, payload, signed_context).await?;
        }
        Ok(())
    }

    /// Publish with a visibility **delay** (P2 delivery modes): the message is durably enqueued now but
    /// is not claimable until `delay` elapses — scheduled/delayed delivery, and the basis for
    /// redelivery backoff. `delay == 0` is identical to [`publish_ctx`](Self::publish_ctx). Reuses the
    /// lease/visibility mechanism: the message's initial not-before is set to `now + delay`, so a claim
    /// before then skips it exactly as it skips a leased message, and after then delivers it as
    /// attempt 1. The default drops the delay and delegates to `publish_ctx`; the durable backends
    /// honor it.
    async fn publish_delayed_ctx(
        &self,
        topic: &str,
        payload: &[u8],
        _delay: Duration,
        signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        self.publish_ctx(topic, payload, signed_context).await
    }

    /// Publish with a **TTL** (P2 delivery modes): an un-delivered message is dead-lettered (reason
    /// `ttl-expired`) once `ttl` elapses, instead of being delivered — for time-sensitive work that
    /// is worthless if stale. `ttl == 0` ⇒ no expiry (identical to [`publish_ctx`](Self::publish_ctx)).
    /// The default drops the TTL and delegates; the durable backends honor it via the record's
    /// `expires_at_ms`, enforced in [`plan_claim`].
    async fn publish_with_ttl_ctx(
        &self,
        topic: &str,
        payload: &[u8],
        _ttl: Duration,
        signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        self.publish_ctx(topic, payload, signed_context).await
    }

    /// Publish with a **priority** (P2 delivery modes): higher-priority messages are leased first, with
    /// FIFO among equal priorities. `priority == 0` is normal (identical to [`publish_ctx`](Self::
    /// publish_ctx)). Work-queue only. The default drops the priority and delegates; the durable
    /// backends honor it via the record's `priority`, ordered in [`plan_claim`].
    async fn publish_with_priority_ctx(
        &self,
        topic: &str,
        payload: &[u8],
        _priority: u8,
        signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        self.publish_ctx(topic, payload, signed_context).await
    }

    /// Publish **ephemerally** (fan-out only): hand `payload` to the live
    /// [`subscribe`](Self::subscribe) streams of `topic` and store NOTHING — no
    /// index record, payload object, ready marker, TTL, dead-letter or scheduler
    /// work. With nobody listening the message is simply dropped. For presence and
    /// live-typing data that is worthless once stale.
    ///
    /// Returns how many live subscribers **on this node** it was handed to
    /// (best-effort, at-most-once; `0` = nobody here was listening). A cluster
    /// backend also relays it to every peer's subscribers over the same
    /// best-effort stream bus a normal publish's live copy uses, but those are not
    /// counted. The event carries no id ([`EPHEMERAL_EVENT_ID`]) and never enters
    /// the `Last-Event-ID` resume ring. It carries no signed context, exactly like
    /// a normal publish's live copy. The topic's operator rate limit applies (a
    /// breach is [`MessagingError::RateExceeded`]); its depth cap does not, since
    /// nothing is added to the backlog.
    ///
    /// The default (a backend with no live channel, whose `subscribe` is empty)
    /// has no subscriber to hand it to, so it returns `Ok(0)`.
    async fn publish_ephemeral(
        &self,
        _topic: &str,
        _payload: &[u8],
    ) -> Result<u32, MessagingError> {
        Ok(0)
    }

    /// Apply the node's [`EphemeralLimits`] (start-up configuration). The default (a backend with
    /// no live channel, so no ephemeral delivery to bound) ignores them.
    fn set_ephemeral_limits(&self, _limits: EphemeralLimits) {}

    /// Atomically claim up to `max_batch` deliverable messages from `topic`,
    /// leasing each for `lease` (after which an un-acked message is redelivered).
    /// A message that has already been delivered `max_attempts` times is moved to
    /// the dead-letter store instead of being delivered again.
    async fn claim(
        &self,
        topic: &str,
        lease: Duration,
        max_batch: usize,
        max_attempts: u32,
    ) -> Result<Vec<ClaimedMessage>, MessagingError>;

    /// Claim up to `max_batch` deliverable messages for a **consumer group** — a
    /// durable fan-out subscriber that consumes *every* message on `topic`
    /// independently of other groups (its own cursor, lease, retry, dead-letter),
    /// as opposed to [`claim`](Self::claim)'s competing-consumer work-queue. A new
    /// group's initial cursor is set by `start`. The claimed messages carry
    /// `group`, so [`ack`](Self::ack) / [`nack`](Self::nack) route to the group's
    /// state. The default impl supports only the default group (`""`, delegating
    /// to `claim`) and errors otherwise, so a backend without group support fails
    /// closed rather than silently under-delivering.
    async fn claim_grouped(
        &self,
        topic: &str,
        group: &str,
        _start: StartPosition,
        lease: Duration,
        max_batch: usize,
        max_attempts: u32,
    ) -> Result<Vec<ClaimedMessage>, MessagingError> {
        if group.is_empty() {
            return self.claim(topic, lease, max_batch, max_attempts).await;
        }
        Err(MessagingError::Backend(
            "this messaging backend does not support consumer groups".into(),
        ))
    }

    /// Acknowledge successful processing — the message is removed for good.
    async fn ack(&self, msg: &ClaimedMessage) -> Result<(), MessagingError>;

    /// Negative-acknowledge — make the message immediately claimable again
    /// (a faster redelivery than waiting for the lease to expire). The attempt
    /// count is preserved, so it still dead-letters after `max_attempts`.
    async fn nack(&self, msg: &ClaimedMessage) -> Result<(), MessagingError>;

    /// Negative-acknowledge with a **redelivery backoff**: keep the message invisible (leased) for
    /// `delay_ms` before it becomes claimable again, instead of immediately (P1 per-consumer
    /// `backoff_ms`). The attempt count is still preserved (it dead-letters after `max_attempts`),
    /// and a `delay_ms` of 0 is exactly [`nack`](Self::nack). The default impl ignores the delay and
    /// delegates to [`nack`](Self::nack), so a backend without a visibility field still redelivers
    /// (just without the spacing) — never strands the message.
    async fn nack_after(&self, msg: &ClaimedMessage, delay_ms: u64) -> Result<(), MessagingError> {
        let _ = delay_ms;
        self.nack(msg).await
    }

    /// Number of messages still queued on `topic` (claimable *or* leased) — the
    /// consumer backlog / lag, for ops introspection. Default
    /// `0` for backends without introspection.
    async fn backlog(&self, _topic: &str) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// Number of dead-lettered messages on `topic` (exhausted `max_attempts`),
    /// for ops introspection. Default `0`.
    async fn dead_letter_count(&self, _topic: &str) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// Age in ms of the OLDEST still-pending message on `topic` (the earliest live id, claimable or
    /// leased), or `None` if empty — the "how stale is my backlog" signal (≈ JetStream's
    /// oldest-unacked age). Ids are time-ordered, so it's the age of the earliest live id. Scoped to
    /// the work-queue index (grouped topics track a per-group frontier — use group lag). Default
    /// `None` for backends without introspection.
    async fn oldest_pending_ms(&self, _topic: &str) -> Result<Option<u64>, MessagingError> {
        Ok(None)
    }

    /// Number of IN-FLIGHT (leased-but-unacked) messages on `topic` — distinct from `backlog`
    /// (claimable *plus* leased), so an operator can tell "queued and draining" from "queued and
    /// wedged" (≈ JetStream's ack-pending). Counts the work-queue's leased records and every
    /// consumer group's in-flight set. Default `0`.
    async fn in_flight_count(&self, _topic: &str) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// Consumer-group **lag** on a grouped `topic`: retained messages `group` has not yet leased
    /// (log ids strictly beyond its high-water). The fan-out analog of `backlog` — the "who's
    /// lagging" signal. `0` for the work-queue (empty group) or an unknown group. Default `0`.
    async fn group_lag(&self, _topic: &str, _group: &str) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// **Purge** every dead-lettered message on `topic` — delete the preserved
    /// records *and* their payloads, reclaiming the space. Returns the number
    /// purged. The one operator action that clears the otherwise
    /// retained-until-cleared dead-letter store. Default no-op (`0`).
    async fn purge_dead_letters(&self, _topic: &str) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// **Purge** the ungrouped WORK-QUEUE on `topic` — delete every live index record
    /// (`mq/{topic}/{id}`), its payload (the object-store object, or release the SA1 inline budget for
    /// an inlined one), AND the topic's ready-set marker. Returns the number of records purged. This
    /// is the operator RECOVERY primitive for the one otherwise-unbounded backlog: an ungrouped
    /// work-queue topic (competing-consumer, delete-on-ack) with NO consumer accumulates claimable
    /// records forever (nothing ever claims⇒acks them, and there is no age-GC) — this is the only way
    /// to reclaim that space. DESTRUCTIVE: a purged message is dropped, not delivered; the endpoints
    /// gate it fail-closed (`Site·Write` / `Project·Admin`).
    ///
    /// Scoped to EXACTLY `topic`'s own work-queue (`mq/{topic}/` *direct* children — a subtopic
    /// `mq/{topic}/{sub}/{id}` is a different topic and is left untouched, like every other per-topic
    /// op). It deliberately does NOT touch the DEAD-LETTER store (`mqdead/…` — use
    /// [`purge_dead_letters`](Self::purge_dead_letters) / [`discard_dead_letters`](Self::discard_dead_letters))
    /// nor any GROUPED (fan-out) state (`mqgstate/…` / `mqglog/…` / `mqgp/…` — a grouped topic's
    /// retained log is reclaimed by [`retention_sweep`](Self::retention_sweep) once every group has
    /// passed it, never dropped out from under a live group). Default no-op (`0`) for a backend with
    /// no work-queue index.
    async fn purge_work_queue(&self, _topic: &str) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// **Redrive** every dead-lettered message on `topic` back onto the live
    /// queue with a fresh attempt count, so consumers retry them (the payload was
    /// preserved at dead-letter time, so nothing is lost). For replaying messages
    /// once the cause of failure is fixed. Returns the number redriven. Default
    /// no-op (`0`).
    async fn redrive_dead_letters(&self, _topic: &str) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// Record a sanitized HOST reason for the most recent failed delivery of `msg`, so it survives
    /// into the dead-letter record for `dlq ls/show` and `--match` (P1/SEC6). Called by the
    /// dispatcher on a failed consume (before the message may later dead-letter). `reason` is a host
    /// classification (never guest bytes); the backend sanitizes + bounds it via
    /// [`sanitize_reason`]. A no-op on a message that has since been acked/gone. Default no-op
    /// (backends without a per-message record).
    async fn set_last_error(
        &self,
        _msg: &ClaimedMessage,
        _reason: &str,
    ) -> Result<(), MessagingError> {
        Ok(())
    }

    /// **List** the dead-letters on `topic` matching `filter` (P1 `dlq ls`) — metadata only
    /// (`DeadLetter::payload` is `None`; use [`show_dead_letter`](Self::show_dead_letter) for a body).
    /// Covers BOTH the work-queue and every consumer group's DLQ, ordered by id. Default empty.
    async fn list_dead_letters(
        &self,
        _topic: &str,
        _filter: &DeadLetterFilter,
    ) -> Result<Vec<DeadLetter>, MessagingError> {
        Ok(Vec::new())
    }

    /// **Show** one dead-letter in full, including its payload (P1 `dlq show <topic> <id>`). `group`
    /// selects the lane (`""` = work-queue). `None` if no such dead-letter. Default `None`.
    async fn show_dead_letter(
        &self,
        _topic: &str,
        _group: &str,
        _id: &str,
    ) -> Result<Option<DeadLetter>, MessagingError> {
        Ok(None)
    }

    /// **Redrive** only the dead-letters matching `filter` (P1 `dlq redrive --id|--older-than|--match
    /// |--limit`). Same re-arm semantics as [`redrive_dead_letters`](Self::redrive_dead_letters) but
    /// selective. Returns the number redriven. Default no-op (`0`).
    async fn redrive_dead_letters_filtered(
        &self,
        _topic: &str,
        _filter: &DeadLetterFilter,
    ) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// **Discard** only the dead-letters matching `filter` (P1 `dlq discard …`) — delete the records
    /// (+ work-queue payloads), never re-queuing. The selective analog of
    /// [`purge_dead_letters`](Self::purge_dead_letters). Returns the number discarded. Default `0`.
    async fn discard_dead_letters(
        &self,
        _topic: &str,
        _filter: &DeadLetterFilter,
    ) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// **Peek** up to `limit` messages on `topic`'s work-queue WITHOUT claiming them — no lease is
    /// taken and no attempt is charged, so it is a pure read (`queue peek`). Ordered by id (delivery
    /// order); each carries whether it is currently `leased` (in-flight) or claimable. Default empty.
    async fn peek(
        &self,
        _topic: &str,
        _limit: usize,
    ) -> Result<Vec<PeekedMessage>, MessagingError> {
        Ok(Vec::new())
    }

    /// **Replay** a grouped `topic`'s retained history from `after` (exclusive; `None` = the start),
    /// up to `limit`, WITHOUT consuming or touching any group's cursor (P2 durable replay). The
    /// read-from-offset companion to [`subscribe`](Self::subscribe) (live tail) and
    /// [`reset_group`](Self::reset_group) (a group re-consuming): re-read history for debugging or to
    /// rebuild state, without disturbing live consumers. Only GROUPED topics retain history — the
    /// work-queue deletes on ack (use [`peek`](Self::peek) there). Ordered by id. Default empty.
    async fn replay(
        &self,
        _topic: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<Vec<PeekedMessage>, MessagingError> {
        Ok(Vec::new())
    }

    /// **List** the consumer groups registered on a grouped `topic` (P2 `queue groups`) with each
    /// group's cursor + health (hwm, in-flight, lag). Read-only. Default empty (no groups).
    async fn list_groups(&self, _topic: &str) -> Result<Vec<GroupInfo>, MessagingError> {
        Ok(Vec::new())
    }

    /// **Reset** a consumer group's cursor (P2 `queue group-reset`): move its high-water to `start`
    /// (`Earliest` ⇒ re-consume the whole retained backlog; `Latest` ⇒ skip to the current head) and
    /// drop its in-flight set. An admin action — a deliberate re-consume/skip. Default: refuse
    /// (backends without consumer groups), so an unsupported reset fails closed rather than silently
    /// doing nothing.
    async fn reset_group(
        &self,
        _topic: &str,
        _group: &str,
        _start: StartPosition,
    ) -> Result<(), MessagingError> {
        Err(MessagingError::Backend(
            "this messaging backend does not support consumer groups".into(),
        ))
    }

    /// **Delete** a consumer group (P2 `queue group-delete`): remove its durable state + its
    /// dead-letters. The shared retained log/payloads it was pinning are reclaimed by the retention
    /// sweep once no remaining group needs them. Default no-op (`0` groups to delete).
    async fn delete_group(&self, _topic: &str, _group: &str) -> Result<(), MessagingError> {
        Ok(())
    }

    /// **Pause / resume** a topic (P2 flow control `queue pause|resume|drain`). While paused, `claim`
    /// and `claim_grouped` deliver NOTHING (new deliveries suppressed) — publish still durably
    /// enqueues, and in-flight leases still ack/nack/expire, so "drain" = pause + let outstanding
    /// finish. An operator backpressure/maintenance control. Default no-op.
    async fn set_paused(&self, _topic: &str, _paused: bool) -> Result<(), MessagingError> {
        Ok(())
    }

    /// Whether `topic` is currently paused (P2 flow control) — for stats/CLI. Default `false`.
    async fn is_paused(&self, _topic: &str) -> Result<bool, MessagingError> {
        Ok(false)
    }

    /// **Set** a per-topic operator flow-control policy ([`TopicPolicy`], v0.4.24): backlog cap,
    /// per-node rate cap, and (single-node) relaxed-durability override. Persisted as JSON in the KV
    /// (mirroring the pause marker) and enforced on the publish path. Default: **refuse** with
    /// [`MessagingError::Unsupported`], so a backend that cannot persist/enforce a policy fails closed
    /// (an operator's cap is never silently dropped) rather than pretending to accept it.
    async fn set_topic_policy(
        &self,
        _topic: &str,
        _policy: TopicPolicy,
    ) -> Result<(), MessagingError> {
        Err(MessagingError::Unsupported(
            "per-topic policy is not supported by this messaging backend".into(),
        ))
    }

    /// **Read** a topic's operator policy ([`TopicPolicy`]), or `None` if none is set. Default `None`
    /// (no policy ⇒ pre-v0.4.24 unbounded behavior). The durable backends cache this so the publish
    /// hot path does not KV-read on every publish.
    async fn topic_policy(&self, _topic: &str) -> Result<Option<TopicPolicy>, MessagingError> {
        Ok(None)
    }

    /// Reclaim the retained fan-out log + payloads on a **grouped** `topic` that
    /// every consumer group has already consumed (a message below every group's
    /// high-water with none holding it in-flight), with an age-based TTL backstop.
    /// A *periodic* maintenance sweep the scheduler calls off the hot claim path —
    /// bounds a grouped topic's storage without slowing delivery. Returns the
    /// number reclaimed; default no-op (`0`) for backends without a retained log.
    async fn retention_sweep(
        &self,
        _topic: &str,
        _retention_ms: u64,
    ) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// **Work-queue retention sweep (v0.77.0 — ROADMAP #15/#17b).** Bound the unbounded no-consumer
    /// backlog leak: an ungrouped `mq/{topic}/{id}` record on an ORPHANED topic (no consumer covers it,
    /// delete-on-ack) is immortal, because deletion happens only on ack-after-claim and a never-claimed
    /// record is never acked (its `publish_with_ttl` is evaluated in `plan_claim`, which never runs
    /// with no consumer). This sweep reclaims that record off the hot path, on two axes:
    ///
    /// * **Time** (`retention_ms`): a record older than the window is **dead-lettered**
    ///   (`retention-expired`) — recoverable/redrivable via the operator DLQ, never a silent drop. A
    ///   per-message TTL (`expires_at_ms`) takes precedence when shorter (dead-lettered `ttl-expired`).
    /// * **Size** (`retention_bytes`): when the topic's reclaimable footprint exceeds the cap, the
    ///   OLDEST records are **hard-dropped** (payload + index) until back under — the size axis exists
    ///   to bound storage, so it reclaims real bytes rather than moving them to the DLQ.
    ///
    /// **Size accounting is INLINE-accurate (Security caveat).** The footprint counts a record's
    /// *inlined* payload exactly, but approximates a NON-inline (object-store) payload by its index
    /// record's size — a conservative under-count. So the cap bounds inline-payload topics tightly
    /// (the no-consumer event-leak case it targets, e.g. small `plm` events) but UNDER-reclaims a
    /// topic of large object-store payloads: it never over-drops (safe), it just frees fewer bytes
    /// than the cap implies. Follow-up: a true per-topic byte tally + deleting the dead-letter's
    /// payload object (today a dead-letter keeps its payload object for redrive, so the time axis
    /// never frees it — only a size-axis hard-drop deletes a non-inline payload).
    ///
    /// **Data-loss guards.** The CALLER restricts this to the true-orphan set (the scheduler's
    /// orphan-detection pass: no covering consumer, no registered group) — a live/slow-consumer topic
    /// is NEVER passed here. Defensively, a record with a live lease (`lease_until_ms > now`, i.e.
    /// claimed/in-flight) is skipped on BOTH axes. `retention_ms == Some(0)` / `retention_bytes ==
    /// Some(0)` disable that axis; both `None`/`0` ⇒ no-op. On the CLUSTER the index IS the Raft state
    /// machine, so the durable backend overrides this to reclaim via an **explicit replicated delete
    /// proposal routed through the leader** (never a raw local delete, never a re-evaluated-param sweep
    /// that would diverge a mixed-version cluster). Default no-op (`RetentionOutcome::default`) for a
    /// backend without a work-queue index.
    async fn work_queue_retention_sweep(
        &self,
        _topic: &str,
        _retention_ms: Option<u64>,
        _retention_bytes: Option<u64>,
    ) -> Result<RetentionOutcome, MessagingError> {
        Ok(RetentionOutcome::default())
    }

    /// **Completely purge** every durable trace of `topic` — the work-queue index + payloads, the
    /// retained grouped log + payloads, ALL registered group states (incl. the never-advanced run
    /// `ret` retention group that otherwise pins the log for life) + their dead-letters, and the
    /// per-topic ready/logmax/policy/pause markers. UNCONDITIONAL (unlike [`retention_sweep`], which
    /// keeps anything a group still needs): the caller has decided the topic is reclaimable in full.
    ///
    /// The run sweep (PLAN-run-streaming) uses this to reclaim a terminal/abandoned run's topic:
    /// `delete_group` + `retention_sweep` alone would leave the run's **work-queue meta records**
    /// (a grouped publish writes both a `mq/` record AND a `mqglog/` entry, and the run has no
    /// work-queue claimer to ack the former) and the ready/logmax markers — an unbounded per-run leak.
    /// A complete purge closes that. Idempotent (a repeated purge is a no-op).
    ///
    /// Default: a BEST-EFFORT compose over the public ops (`delete_group` every group, then
    /// `retention_sweep(topic, 0)`) for backends without a native purge — it reclaims the grouped log
    /// but not the work-queue records. The durable backends (`LogMessaging`, cluster `RaftMessaging`)
    /// override it for a COMPLETE, and on the cluster a REPLICATED, purge.
    async fn purge_topic(&self, topic: &str) -> Result<(), MessagingError> {
        for g in self.list_groups(topic).await.unwrap_or_default() {
            let _ = self.delete_group(topic, &g.group).await;
        }
        let _ = self.retention_sweep(topic, 0).await;
        Ok(())
    }

    // --- event-driven delivery (Phase A) ------------------------------------------------------
    //
    // The drainer reacts to the durable **ready-set** (topics with claimable work) instead of
    // polling every topic on a timer. These methods expose that set + the reconcile primitives.
    // Every one has a safe default so a backend that has not opted into the fast path degrades to
    // the full poll (never loses a message): `supports_ready_set` returns `false`, `ready_topics`
    // reports `Unsupported`, and the drainer falls back to walking every consumer's topic.

    /// Whether this backend's [`ready_topics`](Self::ready_topics) fast-path is **safe to trust**
    /// (B2). The ready-set add rides the same `write_batch` as the message-index write, so the fast
    /// path is correct ONLY on a backend whose `write_batch` is truly atomic (SlateDB / the in-memory
    /// store / the Raft state machine) — on the default sequential `write_batch`
    /// ([`KvStore::write_batch`](crate::kv::KvStore::write_batch)) a crash between the index put and
    /// the ready-set put would strand the message, so such a backend MUST fall back to the full poll.
    /// The default is `false` (fail-closed: the drainer polls) — a backend asserts `true` only after
    /// confirming its `write_batch` is atomic.
    fn supports_ready_set(&self) -> bool {
        false
    }

    /// The durable **ready-set**: every topic currently flagged as having claimable work (B1/B4) —
    /// the drainer's work list, replacing the O(#topics) poll. An idle topic is absent, so an idle
    /// fleet costs ~0. A returned topic may already be drained (a stale marker) — the drainer does a
    /// cheap empty claim and the prune removes it (B5). The default is
    /// [`MessagingError::Unsupported`] so the drainer knows to fall back to the full poll rather than
    /// silently believe "no work anywhere" (fail-closed).
    async fn ready_topics(&self) -> Result<Vec<String>, MessagingError> {
        Err(MessagingError::Unsupported(
            "this messaging backend has no ready-set (event-driven delivery)".into(),
        ))
    }

    /// **Rebuild** the ready-set from the authoritative message index (B6/B18): re-derive the set of
    /// topics that have a claimable-or-pending message and reconcile the durable ready-set to match —
    /// adding a topic whose marker was lost (a crash between the index put and the ready put, B2/B3),
    /// leaving alone the ones already correct. This is the safety-net's periodic self-heal + the
    /// transparent-upgrade path (a fresh/upgraded node self-populates on first rebuild). It is the ONE
    /// place a full-ish scan survives, so it runs on a long cadence
    /// (`messaging_readyset_rebuild_interval_ms`). Returns the number of topics the ready-set now
    /// holds. The default is a no-op (`0`) for a backend without a ready-set.
    async fn rebuild_ready_set(&self) -> Result<usize, MessagingError> {
        Ok(0)
    }

    /// Every **concrete** topic the backend currently indexes — the full set the periodic ready-set
    /// rebuild derives from (v0.7.1): topics with a live work-queue record (`mq/{topic}/{id}`) UNION
    /// registered grouped topics (`mqgstate/{topic}/{group}`). Unlike [`ready_topics`](Self::ready_topics)
    /// (the fast-path drainer hint, which may be stale/absent), this is the authoritative concrete
    /// topic set — used by the scheduler's `ConsumerFilter::All` maintenance/fallback pass to enumerate
    /// the concrete targets a `{tenant}`-templated consumer subscription fans in over (a template
    /// segment never appears in a ready topic, so `ready_topics` alone can't drive an `All`-pass
    /// template consumer). The default is empty (a backend that does not index topics has none to
    /// enumerate; such a backend also has no ready-set, so its consumers are driven by the exact
    /// full-poll path unchanged).
    async fn indexed_topics(&self) -> Result<Vec<String>, MessagingError> {
        Ok(Vec::new())
    }

    /// **Quarantine** a claimed message into ITS topic's dead-letter queue, fail-closed, with a host
    /// reason (v0.7.1 tenant-seal-mismatch). Unlike [`nack`](Self::nack) (which redelivers, charging
    /// an attempt) this is TERMINAL: the message is moved straight to the DLQ regardless of its
    /// attempt count and is NOT redelivered — the correct disposition for a PERMANENT anomaly (a
    /// message whose sealed `signed_context` tenant does not equal the concrete topic's bound
    /// `{tenant}` segment can never legitimately run off that topic, so retrying it is pointless and
    /// keeping it live would strand it). The message stays inspectable/redrivable via the operator DLQ
    /// surface exactly like an attempt-exhausted dead-letter, keyed per-concrete-topic (per-tenant DLQ
    /// preserved). Mirrors the internal claim-path dead-letter move; the reason is captured as the
    /// record's `last_error` (sanitized). The default is [`MessagingError::Unsupported`] (a backend
    /// with no DLQ can't quarantine — fail-closed, the caller then refuses to deliver).
    async fn dead_letter(
        &self,
        _msg: &ClaimedMessage,
        _reason: &str,
    ) -> Result<(), MessagingError> {
        Err(MessagingError::Unsupported(
            "this messaging backend has no dead-letter store (quarantine)".into(),
        ))
    }

    /// The per-topic **next-visible** deadlines for the redelivery due-heap (B6): every topic that has
    /// at least one leased (not-yet-claimable) message, paired with the EARLIEST such
    /// `lease_until_ms` on it — so the drainer's due-heap can wake exactly when a lease is due to
    /// expire (redelivery) rather than re-scanning every topic. A pure rebuild-from-durable-state
    /// source (the heap is a cache, never the authority): recomputed on startup, leader-change, and
    /// shard reassignment. The default is empty (a backend without lease introspection redelivers via
    /// the full poll instead).
    async fn due_topics(&self) -> Result<Vec<(String, u64)>, MessagingError> {
        Ok(Vec::new())
    }

    /// A coarse **delivery-plane** snapshot for operator introspection (B14/B16): ready-set size,
    /// due-heap depth, last-rebuild age, and this node's delivery identity. `this_node` is the caller's
    /// node identity (the scheduler passes it, since the backend itself may not know the operator's
    /// node label); the backend fills the durable counts. Default [`MessagingError::Unsupported`]
    /// (the shape of [`backlog`](Self::backlog)'s introspection contract), so a backend without a
    /// ready-set reports nothing rather than a fabricated zero.
    async fn delivery_stats(&self, _this_node: &str) -> Result<DeliveryStats, MessagingError> {
        Err(MessagingError::Unsupported(
            "this messaging backend has no delivery-plane stats (event-driven delivery)".into(),
        ))
    }

    /// **Does THIS node own `topic`'s delivery?** (Phase D cross-node topic sharding.) A cluster
    /// partitions the topic space across nodes by a deterministic consistent-hash (rendezvous/HRW)
    /// over the **applied, replicated membership** (B8), so each node drains only its ~`1/N` share and
    /// the leader is no longer the single funnel that scans everything. Computed from applied state so
    /// every node converges to the identical assignment with no coordinator chatter.
    ///
    /// The default is `true` — a single node (and the default [`LogMessaging`]) owns EVERY topic, so
    /// the drainer's `shard_owns`-filter is a no-op there and there is no separate single-node loop to
    /// maintain. On a cluster, `RaftMessaging` returns whether this node is the HRW winner for `topic`.
    /// A transient double-owner during a membership change is SAFE (the leader-serialized atomic claim
    /// still delivers each message once); the safety-net rebuild is NOT sharded (B7), so the no-owner
    /// window is covered. Delivery correctness never depends on this — it only steers WHERE the scan
    /// runs; the atomic claim remains the sole authority for who-gets-a-message-once (B9).
    async fn shard_owns(&self, _topic: &str) -> bool {
        true
    }

    /// Filter `topics` to the ones THIS node owns, computing the assignment against a SINGLE
    /// membership snapshot (B8: "recompute once per drain cycle") — so the drainer pays one applied-
    /// membership read per cycle, not one per topic. The default returns every topic (single-node /
    /// unsharded). `RaftMessaging` overrides it to snapshot `applied_voters` once and HRW-filter
    /// against it. A correctness-neutral optimization of per-topic [`shard_owns`](Self::shard_owns);
    /// the unsharded safety-net pass (B7) covers any apply-lag divergence.
    async fn shard_owned(&self, topics: Vec<String>) -> Vec<String> {
        topics
    }

    /// Subscribe to a **live, at-most-once** broadcast of `topic` — for SSE
    /// streams, *not* the durable consumer path. Every
    /// message published after the subscription is delivered once to each live
    /// subscriber; a slow subscriber that can't keep up **drops** messages
    /// (fire-and-forget). Each [`StreamEvent`] carries the durable message id so
    /// a client can resume via `Last-Event-ID`.
    ///
    /// `after` is the client's last-seen id (its `Last-Event-ID`): a backend
    /// that keeps a recent ring replays the buffered events with a strictly
    /// greater id before switching to the live feed (best-effort — the ring is
    /// bounded and only spans currently-subscribed topics). The default backend
    /// has no live channel (empty stream).
    fn subscribe(
        &self,
        _topic: &str,
        _after: Option<&str>,
    ) -> futures::stream::BoxStream<'static, StreamEvent> {
        futures::stream::empty().boxed()
    }

    /// The fast-path in-process **wake** (Part A #2): a cloneable handle the drainer awaits so a
    /// publish (or nack-to-now) wakes it immediately instead of waiting for the reconcile timer. It
    /// carries NO topic/payload/`signed_context` (isolation, gate 7) — it is a pure "something became
    /// ready, go look at the durable ready-set" pulse, and a dropped/coalesced wake is harmless (the
    /// safety-net still delivers, B12). The default is `None` (a backend without a wake — the drainer
    /// relies on the timer alone). Cloneable so several drainers can await one node's wakes.
    fn wake_handle(&self) -> Option<Wake> {
        None
    }
}

/// The fast-path delivery **wake** (Part A #2): a lossy, in-process notification that a publish (or
/// a nack-to-now) has made SOME topic ready, so the drainer re-checks the durable ready-set promptly
/// instead of waiting for the safety-net timer. It is a pure latency optimization — it carries no
/// topic, payload, or context (isolation), and a lost/coalesced pulse never loses a message (the
/// durable ready-set + safety-net are the authority, B12).
///
/// Runtime-agnostic (core uses `futures`, not `tokio`) and **multi-waiter**: a monotonic notify
/// `generation` ([`AtomicU64`](std::sync::atomic::AtomicU64)) plus a parked-waker registry. A single
/// `Wake` is shared (cloned) by the node's scheduler/drainer AND every external bus-consumer
/// (long-poll (a), durable stream (b), webhook sink (d)) — so `notify` must wake ALL of them, not just
/// the last to register. (The previous single [`futures::task::AtomicWaker`] held ONE waker slot, so a
/// second parker silently overwrote the first's registration and only the last-registered woke on a
/// publish — L-2. The scheduler and a concurrent long-poll fell to their timers instead.)
///
/// `notify` sets a coalescing single-consumer latch, increments `generation`, and wakes (and clears)
/// every registered waiter. A `notified()` future completes on EITHER the latch (consumed on its
/// first poll — so a `notify` that fired before the caller re-armed `notified()`, e.g. a publish
/// during the drainer's own drain, is NOT lost for that caller) OR the generation advancing past the
/// value it recorded at its first poll (so EVERY parked waiter wakes on one `notify`). This is
/// coalescing (many `notify`s between two `notified().await`s complete a parked waiter once — the
/// wake says "go look at the ready-set", not "here is one message", so there is no buffering) and has
/// no lost wake from the await onward: a `notify` racing a waiter's registration is caught by the
/// post-register re-check. The latch is deliberately single-consumer (one caller consumes a pre-arm
/// pulse); it never weakens the multi-waiter guarantee, since every PARKED waiter wakes via the
/// generation regardless. Each `notified()` future removes its registry entry on drop, so a timed-out
/// / cancelled waiter (e.g. a long-poll that hit its `wait_ms`, or an SSE park that hit `EMPTY_PARK`)
/// never leaks a stale waker — the registry is bounded by the live waiter count, not by churn.
#[derive(Clone)]
pub struct Wake {
    inner: Arc<WakeInner>,
}

struct WakeInner {
    /// Monotonic notify counter: bumped once per [`Wake::notify`]. A PARKED [`Wake::notified`] future
    /// completes as soon as this differs from the value it observed at its first poll — this is the
    /// multi-waiter mechanism (every parked waiter observes every notify).
    generation: std::sync::atomic::AtomicU64,
    /// Coalescing **single-consumer latch**: set by every `notify`, consumed (swapped to `false`) by
    /// the first `notified()` to check it. It restores the old "a notify that fires while no one is
    /// awaiting is not lost — the next `notified()` returns immediately" property for the drainer's
    /// re-arm loop (a publish during its drain is not missed). It is deliberately a SINGLE latch (one
    /// caller consumes a pre-arm pulse); every PARKED waiter still wakes via `generation`, so the
    /// latch never weakens the multi-waiter guarantee.
    pending: std::sync::atomic::AtomicBool,
    /// Every currently-parked waiter, keyed by a registry id so a dropped waiter removes exactly its
    /// own entry (no leak) and a surviving one can refresh its waker in place.
    waiters: std::sync::Mutex<Waiters>,
}

/// The parked-waker registry behind [`WakeInner`]. A small `Vec` (linear scan) — bounded by the live
/// concurrent-waiter count (drainer + a handful of streams/long-polls), never by churn.
#[derive(Default)]
struct Waiters {
    next_id: u64,
    parked: Vec<(u64, std::task::Waker)>,
}

/// RAII registry entry for one parked [`Wake::notified`] future: removes exactly its own waker on
/// drop, so a cancelled / timed-out waiter leaves nothing behind.
struct WaiterGuard {
    inner: Arc<WakeInner>,
    id: u64,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut w) = self.inner.waiters.lock() {
            w.parked.retain(|(sid, _)| *sid != self.id);
        }
    }
}

impl WakeInner {
    /// Register `waker` as a fresh parked waiter, returning its RAII guard.
    fn park(self: &Arc<Self>, waker: std::task::Waker) -> WaiterGuard {
        let id = {
            let mut w = self.waiters.lock().unwrap();
            let id = w.next_id;
            w.next_id = w.next_id.wrapping_add(1);
            w.parked.push((id, waker));
            id
        };
        WaiterGuard {
            inner: self.clone(),
            id,
        }
    }

    /// Refresh an already-registered waiter's waker (idempotent when it is the same task). The entry
    /// is guaranteed present here: the only remover is [`Wake::notify`], which bumps `generation`
    /// first, so a taken entry is observed as an advanced generation (→ `Ready`) before this runs.
    /// The defensive re-register arm cannot drop a wake (a genuinely taken entry means the generation
    /// already advanced).
    fn refresh(&self, guard: &mut WaiterGuard, waker: &std::task::Waker) {
        let mut w = self.waiters.lock().unwrap();
        if let Some(slot) = w.parked.iter_mut().find(|(sid, _)| *sid == guard.id) {
            if !slot.1.will_wake(waker) {
                slot.1 = waker.clone();
            }
        } else {
            let id = w.next_id;
            w.next_id = w.next_id.wrapping_add(1);
            w.parked.push((id, waker.clone()));
            guard.id = id;
        }
    }
}

impl Wake {
    /// A fresh wake with no pending pulse and no parked waiters.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(WakeInner {
                generation: std::sync::atomic::AtomicU64::new(0),
                pending: std::sync::atomic::AtomicBool::new(false),
                waiters: std::sync::Mutex::new(Waiters::default()),
            }),
        }
    }

    /// Fire the wake: set the single-consumer latch, advance the generation, and rouse EVERY parked
    /// waiter (the scheduler/drainer and every external consumer parked on this node's wake), clearing
    /// the registry. Fired strictly AFTER the durable commit returns (B12), so a woken waiter always
    /// sees the committed ready-set marker. A `notify` with no one parked leaves the latch set, so the
    /// next `notified()` returns immediately (no lost wake for the drainer's re-arm loop).
    pub fn notify(&self) {
        use std::sync::atomic::Ordering::{AcqRel, Release};
        // The latch must be visible to a `notified()` that observes the generation bump (or the
        // wake), so set it FIRST (Release), then advance the generation, then wake.
        self.inner.pending.store(true, Release);
        self.inner.generation.fetch_add(1, AcqRel);
        // Collect under the lock, wake outside it (a woken task may re-enter `notified` → the registry
        // lock).
        let woken: Vec<std::task::Waker> = {
            let mut w = self.inner.waiters.lock().unwrap();
            w.parked.drain(..).map(|(_, wk)| wk).collect()
        };
        for wk in woken {
            wk.wake();
        }
    }

    /// Await the next wake pulse. Completes on EITHER (a) the single-consumer latch — a `notify` that
    /// fired before this call is consumed on the first poll, so a pre-arm pulse is never lost for the
    /// caller that consumes it; OR (b) the generation advancing past the value seen at the first poll
    /// — so every PARKED waiter wakes on one `notify` (multi-waiter), including a `notify` that races
    /// the waiter's own registration. Coalescing: a burst of `notify`s completes a parked waiter once.
    pub async fn notified(&self) {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        use std::task::Poll;
        let inner = &self.inner;
        let start = inner.generation.load(Acquire);
        let mut guard: Option<WaiterGuard> = None;
        futures::future::poll_fn(move |cx| {
            // Fast path: consume the latch (a notify fired before/while we checked), or observe the
            // generation advancing since we started.
            if inner.pending.swap(false, AcqRel) || inner.generation.load(Acquire) != start {
                return Poll::Ready(());
            }
            // Register (or refresh) our waker, THEN re-check so a `notify` racing the registration is
            // never lost (it set the latch we re-read, bumped the generation we re-read, or will wake
            // the waker we just parked).
            match &mut guard {
                Some(g) => inner.refresh(g, cx.waker()),
                None => guard = Some(inner.park(cx.waker().clone())),
            }
            if inner.pending.swap(false, AcqRel) || inner.generation.load(Acquire) != start {
                return Poll::Ready(());
            }
            Poll::Pending
        })
        .await;
        // The `guard` moved into the poll_fn closure deregisters our waker when that future is
        // dropped — on normal completion AND on cancellation (the whole point of the RAII guard).
    }
}

impl Default for Wake {
    fn default() -> Self {
        Self::new()
    }
}

/// A live broadcast event delivered to SSE subscribers: the durable message id
/// (so clients can resume with `Last-Event-ID`) plus the payload bytes.
///
/// An **ephemeral** event ([`Messaging::publish_ephemeral`]) has an EMPTY `id`
/// ([`EPHEMERAL_EVENT_ID`]): it was never stored, so there is nothing to resume
/// from. An SSE writer omits the `id:` field for it, which leaves the client's
/// `Last-Event-ID` on the last durable event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEvent {
    /// The publishing message's durable id (monotonic, sortable as a string), or
    /// empty for an ephemeral event.
    pub id: String,
    /// The message body. Reference-counted, so the fan-out hands every subscriber the same bytes
    /// instead of copying them per subscriber.
    pub payload: bytes::Bytes,
}

/// The `id` an **ephemeral** live event carries: empty, since no durable message
/// stands behind it. A durable id is never empty, so the two never collide. The
/// cross-node stream bus relays an ephemeral event with this id, which is how a
/// receiving node knows to keep it out of its resume ring (no wire change).
pub const EPHEMERAL_EVENT_ID: &str = "";

impl StreamEvent {
    /// Whether this is an ephemeral (never-stored, never-resumable) event.
    #[must_use]
    pub fn is_ephemeral(&self) -> bool {
        self.id == EPHEMERAL_EVENT_ID
    }
}

/// Per-message index record. The payload itself lives in [`Storage`]; only this
/// tiny record is coordinated (in `KvStore` for single-node, in the Raft state
/// machine for a cluster — same shape either way, so the claim logic is shared).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Record {
    /// Pinned schema discriminant (`v1`), like every boatramp schema.
    #[serde(default = "crate::schema_version")]
    pub version: u32,
    /// Delivery attempts charged so far.
    pub attempts: u32,
    /// Unix-millis until which the message is leased; `0` = claimable now.
    pub lease_until_ms: u64,
    /// The host-minted durable signed-context envelope (R1) — the producer's stamped own-tenant,
    /// carried across the durability boundary so a consumer declaring `sources: [signed_context]`
    /// resolves it. `None` when the producer had no resolved tenant. Absent on records written by
    /// an older binary (`#[serde(default)]`); elided when `None` so those records stay byte-identical
    /// (`skip_serializing_if`). Verified — never trusted — at consume time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_context: Option<String>,
    /// **Inlined payload** (A3): for a small work-queue message (`<= INLINE_MAX`, no consumer
    /// groups) the body rides IN this index record instead of a separate object-store object — so
    /// publish is one local durable write (no object-store round-trip) and claim needs no fetch. It
    /// travels with the record through lease/dead-letter/redrive transparently. `None` ⇒ the payload
    /// lives in [`Storage`] at [`payload_key`] (grouped topics + payloads over `INLINE_MAX`). Elided
    /// when absent so pre-A3 records stay byte-identical (`#[serde(default)]` + `skip_serializing_if`).
    #[serde(default, with = "inline_b64", skip_serializing_if = "Option::is_none")]
    pub inline: Option<Vec<u8>>,
    /// **Last failure reason** (P1 selective DLQ, SEC6): a sanitized, host-classified reason for the
    /// most recent failed delivery (e.g. `guest-error`, `guest-trap`, `timeout`) — never guest-supplied
    /// bytes and never PII, capped at [`LAST_ERROR_MAX`] chars. Set by the dispatcher via
    /// [`set_last_error`](Messaging::set_last_error) so it survives into the dead-letter record for
    /// `dlq ls/show` and `--match` filtering. `None` for a message that never failed, or written by an
    /// older binary. Elided when absent (`skip_serializing_if`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// **Message expiry** (P2 delivery-mode TTL): absolute unix-ms after which an un-delivered message
    /// is dead-lettered (reason `ttl-expired`) instead of leased — set from a publish-time TTL. `0` =
    /// no expiry. Checked in [`plan_claim`] after the lease skip, so a leased message is (re)checked on
    /// its next claim. Elided when `0` (`skip_serializing_if`) so pre-TTL records stay byte-identical.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub expires_at_ms: u64,
    /// **Delivery priority** (P2 delivery modes): higher is delivered first; ties break by id (so it
    /// is priority-then-FIFO). `0` = normal (the default — every message equal ⇒ pure FIFO, so
    /// pre-priority behavior is unchanged). Work-queue only (grouped fan-out is append-log-ordered).
    /// Elided when `0` (`skip_serializing_if`) so pre-priority records stay byte-identical.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub priority: u8,
}

/// serde `skip_serializing_if` for a `u8` elided when `0` (keeps pre-priority records byte-identical).
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

/// serde `skip_serializing_if` for a `u64` that is elided when `0` (keeps pre-TTL records byte-identical).
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// serde codec for [`Record::inline`]: base64 (not a JSON byte-array) so an inlined payload stays
/// compact in the record's JSON — the whole point of inlining is to avoid a fat encoding on the
/// hot durable-write path (and in the Raft log for a cluster).
mod inline_b64 {
    use base64::Engine as _;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => {
                s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
            }
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = Option::<String>::deserialize(d)?;
        match opt {
            Some(text) => base64::engine::general_purpose::STANDARD
                .decode(text.as_bytes())
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

/// Max payload size (bytes) inlined into the index record (A3). Above this, the payload takes the
/// object-store path (boatramp's large-blob strength). Conservative on purpose: inlined payloads
/// ride the durable index (and the Raft log/snapshots in a cluster), so this bounds per-message
/// index bloat. (SA1 aggregate-cap-with-fallback is a documented pre-release hardening.)
pub const INLINE_MAX: usize = 4096;

/// Aggregate cap (SA1): total inline-payload bytes a node keeps in-flight before new publishes fall
/// back to the object-store path — so a stuck consumer + small-message flood can't grow the durable
/// index (and the replicated Raft log/snapshots) without bound. Sized so the worst-case inline
/// footprint stays modest (32 MiB ≈ 8k messages at `INLINE_MAX`); large-blob loads are unaffected
/// (they never inline). A soft, per-node guard (see [`LogMessaging::inline_inflight_bytes`]).
pub const INLINE_INFLIGHT_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Group-commit (A2): the soft per-turn budget of index writes (OPS, not jobs) coalesced into one
/// durable `write_batch`. Concurrent publishers that pile up during a flush form the next group; the
/// committer drains jobs until this many ops accumulate (always ≥1 job for progress), so neither a
/// burst of single publishes nor a large `publish_batch` (A4, itself bounded by the host's
/// PUBLISH_BATCH_MAX) can build an unbounded batch. The queue is self-bounded — every pusher is a
/// gate-waiter.
const GROUP_COMMIT_MAX: usize = 512;

/// One publisher's contribution to a group commit (A2): its index ops + a one-shot to signal the
/// durable outcome. The committer coalesces many of these into ONE `write_batch` then signals each —
/// a publisher's `publish` returns only AFTER its group's commit is durable (at-least-once), and a
/// failed group commit fails EVERY member (no partial success on the synchronous path).
struct PublishJob {
    ops: Vec<WriteOp>,
    /// How many MESSAGES this job carries (1 for a single publish, N for a `publish_batch`) — the
    /// unit the relaxed-durability un-flushed budget counts, so the crash-loss window is bounded in
    /// messages regardless of how many index ops each message needs.
    msgs: usize,
    /// The RESOLVED relaxed-durability budget for this job's message(s) (Feature C, v0.4.24): the
    /// topic's [`TopicPolicy::max_unflushed`] if set, else the node default
    /// [`LogMessaging::max_unflushed`]. The group-commit coalesces jobs ACROSS topics into one
    /// `write_batch`, so the effective budget for a drained batch is the **MINIMUM** of its jobs'
    /// `max_unflushed` — a single strong (`0`) topic anywhere forces the whole batch durable (the
    /// safe over-approximation), and `0` everywhere is byte-for-byte the strong path.
    max_unflushed: usize,
    done: futures::channel::oneshot::Sender<Result<(), MessagingError>>,
}

impl Record {
    /// A freshly-published record: never delivered, claimable immediately, carrying the optional
    /// host-minted signed-context envelope stamped from the producer's own-tenant.
    pub fn fresh(signed_context: Option<String>) -> Self {
        Self {
            version: crate::SCHEMA_VERSION,
            attempts: 0,
            lease_until_ms: 0,
            signed_context,
            inline: None,
            last_error: None,
            expires_at_ms: 0,
            priority: 0,
        }
    }
}

/// The most bytes a [`Record::last_error`] may hold (SEC6): a bounded, sanitized host reason — long
/// enough to be useful, short enough that it can never bloat the durable index or a log line.
pub const LAST_ERROR_MAX: usize = 256;

/// Sanitize a host failure reason for durable storage as [`Record::last_error`] (SEC6): control
/// characters (newlines, escapes) become spaces so it can never break a JSON field or a log line,
/// then it is byte-bounded to [`LAST_ERROR_MAX`]. The dispatcher already passes a HOST classification
/// (never raw guest bytes); this is the defensive floor.
pub fn sanitize_reason(reason: &str) -> String {
    let mut out = String::new();
    for c in reason.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > LAST_ERROR_MAX {
            break;
        }
        out.push(c);
    }
    out.trim().to_string()
}

/// An inspectable dead-letter (P1 `dlq ls`/`show`). Host-side metadata; `payload` is populated only
/// by [`show_dead_letter`](Messaging::show_dead_letter) (a listing is metadata-only, so `dlq ls`
/// never loads bodies). `group` is `""` for a work-queue dead-letter, else the consumer group.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeadLetter {
    /// The message's durable id (time-ordered).
    pub id: String,
    /// The consumer group (`""` = the competing-consumer work queue).
    pub group: String,
    /// Delivery attempts charged before it dead-lettered.
    pub attempts: u32,
    /// The sanitized host reason for the last failed delivery (see [`Record::last_error`]).
    pub last_error: Option<String>,
    /// The producer's durable signed-context envelope, if any (carried through the DLQ).
    pub signed_context: Option<String>,
    /// The message body — `Some` only from `show_dead_letter`; `None` in a metadata listing.
    pub payload: Option<Vec<u8>>,
}

/// A message peeked from a live work-queue (P1 `queue peek`) — inspected WITHOUT claiming it (no
/// lease taken, no attempt charged). `leased` marks a message currently in-flight to a consumer (vs
/// claimable now); `payload` is the message body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeekedMessage {
    /// The message's durable id (time-ordered = delivery order).
    pub id: String,
    /// Delivery attempts charged so far.
    pub attempts: u32,
    /// Currently leased (in-flight to a consumer) rather than claimable now.
    pub leased: bool,
    /// The producer's durable signed-context envelope, if any.
    pub signed_context: Option<String>,
    /// The message body.
    pub payload: Vec<u8>,
}

/// A consumer group's operator-facing summary (P2 group lifecycle `queue groups`): its name plus the
/// same health signals as the per-consumer stat, read from the group's compact durable state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupInfo {
    /// The consumer group name.
    pub group: String,
    /// High-water: the max log id ever leased to this group (its cursor).
    pub hwm: String,
    /// Leased-but-unacked messages currently held by this group.
    pub in_flight: usize,
    /// Retained messages this group has not yet leased (log ids strictly beyond `hwm`).
    pub lag: usize,
}

/// The delivery-plane observability block (B14, event-driven delivery): a coarse snapshot of the
/// ready-set + due-heap health, so an operator can answer "why is a topic backed up" from `stats`
/// with no server logs (B16) — a shard gap (`this_node` stale/absent) is distinguishable from a
/// drain bug from a healthy-slow consumer. Exposed behind a default-[`MessagingError::Unsupported`]
/// trait method (the shape of [`backlog`](Messaging::backlog)), so a backend without a ready-set
/// reports nothing rather than a fabricated zero.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryStats {
    /// Durable ready-set size on this node's authoritative view: the number of topics currently
    /// flagged as having claimable work (the drainer's work list). `0` = fully drained/idle.
    pub ready_set_size: usize,
    /// The number of leased-but-unacked messages this node is tracking for lease-expiry redelivery
    /// in its in-process due-heap (the redelivery backstop's depth). A pure cache of durable
    /// `lease_until_ms` state (B6) — a lost heap is rebuilt, never a lost redelivery.
    pub due_heap_depth: usize,
    /// Age in ms since this node last completed a full ready-set rebuild (the reconcile that
    /// re-derives the set from the authoritative index). A stale age + rising backlog is the
    /// "reconcile wedged" signal (B16). `None` if a rebuild has not run yet since start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rebuild_age_ms: Option<u64>,
    /// This node's identity as the delivery plane sees it (the sharding `owning_node`, or the single
    /// node's id). Empty on a single-node deployment where the concept is degenerate.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub this_node: String,
}

/// An AND-composed filter over a topic's dead-letters (P1 selective DLQ). A dead-letter matches iff
/// it satisfies EVERY set predicate; an all-`None` filter matches everything (the whole-DLQ op). Used
/// by [`list_dead_letters`](Messaging::list_dead_letters),
/// [`redrive_dead_letters_filtered`](Messaging::redrive_dead_letters_filtered), and
/// [`discard_dead_letters`](Messaging::discard_dead_letters).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeadLetterFilter {
    /// Exact message id.
    pub id: Option<String>,
    /// Restrict to a lane: `Some("")` = work-queue only, `Some(group)` = that group, `None` = all.
    pub group: Option<String>,
    /// Only messages published more than this many ms ago (age derived from the time-ordered id — no
    /// dead-letter timestamp is stored). `--older-than`.
    pub older_than_ms: Option<u64>,
    /// Case-sensitive substring match on `last_error` (a dead-letter with no `last_error` never
    /// matches). `--match`, scoped to the host reason only (never the payload).
    pub match_last_error: Option<String>,
    /// Cap the number acted on / listed (applied after ordering by id). `--limit`.
    pub limit: Option<usize>,
}

impl DeadLetterFilter {
    /// Does `dl` satisfy every set predicate? `now_ms` anchors the age test. Public so a backend in
    /// another crate (the cluster coordinator) applies the identical AND-composition.
    pub fn matches(&self, dl: &DeadLetter, now_ms: u64) -> bool {
        if let Some(id) = &self.id
            && &dl.id != id
        {
            return false;
        }
        if let Some(group) = &self.group
            && &dl.group != group
        {
            return false;
        }
        if let Some(older) = self.older_than_ms {
            match id_age_ms(&dl.id, now_ms) {
                Some(age) if age >= older => {}
                _ => return false,
            }
        }
        if let Some(needle) = &self.match_last_error {
            match &dl.last_error {
                Some(err) if err.contains(needle.as_str()) => {}
                _ => return false,
            }
        }
        true
    }
}

/// The age in ms of a message from its time-ordered id (the `{:013}` unix-millis prefix), or `None`
/// if the prefix doesn't parse (a foreign id shape) — a non-parsing id is never matched by an
/// age filter (fail-closed: `--older-than` can't accidentally sweep it).
fn id_age_ms(id: &str, now_ms: u64) -> Option<u64> {
    let millis: u64 = id.split('-').next()?.parse().ok()?;
    Some(now_ms.saturating_sub(millis))
}

/// One transition the [`plan_claim`] decision produces for a single message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimAction {
    /// Lease the message to the claimer: write `record` back (attempt charged,
    /// lease set) and deliver it.
    Lease {
        /// The message id.
        id: String,
        /// The updated record to persist.
        record: Record,
    },
    /// The message exhausted `max_attempts`: move it to the dead-letter store
    /// (`record` preserved) instead of delivering it.
    DeadLetter {
        /// The message id.
        id: String,
        /// The record to preserve under the dead-letter key.
        record: Record,
    },
}

/// The **pure, deterministic** claim/dead-letter decision shared by every
/// coordinator (the single-node mutex, the cluster Raft state machine, ...).
///
/// Given a topic's index `records` and the claim parameters, it returns the
/// transitions to apply, in order — no I/O, no clock reads (the caller stamps
/// `now_ms`), so a cluster's replicas all compute the *same* result and
/// converge. Records are leased in id (≈ publish) order until `max_batch` are
/// leased; a record still under lease is skipped, and one that has already been
/// delivered `max_attempts` times is dead-lettered (not charged against the
/// batch).
pub fn plan_claim(
    mut records: Vec<(String, Record)>,
    now_ms: u64,
    lease_ms: u64,
    max_batch: usize,
    max_attempts: u32,
) -> Vec<ClaimAction> {
    // Priority-then-FIFO: higher `priority` leases first; ties break by id (lexical `{millis}-{...}`
    // ≈ publish order). All-default priority (0) ⇒ pure best-effort FIFO (unchanged). Deterministic
    // (a total order), so every replica computes the same lease sequence.
    records.sort_by(|a, b| b.1.priority.cmp(&a.1.priority).then_with(|| a.0.cmp(&b.0)));
    let mut actions = Vec::new();
    let mut leased = 0;
    for (id, mut record) in records {
        if leased >= max_batch {
            break;
        }
        if record.lease_until_ms > now_ms {
            continue; // still leased to someone else
        }
        // TTL (P2 delivery modes): an expired, un-delivered message is dead-lettered (reason
        // `ttl-expired`) rather than delivered — visible/redrivable like any dead-letter. Checked
        // after the lease skip, so a currently-leased message is re-checked on its next claim.
        if record.expires_at_ms != 0 && record.expires_at_ms <= now_ms {
            record.last_error = Some("ttl-expired".to_string());
            actions.push(ClaimAction::DeadLetter { id, record });
            continue;
        }
        if record.attempts >= max_attempts {
            actions.push(ClaimAction::DeadLetter { id, record });
            continue;
        }
        record.attempts += 1;
        record.lease_until_ms = now_ms + lease_ms;
        actions.push(ClaimAction::Lease { id, record });
        leased += 1;
    }
    actions
}

/// KV/state key for a message's index record.
pub fn meta_key(topic: &str, id: &str) -> String {
    format!("mq/{topic}/{id}")
}
/// KV/state prefix for a topic's index records.
pub fn meta_prefix(topic: &str) -> String {
    format!("mq/{topic}/")
}
/// [`Storage`] key for a message's payload bytes.
pub fn payload_key(topic: &str, id: &str) -> String {
    format!("mqp/{topic}/{id}")
}
/// KV/state key for a dead-lettered message's preserved record.
pub fn dead_key(topic: &str, id: &str) -> String {
    format!("mqdead/{topic}/{id}")
}
/// KV/state prefix for a topic's dead-lettered records.
pub fn dead_prefix(topic: &str) -> String {
    format!("mqdead/{topic}/")
}
/// KV/state key for a topic's **pause** flag (P2 flow control): its existence = paused (new
/// deliveries suppressed; publish + in-flight ack/nack unaffected). A tiny marker; absent = flowing.
pub fn pause_key(topic: &str) -> String {
    format!("mqpause/{topic}")
}
/// KV/state key for a topic's **operator policy** ([`TopicPolicy`], v0.4.24): a tiny per-topic JSON
/// record (mirroring [`pause_key`]) carrying the backlog/rate/relaxed-durability caps. Absent = no
/// policy (unbounded).
pub fn mqpolicy_key(topic: &str) -> String {
    format!("mqpolicy/{topic}")
}

/// KV/state key for a topic's **ready-set** marker (event-driven delivery, Phase A): its EXISTENCE
/// = "this topic has claimable work — the drainer should look here." A tiny empty marker (mirroring
/// [`pause_key`]). Written in the SAME atomic batch/apply as the operation that creates work — a
/// publish adds it, a nack-to-now re-adds it, a claim that drains the topic to empty/all-leased
/// prunes it (B1/B3/B4). One entry per TOPIC (not per lane): the drainer fans a ready topic to all
/// its lanes and a stale marker costs one cheap empty claim (B5). The ready-set is the AUTHORITY for
/// *where* to look; the atomic claim in the coordinator is still the sole authority for *who gets a
/// message once*. A lost/missing marker never loses a message — the safety-net rebuild
/// ([`Messaging::rebuild_ready_set`]) re-derives it from the durable index.
pub fn ready_key(topic: &str) -> String {
    format!("mqready/{topic}")
}
/// KV/state prefix over ALL ready-set markers (every topic) — the drainer's "where is there work"
/// scan and the rebuild pass's target keyspace.
pub const READY_PREFIX: &str = "mqready/";
/// Extract the topic from a [`ready_key`] / [`READY_PREFIX`] key, or `None` if it is not a
/// well-formed direct ready marker (a topic name may itself contain `/` for sub-topics, so this
/// simply strips the prefix — the whole remainder is the topic).
pub fn topic_of_ready_key(key: &str) -> Option<&str> {
    key.strip_prefix(READY_PREFIX).filter(|t| !t.is_empty())
}

// --- consumer-group (durable fan-out) keyspace: the offset-log model ---
// The default work-queue above deletes a message on the single ack. Fan-out
// needs the message **retained** until every group has consumed it, so a grouped
// topic keeps one parallel, retained **append-only log** (`mqglog`) + payload
// (`mqgp`), plus a per-topic `logmax` gate marker. A group is **not** a row per
// backlog message: it is one compact `GroupState { hwm, in_flight }` value
// (`mqgstate`) — the high-water it has leased up to, and its bounded in-flight
// set. New messages for a group are simply the log ids **> hwm** (a bounded
// range scan, never a full-log materialization). Retention is reclaimed by a
// **separate** [`LogMessaging::gc_grouped`] sweep, not the hot claim path.

/// KV key for a grouped topic's retained log entry (existence marker; the id
/// carries the publish time, so no value is needed).
pub fn glog_key(topic: &str, id: &str) -> String {
    format!("mqglog/{topic}/{id}")
}
/// KV prefix for a grouped topic's retained log.
pub fn glog_prefix(topic: &str) -> String {
    format!("mqglog/{topic}/")
}
/// [`Storage`] key for a grouped topic's retained payload (kept until the
/// retention sweep, independent of any single group's ack).
pub fn gpayload_key(topic: &str, id: &str) -> String {
    format!("mqgp/{topic}/{id}")
}
/// KV key for a consumer group's compact state (`hwm` + `in_flight`). Its
/// existence also registers the group on the topic (⇒ publish retains the log).
pub fn gstate_key(topic: &str, group: &str) -> String {
    format!("mqgstate/{topic}/{group}")
}

/// Fail-closed validation of a NON-empty consumer `group` as a single clean key segment (M-A) — the
/// AUTHORITATIVE backstop under every consumer surface (long-poll claim, durable stream, webhook
/// sink, and the wasm PUSH consumer). A `/`-bearing group would key `mqgstate/{topic}/{group}` (and
/// the group DLQ) so as to collide a victim group's per-topic keyspace and cross the per-topic authz
/// grain, so it is refused and the op errors. The empty group (the default work-queue) is handled by
/// each caller BEFORE this and never reaches it. Reuses the one shared
/// [`validate_consumer_group`](crate::project::validate_consumer_group) rule (a `/`-group is also
/// refused loudly-early at the registration surfaces). `pub` so the cluster backend `RaftMessaging`
/// (in `boatramp-cluster`) reuses the IDENTICAL backstop — the M-A invariant must hold on single-node
/// and cluster alike (single/cluster parity).
pub fn check_group(group: &str) -> Result<(), MessagingError> {
    crate::project::validate_consumer_group(group).map_err(|reason| {
        MessagingError::Backend(format!("invalid consumer group {group:?}: {reason}"))
    })
}
/// Applied-state key prefix of the cluster's linearize barriers (`mqlinearize/<node>/<incarnation>/<n>`
/// — `boatramp-cluster`'s `RaftMessaging::ensure_caught_up`). Per-node coordination state: never
/// exported/imported by a KV dump ([`crate::kv_dump::is_reserved_dump_key`]).
pub const LINEARIZE_KEY_PREFIX: &str = "mqlinearize/";
/// KV prefix over a topic's group states (⇒ the set of registered groups).
pub fn gstate_prefix(topic: &str) -> String {
    format!("mqgstate/{topic}/")
}
/// KV key for a per-topic "latest published id" marker — the backlog gate. An
/// idle claim whose `hwm` already equals this returns without a range scan (and
/// a `latest`-start group initializes its `hwm` from it).
pub fn logmax_key(topic: &str) -> String {
    format!("mqlogmax/{topic}")
}
/// KV key for a group's dead-lettered record.
pub fn gdead_key(topic: &str, group: &str, id: &str) -> String {
    format!("mqgd/{topic}/{group}/{id}")
}
/// KV prefix over ALL of a topic's grouped dead-letters (every group). Entries below it are
/// `{group}/{id}` (two segments), NOT direct children — iterate with [`split_group_id`].
pub fn gdead_topic_prefix(topic: &str) -> String {
    format!("mqgd/{topic}/")
}
/// Split a `mqgd/{topic}/` suffix into `(group, id)`. A valid entry is exactly two non-empty
/// segments (`{group}/{id}`); the id is `{millis}-{hex}` (no `/`) and the group is a validated
/// single-segment name. Returns `None` for anything else — in particular a **subtopic** bleed
/// (`{subtopic}/{group}/{id}`, ≥3 segments) is rejected so a topic's ops never touch a subtopic's
/// grouped dead-letters (the grouped analog of [`is_direct_child`]).
pub fn split_group_id(suffix: &str) -> Option<(&str, &str)> {
    let (group, id) = suffix.split_once('/')?;
    if group.is_empty() || id.is_empty() || id.contains('/') {
        return None;
    }
    Some((group, id))
}

/// One leased-but-unacked message in a consumer group's [`GroupState`]. The set
/// is bounded by `max_batch` × the lease window, **not** by the backlog.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InFlight {
    /// The message's log id.
    pub id: String,
    /// Delivery attempts charged so far (including the current lease).
    pub attempts: u32,
    /// Unix-millis until which this delivery is leased; `0` = claimable now.
    pub lease_until_ms: u64,
}

/// A consumer group's entire durable state — one compact KV value per
/// `(topic, group)`, the heart of the offset-log model. `hwm` is the high-water:
/// the max log id ever **leased** to this group, so its un-seen backlog is
/// exactly the log ids `> hwm` (found by a bounded range scan, never
/// materialized). `in_flight` is the bounded leased-but-unacked set. The group's
/// retention low-water is `min(in_flight)` if any, else `hwm` — everything below
/// it is acked and reclaimable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupState {
    /// Pinned schema discriminant (`v1`), like every boatramp schema.
    #[serde(default = "crate::schema_version")]
    pub version: u32,
    /// High-water: the max log id ever leased to this group.
    pub hwm: String,
    /// Leased-but-unacked messages (bounded by batch × lease, not by backlog).
    pub in_flight: Vec<InFlight>,
}

impl GroupState {
    /// A freshly-registered group starting at high-water `hwm` with nothing
    /// in-flight (`latest` passes the current max id, `earliest` passes `""`).
    pub fn new(hwm: String) -> Self {
        Self {
            version: crate::SCHEMA_VERSION,
            hwm,
            in_flight: Vec::new(),
        }
    }
}

/// The transitions a grouped claim produces, from [`plan_claim_grouped`]. The
/// `state` it was computed over is mutated in place (in-flight + high-water
/// advanced); this carries what the *caller* must still do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupedClaim {
    /// `(id, attempts)` to **deliver** — the caller fetches each payload and
    /// returns a [`ClaimedMessage`]. Redelivered in-flight messages and freshly
    /// leased new ones both appear here, oldest-first.
    pub leased: Vec<(String, u32)>,
    /// `(id, attempts)` that exhausted `max_attempts` → the caller writes each to
    /// the group's dead-letter store ([`gdead_key`]) and it is already dropped
    /// from `state.in_flight`.
    pub dead: Vec<(String, u32)>,
}

/// The **pure, deterministic** consumer-group claim decision — the offset-log
/// analogue of [`plan_claim`], shared by every coordinator (the single-node
/// [`LogMessaging`], the cluster Raft state machine, ...) so grouped delivery is
/// identical across modes by construction, not by mirroring.
///
/// Given the group's `state` and the batch parameters, plus `new_ids` (the log
/// ids `> state.hwm`, oldest-first, already filtered to direct children and
/// capped at `max_batch` by the caller — the one I/O the caller does), it:
/// processes the bounded in-flight set (keep still-leased, redeliver expired
/// charging an attempt up to the batch budget, dead-letter exhausted), then, if
/// budget remains, leases new ids in order — appending them to `in_flight` and
/// advancing `hwm`. No I/O, no clock reads (`now_ms` is stamped by the caller),
/// so a cluster's replicas all compute the same result and converge.
pub fn plan_claim_grouped(
    state: &mut GroupState,
    now_ms: u64,
    lease_ms: u64,
    max_batch: usize,
    max_attempts: u32,
    new_ids: &[String],
) -> GroupedClaim {
    let mut out = GroupedClaim::default();
    let mut budget = max_batch;

    // 1) The bounded in-flight set, in deterministic id order.
    let mut in_flight = std::mem::take(&mut state.in_flight);
    in_flight.sort_by(|a, b| a.id.cmp(&b.id));
    let mut kept = Vec::with_capacity(in_flight.len());
    for mut entry in in_flight {
        if entry.lease_until_ms > now_ms {
            kept.push(entry); // still leased to a live delivery
            continue;
        }
        if entry.attempts >= max_attempts {
            out.dead.push((entry.id.clone(), entry.attempts)); // dropped from in-flight
            continue;
        }
        if budget == 0 {
            kept.push(entry); // expired but no room; a later claim redelivers it
            continue;
        }
        entry.attempts += 1;
        entry.lease_until_ms = now_ms + lease_ms;
        budget -= 1;
        out.leased.push((entry.id.clone(), entry.attempts));
        kept.push(entry);
    }
    state.in_flight = kept;

    // 2) Lease new messages (log ids > hwm) while the batch has room.
    for id in new_ids {
        if budget == 0 {
            break;
        }
        if id.as_str() <= state.hwm.as_str() {
            continue; // defensive: the caller already filtered to > hwm
        }
        state.hwm = id.clone();
        state.in_flight.push(InFlight {
            id: id.clone(),
            attempts: 1,
            lease_until_ms: now_ms + lease_ms,
        });
        out.leased.push((id.clone(), 1));
        budget -= 1;
    }
    out
}

/// Whether message `id` is still needed by **any** consumer group — the shared
/// retention predicate for the grouped-log sweep. A group needs `id` if it is in
/// that group's `in_flight` (leased, unacked) **or** `id > hwm` (future backlog it
/// has not leased yet). A message below every group's high-water that no group
/// holds in-flight has been consumed by all and is reclaimable.
pub fn grouped_message_needed(states: &[GroupState], id: &str) -> bool {
    states
        .iter()
        .any(|s| id > s.hwm.as_str() || s.in_flight.iter().any(|f| f.id == id))
}

/// The node's **ephemeral-publish limits** (0.81). An ephemeral publish stores nothing, so nothing
/// paces it the way the durable commit paces a publish; these bound it instead. Configurable per
/// node; the defaults suit presence and typing traffic.
///
/// - [`max_payload_bytes`](Self::max_payload_bytes): a larger payload is refused
///   [`MessagingError::PayloadTooLarge`] on every surface (guest binding, compute shim, WebSocket
///   inbound), before anything is delivered or relayed.
/// - [`per_topic_rate_per_sec`](Self::per_topic_rate_per_sec): the default per-topic rate, used when
///   the topic's operator policy sets no `max_rate_per_sec` (a set one applies instead, from the
///   same bucket a durable publish draws on).
/// - [`per_project_rate_per_sec`](Self::per_project_rate_per_sec): a ceiling across all of one
///   project's topics, so one tenant spreading over many topics cannot take the whole node budget.
/// - [`node_rate_per_sec`](Self::node_rate_per_sec): a node-wide ceiling across every topic, so many
///   topics cannot add up to a flood.
///
/// Both rates are token buckets with a one-second burst; a breach is
/// [`MessagingError::RateExceeded`]. `0` disables that rate (no limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EphemeralLimits {
    /// The largest ephemeral payload accepted, in bytes (default 64 KiB).
    pub max_payload_bytes: usize,
    /// The default per-topic ephemeral rate, per second (default 100; `0` = none).
    pub per_topic_rate_per_sec: u32,
    /// The per-project ephemeral rate, per second, across all of one project's topics (default
    /// 1000; `0` = none) — so one tenant cannot take the whole node budget.
    pub per_project_rate_per_sec: u32,
    /// The node-wide ephemeral rate, per second (default 5000; `0` = none).
    pub node_rate_per_sec: u32,
}

impl Default for EphemeralLimits {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_EPHEMERAL_MAX_PAYLOAD_BYTES,
            per_topic_rate_per_sec: DEFAULT_EPHEMERAL_TOPIC_RATE,
            per_project_rate_per_sec: DEFAULT_EPHEMERAL_PROJECT_RATE,
            node_rate_per_sec: DEFAULT_EPHEMERAL_NODE_RATE,
        }
    }
}

impl EphemeralLimits {
    /// Set the payload cap (bytes).
    #[must_use]
    pub fn with_max_payload_bytes(mut self, v: usize) -> Self {
        self.max_payload_bytes = v;
        self
    }
    /// Set the default per-topic rate (`0` = none).
    #[must_use]
    pub fn with_per_topic_rate_per_sec(mut self, v: u32) -> Self {
        self.per_topic_rate_per_sec = v;
        self
    }
    /// Set the per-project rate (`0` = none).
    #[must_use]
    pub fn with_per_project_rate_per_sec(mut self, v: u32) -> Self {
        self.per_project_rate_per_sec = v;
        self
    }
    /// Set the node-wide rate (`0` = none).
    #[must_use]
    pub fn with_node_rate_per_sec(mut self, v: u32) -> Self {
        self.node_rate_per_sec = v;
        self
    }
}

/// The default ephemeral payload cap: 64 KiB.
pub const DEFAULT_EPHEMERAL_MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// The default per-topic ephemeral rate (messages per second).
pub const DEFAULT_EPHEMERAL_TOPIC_RATE: u32 = 100;
/// The default per-project ephemeral rate (messages per second).
pub const DEFAULT_EPHEMERAL_PROJECT_RATE: u32 = 1000;
/// The default node-wide ephemeral rate (messages per second).
pub const DEFAULT_EPHEMERAL_NODE_RATE: u32 = 5000;

/// Above this many per-topic buckets, a new one first prunes the buckets that have refilled to
/// full (an idle topic's bucket carries no state worth keeping), so a stream of distinct topic
/// names cannot grow the map without bound.
const EPHEMERAL_BUCKETS_SOFT_MAX: usize = 4096;

/// A one-second-burst token bucket at `rate` tokens/sec (the shape every publish rate cap uses).
#[derive(Debug, Clone, Copy)]
struct RateBucket {
    tokens: f64,
    last_refill_ms: u64,
}

impl RateBucket {
    fn full(rate: u32, now_ms: u64) -> Self {
        Self {
            tokens: f64::from(rate),
            last_refill_ms: now_ms,
        }
    }

    /// Refill for the time since the last call (capped at the burst), then take one token if there
    /// is one.
    fn try_take(&mut self, rate: u32, now_ms: u64) -> bool {
        let cap = f64::from(rate);
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        if elapsed > 0 {
            self.tokens = (self.tokens + (elapsed as f64) * cap / 1000.0).min(cap);
            self.last_refill_ms = now_ms;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether a token is available at `now_ms`, without taking it.
    fn has_token(&self, rate: u32, now_ms: u64) -> bool {
        let cap = f64::from(rate);
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        (self.tokens + (elapsed as f64) * cap / 1000.0).min(cap) >= 1.0
    }

    /// Whether the bucket would be full at `now_ms` (nothing drawn recently).
    fn is_full(&self, rate: u32, now_ms: u64) -> bool {
        let cap = f64::from(rate);
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        self.tokens + (elapsed as f64) * cap / 1000.0 >= cap
    }
}

/// The admission gate every coordinator runs an ephemeral publish through (one implementation for
/// the single-node and the cluster backend): the payload cap, the per-topic rate (the topic's own
/// policy, or the default), the per-project rate and the node-wide rate. Refusals are counted in
/// [`ephemeral_metrics`].
///
/// The limits are atomics, so the refusal path under a flood reads them without a lock; the token
/// buckets each take one short-held mutex.
#[derive(Debug, Default)]
pub struct EphemeralGovernor {
    max_payload_bytes: std::sync::atomic::AtomicUsize,
    topic_rate: std::sync::atomic::AtomicU32,
    project_rate: std::sync::atomic::AtomicU32,
    node_rate: std::sync::atomic::AtomicU32,
    node: std::sync::Mutex<Option<RateBucket>>,
    topics: std::sync::Mutex<HashMap<String, RateBucket>>,
    projects: std::sync::Mutex<HashMap<String, RateBucket>>,
}

/// The project an ephemeral topic belongs to: its first path segment. Every host-namespaced topic
/// is project-qualified (`{project}/{site}/…`, `{project}/bus/…`), so this is the tenant the
/// per-project bucket keys on.
fn topic_project(topic: &str) -> &str {
    topic.split('/').next().unwrap_or(topic)
}

/// Take one token for `key` from a bounded map of buckets at `rate` (`0` = no limit). Past
/// [`EPHEMERAL_BUCKETS_SOFT_MAX`] entries, a new key first prunes the buckets that have refilled to
/// full.
fn take_keyed(map: &std::sync::Mutex<HashMap<String, RateBucket>>, key: &str, rate: u32) -> bool {
    if rate == 0 {
        return true;
    }
    let now = now_unix_ms();
    let mut map = map.lock().unwrap();
    if !map.contains_key(key) && map.len() >= EPHEMERAL_BUCKETS_SOFT_MAX {
        map.retain(|_, b| !b.is_full(rate, now));
    }
    map.entry(key.to_string())
        .or_insert_with(|| RateBucket::full(rate, now))
        .try_take(rate, now)
}

impl EphemeralGovernor {
    /// A governor enforcing `limits`.
    pub fn new(limits: EphemeralLimits) -> Self {
        let gov = Self::default();
        gov.set_limits(limits);
        gov
    }

    /// The limits it enforces (each read atomically).
    pub fn limits(&self) -> EphemeralLimits {
        use std::sync::atomic::Ordering::Relaxed;
        EphemeralLimits {
            max_payload_bytes: self.max_payload_bytes.load(Relaxed),
            per_topic_rate_per_sec: self.topic_rate.load(Relaxed),
            per_project_rate_per_sec: self.project_rate.load(Relaxed),
            node_rate_per_sec: self.node_rate.load(Relaxed),
        }
    }

    /// Replace the limits (node configuration at start-up); the buckets start over full.
    pub fn set_limits(&self, limits: EphemeralLimits) {
        use std::sync::atomic::Ordering::Relaxed;
        self.max_payload_bytes
            .store(limits.max_payload_bytes, Relaxed);
        self.topic_rate
            .store(limits.per_topic_rate_per_sec, Relaxed);
        self.project_rate
            .store(limits.per_project_rate_per_sec, Relaxed);
        self.node_rate.store(limits.node_rate_per_sec, Relaxed);
        *self.node.lock().unwrap() = None;
        self.topics.lock().unwrap().clear();
        self.projects.lock().unwrap().clear();
    }

    fn refuse_rate(topic: &str) -> MessagingError {
        ephemeral_metrics::inc(&ephemeral_metrics::REFUSED_RATE);
        MessagingError::RateExceeded(topic.to_string())
    }

    /// The payload cap, checked before anything else (so an oversized payload costs no token).
    pub fn check_payload(&self, topic: &str, len: usize) -> Result<(), MessagingError> {
        let max = self
            .max_payload_bytes
            .load(std::sync::atomic::Ordering::Relaxed);
        if len > max {
            ephemeral_metrics::inc(&ephemeral_metrics::REFUSED_SIZE);
            return Err(MessagingError::PayloadTooLarge {
                topic: topic.to_string(),
                len,
                max,
            });
        }
        Ok(())
    }

    /// Take one token from the DEFAULT per-topic bucket (a topic whose policy sets no rate of its
    /// own). `0` = no default rate.
    pub fn take_topic_default(&self, topic: &str) -> Result<(), MessagingError> {
        let rate = self.topic_rate.load(std::sync::atomic::Ordering::Relaxed);
        if take_keyed(&self.topics, topic, rate) {
            Ok(())
        } else {
            Err(Self::refuse_rate(topic))
        }
    }

    /// Take one token from the topic's PROJECT bucket, so one tenant cannot take the whole node
    /// budget. `0` = no per-project rate.
    pub fn take_project(&self, topic: &str) -> Result<(), MessagingError> {
        let rate = self.project_rate.load(std::sync::atomic::Ordering::Relaxed);
        if take_keyed(&self.projects, topic_project(topic), rate) {
            Ok(())
        } else {
            Err(Self::refuse_rate(topic))
        }
    }

    /// Refuse up front when the node-wide bucket is already empty — before a topic or project
    /// bucket is created or drawn — so a flood of distinct names cannot grow those maps faster than
    /// the node rate admits.
    pub fn node_exhausted(&self, topic: &str) -> Result<(), MessagingError> {
        let rate = self.node_rate.load(std::sync::atomic::Ordering::Relaxed);
        if rate == 0 {
            return Ok(());
        }
        let now = now_unix_ms();
        let node = self.node.lock().unwrap();
        match node.as_ref() {
            Some(bucket) if !bucket.has_token(rate, now) => Err(Self::refuse_rate(topic)),
            _ => Ok(()),
        }
    }

    /// Take one token from the node-wide bucket, AFTER the topic's and the project's own (so a
    /// refused noisy topic or tenant never spends the budget every other one shares). `0` = no
    /// node-wide rate.
    pub fn take_node(&self, topic: &str) -> Result<(), MessagingError> {
        let rate = self.node_rate.load(std::sync::atomic::Ordering::Relaxed);
        if rate == 0 {
            return Ok(());
        }
        let now = now_unix_ms();
        let mut node = self.node.lock().unwrap();
        let bucket = node.get_or_insert_with(|| RateBucket::full(rate, now));
        if bucket.try_take(rate, now) {
            Ok(())
        } else {
            Err(Self::refuse_rate(topic))
        }
    }

    /// The whole admission, in order: the payload cap; an empty node-wide bucket (refused before any
    /// topic or project state is touched); the topic's own operator rate (`policy_rate`, drawn
    /// through `take_policy` from the bucket a durable publish shares) or, when the policy sets
    /// none, the default per-topic ephemeral rate; the per-project rate; then one token from the
    /// node-wide bucket.
    pub fn admit(
        &self,
        topic: &str,
        payload_len: usize,
        policy_rate: Option<u32>,
        take_policy: impl FnOnce(u32) -> bool,
    ) -> Result<(), MessagingError> {
        self.check_payload(topic, payload_len)?;
        self.node_exhausted(topic)?;
        match policy_rate {
            Some(rate) => {
                if !take_policy(rate) {
                    return Err(Self::refuse_rate(topic));
                }
            }
            None => self.take_topic_default(topic)?,
        }
        self.take_project(topic)?;
        self.take_node(topic)
    }

    /// The number of per-topic default buckets held (for the bounded-map test).
    #[doc(hidden)]
    pub fn topic_buckets(&self) -> usize {
        self.topics.lock().unwrap().len()
    }
}

/// Process-wide counters for ephemeral publish and the cross-node live-stream relay, rendered into
/// `/metrics` by the server.
pub mod ephemeral_metrics {
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Ephemeral publishes refused by a rate limit (topic default or policy, project, or node-wide).
    pub static REFUSED_RATE: AtomicU64 = AtomicU64::new(0);
    /// Ephemeral publishes refused for an oversized payload.
    pub static REFUSED_SIZE: AtomicU64 = AtomicU64::new(0);
    /// Ephemeral events NOT relayed to a peer because that peer's ephemeral relay queue was full.
    pub static RELAY_DROPPED_EPHEMERAL: AtomicU64 = AtomicU64::new(0);
    /// Durable live copies NOT relayed to a peer because that peer's durable relay queue was full
    /// (its own queue, which ephemeral traffic never fills — explicit back-pressure, counted).
    pub static RELAY_DROPPED_DURABLE: AtomicU64 = AtomicU64::new(0);
    /// Relay requests to a peer abandoned at the per-request timeout (a slow or stuck peer).
    pub static RELAY_TIMEOUTS: AtomicU64 = AtomicU64::new(0);
    /// Durable live copies not relayed because their encoded size is over the relay's per-request
    /// bound (the receiver would refuse them).
    pub static RELAY_OVERSIZE: AtomicU64 = AtomicU64::new(0);
    /// Times a peer was paused after consecutive relay timeouts (its queued events dropped).
    pub static RELAY_PEER_PAUSES: AtomicU64 = AtomicU64::new(0);

    /// One relay queue's live depth per kind (events queued for a peer, not yet sent).
    #[derive(Debug, Default)]
    #[non_exhaustive]
    pub struct QueueDepth {
        /// Durable live copies queued.
        pub durable: AtomicU64,
        /// Ephemeral events queued.
        pub ephemeral: AtomicU64,
    }

    /// Every live relay queue, by peer (a process may hold several relays — the in-process test
    /// clusters do — so the gauge sums the live ones per peer).
    static QUEUE_DEPTHS: std::sync::Mutex<Vec<(u64, std::sync::Weak<QueueDepth>)>> =
        std::sync::Mutex::new(Vec::new());

    /// Register a relay queue to `peer`; the gauge reads it until the returned handle is dropped.
    pub fn register_queue(peer: u64) -> std::sync::Arc<QueueDepth> {
        let depth = std::sync::Arc::new(QueueDepth::default());
        let mut all = QUEUE_DEPTHS.lock().unwrap();
        all.retain(|(_, w)| w.strong_count() > 0);
        all.push((peer, std::sync::Arc::downgrade(&depth)));
        depth
    }

    /// The current queue depth to each peer, summed over live relays: `(peer, durable, ephemeral)`.
    pub fn queue_depths() -> Vec<(u64, u64, u64)> {
        let mut out: std::collections::BTreeMap<u64, (u64, u64)> =
            std::collections::BTreeMap::new();
        for (peer, w) in QUEUE_DEPTHS.lock().unwrap().iter() {
            if let Some(d) = w.upgrade() {
                let e = out.entry(*peer).or_default();
                e.0 += d.durable.load(Ordering::Relaxed);
                e.1 += d.ephemeral.load(Ordering::Relaxed);
            }
        }
        out.into_iter().map(|(p, (d, e))| (p, d, e)).collect()
    }
    /// Ephemeral events delivered on this node only because the cluster's active wire protocol is
    /// below the one that relays them.
    pub static RELAY_LOCAL_ONLY: AtomicU64 = AtomicU64::new(0);

    /// Count one event.
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Read a counter.
    pub fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }

    /// The counters in Prometheus text format.
    pub fn render_prometheus() -> String {
        let mut out = String::new();
        out.push_str(
            "# HELP boatramp_ephemeral_refused_total Ephemeral publishes refused, by reason.\n\
             # TYPE boatramp_ephemeral_refused_total counter\n",
        );
        out.push_str(&format!(
            "boatramp_ephemeral_refused_total{{reason=\"rate\"}} {}\n",
            get(&REFUSED_RATE)
        ));
        out.push_str(&format!(
            "boatramp_ephemeral_refused_total{{reason=\"size\"}} {}\n",
            get(&REFUSED_SIZE)
        ));
        out.push_str(
            "# HELP boatramp_stream_relay_dropped_total Live-stream events not relayed to a peer because its relay queue for that kind was full.\n\
             # TYPE boatramp_stream_relay_dropped_total counter\n",
        );
        out.push_str(&format!(
            "boatramp_stream_relay_dropped_total{{kind=\"ephemeral\"}} {}\n",
            get(&RELAY_DROPPED_EPHEMERAL)
        ));
        out.push_str(&format!(
            "boatramp_stream_relay_dropped_total{{kind=\"durable\"}} {}\n",
            get(&RELAY_DROPPED_DURABLE)
        ));
        out.push_str(
            "# HELP boatramp_stream_relay_timeouts_total Relay requests to a peer abandoned at the per-request timeout.\n\
             # TYPE boatramp_stream_relay_timeouts_total counter\n",
        );
        out.push_str(&format!(
            "boatramp_stream_relay_timeouts_total {}\n",
            get(&RELAY_TIMEOUTS)
        ));
        out.push_str(&format!(
            "# HELP boatramp_stream_relay_oversize_total Durable live copies not relayed because they are over the relay's per-request bound.\n\
             # TYPE boatramp_stream_relay_oversize_total counter\n\
             boatramp_stream_relay_oversize_total {}\n",
            get(&RELAY_OVERSIZE)
        ));
        out.push_str(&format!(
            "# HELP boatramp_stream_relay_peer_paused_total Times a peer's relay was paused after consecutive timeouts (its queued events dropped).\n\
             # TYPE boatramp_stream_relay_peer_paused_total counter\n\
             boatramp_stream_relay_peer_paused_total {}\n",
            get(&RELAY_PEER_PAUSES)
        ));
        out.push_str(
            "# HELP boatramp_stream_relay_queue_depth Live-stream events queued for a peer node, not yet sent, by kind.\n\
             # TYPE boatramp_stream_relay_queue_depth gauge\n",
        );
        for (peer, durable, ephemeral) in queue_depths() {
            out.push_str(&format!(
                "boatramp_stream_relay_queue_depth{{peer=\"{peer}\",kind=\"durable\"}} {durable}\n\
                 boatramp_stream_relay_queue_depth{{peer=\"{peer}\",kind=\"ephemeral\"}} {ephemeral}\n"
            ));
        }
        out.push_str(
            "# HELP boatramp_ephemeral_relay_local_only_total Ephemeral events kept on this node because the cluster protocol is below 2.\n\
             # TYPE boatramp_ephemeral_relay_local_only_total counter\n",
        );
        out.push_str(&format!(
            "boatramp_ephemeral_relay_local_only_total {}\n",
            get(&RELAY_LOCAL_ONLY)
        ));
        out
    }
}

/// True when `key` is a *direct* child of `prefix` (its id segment has no
/// further `/`), so a parent topic's scan never includes its subtopics.
pub fn is_direct_child(key: &str, prefix: &str) -> bool {
    key.len() > prefix.len() && !key[prefix.len()..].contains('/')
}

/// Per-topic live state: the bounded ring of recent events (for best-effort
/// `Last-Event-ID` resume) plus the set of live SSE subscribers. A hub exists
/// only while a topic has at least one subscriber — so idle topics keep no ring
/// and the live map stays bounded by the number of *active* streams.
#[derive(Default)]
struct TopicHub {
    /// Recent events retained for resume (newest at the back), capped at
    /// [`STREAM_RING`].
    recent: std::collections::VecDeque<StreamEvent>,
    /// Live subscribers' channels.
    subscribers: Vec<futures::channel::mpsc::Sender<StreamEvent>>,
}

/// How many recent events each live topic retains for `Last-Event-ID` resume.
const STREAM_RING: usize = 64;

/// The **local** live-stream fan-out for SSE (`subscribe`): per-topic hubs with
/// a bounded resume ring, shared by every coordinator. Single-node uses one
/// instance directly; in a cluster each node holds one and a stream bus calls
/// [`broadcast`](StreamHubs::broadcast) on **every** node's instance when an
/// event is published, so a client connected to any node sees events published
/// on any node. At-most-once, fire-and-forget: a full
/// subscriber buffer drops the message; a tolerated inter-node hop loss is the
/// same class of drop.
#[derive(Default)]
pub struct StreamHubs {
    /// Live SSE-stream hubs per topic. A plain mutex: only non-blocking work
    /// (`try_send`, ring trim) runs under it, never an await.
    live: std::sync::Mutex<HashMap<String, TopicHub>>,
}

impl StreamHubs {
    /// A fresh, empty set of hubs.
    pub fn new() -> Self {
        Self::default()
    }

    /// Fan a published event out to this node's live subscribers of `topic` and
    /// append it to the topic's resume ring. Disconnected subscribers are
    /// dropped; a subscriber whose buffer is full has the message skipped (not
    /// blocked). Does nothing for a topic with no local hub (no subscribers), so
    /// idle topics accrue no ring.
    ///
    /// An event whose `id` is [`EPHEMERAL_EVENT_ID`] (one relayed from a peer's
    /// [`broadcast_ephemeral`](Self::broadcast_ephemeral)) is fanned out the same
    /// way but kept out of the ring.
    pub fn broadcast(&self, topic: &str, id: &str, payload: &[u8]) {
        let event = StreamEvent {
            id: id.to_string(),
            payload: bytes::Bytes::copy_from_slice(payload),
        };
        self.fan_out(topic, event);
    }

    /// Fan an **ephemeral** event out to this node's live subscribers of `topic`
    /// and return how many it was handed to. The same 64-slot subscriber buffer as
    /// [`broadcast`](Self::broadcast) (a full one skips the event; a gone one is
    /// dropped and not counted), but the event NEVER enters the resume ring: it has
    /// no id, so a reconnecting client can neither be replayed it nor resume after
    /// it. `0` when nobody here is subscribed (no hub is created for it).
    pub fn broadcast_ephemeral(&self, topic: &str, payload: &[u8]) -> u32 {
        let event = StreamEvent {
            id: EPHEMERAL_EVENT_ID.to_string(),
            payload: bytes::Bytes::copy_from_slice(payload),
        };
        self.fan_out(topic, event)
    }

    /// The one fan-out: hand `event` to every live subscriber of `topic`, ring it
    /// unless it is ephemeral, and return how many subscribers accepted it.
    fn fan_out(&self, topic: &str, event: StreamEvent) -> u32 {
        let mut live = self.live.lock().unwrap();
        let Some(hub) = live.get_mut(topic) else {
            return 0; // no subscribers → nothing to buffer or deliver
        };
        let mut delivered: u32 = 0;
        hub.subscribers
            .retain_mut(|tx| match tx.try_send(event.clone()) {
                Ok(()) => {
                    delivered = delivered.saturating_add(1);
                    true
                }
                Err(err) => !err.is_disconnected(), // keep on full, drop if gone
            });
        if !event.is_ephemeral() {
            hub.recent.push_back(event);
            while hub.recent.len() > STREAM_RING {
                hub.recent.pop_front();
            }
        }
        // When the last subscriber has gone, drop the hub (and its ring): resume
        // is best-effort and only spans overlapping subscribers.
        if hub.subscribers.is_empty() {
            live.remove(topic);
        }
        delivered
    }

    /// Subscribe to this node's live feed for `topic`, replaying the buffered
    /// resume tail strictly after `after` (its `Last-Event-ID`) before the live
    /// events. See [`Messaging::subscribe`] for the full contract.
    pub fn subscribe(
        &self,
        topic: &str,
        after: Option<&str>,
    ) -> futures::stream::BoxStream<'static, StreamEvent> {
        // Bounded so a stalled SSE client can't grow memory unbounded; a full
        // buffer drops messages (at-most-once).
        let (tx, rx) = futures::channel::mpsc::channel(64);
        // Register the subscriber and snapshot the resume backlog under the same
        // lock, so no event published concurrently is missed *or* duplicated:
        // anything already in the ring is replayed; anything published after we
        // register arrives only on the live channel.
        let replay: Vec<StreamEvent> = {
            let mut live = self.live.lock().unwrap();
            let hub = live.entry(topic.to_string()).or_default();
            let replay = match after {
                Some(after) => hub
                    .recent
                    .iter()
                    .filter(|event| event.id.as_str() > after)
                    .cloned()
                    .collect(),
                None => Vec::new(),
            };
            hub.subscribers.push(tx);
            replay
        };
        if replay.is_empty() {
            rx.boxed()
        } else {
            futures::stream::iter(replay).chain(rx).boxed()
        }
    }
}

/// The **single-node** [`Messaging`]: a durable log over [`Storage`] +
/// [`kv::KvStore`] with an in-process mutex as the single-writer coordinator.
pub struct LogMessaging {
    storage: Arc<dyn Storage>,
    kv: Arc<dyn KvStore>,
    /// Serializes `claim` so a message is never leased to two consumers — the
    /// single-node coordinator (cluster/Cloudflare swap this for Raft/DO). A
    /// runtime-agnostic async mutex, held across the await points in `claim`.
    claim_lock: futures::lock::Mutex<()>,
    /// Process-local tiebreaker for message ids published within the same ms.
    seq: AtomicU64,
    /// Local live SSE-stream fan-out (at-most-once + resume ring).
    hubs: StreamHubs,
    /// Cache of topics that have ≥1 registered consumer group, so `publish` writes
    /// the retained fan-out log **only** for grouped topics (a non-grouped topic
    /// pays nothing extra). `None` until lazily loaded from the persisted
    /// group-state registry on first use.
    grouped_topics: std::sync::Mutex<Option<std::collections::HashSet<String>>>,
    /// Approximate count of inline-payload bytes currently in-flight on this node (A3/SA1): the
    /// aggregate-inline budget. Incremented when a publish inlines, decremented when an inline
    /// message is acked. Once it reaches [`INLINE_INFLIGHT_MAX_BYTES`] a publish falls back to the
    /// object-store path — so a stuck consumer + small-message flood can't grow the durable index
    /// (and the Raft log/snapshots in a cluster) unbounded. Deliberately a soft guard: it only
    /// **over**-counts (a dead-lettered/purged inline record isn't decremented until acked, and a
    /// restart resets it to `0` — under-count is bounded to one budget-worth of pre-existing inline),
    /// and over-counting is the SAFE direction (it just falls back to object storage sooner).
    inline_inflight_bytes: std::sync::atomic::AtomicUsize,
    /// The aggregate-inline budget in bytes (default [`INLINE_INFLIGHT_MAX_BYTES`]); a publish inlines
    /// only while `inline_inflight_bytes` stays under it, else falls back to object storage. Tunable
    /// via [`with_inline_budget`](Self::with_inline_budget).
    inline_budget_bytes: usize,
    /// Group-commit (A2), runtime-agnostic (no spawned task — core uses `futures`, not `tokio`):
    /// a publisher pushes its index ops here, then takes [`commit_gate`](Self::commit_gate); whoever
    /// holds the gate drains this queue and commits everyone's ops in ONE `write_batch`, signalling
    /// each. Self-bounding — every pusher is also a gate-waiter, so the queue never holds more than
    /// the number of concurrent publishers.
    commit_queue: std::sync::Mutex<Vec<PublishJob>>,
    /// The group-commit gate (A2): the single durable-flush turn. Held only across the drain +
    /// `write_batch`, so publishers that pile up during a flush coalesce into the next batch.
    commit_gate: futures::lock::Mutex<()>,
    /// **Relaxed-publish-durability COUNT budget** (operator opt-in): the maximum number of published
    /// messages that may be acked on the in-memory memtable insert (via
    /// [`KvStore::write_batch_relaxed`]) BEFORE a durable checkpoint is forced. **`0` (the default) ==
    /// strong durability** — every publish awaits the durable flush, byte-for-byte the original
    /// behavior. `N > 0` fast-acks up to N messages, then the next commit is a durable `write_batch`
    /// that flushes the whole WAL buffer and resets the counter.
    ///
    /// This is the COUNT half of a JetStream-style **count + time** pairing. The TIME half is the
    /// store's own `flush_interval` (SlateDB's `max_flush_interval`, ~5ms in a boatramp deploy — vs
    /// JetStream's 2s): the background WAL-flush timer persists every buffered write within one
    /// interval *regardless* of publish activity, so a slow trickle can't leave a message un-durable
    /// longer than `flush_interval`. So the un-durable (crash-loss) window is bounded by BOTH — at
    /// most `N` messages AND at most one `flush_interval` of time, whichever comes first. The count
    /// checkpoint is the burst/memory backstop (bounding the un-durable *set* when publishes outpace
    /// the timer); the flush interval is the steady-state time bound. Publish path ONLY (ack/claim/
    /// dead-letter always durable). Set via [`with_max_unflushed`](Self::with_max_unflushed).
    max_unflushed: usize,
    /// Messages committed via the relaxed path since the last durable checkpoint (only ever non-zero
    /// when `max_unflushed > 0`). The group-commit leader reads+updates it under the commit gate, so
    /// it needs no stronger ordering than `Relaxed`.
    unflushed: std::sync::atomic::AtomicUsize,
    /// Per-topic operator policy cache (Feature A, v0.4.24): the publish hot path resolves a topic's
    /// [`TopicPolicy`] from here instead of KV-reading every publish. Populated lazily on first
    /// resolve (a KV read of [`mqpolicy_key`]), INVALIDATED on [`set_topic_policy`]. `None` value ==
    /// "resolved: no policy" (a negative cache entry — an uncapped topic is not re-read every publish).
    policy_cache: std::sync::Mutex<HashMap<String, Option<TopicPolicy>>>,
    /// Per-node per-topic publish **token bucket** (Feature B `max_rate_per_sec`, best-effort): the
    /// live `(tokens, last_refill_ms)` per rate-capped topic, refilled at the topic's configured rate.
    /// Only touched when a topic actually sets a rate cap, so an uncapped topic pays nothing.
    rate_buckets: std::sync::Mutex<HashMap<String, TokenBucket>>,
    /// The ephemeral-publish limits (payload cap, default per-topic and node-wide rates).
    ephemeral: EphemeralGovernor,
    /// The fast-path delivery **wake** (event-driven delivery, Part A #2): fired AFTER a publish /
    /// nack-to-now durably commits (B12) so the drainer re-checks the ready-set promptly. Lossy — a
    /// missed pulse only costs latency (the durable ready-set + safety-net are the authority).
    wake: Wake,
    /// Unix-ms this node last completed a full [`rebuild_ready_set`](Messaging::rebuild_ready_set)
    /// pass, for the `last_rebuild_age_ms` delivery stat (B14). `0` = not yet rebuilt since start.
    last_rebuild_ms: AtomicU64,
}

/// A per-node per-topic token bucket for the best-effort publish rate cap (Feature B). Refills at
/// `max_rate_per_sec` tokens/sec (capped at the burst = the rate), draining one token per message.
#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    /// Available tokens (fractional refill accumulates across sub-second calls).
    tokens: f64,
    /// Unix-ms of the last refill, used to compute elapsed time on the next draw.
    last_refill_ms: u64,
}

/// How long a grouped topic retains a message (its log + payload) before the
/// retention sweep's TTL backstop reclaims it, derived from the millis embedded
/// in the id. A group must consume within this window; a slow/absent group loses
/// aged-out messages (bounded retention, like Kafka's `retention.ms`). Shared by
/// the single-node sweep and the cluster state machine.
pub const GROUP_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

/// Parse the leading unix-millis out of a message id (`{013 millis}-{...}`) — the
/// retention TTL's age source, shared across coordinators.
pub fn id_millis(id: &str) -> u64 {
    id.split('-')
        .next()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0)
}

impl LogMessaging {
    /// Build over the given blob + KV backends.
    pub fn new(storage: Arc<dyn Storage>, kv: Arc<dyn KvStore>) -> Self {
        Self {
            storage,
            kv,
            claim_lock: futures::lock::Mutex::new(()),
            seq: AtomicU64::new(0),
            hubs: StreamHubs::new(),
            grouped_topics: std::sync::Mutex::new(None),
            inline_inflight_bytes: std::sync::atomic::AtomicUsize::new(0),
            inline_budget_bytes: INLINE_INFLIGHT_MAX_BYTES,
            commit_queue: std::sync::Mutex::new(Vec::new()),
            commit_gate: futures::lock::Mutex::new(()),
            wake: Wake::new(),
            last_rebuild_ms: AtomicU64::new(0),
            max_unflushed: 0, // strong durability by default (== the original always-await-flush path)
            unflushed: std::sync::atomic::AtomicUsize::new(0),
            policy_cache: std::sync::Mutex::new(HashMap::new()),
            rate_buckets: std::sync::Mutex::new(HashMap::new()),
            ephemeral: EphemeralGovernor::new(EphemeralLimits::default()),
        }
    }

    /// Set the node's [`EphemeralLimits`] (defaults otherwise).
    #[must_use]
    pub fn with_ephemeral_limits(self, limits: EphemeralLimits) -> Self {
        self.ephemeral.set_limits(limits);
        self
    }

    /// Opt into **relaxed publish durability** with an un-flushed budget of `max` messages (operator
    /// choice; `0` keeps the strong default). When `max > 0`, publishes ack on the memtable insert up
    /// to `max` messages, then a durable checkpoint flushes the WAL buffer — bounding the
    /// process-crash loss window to at most `max` acked-but-unflushed messages. See
    /// [`max_unflushed`](Self::max_unflushed). A weaker guarantee than the strong default; the caller
    /// (node config) is responsible for the operator opt-in + the startup warning.
    #[must_use]
    pub fn with_max_unflushed(mut self, max: usize) -> Self {
        self.max_unflushed = max;
        self
    }

    /// Resolve `topic`'s operator [`TopicPolicy`] (Feature A), serving from the in-memory cache and
    /// lazily loading (a single KV read of [`mqpolicy_key`]) on a miss. A `None` result is cached as
    /// a negative entry, so an uncapped topic is NOT KV-read on every publish. A KV-read error
    /// propagates (the publish path fails closed — never silently treats an unreadable policy as
    /// "no cap").
    async fn resolve_policy(&self, topic: &str) -> Result<Option<TopicPolicy>, MessagingError> {
        {
            let cache = self.policy_cache.lock().unwrap();
            if let Some(hit) = cache.get(topic) {
                return Ok(hit.clone());
            }
        }
        let policy = match self
            .kv
            .get(&mqpolicy_key(topic))
            .await
            .map_err(MessagingError::backend)?
        {
            Some(raw) => Some(
                serde_json::from_slice::<TopicPolicy>(&raw)
                    .map_err(|e| MessagingError::Decode(e.to_string()))?,
            ),
            None => None,
        };
        self.policy_cache
            .lock()
            .unwrap()
            .insert(topic.to_string(), policy.clone());
        Ok(policy)
    }

    /// Enforce a resolved [`TopicPolicy`] against a publish of `n` messages onto `topic` (Feature B),
    /// BEFORE anything is enqueued. Fail-closed in order: (1) `max_depth` — reject with
    /// [`MessagingError::DepthExceeded`] if the current backlog is already at the cap (only queried
    /// when a cap is set, so an uncapped topic never calls `backlog`); (2) `max_rate_per_sec` — a
    /// per-node token bucket, reject with [`MessagingError::RateExceeded`] if `n` tokens aren't
    /// available. A `None`/absent policy is a no-op (the fast path — the caller only calls this when
    /// `resolve_policy` returned `Some`).
    async fn enforce_publish_policy(
        &self,
        topic: &str,
        policy: &TopicPolicy,
        n: usize,
    ) -> Result<(), MessagingError> {
        // 1) Depth (fail-closed). Only touch `backlog` when a cap is actually configured — an
        //    uncapped topic pays ZERO added cost (the hot-path requirement).
        if let Some(max_depth) = policy.max_depth {
            let backlog = self.backlog(topic).await?;
            if backlog >= max_depth {
                return Err(MessagingError::DepthExceeded(topic.to_string()));
            }
        }
        // 2) Rate (best-effort, per-node token bucket). A whole batch draws `n` tokens at once, so a
        //    publish_batch is gated as one unit (simple + fail-closed): if the batch doesn't fit the
        //    remaining budget, the whole publish is rejected and nothing is enqueued.
        if let Some(rate) = policy.max_rate_per_sec
            && !self.try_take_tokens(topic, rate, n)
        {
            return Err(MessagingError::RateExceeded(topic.to_string()));
        }
        Ok(())
    }

    /// The admission gate for an **ephemeral** publish, in order: the payload cap; the topic's own
    /// policy rate (the bucket a durable publish draws on) or, when the policy sets none, the
    /// default per-topic ephemeral rate; then the node-wide ephemeral rate. The topic's depth cap
    /// does not apply — it guards the stored backlog, which an ephemeral publish never adds to.
    async fn enforce_ephemeral_policy(
        &self,
        topic: &str,
        payload_len: usize,
    ) -> Result<(), MessagingError> {
        // An oversized payload is refused before the policy is even resolved.
        self.ephemeral.check_payload(topic, payload_len)?;
        let policy_rate = self
            .resolve_policy(topic)
            .await?
            .and_then(|p| p.max_rate_per_sec);
        self.ephemeral
            .admit(topic, payload_len, policy_rate, |rate| {
                self.try_take_tokens(topic, rate, 1)
            })
    }

    /// Resolve `topic`'s policy (cached), enforce depth/rate for `n` messages (Feature B, fail-closed
    /// — nothing is enqueued on a breach), and return the effective relaxed-durability budget for the
    /// publish (Feature C): the topic override, else the node default. The shared front half of every
    /// publish variant. `None` policy (the common case) skips enforcement and yields the node default.
    async fn enforce_and_resolve_budget(
        &self,
        topic: &str,
        n: usize,
    ) -> Result<usize, MessagingError> {
        match self.resolve_policy(topic).await? {
            Some(p) => {
                self.enforce_publish_policy(topic, &p, n).await?;
                Ok(p.max_unflushed.unwrap_or(self.max_unflushed))
            }
            None => Ok(self.max_unflushed),
        }
    }

    /// Draw `n` tokens from `topic`'s per-node bucket, refilling at `rate` tokens/sec since the last
    /// draw (burst capped at `rate`). Returns whether the draw succeeded. A fresh bucket starts full
    /// (`rate` tokens), so the first burst up to the rate is admitted. Best-effort, per-node.
    fn try_take_tokens(&self, topic: &str, rate: u32, n: usize) -> bool {
        let now = now_unix_ms();
        let cap = f64::from(rate);
        let mut buckets = self.rate_buckets.lock().unwrap();
        let bucket = buckets.entry(topic.to_string()).or_insert(TokenBucket {
            tokens: cap,
            last_refill_ms: now,
        });
        // Refill for the elapsed time (fractional), clamped to the burst cap.
        let elapsed_ms = now.saturating_sub(bucket.last_refill_ms);
        if elapsed_ms > 0 {
            bucket.tokens = (bucket.tokens + (elapsed_ms as f64) * cap / 1000.0).min(cap);
            bucket.last_refill_ms = now;
        }
        let need = n as f64;
        if bucket.tokens >= need {
            bucket.tokens -= need;
            true
        } else {
            false
        }
    }

    /// Group-commit a publisher's index ops (A2): push the job, take the gate, and — as whoever holds
    /// the gate — drain the queue and commit EVERYONE's ops in one `write_batch`, signalling each.
    /// A publisher that pushed but was flushed by an earlier gate-holder simply finds its one-shot
    /// already resolved. Returns only after this job's group is durably committed (at-least-once); a
    /// failed group commit fails every member (no partial success). Runtime-agnostic: no spawned task.
    async fn group_commit(
        &self,
        ops: Vec<WriteOp>,
        msgs: usize,
        max_unflushed: usize,
    ) -> Result<(), MessagingError> {
        use futures::future::{Either, select};
        let (done_tx, mut done_rx) = futures::channel::oneshot::channel();
        self.commit_queue.lock().unwrap().push(PublishJob {
            ops,
            msgs,
            max_unflushed,
            done: done_tx,
        });
        // Become the LEADER only if the commit gate is free; otherwise our just-pushed job is
        // committed by the current leader's drain loop (which re-checks the queue until empty), so a
        // waiter does NOT serialize through the gate — it simply awaits its durable ack. THIS is what
        // lets concurrent publishes coalesce in steady state: while one leader's flush is in flight,
        // every other publisher's job piles up in the queue and the next drain commits them all in one
        // `write_batch`. The `select` closes the only stranding race — a publisher either wins the gate
        // (becoming leader and committing its own job) or its `done` fires first (a leader committed
        // it); it can never both-miss.
        let gate = self.commit_gate.lock();
        futures::pin_mut!(gate);
        match select(gate, &mut done_rx).await {
            // The current leader durably committed our job while we waited — done.
            Either::Right((res, _gate)) => {
                return res
                    .map_err(|_| MessagingError::backend("group-commit dropped before durable"))?;
            }
            // We hold the gate: drain + commit in a loop until the queue is empty, so a job pushed
            // during our flush (even after a prior empty check) is never stranded. Our OWN job is in
            // the queue (or a prior leader already committed it), so it is durable by the time we
            // release; we then read our outcome from `done_rx` below.
            Either::Left((_turn, _done)) => loop {
                let batch: Vec<PublishJob> = {
                    let mut q = self.commit_queue.lock().unwrap();
                    if q.is_empty() {
                        break;
                    }
                    // Bound the drain on OPS, not jobs (a batch job carries many ops) — else one turn
                    // could build an unbounded `write_batch`. Always take ≥1 so an oversized single
                    // batch (host-bounded by PUBLISH_BATCH_MAX) still makes progress.
                    let mut n = 0;
                    let mut op_count = 0;
                    while n < q.len() {
                        if n > 0 && op_count + q[n].ops.len() > GROUP_COMMIT_MAX {
                            break;
                        }
                        op_count += q[n].ops.len();
                        n += 1;
                    }
                    q.drain(..n).collect()
                };
                let mut all_ops = Vec::new();
                let mut dones = Vec::with_capacity(batch.len());
                let mut msgs = 0usize;
                // Feature C: the effective relaxed-durability budget for this coalesced batch is the
                // MINIMUM `max_unflushed` across its jobs — a strong (0) topic anywhere forces the
                // whole batch durable (the safe over-approximation). `usize::MAX` is the identity for
                // `min`; a non-empty drain always lowers it to a real per-job budget.
                let mut batch_max_unflushed = usize::MAX;
                for mut job in batch {
                    all_ops.append(&mut job.ops);
                    msgs += job.msgs;
                    batch_max_unflushed = batch_max_unflushed.min(job.max_unflushed);
                    dones.push(job.done);
                }
                let outcome = self.commit_group(all_ops, msgs, batch_max_unflushed).await;
                for done in dones {
                    // A dropped receiver (cancelled publisher) is harmless — the message is still
                    // durably committed; at-least-once/redelivery is unaffected.
                    let _ = done.send(outcome.clone());
                }
            },
        }
        // We were the leader; our own job was committed in the drain loop above (or by a prior leader
        // before we acquired the gate). Read the outcome our commit recorded.
        done_rx
            .await
            .map_err(|_| MessagingError::backend("group-commit dropped before durable"))?
    }

    /// Durably commit one drained group of `msgs` messages, honoring the relaxed-durability budget.
    ///
    /// `max_unflushed` is the **effective** budget for this coalesced batch — the MINIMUM across the
    /// drained jobs' resolved per-topic budgets (Feature C), which the node default (0 == strong)
    /// when no topic overrides it. With `max_unflushed == 0` the `prior + msgs <= 0` guard is never
    /// true for a non-empty group, so this ALWAYS takes the durable `write_batch` branch —
    /// byte-for-byte the strong path (the owner's `budget-0 == strong` invariant, now per-batch).
    /// With `max_unflushed > 0` it fast-acks via `write_batch_relaxed` while the running un-flushed
    /// count stays within budget, and forces a durable `write_batch` checkpoint the moment admitting
    /// this group would exceed it. A durable `write_batch` flushes SlateDB's whole WAL buffer (every
    /// prior relaxed write with it), so the checkpoint truly drains the un-durable set — hence the
    /// node-wide `unflushed` counter resets to 0. The counter is only touched on the success path (a
    /// failed commit leaves it unchanged; the caller fails the whole group).
    async fn commit_group(
        &self,
        ops: Vec<WriteOp>,
        msgs: usize,
        max_unflushed: usize,
    ) -> Result<(), MessagingError> {
        use std::sync::atomic::Ordering;
        let prior = self.unflushed.load(Ordering::Relaxed);
        if prior + msgs <= max_unflushed {
            // Under budget (only reachable when max_unflushed > 0): fast-ack on the memtable insert.
            self.kv
                .write_batch_relaxed(ops)
                .await
                .map_err(MessagingError::backend)?;
            self.unflushed.fetch_add(msgs, Ordering::Relaxed);
        } else {
            // Durable checkpoint (and the ONLY branch when max_unflushed == 0): await the WAL flush,
            // which persists every buffered relaxed write too — so the un-durable set is now empty.
            self.kv
                .write_batch(ops)
                .await
                .map_err(MessagingError::backend)?;
            self.unflushed.store(0, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Set the aggregate-inline byte budget (SA1) — the total inline-payload bytes this node keeps
    /// in-flight before publishes fall back to object storage. Defaults to
    /// [`INLINE_INFLIGHT_MAX_BYTES`]; lower it on a memory-tight node (or in tests).
    #[must_use]
    pub fn with_inline_budget(mut self, bytes: usize) -> Self {
        self.inline_budget_bytes = bytes;
        self
    }

    /// Signal that work became ready, AFTER a publish (or nack-to-now) durably committed its
    /// ready-set marker (B12): fire the lossy in-process wake so the drainer re-checks the ready-set
    /// promptly. The marker is durable before this, so a woken drainer always finds it; a
    /// dropped/coalesced wake is harmless (the safety-net still delivers). The prune-vs-publish race
    /// (B4) is closed in `claim` itself (it re-verifies emptiness while holding the publish
    /// commit-gate), NOT by any signal here.
    fn signal_ready(&self) {
        self.wake.notify();
    }

    /// Whether `topic` has ≥1 registered consumer group (so `publish` retains the
    /// fan-out log/payload + advances the `logmax` gate). Loads the set once from
    /// the persisted group-state registry (`mqgstate/…`) so it survives a restart,
    /// then serves from memory.
    async fn topic_has_groups(&self, topic: &str) -> bool {
        {
            let cache = self.grouped_topics.lock().unwrap();
            if let Some(set) = cache.as_ref() {
                return set.contains(topic);
            }
        }
        // Not loaded yet: scan every group state once and extract its topic.
        let keys = self.kv.list_prefix("mqgstate/").await.unwrap_or_default();
        let mut set = std::collections::HashSet::new();
        for key in keys {
            // `mqgstate/{topic}/{group}` → topic is everything between the first
            // and last `/`.
            if let Some(rest) = key.strip_prefix("mqgstate/")
                && let Some(slash) = rest.rfind('/')
            {
                set.insert(rest[..slash].to_string());
            }
        }
        let has = set.contains(topic);
        *self.grouped_topics.lock().unwrap() = Some(set);
        has
    }

    /// Build one message's durable INDEX ops, performing any object-store payload write FIRST
    /// (payload-first ordering: a committed record never references a missing payload). Shared by
    /// [`publish_ctx`](Self::publish_ctx) (single) and [`publish_batch_ctx`](Self::publish_batch_ctx)
    /// (A4 batch) so both take the identical A3-inline / SA1-budget / grouped-retain decisions.
    /// Returns the minted id (for the post-commit broadcast) + the ops the caller's group-commit will
    /// durably commit. The SA1 inline-budget `fetch_add` happens here; if the caller then fails to
    /// commit, the budget over-counts — the documented safe direction (falls back to object storage
    /// sooner), and a restart resets it.
    async fn build_publish_ops(
        &self,
        topic: &str,
        payload: &[u8],
        signed_context: Option<&str>,
        not_before_ms: u64,
        expires_at_ms: u64,
        priority: u8,
    ) -> Result<(String, Vec<WriteOp>), MessagingError> {
        let id = format!(
            "{:013}-{:016x}",
            now_unix_ms(),
            self.seq.fetch_add(1, Ordering::Relaxed)
        );
        let retain = self.topic_has_groups(topic).await;
        // A3 — inline a small work-queue payload IN the index record: it is then written in the one
        // batch below (no object-store round-trip) and read straight off the record at claim. Only
        // for the work-queue (a retained/grouped topic keeps the shared object-store copy every group
        // reads) and only up to `INLINE_MAX` (larger payloads take the object-store path — boatramp's
        // large-blob strength). Otherwise: payload first to object storage, then the index record —
        // so the record never references a missing payload.
        // SA1: only inline while under the aggregate in-flight budget; past it, fall back to the
        // object-store path so a stuck consumer can't grow the durable index unbounded.
        let inline = !retain
            && payload.len() <= INLINE_MAX
            && self
                .inline_inflight_bytes
                .load(std::sync::atomic::Ordering::Relaxed)
                .saturating_add(payload.len())
                <= self.inline_budget_bytes;
        if inline {
            self.inline_inflight_bytes
                .fetch_add(payload.len(), std::sync::atomic::Ordering::Relaxed);
        }
        if !inline {
            let bytes = bytes::Bytes::copy_from_slice(payload);
            let body = futures::stream::once(async move { Ok(bytes) }).boxed();
            self.storage
                .put(&payload_key(topic, &id), body, PutMeta::default())
                .await
                .map_err(MessagingError::backend)?;
        }
        // Coalesce this publish's INDEX writes into ONE durable `write_batch` (A1): the meta record
        // (carrying an inlined payload when A3 applies), and — on a grouped topic — the retained-log
        // marker + the `logmax` gate advance, in a single flush instead of 2–4 separate awaited puts.
        // The durable signed-context (R1) rides on the meta record, deleted with it on ack/dead-letter.
        let mut ops: Vec<WriteOp> = Vec::with_capacity(3);
        let mut record = Record::fresh(signed_context.map(str::to_owned));
        // Delivery-mode delay (P2): a not-before in the future rides the lease field — attempts stay 0,
        // so a claim before then skips it (leased) and after then delivers it as the first attempt.
        record.lease_until_ms = not_before_ms;
        // Delivery-mode TTL (P2): 0 = no expiry; else the absolute time after which claim dead-letters it.
        record.expires_at_ms = expires_at_ms;
        // Delivery-mode priority (P2): 0 = normal; higher leases first (ties FIFO by id).
        record.priority = priority;
        if inline {
            record.inline = Some(payload.to_vec());
        }
        ops.push(WriteOp::Put(
            meta_key(topic, &id),
            serde_json::to_vec(&record).map_err(MessagingError::backend)?,
        ));
        // Event-driven delivery (B1): flag the topic as having claimable work IN THE SAME durable
        // `write_batch` as the index record above — the ready-set can never diverge from the index it
        // describes, and this folds into the existing group-commit with no extra round-trip. The
        // marker is per-topic (B5): one entry however many lanes (work-queue + groups) the topic has;
        // the drainer probes them all. A future not-before (delivery-mode delay) still adds the
        // marker — the message IS claimable-eventually and the drainer's due-heap + a cheap empty
        // claim handle the "not yet" case (over-flagging costs one empty claim, never a lost message).
        ops.push(WriteOp::Put(ready_key(topic), Vec::new()));
        // Grouped (fan-out) topics keep a **retained** copy of the payload + an append-only log
        // entry, so each group consumes on its own high-water long after the work-queue ack would
        // have deleted it, and advance the per-topic `logmax` gate marker (so an idle group's claim
        // early-returns without a scan). Only paid on topics with a registered group.
        if retain {
            let bytes = bytes::Bytes::copy_from_slice(payload);
            let body = futures::stream::once(async move { Ok(bytes) }).boxed();
            self.storage
                .put(&gpayload_key(topic, &id), body, PutMeta::default())
                .await
                .map_err(MessagingError::backend)?;
            ops.push(WriteOp::Put(glog_key(topic, &id), Vec::new()));
            // Advance the gate to the max id seen — never backward, so two concurrent same-ms
            // publishes can't leave it below a retained id (which would wrongly close the gate on
            // the higher one).
            let cur = self
                .kv
                .get(&logmax_key(topic))
                .await
                .map_err(MessagingError::backend)?
                .map(|v| String::from_utf8_lossy(&v).into_owned())
                .unwrap_or_default();
            if id.as_str() > cur.as_str() {
                ops.push(WriteOp::Put(logmax_key(topic), id.clone().into_bytes()));
            }
        }
        Ok((id, ops))
    }

    /// Mark `topic` as grouped in the in-memory cache (called when a group first
    /// registers), so subsequent publishes retain its fan-out log.
    fn mark_grouped(&self, topic: &str) {
        let mut cache = self.grouped_topics.lock().unwrap();
        cache
            .get_or_insert_with(std::collections::HashSet::new)
            .insert(topic.to_string());
    }

    async fn read_payload(&self, topic: &str, id: &str) -> Result<Vec<u8>, MessagingError> {
        self.read_storage(&payload_key(topic, id)).await
    }

    /// Read a retained fan-out payload (the grouped-consumer store).
    async fn read_gpayload(&self, topic: &str, id: &str) -> Result<Vec<u8>, MessagingError> {
        self.read_storage(&gpayload_key(topic, id)).await
    }

    /// Best-effort read of a message's durable signed-context envelope from its index record
    /// (the grouped fan-out path has no per-message record of its own, so it re-reads the shared
    /// index record). Any miss (record gone, decode error) ⇒ `None`, so the consumer's
    /// `signed_context` source simply fails closed rather than erroring the whole claim.
    ///
    /// Caveat (fail-closed, not a breach): if the *same* topic is also drained by the default
    /// work-queue, a work-queue `ack` deletes the shared index record, after which a grouped
    /// consumer's `read_ctx` misses and that delivery carries no context (its "own" op then fails
    /// closed). A `signed_context` grouped consumer should therefore not share a topic with a
    /// work-queue drain — use a dedicated `bus:<topic>` per group.
    async fn read_ctx(&self, topic: &str, id: &str) -> Option<String> {
        let raw = self.kv.get(&meta_key(topic, id)).await.ok()??;
        let record: Record = serde_json::from_slice(&raw).ok()?;
        record.signed_context
    }

    async fn read_storage(&self, key: &str) -> Result<Vec<u8>, MessagingError> {
        let object = self
            .storage
            .get(key)
            .await
            .map_err(MessagingError::backend)?;
        let mut body = object.body;
        let mut buf = Vec::new();
        while let Some(chunk) = body.next().await {
            buf.extend_from_slice(&chunk.map_err(MessagingError::backend)?);
        }
        Ok(buf)
    }

    /// Count KV keys that are *direct* children of `prefix` (the id segment has
    /// no further `/`), so a parent topic's count never includes its subtopics —
    /// the same scoping rule `claim` uses.
    async fn count_direct(&self, prefix: &str) -> Result<usize, MessagingError> {
        let keys = self
            .kv
            .list_prefix(prefix)
            .await
            .map_err(MessagingError::backend)?;
        Ok(keys.iter().filter(|k| is_direct_child(k, prefix)).count())
    }

    /// Read every dead-letter on `topic` as [`DeadLetter`] METADATA (no payload) across BOTH lanes —
    /// the work-queue (`mqdead/{topic}/{id}`) and every consumer group (`mqgd/{topic}/{group}/{id}`) —
    /// ordered by id. The shared read path behind `list`/`redrive_filtered`/`discard` (P1 selective
    /// DLQ). Payloads are loaded lazily by `show_dead_letter`, so a large DLQ lists cheaply.
    async fn collect_dead_letters(&self, topic: &str) -> Result<Vec<DeadLetter>, MessagingError> {
        let mut out = Vec::new();
        // Work-queue lane.
        let wq_prefix = dead_prefix(topic);
        for key in self
            .kv
            .list_prefix(&wq_prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &wq_prefix) {
                continue;
            }
            let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)? else {
                continue;
            };
            let record: Record =
                serde_json::from_slice(&raw).map_err(|e| MessagingError::Decode(e.to_string()))?;
            out.push(DeadLetter {
                id: key[wq_prefix.len()..].to_string(),
                group: String::new(),
                attempts: record.attempts,
                last_error: record.last_error,
                signed_context: record.signed_context,
                payload: None,
            });
        }
        // Grouped lanes (every group).
        let gprefix = gdead_topic_prefix(topic);
        for key in self
            .kv
            .list_prefix(&gprefix)
            .await
            .map_err(MessagingError::backend)?
        {
            let Some((group, id)) = split_group_id(&key[gprefix.len()..]) else {
                continue;
            };
            let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)? else {
                continue;
            };
            let record: Record =
                serde_json::from_slice(&raw).map_err(|e| MessagingError::Decode(e.to_string()))?;
            out.push(DeadLetter {
                id: id.to_string(),
                group: group.to_string(),
                attempts: record.attempts,
                last_error: record.last_error,
                signed_context: record.signed_context,
                payload: None,
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// The per-topic `logmax` gate marker: the id of the last message published
    /// to a grouped topic (`""` if none yet). Both the backlog gate and a
    /// `latest`-start group's initial high-water read this — one O(1) `get`.
    async fn read_logmax(&self, topic: &str) -> Result<String, MessagingError> {
        Ok(self
            .kv
            .get(&logmax_key(topic))
            .await
            .map_err(MessagingError::backend)?
            .map(|raw| String::from_utf8_lossy(&raw).into_owned())
            .unwrap_or_default())
    }

    /// Persist a group's compact state.
    async fn put_group_state(
        &self,
        topic: &str,
        group: &str,
        state: &GroupState,
    ) -> Result<(), MessagingError> {
        let json = serde_json::to_vec(state).map_err(MessagingError::backend)?;
        self.kv
            .put(&gstate_key(topic, group), json)
            .await
            .map_err(MessagingError::backend)
    }

    /// Load a group's compact state, if it is registered.
    async fn get_group_state(
        &self,
        topic: &str,
        group: &str,
    ) -> Result<Option<GroupState>, MessagingError> {
        let Some(raw) = self
            .kv
            .get(&gstate_key(topic, group))
            .await
            .map_err(MessagingError::backend)?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| MessagingError::Decode(e.to_string()))
    }

    /// Collect up to `limit` **new** log ids strictly after `after` (direct
    /// children only — subtopics sharing the prefix are skipped), oldest-first.
    /// A bounded, resumable range scan (`KvStore::list_from`): O(`limit`) on an
    /// ordered backend, not O(retained log). This is what makes a grouped claim
    /// cost O(batch + in-flight), independent of the backlog size.
    async fn log_ids_after(
        &self,
        topic: &str,
        after: &str,
        limit: usize,
    ) -> Result<Vec<String>, MessagingError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let prefix = glog_prefix(topic);
        let mut out = Vec::new();
        let mut cursor = after.to_string();
        loop {
            let batch = self
                .kv
                .list_from(&prefix, &cursor, limit)
                .await
                .map_err(MessagingError::backend)?;
            let Some(last) = batch.last().cloned() else {
                break; // scan exhausted
            };
            let scanned = batch.len();
            for key in batch {
                if is_direct_child(&key, &prefix) {
                    out.push(key[prefix.len()..].to_string());
                    if out.len() >= limit {
                        return Ok(out);
                    }
                }
            }
            // Advance past the last key we saw; stop once the backend returned a
            // short page (nothing more to scan).
            cursor = last[prefix.len()..].to_string();
            if scanned < limit {
                break;
            }
        }
        Ok(out)
    }

    /// Move a never-claimed work-queue record to the DLQ, preserving its payload + signed-context
    /// (redrivable) and stamping `reason` — the retention-sweep (v0.77.0) analog of the claim-path
    /// dead-letter move, for a record that no consumer will ever claim. Idempotent (a raced/absent
    /// record is a no-op). A non-inlined payload stays at its shared `payload_key` (same id) and is
    /// reachable from the DLQ record, exactly as the claim-path move leaves it.
    async fn dead_letter_work_record(
        &self,
        topic: &str,
        id: &str,
        reason: &str,
    ) -> Result<(), MessagingError> {
        let mkey = meta_key(topic, id);
        let Some(raw) = self.kv.get(&mkey).await.map_err(MessagingError::backend)? else {
            return Ok(());
        };
        let mut record: Record = serde_json::from_slice(&raw).map_err(MessagingError::backend)?;
        record.last_error = Some(sanitize_reason(reason));
        record.lease_until_ms = 0;
        let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
        self.kv
            .put(&dead_key(topic, id), json)
            .await
            .map_err(MessagingError::backend)?;
        self.kv
            .delete(&mkey)
            .await
            .map_err(MessagingError::backend)?;
        Ok(())
    }

    /// Hard-drop one work-queue record (payload + index) from the live `mq/` lane (`dead = false`) or
    /// the `mqdead/` DLQ (`dead = true`) — the size-axis reclaim (v0.77.0). Mirrors the per-record
    /// disposal in `purge_work_queue` / `purge_dead_letters`: release the SA1 inline budget for an
    /// inlined payload (saturating), else delete the object-store payload, then drop the index key.
    async fn drop_work_record(
        &self,
        topic: &str,
        id: &str,
        dead: bool,
        inline_len: Option<usize>,
    ) -> Result<(), MessagingError> {
        match inline_len {
            Some(len) => {
                let _ = self.inline_inflight_bytes.try_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |v| Some(v.saturating_sub(len)),
                );
            }
            None => {
                let _ = self.storage.delete(&payload_key(topic, id)).await;
            }
        }
        let key = if dead {
            dead_key(topic, id)
        } else {
            meta_key(topic, id)
        };
        self.kv
            .delete(&key)
            .await
            .map_err(MessagingError::backend)?;
        Ok(())
    }

    /// **Retention sweep** for a grouped topic — a *separate* periodic action,
    /// deliberately **not** on the hot claim path. Reclaims every retained log
    /// entry + payload that **no** registered group still needs, with the id's
    /// embedded age as a secondary TTL backstop so an abandoned group can't pin
    /// the log forever. Returns the number of messages reclaimed.
    ///
    /// A group still needs message `id` iff it is in that group's `in_flight`
    /// (leased, unacked) **or** `id > hwm` (future backlog it hasn't leased yet).
    /// A message below every group's high-water with no group holding it in-flight
    /// has been consumed by all and is safe to drop.
    pub async fn gc_grouped(
        &self,
        topic: &str,
        retention_ms: u64,
    ) -> Result<usize, MessagingError> {
        let _guard = self.claim_lock.lock().await;
        let now = now_unix_ms();

        // Snapshot every registered group's compact state once.
        let state_prefix = gstate_prefix(topic);
        let state_keys = self
            .kv
            .list_prefix(&state_prefix)
            .await
            .map_err(MessagingError::backend)?;
        let mut states = Vec::new();
        for key in state_keys {
            if !is_direct_child(&key, &state_prefix) {
                continue;
            }
            let group = &key[state_prefix.len()..];
            if let Some(state) = self.get_group_state(topic, group).await? {
                states.push(state);
            }
        }

        // A dead-lettered message PINS its retained payload against reclaim (any group's dead-letter
        // for this topic), so a redrive/purge always has the payload — no separate dead-letter copy
        // needed, and this is the ONE mechanism that also works cluster-side (the deterministic Raft
        // apply cannot write to object storage). Gather the dead-lettered ids across all groups once.
        let gdead_prefix = gdead_topic_prefix(topic);
        let mut dead_ids = std::collections::HashSet::new();
        for key in self
            .kv
            .list_prefix(&gdead_prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if let Some((_, id)) = split_group_id(&key[gdead_prefix.len()..]) {
                dead_ids.insert(id.to_string());
            }
        }

        let log_prefix = glog_prefix(topic);
        let log_keys = self
            .kv
            .list_prefix(&log_prefix)
            .await
            .map_err(MessagingError::backend)?;
        let mut reclaimed = 0;
        for key in log_keys {
            if !is_direct_child(&key, &log_prefix) {
                continue;
            }
            let id = &key[log_prefix.len()..];
            // A dead-lettered message's payload is pinned unconditionally (even past retention age)
            // until the dead-letter is redriven or purged — so a redrive always has its payload.
            let pinned = dead_ids.contains(id);
            let needed = grouped_message_needed(&states, id);
            let expired = id_millis(id) + retention_ms < now;
            if !pinned && (!needed || expired) {
                let _ = self.storage.delete(&gpayload_key(topic, id)).await;
                let _ = self.kv.delete(&glog_key(topic, id)).await;
                reclaimed += 1;
            }
        }
        Ok(reclaimed)
    }
}

#[async_trait]
impl Messaging for LogMessaging {
    async fn publish(&self, topic: &str, payload: &[u8]) -> Result<(), MessagingError> {
        self.publish_ctx(topic, payload, None).await
    }

    async fn publish_ctx(
        &self,
        topic: &str,
        payload: &[u8],
        signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        // Feature B/C: resolve (cached) the topic's operator policy, enforce depth/rate BEFORE
        // building anything (a breach rejects the publish with nothing enqueued), and take the
        // effective relaxed-durability budget (policy override, else node default). Most topics have
        // no policy — the fast path skips enforcement and yields the node default at zero KV cost.
        let max_unflushed = self.enforce_and_resolve_budget(topic, 1).await?;
        // Build this message's index ops (doing any object-store payload write first), then commit
        // them in one durable group-commit. Factored so `publish_batch_ctx` reuses the identical
        // A3-inline / SA1-budget / grouped-retain decisions and coalesces N messages into one commit.
        let (id, ops) = self
            .build_publish_ops(topic, payload, signed_context, 0, 0, 0)
            .await?;
        // Group-commit (A2): concurrent publishes coalesce their index writes into one durable
        // `write_batch`. Returns only after this message's group is durably committed
        // (at-least-once); a failed group fails this publish too. Payloads (object store) were
        // already written by `build_publish_ops` (payload-first), so only the index writes are here.
        self.group_commit(ops, 1, max_unflushed).await?;
        // Event-driven delivery (B12): the ready-set marker is now durable — wake the drainer so it
        // reacts promptly (bumping the publish-gen so a racing claim's prune won't clobber the marker).
        self.signal_ready();
        // Notify live SSE subscribers (best-effort, separate from the durable queue above).
        self.hubs.broadcast(topic, &id, payload);
        Ok(())
    }

    async fn publish_delayed_ctx(
        &self,
        topic: &str,
        payload: &[u8],
        delay: Duration,
        signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        // Feature B/C: enforce the topic's operator policy (depth/rate) and resolve its relaxed budget.
        let max_unflushed = self.enforce_and_resolve_budget(topic, 1).await?;
        // Delivery-mode delay (P2): initial not-before = now + delay (0 ⇒ claimable now). The message
        // is durably committed immediately; the lease field defers its first delivery.
        let not_before_ms = if delay.is_zero() {
            0
        } else {
            now_unix_ms().saturating_add(delay.as_millis() as u64)
        };
        let (id, ops) = self
            .build_publish_ops(topic, payload, signed_context, not_before_ms, 0, 0)
            .await?;
        self.group_commit(ops, 1, max_unflushed).await?;
        self.signal_ready(); // ready-set durable (B12) — wake the drainer (due-heap handles the delay)
        // A delayed message isn't live yet; still notify SSE (best-effort) so a live tail sees it.
        self.hubs.broadcast(topic, &id, payload);
        Ok(())
    }

    async fn publish_with_ttl_ctx(
        &self,
        topic: &str,
        payload: &[u8],
        ttl: Duration,
        signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        // Feature B/C: enforce the topic's operator policy (depth/rate) and resolve its relaxed budget.
        let max_unflushed = self.enforce_and_resolve_budget(topic, 1).await?;
        // Delivery-mode TTL (P2): expires_at = now + ttl (0 ⇒ no expiry). The message is durably
        // committed now; a claim after expiry dead-letters it (reason ttl-expired) instead of delivering.
        let expires_at_ms = if ttl.is_zero() {
            0
        } else {
            now_unix_ms().saturating_add(ttl.as_millis() as u64)
        };
        let (id, ops) = self
            .build_publish_ops(topic, payload, signed_context, 0, expires_at_ms, 0)
            .await?;
        self.group_commit(ops, 1, max_unflushed).await?;
        self.signal_ready(); // ready-set durable (B12) — wake the drainer
        self.hubs.broadcast(topic, &id, payload);
        Ok(())
    }

    async fn publish_with_priority_ctx(
        &self,
        topic: &str,
        payload: &[u8],
        priority: u8,
        signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        // Feature B/C: enforce the topic's operator policy (depth/rate) and resolve its relaxed budget.
        let max_unflushed = self.enforce_and_resolve_budget(topic, 1).await?;
        // Delivery-mode priority (P2): higher leases first (ties FIFO); 0 = normal. Work-queue only.
        let (id, ops) = self
            .build_publish_ops(topic, payload, signed_context, 0, 0, priority)
            .await?;
        self.group_commit(ops, 1, max_unflushed).await?;
        self.signal_ready(); // ready-set durable (B12) — wake the drainer
        self.hubs.broadcast(topic, &id, payload);
        Ok(())
    }

    fn set_ephemeral_limits(&self, limits: EphemeralLimits) {
        self.ephemeral.set_limits(limits);
    }

    async fn publish_ephemeral(&self, topic: &str, payload: &[u8]) -> Result<u32, MessagingError> {
        // The topic's operator rate limit applies exactly as for a publish; nothing is built,
        // committed, marked ready or woken — the live fan-out is the whole publish.
        self.enforce_ephemeral_policy(topic, payload.len()).await?;
        Ok(self.hubs.broadcast_ephemeral(topic, payload))
    }

    async fn publish_batch_ctx(
        &self,
        messages: &[(String, Vec<u8>)],
        signed_context: Option<&str>,
    ) -> Result<(), MessagingError> {
        if messages.is_empty() {
            return Ok(());
        }
        // Feature B/C — enforce each distinct topic's policy ONCE for the count of messages the batch
        // carries on it (fail-closed: a breach returns before we build/commit, so NOTHING in the batch
        // is enqueued — the same all-or-nothing the durable commit already gives), and resolve the
        // batch's effective relaxed-durability budget = the MINIMUM `max_unflushed` across its topics
        // (a strong topic anywhere forces the whole batch durable). Most topics have no policy, so
        // this is one cached resolve per distinct topic and no enforcement.
        let mut per_topic_count: HashMap<&str, usize> = HashMap::new();
        for (topic, _) in messages {
            *per_topic_count.entry(topic.as_str()).or_insert(0) += 1;
        }
        let mut batch_max_unflushed = usize::MAX;
        for (topic, count) in &per_topic_count {
            match self.resolve_policy(topic).await? {
                Some(p) => {
                    self.enforce_publish_policy(topic, &p, *count).await?;
                    batch_max_unflushed =
                        batch_max_unflushed.min(p.max_unflushed.unwrap_or(self.max_unflushed));
                }
                None => batch_max_unflushed = batch_max_unflushed.min(self.max_unflushed),
            }
        }
        // A4 — coalesce the WHOLE batch's index writes into ONE durable `write_batch`: build every
        // message's ops (each doing its own payload-first object-store write + A3/SA1 decision), then
        // a single `group_commit`. Fail-all: any build error returns before we commit, so no message
        // in the batch is delivered (the same all-or-nothing the single group-commit gives). Every
        // message shares the one host-minted `signed_context` (one producer principal per batch).
        let mut all_ops: Vec<WriteOp> = Vec::with_capacity(messages.len());
        let mut broadcasts: Vec<(&str, String, &[u8])> = Vec::with_capacity(messages.len());
        for (topic, payload) in messages {
            let (id, ops) = self
                .build_publish_ops(topic, payload, signed_context, 0, 0, 0)
                .await?;
            all_ops.extend(ops);
            broadcasts.push((topic.as_str(), id, payload.as_slice()));
        }
        self.group_commit(all_ops, messages.len(), batch_max_unflushed)
            .await?;
        self.signal_ready(); // the whole batch's ready markers are durable (B12) — wake the drainer once
        for (topic, id, payload) in &broadcasts {
            self.hubs.broadcast(topic, id, payload);
        }
        Ok(())
    }

    async fn claim(
        &self,
        topic: &str,
        lease: Duration,
        max_batch: usize,
        max_attempts: u32,
    ) -> Result<Vec<ClaimedMessage>, MessagingError> {
        // Flow control (P2): a paused topic delivers nothing (publish + in-flight ack/nack unaffected).
        if self.is_paused(topic).await? {
            return Ok(Vec::new());
        }
        // Single-writer: only one claim runs at a time, so a message is leased
        // to exactly one consumer (the per-process coordinator — a cluster swaps
        // this mutex for the Raft leader applying the same `plan_claim`).
        let _guard = self.claim_lock.lock().await;
        let now = now_unix_ms();
        let prefix = meta_prefix(topic);
        let keys = self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(MessagingError::backend)?;

        // Load the topic's direct-child index records, then run the shared,
        // deterministic decision over them.
        let mut records = Vec::new();
        for key in keys {
            if !is_direct_child(&key, &prefix) {
                continue; // skip sub-topics sharing the prefix
            }
            let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)? else {
                continue; // raced with an ack
            };
            let record: Record =
                serde_json::from_slice(&raw).map_err(|e| MessagingError::Decode(e.to_string()))?;
            records.push((key[prefix.len()..].to_string(), record));
        }
        let lease_ms = lease.as_millis() as u64;
        // Emptiness-after-this-claim (B4): is any record left that is CLAIMABLE now and was NOT just
        // leased/dead-lettered by this plan? If so the topic still has work (e.g. more than
        // `max_batch` were claimable) and the ready marker must stay. Computed from the same scanned
        // snapshot the plan ran over, so it is exactly this claim's serialized view. A record counts
        // as still-claimable iff its lease has expired (`<= now`) and it is under `max_attempts` (an
        // exhausted one dead-letters, not stays) — the same predicate `plan_claim` uses to lease.
        let claimable_now = |rec: &Record| -> bool {
            rec.lease_until_ms <= now
                && !(rec.expires_at_ms != 0 && rec.expires_at_ms <= now)
                && rec.attempts < max_attempts
        };
        let claimable_before = records.iter().filter(|(_, r)| claimable_now(r)).count();
        let actions = plan_claim(records, now, lease_ms, max_batch, max_attempts);

        // Collect every index mutation this claim makes into ONE durable `write_batch` (B1/B3): the
        // lease writes + dead-letter moves ride a single atomic, DURABLE commit (never the relaxed
        // path — removals/re-adds are control-plane-grade). The ready-set prune (below) rides the
        // same batch so the marker delete can never be seen without the drains that justify it.
        let mut ops: Vec<WriteOp> = Vec::new();
        let mut claimed = Vec::new();
        let mut leased = 0usize;
        for action in actions {
            match action {
                ClaimAction::Lease { id, record } => {
                    let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
                    ops.push(WriteOp::Put(meta_key(topic, &id), json));
                    // A3: an inlined payload rides the record — no object-store fetch.
                    let inline = record.inline.is_some();
                    let payload = match record.inline {
                        Some(bytes) => bytes,
                        None => self.read_payload(topic, &id).await?,
                    };
                    claimed.push(ClaimedMessage {
                        id,
                        topic: topic.to_string(),
                        payload,
                        attempts: record.attempts,
                        group: String::new(),
                        signed_context: record.signed_context,
                        inline,
                    });
                    leased += 1;
                }
                ClaimAction::DeadLetter { id, record } => {
                    // Exhausted (or TTL-expired): move the record to the dead-letter store
                    // (keep the payload), stop delivering.
                    let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
                    ops.push(WriteOp::Put(dead_key(topic, &id), json));
                    ops.push(WriteOp::Delete(meta_key(topic, &id)));
                }
            }
        }

        // Commit the lease writes + dead-letter moves FIRST, in ONE durable atomic batch (B1/B3,
        // never the relaxed path). The conditional ready-set prune is handled separately below,
        // because it must re-verify emptiness against a publish-serialized view (B4).
        if !ops.is_empty() {
            self.kv
                .write_batch(ops)
                .await
                .map_err(MessagingError::backend)?;
        }

        // B4/B5 — conditional ready-set prune, RACE-FREE. The marker is per-TOPIC and covers EVERY
        // lane (the work-queue + every consumer group), so a work-queue claim may prune it ONLY when
        // the whole topic is drained; this claim only sees the work-queue lane, so it prunes only for
        // a topic with NO groups (a grouped topic keeps its marker; the periodic rebuild prunes it
        // once ALL lanes empty — B5, a stale marker costs one cheap empty claim, never a stranding).
        //
        // The prune-vs-publish race (a publish committing its atomic `{record, marker}` batch between
        // our scan and our delete would otherwise have its just-added marker clobbered → the message
        // stranded until the next rebuild) is closed DIRECTLY by re-verifying emptiness while holding
        // the publish **commit gate**: a publish commits its record+marker only as the gate-holder in
        // `group_commit`, so while we hold `commit_gate` NO publish can make a new record/marker
        // durable. Under the gate we re-list the topic's records fresh; only if it is STILL empty do
        // we delete the marker — and we do it in the same gated window, so a publish that lands right
        // after re-adds its marker AFTER our delete (never a lost marker). Publishes to this or any
        // topic queue for the brief gated re-list (claims are serialized + far rarer than publishes),
        // then coalesce as usual. The marker stays in the publish's atomic batch (B1 intact).
        let residual_claimable = claimable_before.saturating_sub(leased);
        let wq_drained = residual_claimable == 0;
        if wq_drained && !self.topic_has_groups(topic).await {
            // Hold the publish commit-gate so no publish can commit a fresh `{record, marker}` while
            // we re-verify + delete. (Same gate `group_commit` takes to become the durable-commit
            // leader — see `LogMessaging::group_commit`.)
            let _commit = self.commit_gate.lock().await;
            let prefix = meta_prefix(topic);
            // Any live `mq/{topic}/…` record — claimable now, leased-but-pending (its lease will
            // expire → redelivery), or destined to dead-letter on its next claim — means the topic
            // still has work the drainer must revisit, so the marker must stay. Prune ONLY when the
            // work-queue is COMPLETELY empty (strictly safe: never prunes while any record exists).
            let has_any_record = self
                .kv
                .list_prefix(&prefix)
                .await
                .map_err(MessagingError::backend)?
                .iter()
                .any(|k| is_direct_child(k, &prefix));
            if !has_any_record {
                // Fresh, authoritative under the gate: the work-queue is empty and no publish can have
                // slipped a marker in. A grouped lane can't exist here (checked above). Delete durably.
                self.kv
                    .write_batch(vec![WriteOp::Delete(ready_key(topic))])
                    .await
                    .map_err(MessagingError::backend)?;
            }
        }
        Ok(claimed)
    }

    async fn claim_grouped(
        &self,
        topic: &str,
        group: &str,
        start: StartPosition,
        lease: Duration,
        max_batch: usize,
        max_attempts: u32,
    ) -> Result<Vec<ClaimedMessage>, MessagingError> {
        // The default group is the legacy work-queue (unchanged, released format).
        if group.is_empty() {
            return self.claim(topic, lease, max_batch, max_attempts).await;
        }
        // M-A: a non-empty group MUST be a single clean key segment — fail-closed before it is ever
        // composed into `gstate_key`, so a `/`-bearing group can neither collide another group's
        // per-topic keyspace nor cross the per-topic authz grain.
        check_group(group)?;
        // Flow control (P2): a paused topic delivers nothing to any group.
        if self.is_paused(topic).await? {
            return Ok(Vec::new());
        }
        let _guard = self.claim_lock.lock().await;
        let now = now_unix_ms();
        let lease_ms = lease.as_millis() as u64;

        // Load the group's compact state, or register it on first claim: `latest`
        // starts at the current max id (skip the backlog), `earliest` at `""`
        // (replay everything retained). Registering turns on publish-time retention.
        let (mut state, existed) = match self.get_group_state(topic, group).await? {
            Some(state) => (state, true),
            None => {
                self.mark_grouped(topic);
                let hwm = match start {
                    StartPosition::Latest => self.read_logmax(topic).await?,
                    StartPosition::Earliest => String::new(),
                };
                (GroupState::new(hwm), false)
            }
        };

        // Fetch the new-message candidates (log ids > hwm, up to the batch) only
        // when the gate is open — an idle caught-up group does no scan at all.
        let new_ids = if state.hwm.as_str() < self.read_logmax(topic).await?.as_str() {
            self.log_ids_after(topic, &state.hwm, max_batch).await?
        } else {
            Vec::new()
        };

        // The shared, deterministic decision advances `state` (in-flight + hwm) and
        // tells us what to deliver and what to dead-letter.
        let plan = plan_claim_grouped(&mut state, now, lease_ms, max_batch, max_attempts, &new_ids);

        // Dead-letter the exhausted ones under the group's DLQ, capturing the producer's
        // signed-context so a redriven message still resolves its tenant. The retained payload
        // (`mqgp/…`) is left in place and PINNED against the retention sweep by the dead-letter
        // record (see `gc_grouped`) — so the DLQ is inspectable/redrivable/purgeable without a
        // separate payload copy (the mechanism that also works cluster-side).
        for (id, attempts) in &plan.dead {
            let signed_context = self.read_ctx(topic, id).await;
            let record = Record {
                version: crate::SCHEMA_VERSION,
                attempts: *attempts,
                lease_until_ms: 0,
                signed_context,
                // Grouped payloads are object-store retained (pinned by this dead-letter), never inlined.
                inline: None,
                // Grouped last_error capture needs a per-in-flight reason (GroupState::InFlight) — a
                // follow-up; work-queue dead-letters carry it today (that's the poison path).
                last_error: None,
                // A dead-letter is terminal — no further expiry.
                expires_at_ms: 0,
                // Grouped is append-log-ordered; priority is a work-queue concept.
                priority: 0,
            };
            let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
            self.kv
                .put(&gdead_key(topic, group, id), json)
                .await
                .map_err(MessagingError::backend)?;
        }

        // The plan mutated `state` (in-flight + hwm) iff it leased or dead-lettered
        // anything; persist then, or when the group was just registered.
        let changed = !existed || !plan.leased.is_empty() || !plan.dead.is_empty();

        // Deliver each leased id, fetching its retained payload. A payload that is
        // unexpectedly absent (a publish still landing, or reclaimed) is simply not
        // delivered this round — the id stays leased and redelivers on lease expiry.
        let mut claimed = Vec::new();
        for (id, attempts) in plan.leased {
            match self.read_gpayload(topic, &id).await {
                Ok(payload) => {
                    let signed_context = self.read_ctx(topic, &id).await;
                    claimed.push(ClaimedMessage {
                        id,
                        topic: topic.to_string(),
                        payload,
                        attempts,
                        group: group.to_string(),
                        signed_context,
                        // Grouped/fan-out payloads are always object-store retained, never inlined.
                        inline: false,
                    });
                }
                Err(_) => continue,
            }
        }

        if changed {
            self.put_group_state(topic, group, &state).await?;
        }
        Ok(claimed)
    }

    async fn ack(&self, msg: &ClaimedMessage) -> Result<(), MessagingError> {
        // A grouped ack drops only *this group's* in-flight entry; the retained
        // payload stays for the other groups (the retention sweep reclaims it once
        // every group has passed it). Serialized with `claim` — both mutate the
        // single compact group-state value.
        if !msg.group.is_empty() {
            // M-A: fail-closed on a `/`-bearing group before it keys the group state.
            check_group(&msg.group)?;
            let _guard = self.claim_lock.lock().await;
            let Some(mut state) = self.get_group_state(&msg.topic, &msg.group).await? else {
                return Ok(()); // group gone
            };
            let before = state.in_flight.len();
            state.in_flight.retain(|f| f.id != msg.id);
            if state.in_flight.len() != before {
                self.put_group_state(&msg.topic, &msg.group, &state).await?;
            }
            return Ok(());
        }
        // M-1: the inline accounting must come from the AUTHORITATIVE stored record, NEVER from the
        // `AckHandle`-reconstructed `msg` (the handle is client-forgeable base64url(JSON), not
        // integrity-protected). A forged ack claiming `inline: true` + a large payload would otherwise
        // decrement the node-global `inline_inflight_bytes` by an attacker-chosen amount and pin the
        // cross-tenant inline soft-guard at 0. So READ the stored record first, decide inline-ness and
        // the real inline size from it (exactly as `nack_after` / `purge_dead_letters` do), THEN delete.
        let key = meta_key(&msg.topic, &msg.id);
        let stored_inline_len = self
            .kv
            .get(&key)
            .await
            .map_err(MessagingError::backend)?
            .and_then(|raw| serde_json::from_slice::<Record>(&raw).ok())
            .and_then(|r| r.inline.map(|p| p.len()));
        self.kv
            .delete(&key)
            .await
            .map_err(MessagingError::backend)?;
        match stored_inline_len {
            // A3: an inlined payload lived IN the record just deleted — no object-store object exists,
            // so skip the delete (the whole point of inlining) and release its REAL bytes from the SA1
            // aggregate-inline budget. Saturating (never wrap on underflow — a post-restart ack of a
            // pre-restart inline message would otherwise underflow and wedge the budget at "full").
            Some(len) => {
                let _ = self.inline_inflight_bytes.try_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |v| Some(v.saturating_sub(len)),
                );
            }
            // A non-inline record (or one already acked/gone): free the object-store payload. A
            // double-ack / forged ack of an already-gone record frees nothing (no budget skew).
            None => {
                self.storage
                    .delete(&payload_key(&msg.topic, &msg.id))
                    .await
                    .map_err(MessagingError::backend)?;
            }
        }
        Ok(())
    }

    async fn backlog(&self, topic: &str) -> Result<usize, MessagingError> {
        self.count_direct(&meta_prefix(topic)).await
    }

    async fn oldest_pending_ms(&self, topic: &str) -> Result<Option<u64>, MessagingError> {
        // The earliest live work-queue id (ids are time-ordered; `list_prefix` is sorted, so the
        // first direct child is the oldest). Age = now − its embedded publish time.
        let prefix = meta_prefix(topic);
        let mut oldest: Option<u64> = None;
        for key in self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &prefix) {
                continue;
            }
            let ms = id_millis(&key[prefix.len()..]);
            oldest = Some(oldest.map_or(ms, |o| o.min(ms)));
        }
        Ok(oldest.map(|ms| now_unix_ms().saturating_sub(ms)))
    }

    async fn in_flight_count(&self, topic: &str) -> Result<usize, MessagingError> {
        let now = now_unix_ms();
        // Work-queue: records currently leased (lease_until_ms in the future).
        let prefix = meta_prefix(topic);
        let mut count = 0;
        for key in self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &prefix) {
                continue;
            }
            if let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)?
                && let Ok(rec) = serde_json::from_slice::<Record>(&raw)
                && rec.lease_until_ms > now
            {
                count += 1;
            }
        }
        // Grouped: every registered group's currently-leased in-flight entries.
        let gprefix = gstate_prefix(topic);
        for key in self
            .kv
            .list_prefix(&gprefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &gprefix) {
                continue;
            }
            let group = &key[gprefix.len()..];
            if let Some(state) = self.get_group_state(topic, group).await? {
                count += state
                    .in_flight
                    .iter()
                    .filter(|f| f.lease_until_ms > now)
                    .count();
            }
        }
        Ok(count)
    }

    async fn group_lag(&self, topic: &str, group: &str) -> Result<usize, MessagingError> {
        // M-A invariant: every grouped-op path that builds `mqgstate/{topic}/{group}` validates the
        // group (consistency with `claim`/`ack`/`nack`; the operator surface is already authz'd).
        check_group(group)?;
        let Some(state) = self.get_group_state(topic, group).await? else {
            return Ok(0);
        };
        // Retained log ids strictly beyond the group's high-water = not-yet-leased for this group.
        let prefix = glog_prefix(topic);
        let mut lag = 0;
        for key in self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &prefix) {
                continue;
            }
            if key[prefix.len()..] > *state.hwm {
                lag += 1;
            }
        }
        Ok(lag)
    }

    async fn dead_letter_count(&self, topic: &str) -> Result<usize, MessagingError> {
        // Work-queue dead-letters (`mqdead/{topic}/{id}`) PLUS every consumer group's dead-letters
        // (`mqgd/{topic}/{group}/{id}`). Before v0.4.24 only the work-queue keyspace was counted, so
        // a fan-out consumer's poison messages reported `0` and were invisible to the operator.
        let wq = self.count_direct(&dead_prefix(topic)).await?;
        let gprefix = gdead_topic_prefix(topic);
        let grouped = self
            .kv
            .list_prefix(&gprefix)
            .await
            .map_err(MessagingError::backend)?
            .into_iter()
            .filter(|k| split_group_id(&k[gprefix.len()..]).is_some())
            .count();
        Ok(wq + grouped)
    }

    async fn nack(&self, msg: &ClaimedMessage) -> Result<(), MessagingError> {
        self.nack_after(msg, 0).await
    }

    async fn nack_after(&self, msg: &ClaimedMessage, delay_ms: u64) -> Result<(), MessagingError> {
        // Redelivery visibility: 0 ⇒ claimable now (plain nack); else hold it leased until now+delay
        // so a persistently-failing message's retries are spaced out (backoff) instead of hot-looping.
        let until = if delay_ms == 0 {
            0
        } else {
            now_unix_ms().saturating_add(delay_ms)
        };
        // A grouped nack resets the in-flight entry's lease in the compact group-state value;
        // serialized with `claim`.
        if !msg.group.is_empty() {
            // M-A: fail-closed on a `/`-bearing group before it keys the group state.
            check_group(&msg.group)?;
            let _guard = self.claim_lock.lock().await;
            let Some(mut state) = self.get_group_state(&msg.topic, &msg.group).await? else {
                return Ok(()); // group gone
            };
            let mut changed = false;
            for entry in &mut state.in_flight {
                if entry.id == msg.id {
                    entry.lease_until_ms = until;
                    changed = true;
                    break;
                }
            }
            if changed {
                // Event-driven delivery (B1/B3): re-arm the topic's ready marker in the SAME durable
                // batch as the group-state write — the nacked message is claimable (now, or at
                // `until`), so the drainer must revisit this topic. The marker is per-topic (B5), so
                // a group nack re-adds the shared marker; a durable `write_batch`, never relaxed.
                let json = serde_json::to_vec(&state).map_err(MessagingError::backend)?;
                self.kv
                    .write_batch(vec![
                        WriteOp::Put(gstate_key(&msg.topic, &msg.group), json),
                        WriteOp::Put(ready_key(&msg.topic), Vec::new()),
                    ])
                    .await
                    .map_err(MessagingError::backend)?;
                self.signal_ready(); // durable — wake the drainer (due-heap covers a future `until`)
            }
            return Ok(());
        }
        let key = meta_key(&msg.topic, &msg.id);
        let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)? else {
            return Ok(()); // already acked/gone
        };
        let mut record: Record =
            serde_json::from_slice(&raw).map_err(|e| MessagingError::Decode(e.to_string()))?;
        record.lease_until_ms = until;
        let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
        // Event-driven delivery (B1/B3): the nacked message is claimable again (now, or at `until`),
        // so re-arm the topic's ready marker in the SAME durable batch as the record update — a claim
        // may have pruned the marker when it drained the topic, and this re-adds it atomically with
        // the state that justifies it. Durable `write_batch`, never the relaxed publish-only path.
        self.kv
            .write_batch(vec![
                WriteOp::Put(key, json),
                WriteOp::Put(ready_key(&msg.topic), Vec::new()),
            ])
            .await
            .map_err(MessagingError::backend)?;
        self.signal_ready(); // durable — wake the drainer (its due-heap covers a future `until`)
        Ok(())
    }

    async fn dead_letter(&self, msg: &ClaimedMessage, reason: &str) -> Result<(), MessagingError> {
        // Terminal quarantine (v0.7.1): move THIS claimed message straight to its topic's DLQ,
        // regardless of attempts, and stop delivering — the disposition for a permanent anomaly (a
        // tenant-seal / concrete-topic mismatch that can never legitimately run off this topic). The
        // preserved record carries the host reason as `last_error` so it surfaces in `dlq ls/show`.
        // Mirrors the internal claim-path dead-letter move, forced.
        let last_error = Some(sanitize_reason(reason));
        // Grouped fan-out: dead-letter under the group's DLQ (`mqgd/{topic}/{group}/{id}`), pinning
        // the retained payload, then drop the group's in-flight entry — symmetric to the exhausted
        // grouped dead-letter in `claim_grouped`. Serialized with `claim` (mutates group state).
        if !msg.group.is_empty() {
            let _guard = self.claim_lock.lock().await;
            let signed_context = self.read_ctx(&msg.topic, &msg.id).await;
            let record = Record {
                version: crate::SCHEMA_VERSION,
                attempts: msg.attempts,
                lease_until_ms: 0,
                signed_context,
                inline: None,
                last_error,
                expires_at_ms: 0,
                priority: 0,
            };
            let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
            self.kv
                .put(&gdead_key(&msg.topic, &msg.group, &msg.id), json)
                .await
                .map_err(MessagingError::backend)?;
            if let Some(mut state) = self.get_group_state(&msg.topic, &msg.group).await? {
                let before = state.in_flight.len();
                state.in_flight.retain(|f| f.id != msg.id);
                if state.in_flight.len() != before {
                    self.put_group_state(&msg.topic, &msg.group, &state).await?;
                }
            }
            return Ok(());
        }
        // Work-queue: move the live index record to `mqdead/{topic}/{id}` (annotated with the reason),
        // preserving the payload, in ONE durable batch (never the relaxed path) — mirroring the
        // exhausted-attempts move. If the record is already gone (acked/redriven), nothing to do.
        let key = meta_key(&msg.topic, &msg.id);
        let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)? else {
            return Ok(());
        };
        let mut record: Record =
            serde_json::from_slice(&raw).map_err(|e| MessagingError::Decode(e.to_string()))?;
        record.last_error = last_error;
        record.lease_until_ms = 0;
        let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
        self.kv
            .write_batch(vec![
                WriteOp::Put(dead_key(&msg.topic, &msg.id), json),
                WriteOp::Delete(key),
            ])
            .await
            .map_err(MessagingError::backend)?;
        Ok(())
    }

    async fn purge_dead_letters(&self, topic: &str) -> Result<usize, MessagingError> {
        let mut purged = 0;
        // Work-queue dead-letters: drop the preserved payload then the record (payload-then-index,
        // mirroring `ack`).
        let prefix = dead_prefix(topic);
        for key in self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &prefix) {
                continue; // a subtopic's dead letters aren't this topic's
            }
            let id = &key[prefix.len()..];
            // An inlined dead record carried its payload IN the record (no object to free); a
            // non-inlined one has an object-store payload to delete.
            let inline_len = self
                .kv
                .get(&key)
                .await
                .map_err(MessagingError::backend)?
                .and_then(|raw| serde_json::from_slice::<Record>(&raw).ok())
                .and_then(|r| r.inline.map(|p| p.len()));
            match inline_len {
                // C2: an inline dead-letter's bytes were still charged to the SA1 aggregate-inline
                // budget (they persisted in `mqdead/` after dead-lettering, never ack'd). Purging is
                // where they finally leave the node — release them, saturating so a post-restart purge
                // of a pre-restart record can't underflow and wedge the budget at "full".
                Some(len) => {
                    let _ = self.inline_inflight_bytes.try_update(
                        std::sync::atomic::Ordering::Relaxed,
                        std::sync::atomic::Ordering::Relaxed,
                        |v| Some(v.saturating_sub(len)),
                    );
                }
                None => {
                    self.storage
                        .delete(&payload_key(topic, id))
                        .await
                        .map_err(MessagingError::backend)?;
                }
            }
            self.kv
                .delete(&key)
                .await
                .map_err(MessagingError::backend)?;
            purged += 1;
        }
        // Grouped dead-letters (every group): drop the dead-letter record. That un-pins the shared
        // retained payload (`mqgp/…`); the retention sweep reclaims it once no group needs it — we
        // don't delete it here because other groups may still be consuming that message.
        let gprefix = gdead_topic_prefix(topic);
        for key in self
            .kv
            .list_prefix(&gprefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if split_group_id(&key[gprefix.len()..]).is_none() {
                continue;
            }
            self.kv
                .delete(&key)
                .await
                .map_err(MessagingError::backend)?;
            purged += 1;
        }
        Ok(purged)
    }

    async fn purge_work_queue(&self, topic: &str) -> Result<usize, MessagingError> {
        let mut purged = 0;
        // Work-queue index records (direct children only — a subtopic's queue is a different topic).
        // Drop the payload then the record (payload-then-index, mirroring `ack`/`purge_dead_letters`):
        // an inlined payload lived IN the record (no object to free) and its bytes are still charged
        // to the SA1 aggregate-inline budget (release them, saturating so a post-restart purge of a
        // pre-restart record can't underflow); a non-inlined one has an object-store payload to delete.
        let prefix = meta_prefix(topic);
        for key in self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &prefix) {
                continue;
            }
            let id = &key[prefix.len()..];
            let inline_len = self
                .kv
                .get(&key)
                .await
                .map_err(MessagingError::backend)?
                .and_then(|raw| serde_json::from_slice::<Record>(&raw).ok())
                .and_then(|r| r.inline.map(|p| p.len()));
            match inline_len {
                Some(len) => {
                    let _ = self.inline_inflight_bytes.try_update(
                        std::sync::atomic::Ordering::Relaxed,
                        std::sync::atomic::Ordering::Relaxed,
                        |v| Some(v.saturating_sub(len)),
                    );
                }
                None => {
                    self.storage
                        .delete(&payload_key(topic, id))
                        .await
                        .map_err(MessagingError::backend)?;
                }
            }
            self.kv
                .delete(&key)
                .await
                .map_err(MessagingError::backend)?;
            purged += 1;
        }
        // Drop the topic's ready-set marker: with every work-queue record gone there is no claimable
        // work, so the marker is stale (a drainer probe would do one empty claim and prune it anyway —
        // B5). The DLQ/grouped lanes keep their own keyspaces (never a ready marker). Best-effort: a
        // left-behind marker only costs that one empty claim, never correctness.
        self.kv
            .delete(&ready_key(topic))
            .await
            .map_err(MessagingError::backend)?;
        Ok(purged)
    }

    async fn work_queue_retention_sweep(
        &self,
        topic: &str,
        retention_ms: Option<u64>,
        retention_bytes: Option<u64>,
    ) -> Result<RetentionOutcome, MessagingError> {
        let time_win = retention_ms.filter(|&m| m > 0);
        let size_cap = retention_bytes.filter(|&b| b > 0);
        if time_win.is_none() && size_cap.is_none() {
            return Ok(RetentionOutcome::default()); // retention disabled for this topic
        }
        let now = now_unix_ms();
        // One pass over the live work-queue lane AND the DLQ lane: both are reclaimable footprint for
        // the size axis, and a DLQ record past the window has had its recovery window. Gather each
        // direct-child record's lane, id, publish-millis, footprint-bytes, inline-len, per-message TTL,
        // and whether it is leased (in-flight — never reclaim).
        struct Rec {
            dead: bool,
            id: String,
            millis: u64,
            bytes: u64,
            inline_len: Option<usize>,
            expires_at_ms: u64,
            leased: bool,
        }
        let mut recs: Vec<Rec> = Vec::new();
        let mut footprint: u64 = 0;
        for (dead, prefix) in [(false, meta_prefix(topic)), (true, dead_prefix(topic))] {
            for key in self
                .kv
                .list_prefix(&prefix)
                .await
                .map_err(MessagingError::backend)?
            {
                if !is_direct_child(&key, &prefix) {
                    continue;
                }
                let id = key[prefix.len()..].to_string();
                let raw = self.kv.get(&key).await.map_err(MessagingError::backend)?;
                let rec = raw
                    .as_ref()
                    .and_then(|r| serde_json::from_slice::<Record>(r).ok());
                let inline_len = rec.as_ref().and_then(|r| r.inline.as_ref().map(Vec::len));
                // Reclaimable footprint: the inlined payload bytes if inline, else the index record's
                // own serialized size (the non-inline payload object's size is not cheaply known here;
                // the record size is a conservative lower bound — see the size-accounting flag).
                let bytes = inline_len
                    .map(|l| l as u64)
                    .unwrap_or_else(|| raw.as_ref().map(|r| r.len() as u64).unwrap_or(0));
                let expires_at_ms = rec.as_ref().map(|r| r.expires_at_ms).unwrap_or(0);
                // A live lease ⇒ a consumer holds this record in-flight — never reclaim it (defensive;
                // an orphan topic has no consumer, so normally never true). DLQ records are terminal.
                let leased = !dead
                    && rec
                        .as_ref()
                        .map(|r| r.lease_until_ms > now)
                        .unwrap_or(false);
                footprint = footprint.saturating_add(bytes);
                recs.push(Rec {
                    dead,
                    millis: id_millis(&id),
                    id,
                    bytes,
                    inline_len,
                    expires_at_ms,
                    leased,
                });
            }
        }
        let mut outcome = RetentionOutcome::default();
        let mut reclaimed: std::collections::HashSet<(bool, String)> =
            std::collections::HashSet::new();

        // --- Time axis: a LIVE record past its effective expiry (the retention window, OR a shorter
        //     per-message TTL) is DEAD-LETTERED (recoverable via the DLQ). DLQ records are NOT touched
        //     here — the size axis is their sole bound, so a dead-letter keeps a real recovery window
        //     (until size pressure evicts it oldest-first) rather than being re-dropped one tick later.
        //     With no time window, a per-message TTL still fires here (nothing else evaluates it on a
        //     no-consumer topic). Capped at WORK_QUEUE_RETENTION_MAX_PER_SWEEP (bounds one tick's work).
        for r in &recs {
            if outcome.total() >= WORK_QUEUE_RETENTION_MAX_PER_SWEEP {
                break;
            }
            if r.leased || r.dead {
                continue;
            }
            // Live record: effective expiry = min(retention-window expiry, per-message TTL if shorter).
            let ttl = (r.expires_at_ms > 0).then_some(r.expires_at_ms);
            let (expiry, reason) = match (time_win.map(|w| r.millis.saturating_add(w)), ttl) {
                (Some(ret), Some(t)) if t < ret => (Some(t), "ttl-expired"),
                (Some(ret), _) => (Some(ret), "retention-expired"),
                (None, Some(t)) => (Some(t), "ttl-expired"),
                (None, None) => (None, ""),
            };
            if let Some(exp) = expiry
                && exp < now
            {
                self.dead_letter_work_record(topic, &r.id, reason).await?;
                // bytes move from mq/ to mqdead/ — footprint unchanged (still charged to the topic).
                reclaimed.insert((false, r.id.clone()));
                outcome.dead_lettered += 1;
            }
        }

        // --- Size axis: if the combined (live + DLQ) footprint exceeds the cap, HARD-DROP oldest-first
        //     until under — DLQ records before live ones at equal age (terminal before the live leak).
        //     Never a leased record, never one already dead-lettered above. This is what actually bounds
        //     storage (the time axis only relocates bytes to the DLQ); capped per sweep as above.
        if let Some(cap) = size_cap
            && footprint > cap
        {
            let mut order: Vec<&Rec> = recs
                .iter()
                .filter(|r| !r.leased && !reclaimed.contains(&(r.dead, r.id.clone())))
                .collect();
            order.sort_by(|a, b| a.millis.cmp(&b.millis).then(b.dead.cmp(&a.dead)));
            for r in order {
                if footprint <= cap || outcome.total() >= WORK_QUEUE_RETENTION_MAX_PER_SWEEP {
                    break;
                }
                self.drop_work_record(topic, &r.id, r.dead, r.inline_len)
                    .await?;
                footprint = footprint.saturating_sub(r.bytes);
                outcome.dropped += 1;
            }
        }

        Ok(outcome)
    }

    async fn redrive_dead_letters(&self, topic: &str) -> Result<usize, MessagingError> {
        let mut redriven = 0;
        // Work-queue: re-arm a fresh, immediately-claimable `mq/` record (the payload is still
        // present), *then* drop the dead record — a crash in between leaves the message recoverable
        // (live) rather than orphaning its payload. Carry the preserved signed-context forward so a
        // redriven message still resolves the producer's tenant on retry.
        let prefix = dead_prefix(topic);
        for key in self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &prefix) {
                continue;
            }
            let id = &key[prefix.len()..];
            // Re-arm from the preserved dead record: reset attempts + lease (claimable now) but KEEP
            // its signed-context AND its inlined payload (A3) — so a redriven inline message still
            // carries its body without any object-store object.
            let mut record = self
                .kv
                .get(&key)
                .await
                .map_err(MessagingError::backend)?
                .and_then(|raw| serde_json::from_slice::<Record>(&raw).ok())
                .unwrap_or_else(|| Record::fresh(None));
            record.attempts = 0;
            record.lease_until_ms = 0;
            record.last_error = None; // a fresh life — the prior failure reason no longer applies.
            record.expires_at_ms = 0; // and clear any TTL: a redrive is a deliberate operator retry
            // (else a ttl-expired dead-letter would immediately re-expire).
            let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
            self.kv
                .put(&meta_key(topic, id), json)
                .await
                .map_err(MessagingError::backend)?;
            self.kv
                .delete(&key)
                .await
                .map_err(MessagingError::backend)?;
            redriven += 1;
        }
        // Grouped: restore each dead-letter's preserved payload into the shared retained slot, re-arm
        // the id in its group's in-flight (fresh attempts, claimable now), then drop the dead record
        // + its preserved payload. Serialized with `claim` — it mutates the compact group state.
        let gprefix = gdead_topic_prefix(topic);
        let gkeys = self
            .kv
            .list_prefix(&gprefix)
            .await
            .map_err(MessagingError::backend)?;
        if !gkeys.is_empty() {
            let _guard = self.claim_lock.lock().await;
            for key in gkeys {
                let Some((group, id)) = split_group_id(&key[gprefix.len()..]) else {
                    continue;
                };
                // The retained payload (`mqgp/…`) is still present — it was pinned by this dead-letter
                // record against the retention sweep — so we only re-arm the id in the group's
                // in-flight (fresh attempts, claimable now) and drop the dead record. Create the
                // group at the current head if it was deregistered, so only the redriven id is
                // in-flight (no backlog replay).
                let mut state = match self.get_group_state(topic, group).await? {
                    Some(state) => state,
                    None => {
                        self.mark_grouped(topic);
                        GroupState::new(self.read_logmax(topic).await?)
                    }
                };
                if !state.in_flight.iter().any(|f| f.id == id) {
                    state.in_flight.push(InFlight {
                        id: id.to_string(),
                        attempts: 0,
                        lease_until_ms: 0,
                    });
                }
                self.put_group_state(topic, group, &state).await?;
                self.kv
                    .delete(&key)
                    .await
                    .map_err(MessagingError::backend)?;
                redriven += 1;
            }
        }
        Ok(redriven)
    }

    async fn set_last_error(
        &self,
        msg: &ClaimedMessage,
        reason: &str,
    ) -> Result<(), MessagingError> {
        // Grouped last_error capture (GroupState::InFlight) is a follow-up; today the work-queue lane
        // records it (the poison path). A grouped call is a safe no-op, never an error.
        if !msg.group.is_empty() {
            return Ok(());
        }
        let key = meta_key(&msg.topic, &msg.id);
        let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)? else {
            return Ok(()); // acked/gone since the failed delivery — nothing to annotate.
        };
        let mut record: Record =
            serde_json::from_slice(&raw).map_err(|e| MessagingError::Decode(e.to_string()))?;
        record.last_error = Some(sanitize_reason(reason));
        let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
        self.kv
            .put(&key, json)
            .await
            .map_err(MessagingError::backend)?;
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        topic: &str,
        filter: &DeadLetterFilter,
    ) -> Result<Vec<DeadLetter>, MessagingError> {
        let now = now_unix_ms();
        let mut matched: Vec<DeadLetter> = self
            .collect_dead_letters(topic)
            .await?
            .into_iter()
            .filter(|dl| filter.matches(dl, now))
            .collect();
        if let Some(limit) = filter.limit {
            matched.truncate(limit); // collect_dead_letters ordered by id, so this keeps the earliest.
        }
        Ok(matched)
    }

    async fn show_dead_letter(
        &self,
        topic: &str,
        group: &str,
        id: &str,
    ) -> Result<Option<DeadLetter>, MessagingError> {
        let key = if group.is_empty() {
            dead_key(topic, id)
        } else {
            gdead_key(topic, group, id)
        };
        let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)? else {
            return Ok(None);
        };
        let record: Record =
            serde_json::from_slice(&raw).map_err(|e| MessagingError::Decode(e.to_string()))?;
        // Payload: an inlined body rides in the record (A3); otherwise it is object-store retained —
        // the work-queue copy (`payload_key`) or the shared grouped copy (`gpayload_key`, pinned by
        // this dead-letter). A missing object yields an empty body rather than failing the inspection.
        let payload = if let Some(inline) = record.inline.clone() {
            inline
        } else if group.is_empty() {
            self.read_payload(topic, id).await.unwrap_or_default()
        } else {
            self.read_gpayload(topic, id).await.unwrap_or_default()
        };
        Ok(Some(DeadLetter {
            id: id.to_string(),
            group: group.to_string(),
            attempts: record.attempts,
            last_error: record.last_error,
            signed_context: record.signed_context,
            payload: Some(payload),
        }))
    }

    async fn redrive_dead_letters_filtered(
        &self,
        topic: &str,
        filter: &DeadLetterFilter,
    ) -> Result<usize, MessagingError> {
        let now = now_unix_ms();
        let matched: Vec<DeadLetter> = {
            let mut m: Vec<DeadLetter> = self
                .collect_dead_letters(topic)
                .await?
                .into_iter()
                .filter(|dl| filter.matches(dl, now))
                .collect();
            if let Some(limit) = filter.limit {
                m.truncate(limit);
            }
            m
        };
        let mut redriven = 0;
        // Work-queue matches: re-arm a fresh `mq/` record from the preserved dead record (attempts +
        // lease reset, signed-context + inline payload kept), then drop the dead record.
        for dl in matched.iter().filter(|dl| dl.group.is_empty()) {
            let dead = dead_key(topic, &dl.id);
            let Some(raw) = self.kv.get(&dead).await.map_err(MessagingError::backend)? else {
                continue;
            };
            let mut record: Record =
                serde_json::from_slice(&raw).map_err(|e| MessagingError::Decode(e.to_string()))?;
            record.attempts = 0;
            record.lease_until_ms = 0;
            record.last_error = None; // a fresh life — the prior failure reason no longer applies.
            record.expires_at_ms = 0; // clear any TTL: a redrive is a deliberate retry (else a
            // ttl-expired dead-letter would immediately re-expire on claim).
            let json = serde_json::to_vec(&record).map_err(MessagingError::backend)?;
            self.kv
                .put(&meta_key(topic, &dl.id), json)
                .await
                .map_err(MessagingError::backend)?;
            self.kv
                .delete(&dead)
                .await
                .map_err(MessagingError::backend)?;
            redriven += 1;
        }
        // Grouped matches: re-arm each id in its group's in-flight (fresh attempts, claimable now) and
        // drop the dead record — the retained payload stays pinned until then. One `claim_lock` turn.
        let grouped: Vec<&DeadLetter> = matched.iter().filter(|dl| !dl.group.is_empty()).collect();
        if !grouped.is_empty() {
            let _guard = self.claim_lock.lock().await;
            for dl in grouped {
                let dead = gdead_key(topic, &dl.group, &dl.id);
                if self
                    .kv
                    .get(&dead)
                    .await
                    .map_err(MessagingError::backend)?
                    .is_none()
                {
                    continue;
                }
                let mut state = match self.get_group_state(topic, &dl.group).await? {
                    Some(state) => state,
                    None => {
                        self.mark_grouped(topic);
                        GroupState::new(self.read_logmax(topic).await?)
                    }
                };
                if !state.in_flight.iter().any(|f| f.id == dl.id) {
                    state.in_flight.push(InFlight {
                        id: dl.id.clone(),
                        attempts: 0,
                        lease_until_ms: 0,
                    });
                }
                self.put_group_state(topic, &dl.group, &state).await?;
                self.kv
                    .delete(&dead)
                    .await
                    .map_err(MessagingError::backend)?;
                redriven += 1;
            }
        }
        Ok(redriven)
    }

    async fn discard_dead_letters(
        &self,
        topic: &str,
        filter: &DeadLetterFilter,
    ) -> Result<usize, MessagingError> {
        let now = now_unix_ms();
        let matched: Vec<DeadLetter> = {
            let mut m: Vec<DeadLetter> = self
                .collect_dead_letters(topic)
                .await?
                .into_iter()
                .filter(|dl| filter.matches(dl, now))
                .collect();
            if let Some(limit) = filter.limit {
                m.truncate(limit);
            }
            m
        };
        let mut discarded = 0;
        for dl in &matched {
            if dl.group.is_empty() {
                // Work-queue: drop the object-store payload (unless inlined) then the record.
                let dead = dead_key(topic, &dl.id);
                let inline_len = self
                    .kv
                    .get(&dead)
                    .await
                    .map_err(MessagingError::backend)?
                    .and_then(|raw| serde_json::from_slice::<Record>(&raw).ok())
                    .and_then(|r| r.inline.map(|p| p.len()));
                match inline_len {
                    // C2: release an inline dead-letter's bytes from the SA1 budget on discard
                    // (saturating — see purge_dead_letters).
                    Some(len) => {
                        let _ = self.inline_inflight_bytes.try_update(
                            std::sync::atomic::Ordering::Relaxed,
                            std::sync::atomic::Ordering::Relaxed,
                            |v| Some(v.saturating_sub(len)),
                        );
                    }
                    None => {
                        self.storage
                            .delete(&payload_key(topic, &dl.id))
                            .await
                            .map_err(MessagingError::backend)?;
                    }
                }
                self.kv
                    .delete(&dead)
                    .await
                    .map_err(MessagingError::backend)?;
            } else {
                // Grouped: drop the dead record; the shared retained payload un-pins and the sweep
                // reclaims it once no group needs it (another group may still consume this message).
                self.kv
                    .delete(&gdead_key(topic, &dl.group, &dl.id))
                    .await
                    .map_err(MessagingError::backend)?;
            }
            discarded += 1;
        }
        Ok(discarded)
    }

    async fn peek(&self, topic: &str, limit: usize) -> Result<Vec<PeekedMessage>, MessagingError> {
        let now = now_unix_ms();
        let prefix = meta_prefix(topic);
        let mut keys: Vec<String> = self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(MessagingError::backend)?
            .into_iter()
            .filter(|k| is_direct_child(k, &prefix))
            .collect();
        keys.sort(); // ids are time-ordered ⇒ delivery order.
        let mut out = Vec::new();
        for key in keys.into_iter().take(limit) {
            let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)? else {
                continue;
            };
            let record: Record =
                serde_json::from_slice(&raw).map_err(|e| MessagingError::Decode(e.to_string()))?;
            let id = key[prefix.len()..].to_string();
            // Read-only: never mutate the lease or attempts. Inline rides in the record; otherwise the
            // object-store copy (a missing object yields an empty body rather than failing the peek).
            let payload = match &record.inline {
                Some(bytes) => bytes.clone(),
                None => self.read_payload(topic, &id).await.unwrap_or_default(),
            };
            out.push(PeekedMessage {
                id,
                attempts: record.attempts,
                leased: record.lease_until_ms > now,
                signed_context: record.signed_context,
                payload,
            });
        }
        Ok(out)
    }

    async fn replay(
        &self,
        topic: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<PeekedMessage>, MessagingError> {
        // Read the retained grouped-fan-out log (existence markers under `mqglog/{topic}/`), not the
        // work-queue index — a grouped topic keeps its history until the retention sweep, independent
        // of any group's cursor. Purely non-destructive: no lease, no attempt charge, no cursor touch,
        // so a live tail (`subscribe`) and every group's drain are undisturbed.
        let prefix = glog_prefix(topic);
        let mut ids: Vec<String> = self
            .kv
            .list_prefix(&prefix)
            .await
            .map_err(MessagingError::backend)?
            .into_iter()
            .filter(|k| is_direct_child(k, &prefix))
            .map(|k| k[prefix.len()..].to_string())
            .collect();
        ids.sort(); // ids are time-ordered ⇒ publish order.
        let mut out = Vec::new();
        for id in ids {
            // `after` is exclusive — skip everything at or before the caller's last-seen offset.
            if let Some(after) = after
                && id.as_str() <= after
            {
                continue;
            }
            if out.len() >= limit {
                break;
            }
            // The retained fan-out payload (a missing object yields an empty body rather than failing
            // the replay); context re-read from the shared index record, best-effort.
            let payload = self.read_gpayload(topic, &id).await.unwrap_or_default();
            let signed_context = self.read_ctx(topic, &id).await;
            out.push(PeekedMessage {
                id,
                attempts: 0,   // history entries carry no per-group delivery count.
                leased: false, // replay never leases.
                signed_context,
                payload,
            });
        }
        Ok(out)
    }

    async fn list_groups(&self, topic: &str) -> Result<Vec<GroupInfo>, MessagingError> {
        let gprefix = gstate_prefix(topic);
        let group_keys = self
            .kv
            .list_prefix(&gprefix)
            .await
            .map_err(MessagingError::backend)?;
        // The retained log ids once, for each group's lag (ids strictly beyond its hwm).
        let log_prefix = glog_prefix(topic);
        let log_ids: Vec<String> = self
            .kv
            .list_prefix(&log_prefix)
            .await
            .map_err(MessagingError::backend)?
            .into_iter()
            .filter(|k| is_direct_child(k, &log_prefix))
            .map(|k| k[log_prefix.len()..].to_string())
            .collect();
        let mut out = Vec::new();
        for key in group_keys {
            if !is_direct_child(&key, &gprefix) {
                continue;
            }
            let group = key[gprefix.len()..].to_string();
            let Some(state) = self.get_group_state(topic, &group).await? else {
                continue;
            };
            let lag = log_ids
                .iter()
                .filter(|id| id.as_str() > state.hwm.as_str())
                .count();
            out.push(GroupInfo {
                group,
                hwm: state.hwm,
                in_flight: state.in_flight.len(),
                lag,
            });
        }
        out.sort_by(|a, b| a.group.cmp(&b.group));
        Ok(out)
    }

    async fn reset_group(
        &self,
        topic: &str,
        group: &str,
        start: StartPosition,
    ) -> Result<(), MessagingError> {
        // M-A invariant: validate the group before it keys `mqgstate/{topic}/{group}` (consistency).
        check_group(group)?;
        // Serialize with claim/ack — it replaces the group's compact state.
        let _guard = self.claim_lock.lock().await;
        if self.get_group_state(topic, group).await?.is_none() {
            return Err(MessagingError::Backend(format!(
                "no such consumer group {group:?} on topic {topic:?}"
            )));
        }
        // Move the cursor + DROP the in-flight set: Earliest ⇒ hwm "" (re-consume the whole retained
        // backlog), Latest ⇒ hwm = current logmax (skip to the head). GroupState::new clears in_flight.
        let hwm = match start {
            StartPosition::Earliest => String::new(),
            StartPosition::Latest => self.read_logmax(topic).await?,
        };
        self.put_group_state(topic, group, &GroupState::new(hwm))
            .await?;
        Ok(())
    }

    async fn delete_group(&self, topic: &str, group: &str) -> Result<(), MessagingError> {
        // M-A invariant: validate the group before it keys `mqgstate/{topic}/{group}` (consistency).
        check_group(group)?;
        let _guard = self.claim_lock.lock().await;
        // Delete this group's dead-letters, then its state. The shared retained log/payloads it pinned
        // are reclaimed by the retention sweep once no remaining group needs them.
        let dprefix = format!("mqgd/{topic}/{group}/");
        for key in self
            .kv
            .list_prefix(&dprefix)
            .await
            .map_err(MessagingError::backend)?
        {
            self.kv
                .delete(&key)
                .await
                .map_err(MessagingError::backend)?;
        }
        self.kv
            .delete(&gstate_key(topic, group))
            .await
            .map_err(MessagingError::backend)?;
        Ok(())
    }

    async fn set_paused(&self, topic: &str, paused: bool) -> Result<(), MessagingError> {
        let key = pause_key(topic);
        if paused {
            self.kv
                .put(&key, Vec::new())
                .await
                .map_err(MessagingError::backend)?;
        } else {
            self.kv
                .delete(&key)
                .await
                .map_err(MessagingError::backend)?;
        }
        Ok(())
    }

    async fn is_paused(&self, topic: &str) -> Result<bool, MessagingError> {
        Ok(self
            .kv
            .get(&pause_key(topic))
            .await
            .map_err(MessagingError::backend)?
            .is_some())
    }

    async fn set_topic_policy(
        &self,
        topic: &str,
        policy: TopicPolicy,
    ) -> Result<(), MessagingError> {
        // Feature A: persist the policy as JSON under `mqpolicy/{topic}` (mirroring the pause marker),
        // then INVALIDATE the in-memory cache so the next publish resolves the fresh value. An
        // all-`None` policy is still persisted (an explicit "no caps" that overrides a prior policy);
        // the cache is invalidated either way. Write-then-invalidate: a concurrent publish either
        // sees the old cached policy or re-reads the new one — never a torn state.
        let json = serde_json::to_vec(&policy).map_err(MessagingError::backend)?;
        self.kv
            .put(&mqpolicy_key(topic), json)
            .await
            .map_err(MessagingError::backend)?;
        self.policy_cache.lock().unwrap().remove(topic);
        Ok(())
    }

    async fn topic_policy(&self, topic: &str) -> Result<Option<TopicPolicy>, MessagingError> {
        // Served through the same cache the publish path uses (lazily loaded on a miss).
        self.resolve_policy(topic).await
    }

    async fn retention_sweep(
        &self,
        topic: &str,
        retention_ms: u64,
    ) -> Result<usize, MessagingError> {
        self.gc_grouped(topic, retention_ms).await
    }

    async fn purge_topic(&self, topic: &str) -> Result<(), MessagingError> {
        // Complete, unconditional reclaim of every durable key/payload of `topic` (see the trait doc).
        //
        // LOCK DISCIPLINE (Security MEDIUM-1): the `claim_lock` is instance-GLOBAL — one mutex
        // serializing EVERY topic's claim delivery. A maxed run has up to ~4×RUN_MAX_EVENTS keys, so
        // holding the lock across the whole purge would stall consumer delivery on every OTHER topic
        // for the duration (seconds-to-minutes). Instead we ENUMERATE lock-free (a read; staleness is
        // harmless — see idempotency below) and DELETE in bounded chunks, each chunk under a freshly
        // acquired `claim_lock` that we RELEASE before the next, with a between-chunk YIELD. The
        // anti-starvation does NOT rest on `futures::lock::Mutex` being FIFO-fair: an uncontended
        // `lock().await` returns `Ready` SYNCHRONOUSLY (the fast path), so WITHOUT the yield THIS task
        // would re-win the lock every chunk and a parked claim would never be polled. The yield (at the
        // chunk loop below) hands the executor a scheduling point so it polls the woken, already-waiting
        // claim, which then takes the now-free lock at the boundary ahead of our re-acquire — so other
        // topics' delivery interleaves and is never starved. No single lock-hold does more than
        // `PURGE_CHUNK` deletes.
        //
        // COMPLETE + IDEMPOTENT across a chunk boundary: every delete is a no-op if the key is already
        // gone, and a crash/error mid-purge leaves the control-plane run-state record in place (the
        // caller, `reclaim_run`, deletes it only AFTER this returns Ok), so the next sweep re-enumerates
        // whatever remains and finishes the purge. Enumerating lock-free is safe because a
        // terminal/abandoned run has no concurrent producer; a racing write would merely be left for
        // the next sweep.
        const PURGE_CHUNK: usize = 1024;

        // Enumerate every durable key to delete as `(kv_key, optional object-store payload key)`.
        let mut work: Vec<(String, Option<String>)> = Vec::new();

        // (1) Work-queue index records (`mq/{topic}/{id}`) + their object-store payloads. A grouped
        // publish writes one of these per message too, and a run has no work-queue claimer to ack it,
        // so these would otherwise leak. (A small payload is inlined IN the record, so a delete of the
        // record frees it; `mqp/{topic}/{id}` only exists for a non-inlined one — delete is a no-op if
        // absent.)
        let meta_prefix = meta_prefix(topic);
        for key in self
            .kv
            .list_prefix(&meta_prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &meta_prefix) {
                continue; // a subtopic's record — never touched by this topic's purge
            }
            let payload = payload_key(topic, &key[meta_prefix.len()..]);
            work.push((key, Some(payload)));
        }

        // (2) Retained grouped log entries (`mqglog/{topic}/{id}`) + their retained payloads
        // (`mqgp/{topic}/{id}`) — unconditional (no "still needed by a group" check; the whole run is
        // being reclaimed).
        let log_prefix = glog_prefix(topic);
        for key in self
            .kv
            .list_prefix(&log_prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &log_prefix) {
                continue;
            }
            let payload = gpayload_key(topic, &key[log_prefix.len()..]);
            work.push((key, Some(payload)));
        }

        // (3) Every group's compact state (incl. the run `ret` retention group that pins the log) and
        // every group's dead-letters.
        let state_prefix = gstate_prefix(topic);
        for key in self
            .kv
            .list_prefix(&state_prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if is_direct_child(&key, &state_prefix) {
                work.push((key, None));
            }
        }
        let gdead_prefix = gdead_topic_prefix(topic);
        for key in self
            .kv
            .list_prefix(&gdead_prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            // `{group}/{id}` (two segments) — a subtopic bleed (≥3) is rejected by `split_group_id`.
            if split_group_id(&key[gdead_prefix.len()..]).is_some() {
                work.push((key, None));
            }
        }

        // (4) Work-queue dead-letters (`mqdead/{topic}/{id}`) + their payloads — a run has none in
        // practice (no work-queue claim path), but a complete purge leaves nothing behind.
        let dead_prefix = dead_prefix(topic);
        for key in self
            .kv
            .list_prefix(&dead_prefix)
            .await
            .map_err(MessagingError::backend)?
        {
            if !is_direct_child(&key, &dead_prefix) {
                continue;
            }
            let payload = payload_key(topic, &key[dead_prefix.len()..]);
            work.push((key, Some(payload)));
        }

        // (5) The per-topic single markers: ready-set, logmax gate, operator policy, pause flag.
        for key in [
            ready_key(topic),
            logmax_key(topic),
            mqpolicy_key(topic),
            pause_key(topic),
        ] {
            work.push((key, None));
        }

        // Delete in bounded chunks, releasing + re-acquiring the global `claim_lock` between chunks so
        // claims on other topics interleave (MEDIUM-1). Each delete frees its object-store payload
        // first (best-effort — absent for an inlined/empty payload) then removes the KV record.
        //
        // Between chunks we YIELD once (runtime-agnostic: a single-poll `poll_fn`) AFTER the previous
        // guard has dropped and BEFORE re-acquiring. Without it, dropping and immediately re-requesting
        // the lock in a tight loop lets THIS task win the re-acquire race every time (an uncontended
        // `lock().await` returns `Ready` synchronously and never re-enters the executor), so a claim
        // waiting on the lock would never be polled — the release would be a no-op and delivery would
        // still be starved. The yield hands the executor a scheduling point so a pending claim acquires
        // the now-free lock at the boundary before the purge takes it back.
        for (i, chunk) in work.chunks(PURGE_CHUNK).enumerate() {
            if i > 0 {
                let mut yielded = false;
                futures::future::poll_fn(|cx| {
                    if yielded {
                        std::task::Poll::Ready(())
                    } else {
                        yielded = true;
                        cx.waker().wake_by_ref();
                        std::task::Poll::Pending
                    }
                })
                .await;
            }
            let _guard = self.claim_lock.lock().await;
            for (key, payload) in chunk {
                if let Some(p) = payload {
                    let _ = self.storage.delete(p).await;
                }
                self.kv.delete(key).await.map_err(MessagingError::backend)?;
            }
        }
        // Drop the cached in-memory policy so a later same-named topic re-reads fresh (defensive — a
        // run topic's id is unguessable, so reuse is effectively impossible).
        self.policy_cache.lock().unwrap().remove(topic);
        Ok(())
    }

    fn subscribe(
        &self,
        topic: &str,
        after: Option<&str>,
    ) -> futures::stream::BoxStream<'static, StreamEvent> {
        self.hubs.subscribe(topic, after)
    }

    // --- event-driven delivery (Phase A) ------------------------------------------------------

    fn supports_ready_set(&self) -> bool {
        // The ready-set fast path is safe only when the ready marker can ride the SAME atomic
        // `write_batch` as the index record (B2). Delegate the judgement to the backend itself.
        self.kv.atomic_write_batch()
    }

    async fn ready_topics(&self) -> Result<Vec<String>, MessagingError> {
        // Drain the durable ready-set: every topic currently flagged as having claimable work. An
        // idle topic is absent (so an idle fleet costs ~0). A returned topic may already be drained
        // (a stale marker) — the drainer does a cheap empty claim + the prune removes it.
        let keys = self
            .kv
            .list_prefix(READY_PREFIX)
            .await
            .map_err(MessagingError::backend)?;
        Ok(keys
            .iter()
            .filter_map(|k| topic_of_ready_key(k).map(str::to_owned))
            .collect())
    }

    async fn rebuild_ready_set(&self) -> Result<usize, MessagingError> {
        // The safety-net's periodic self-heal (B6/B18): re-derive the set of topics that actually
        // have claimable-or-pending work from the AUTHORITATIVE index, and reconcile the durable
        // ready-set to match — ADD a topic whose marker was lost (a crash between the index put and
        // the ready put, B2/B3; or a fresh/upgraded node with no markers yet), and PRUNE a marker on
        // a topic with no remaining work (the general pruner the per-claim path defers to for grouped
        // topics). The one full-ish scan, on a long cadence. Never removes a live message — it only
        // reconciles the HINT to the durable index it derives from.
        let now = now_unix_ms();
        // 1) Topics with work-queue backlog: any live `mq/{topic}/{id}` record. (A record whose lease
        //    is in the future still counts — it is pending, and the drainer's due-heap wants its
        //    topic present so a stale prune doesn't strand it.)
        let mut with_work: std::collections::HashSet<String> = std::collections::HashSet::new();
        for key in self
            .kv
            .list_prefix("mq/")
            .await
            .map_err(MessagingError::backend)?
        {
            // `mq/{topic}/{id}` — topic is everything between the first and last `/`.
            if let Some(rest) = key.strip_prefix("mq/")
                && let Some(slash) = rest.rfind('/')
            {
                with_work.insert(rest[..slash].to_string());
            }
        }
        // 2) Grouped topics with un-consumed backlog or in-flight: a registered group whose hwm is
        //    behind the retained log, or that holds an in-flight entry. Scan each group's compact
        //    state (bounded by #groups, not backlog).
        let gstate_all = self
            .kv
            .list_prefix("mqgstate/")
            .await
            .map_err(MessagingError::backend)?;
        for key in &gstate_all {
            let Some(rest) = key.strip_prefix("mqgstate/") else {
                continue;
            };
            let Some(slash) = rest.rfind('/') else {
                continue;
            };
            let topic = &rest[..slash];
            let group = &rest[slash + 1..];
            if topic.is_empty() || group.is_empty() {
                continue;
            }
            if with_work.contains(topic) {
                continue; // already flagged
            }
            let Some(state) = self.get_group_state(topic, group).await? else {
                continue;
            };
            // In-flight (leased or claimable-now) ⇒ work. Else compare hwm against the retained log.
            let has_inflight = !state.in_flight.is_empty();
            let has_backlog = state.hwm.as_str() < self.read_logmax(topic).await?.as_str();
            if has_inflight || has_backlog {
                with_work.insert(topic.to_string());
            }
        }
        // 3) Reconcile: **ADD-ONLY** — rebuild only heals a MISSING marker (a lost publish-wake add,
        //    or a fresh-node self-populate, B18); it must NOT prune (Security review A-1). A prune
        //    here is the same race class H-1 closed for the claim path: a publish committing
        //    `{record, marker}` between this scan and a stale-marker `delete` would have its
        //    just-added marker clobbered and the message stranded until the next rebuild (~30s).
        //    Pruning is owned SOLELY by the gated claim path (which re-verifies emptiness under
        //    `commit_gate`, race-free), so a stale marker here just costs one cheap empty claim that
        //    then prunes it (the plan's B5: "a stale entry costs one cheap empty claim"). Each add is
        //    a durable single-key write (bounded; the set is small on an idle fleet).
        let existing: std::collections::HashSet<String> = self
            .kv
            .list_prefix(READY_PREFIX)
            .await
            .map_err(MessagingError::backend)?
            .iter()
            .filter_map(|k| topic_of_ready_key(k).map(str::to_owned))
            .collect();
        let mut added_any = false;
        for topic in with_work.difference(&existing) {
            self.kv
                .put(&ready_key(topic), Vec::new())
                .await
                .map_err(MessagingError::backend)?;
            added_any = true;
        }
        self.last_rebuild_ms.store(now, Ordering::Relaxed);
        // A rebuild that ADDED a marker (a lost one, or a fresh-node self-populate) must wake the
        // drainer — the wake that would have fired at publish time was lost / predates this node.
        if added_any {
            self.wake.notify();
        }
        Ok(with_work.len())
    }

    async fn indexed_topics(&self) -> Result<Vec<String>, MessagingError> {
        // Every concrete topic the index currently knows (v0.7.1): topics with a live work-queue
        // record (`mq/{topic}/{id}`) UNION registered grouped topics (`mqgstate/{topic}/{group}`) —
        // the same authoritative concrete set `rebuild_ready_set` derives from. Used by the scheduler
        // `ConsumerFilter::All` maintenance/fallback pass to enumerate the concrete targets a
        // `{tenant}`-templated consumer fans in over (a template segment never appears in a topic key,
        // so `ready_topics` alone can't drive an `All`-pass template consumer). Membership only — no
        // work/backlog test (the caller claims per concrete topic; an empty claim is cheap and safe).
        let mut topics: std::collections::HashSet<String> = std::collections::HashSet::new();
        for key in self
            .kv
            .list_prefix("mq/")
            .await
            .map_err(MessagingError::backend)?
        {
            // `mq/{topic}/{id}` — topic is everything between the first `mq/` and the last `/`.
            if let Some(rest) = key.strip_prefix("mq/")
                && let Some(slash) = rest.rfind('/')
                && slash > 0
            {
                topics.insert(rest[..slash].to_string());
            }
        }
        for key in self
            .kv
            .list_prefix("mqgstate/")
            .await
            .map_err(MessagingError::backend)?
        {
            // `mqgstate/{topic}/{group}` — topic is everything between `mqgstate/` and the last `/`.
            if let Some(rest) = key.strip_prefix("mqgstate/")
                && let Some(slash) = rest.rfind('/')
                && slash > 0
            {
                topics.insert(rest[..slash].to_string());
            }
        }
        Ok(topics.into_iter().collect())
    }

    async fn due_topics(&self) -> Result<Vec<(String, u64)>, MessagingError> {
        // Per-topic earliest next-visible lease deadline, for the drainer's redelivery due-heap (B6).
        // A pure rebuild-from-durable-state source (the heap is a cache): the earliest `lease_until_ms`
        // among a topic's leased (future-dated) work-queue records + grouped in-flight entries. A
        // topic with only claimable-now work is omitted (the ready-set already covers it — the heap is
        // for TIME-based redelivery, not immediate work).
        let now = now_unix_ms();
        let mut due: HashMap<String, u64> = HashMap::new();
        let mut note = |topic: &str, until: u64| {
            if until > now {
                due.entry(topic.to_string())
                    .and_modify(|e| *e = (*e).min(until))
                    .or_insert(until);
            }
        };
        // Work-queue leased records.
        for key in self
            .kv
            .list_prefix("mq/")
            .await
            .map_err(MessagingError::backend)?
        {
            let Some(rest) = key.strip_prefix("mq/") else {
                continue;
            };
            let Some(slash) = rest.rfind('/') else {
                continue;
            };
            let topic = rest[..slash].to_string();
            if let Some(raw) = self.kv.get(&key).await.map_err(MessagingError::backend)?
                && let Ok(rec) = serde_json::from_slice::<Record>(&raw)
            {
                note(&topic, rec.lease_until_ms);
            }
        }
        // Grouped in-flight leases.
        for key in self
            .kv
            .list_prefix("mqgstate/")
            .await
            .map_err(MessagingError::backend)?
        {
            let Some(rest) = key.strip_prefix("mqgstate/") else {
                continue;
            };
            let Some(slash) = rest.rfind('/') else {
                continue;
            };
            let topic = rest[..slash].to_string();
            let group = &rest[slash + 1..];
            if let Some(state) = self.get_group_state(&topic, group).await? {
                for f in &state.in_flight {
                    note(&topic, f.lease_until_ms);
                }
            }
        }
        Ok(due.into_iter().collect())
    }

    async fn delivery_stats(&self, this_node: &str) -> Result<DeliveryStats, MessagingError> {
        let ready_set_size = self.ready_topics().await?.len();
        // Due-heap depth = the number of topics with a future lease deadline (the redelivery backstop
        // the drainer tracks). Computed from the same durable source the drainer rebuilds from.
        let due_heap_depth = self.due_topics().await?.len();
        let last = self.last_rebuild_ms.load(Ordering::Relaxed);
        let last_rebuild_age_ms = (last != 0).then(|| now_unix_ms().saturating_sub(last));
        Ok(DeliveryStats {
            ready_set_size,
            due_heap_depth,
            last_rebuild_age_ms,
            this_node: this_node.to_string(),
        })
    }

    fn wake_handle(&self) -> Option<Wake> {
        Some(self.wake.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kv::MemoryKv;
    use crate::{ByteStream, GetObject, ObjectMeta, StorageError};
    use std::collections::HashMap;
    use std::sync::Mutex;

    // ---- `{tenant}` topic matcher (v0.7.1 per-tenant fan-in) --------------------------------------

    /// A non-templated pattern matches ONLY its literal self, with NO bound tenant (`Exact`) — today's
    /// exact-string dispatch, unchanged.
    #[test]
    fn tenant_tmpl_matches_exact_is_literal_and_binds_no_tenant() {
        assert_eq!(
            tenant_tmpl_matches("p/bus/orders/created", "p/bus/orders/created"),
            Some(TenantMatch::Exact)
        );
        // A differing literal does not match.
        assert_eq!(
            tenant_tmpl_matches("p/bus/orders/created", "p/bus/orders/shipped"),
            None
        );
        // A non-templated pattern never matches a longer/shorter concrete.
        assert_eq!(tenant_tmpl_matches("a/b", "a/b/c"), None);
    }

    /// A `{tenant}` segment captures exactly one concrete segment (the bound tenant); the other
    /// segments must be byte-equal.
    #[test]
    fn tenant_tmpl_matches_template_captures_the_tenant_segment() {
        assert_eq!(
            tenant_tmpl_matches("p/bus/sync/{tenant}/import", "p/bus/sync/acme/import"),
            Some(TenantMatch::Tenant("acme".to_string()))
        );
        assert_eq!(
            tenant_tmpl_matches("p/bus/sync/{tenant}/import", "p/bus/sync/globex/import"),
            Some(TenantMatch::Tenant("globex".to_string()))
        );
        // A literal segment that differs from its concrete counterpart does not match.
        assert_eq!(
            tenant_tmpl_matches("p/bus/sync/{tenant}/import", "p/bus/sync/acme/export"),
            None
        );
    }

    /// `{tenant}` is a SINGLE segment — it never crosses `/`, so a template with N segments never
    /// matches a concrete with a different segment count (the gate's single-segment invariant).
    #[test]
    fn tenant_tmpl_matches_is_single_segment_never_crosses_slash() {
        // `sync/{tenant}/import` (3 segs) does NOT match `sync/a/b/import` (4 segs).
        assert_eq!(
            tenant_tmpl_matches("sync/{tenant}/import", "sync/a/b/import"),
            None
        );
        // An empty concrete segment against a `{tenant}` slot never matches (no real tenant value).
        assert_eq!(
            tenant_tmpl_matches("sync/{tenant}/import", "sync//import"),
            None
        );
    }

    /// Two `{tenant}` slots must capture the SAME value (one tenant per message/topic); a concrete
    /// whose two positions disagree does not match (fail-closed).
    #[test]
    fn tenant_tmpl_matches_repeated_slots_must_agree() {
        assert_eq!(
            tenant_tmpl_matches("t/{tenant}/x/{tenant}", "t/acme/x/acme"),
            Some(TenantMatch::Tenant("acme".to_string()))
        );
        assert_eq!(
            tenant_tmpl_matches("t/{tenant}/x/{tenant}", "t/acme/x/globex"),
            None
        );
    }

    /// Minimal in-memory blob store for the messaging tests.
    #[derive(Default)]
    struct MemStorage {
        objects: Mutex<HashMap<String, Vec<u8>>>,
    }

    #[async_trait]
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

    fn mq() -> LogMessaging {
        LogMessaging::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()))
    }

    /// `dead_letter` (v0.7.1 quarantine) moves a CLAIMED work-queue message straight to the DLQ,
    /// regardless of its attempt count, with the reason captured as `last_error`, and does NOT
    /// redeliver it (terminal). The one-attempt claim proves it is quarantined on the FIRST delivery,
    /// not after exhausting retries.
    #[tokio::test]
    async fn dead_letter_quarantines_a_claimed_message_terminally() {
        let mq = mq();
        mq.publish("q", b"poison").await.unwrap();
        // One claim (attempts=1, well under the max) — quarantine it directly.
        let batch = mq.claim("q", LEASE, 10, 5).await.unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].attempts, 1);
        mq.dead_letter(&batch[0], "tenant-seal-mismatch")
            .await
            .unwrap();
        // It is in the DLQ, and never redelivers (the live index record is gone).
        assert_eq!(mq.dead_letter_count("q").await.unwrap(), 1);
        assert!(
            mq.claim("q", Duration::ZERO, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
        // The reason survived onto the dead-letter record.
        let dl = mq
            .list_dead_letters("q", &DeadLetterFilter::default())
            .await
            .unwrap();
        assert_eq!(dl.len(), 1);
        assert_eq!(dl[0].last_error.as_deref(), Some("tenant-seal-mismatch"));
    }

    /// `indexed_topics` enumerates every concrete topic the index knows — work-queue topics UNION
    /// registered grouped topics — the authoritative concrete set the scheduler `All` pass fans a
    /// `{tenant}` consumer over. A never-published topic is absent.
    #[tokio::test]
    async fn indexed_topics_enumerates_concrete_topics() {
        let mq = mq();
        mq.publish("sync/acme/import", b"a").await.unwrap();
        mq.publish("sync/globex/import", b"b").await.unwrap();
        let got: std::collections::HashSet<String> =
            mq.indexed_topics().await.unwrap().into_iter().collect();
        assert!(got.contains("sync/acme/import"));
        assert!(got.contains("sync/globex/import"));
        assert!(!got.contains("sync/never/import"));
    }

    /// A `KvStore` whose durable-commit boundary (`put`/`write_batch`) always fails — drives the
    /// group-commit fail-all path (`publish`/`publish_batch` → `group_commit` → `write_batch` → error).
    struct FailingKv;
    #[async_trait]
    impl KvStore for FailingKv {
        async fn get(&self, _: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            Ok(None)
        }
        async fn put(&self, _: &str, _: Vec<u8>) -> Result<(), crate::kv::KvError> {
            Err(crate::kv::KvError::backend("commit failed"))
        }
        async fn delete(&self, _: &str) -> Result<(), crate::kv::KvError> {
            Ok(())
        }
        async fn list_prefix(&self, _: &str) -> Result<Vec<String>, crate::kv::KvError> {
            Ok(Vec::new())
        }
        async fn write_batch(&self, _: Vec<crate::kv::WriteOp>) -> Result<(), crate::kv::KvError> {
            Err(crate::kv::KvError::backend("commit failed"))
        }
    }

    /// A `KvStore` that delegates to an inner [`MemoryKv`] and counts `write_batch` calls — proves a
    /// group/batch coalesces into ONE durable commit rather than one per message.
    struct CountingKv {
        inner: MemoryKv,
        batches: std::sync::atomic::AtomicUsize,
        relaxed: std::sync::atomic::AtomicUsize,
    }
    #[async_trait]
    impl KvStore for CountingKv {
        async fn get(&self, k: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.inner.get(k).await
        }
        async fn put(&self, k: &str, v: Vec<u8>) -> Result<(), crate::kv::KvError> {
            self.inner.put(k, v).await
        }
        async fn delete(&self, k: &str) -> Result<(), crate::kv::KvError> {
            self.inner.delete(k).await
        }
        async fn list_prefix(&self, p: &str) -> Result<Vec<String>, crate::kv::KvError> {
            self.inner.list_prefix(p).await
        }
        fn atomic_write_batch(&self) -> bool {
            // Delegates to the atomic MemoryKv, so the ready-set fast path (B2) is enabled over it.
            self.inner.atomic_write_batch()
        }
        async fn write_batch(
            &self,
            ops: Vec<crate::kv::WriteOp>,
        ) -> Result<(), crate::kv::KvError> {
            self.batches
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.write_batch(ops).await
        }
        async fn write_batch_relaxed(
            &self,
            ops: Vec<crate::kv::WriteOp>,
        ) -> Result<(), crate::kv::KvError> {
            // Count relaxed vs durable separately so a test can assert the checkpoint cadence. The
            // inner MemoryKv is always durable, so correctness (all messages present) is preserved.
            self.relaxed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.write_batch(ops).await
        }
    }

    /// A `KvStore` that delegates to an inner [`MemoryKv`] but BLOCKS the first `write_batch` until
    /// released — so a test can hold one publisher inside the durable commit (holding the group-commit
    /// gate) while it stages another publisher behind it. `new()` returns the store plus an `entered`
    /// receiver (fires when the first commit begins) and a `release` sender (unblocks it). Uses
    /// `futures::channel::oneshot` (core's runtime-agnostic dep; tokio's `sync` isn't enabled here).
    struct GateKv {
        inner: MemoryKv,
        calls: std::sync::atomic::AtomicUsize,
        entered_tx: std::sync::Mutex<Option<futures::channel::oneshot::Sender<()>>>,
        release_rx: std::sync::Mutex<Option<futures::channel::oneshot::Receiver<()>>>,
    }
    impl GateKv {
        fn new() -> (
            Arc<Self>,
            futures::channel::oneshot::Receiver<()>,
            futures::channel::oneshot::Sender<()>,
        ) {
            let (entered_tx, entered_rx) = futures::channel::oneshot::channel();
            let (release_tx, release_rx) = futures::channel::oneshot::channel();
            let kv = Arc::new(Self {
                inner: MemoryKv::new(),
                calls: std::sync::atomic::AtomicUsize::new(0),
                entered_tx: std::sync::Mutex::new(Some(entered_tx)),
                release_rx: std::sync::Mutex::new(Some(release_rx)),
            });
            (kv, entered_rx, release_tx)
        }
    }
    #[async_trait]
    impl KvStore for GateKv {
        async fn get(&self, k: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.inner.get(k).await
        }
        async fn put(&self, k: &str, v: Vec<u8>) -> Result<(), crate::kv::KvError> {
            self.inner.put(k, v).await
        }
        async fn delete(&self, k: &str) -> Result<(), crate::kv::KvError> {
            self.inner.delete(k).await
        }
        async fn list_prefix(&self, p: &str) -> Result<Vec<String>, crate::kv::KvError> {
            self.inner.list_prefix(p).await
        }
        async fn write_batch(
            &self,
            ops: Vec<crate::kv::WriteOp>,
        ) -> Result<(), crate::kv::KvError> {
            if self
                .calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                == 0
            {
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                // Take the receiver OUT of the lock before awaiting (never hold a std guard across await).
                let rx = self.release_rx.lock().unwrap().take();
                if let Some(rx) = rx {
                    let _ = rx.await;
                }
            }
            self.inner.write_batch(ops).await
        }
    }

    const LEASE: Duration = Duration::from_secs(30);

    fn payloads(msgs: &[ClaimedMessage]) -> Vec<Vec<u8>> {
        msgs.iter().map(|m| m.payload.clone()).collect()
    }

    #[tokio::test]
    async fn consumer_groups_fan_out_and_ack_independently() {
        let mq = mq();
        let t = "bus/orders";
        // Two groups subscribe (first claim registers them + turns on retention),
        // *then* events flow — the fabric shape (workers deployed before events).
        assert!(
            mq.claim_grouped(t, "billing", StartPosition::Latest, LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            mq.claim_grouped(t, "audit", StartPosition::Latest, LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
        mq.publish(t, b"a").await.unwrap();
        mq.publish(t, b"b").await.unwrap();

        // Each group independently receives BOTH messages, in order.
        let billing = mq
            .claim_grouped(t, "billing", StartPosition::Latest, LEASE, 10, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&billing), vec![b"a".to_vec(), b"b".to_vec()]);
        let audit = mq
            .claim_grouped(t, "audit", StartPosition::Latest, LEASE, 10, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&audit), vec![b"a".to_vec(), b"b".to_vec()]);

        // Billing acks both; that removes only billing's copies — audit is untouched.
        for m in &billing {
            mq.ack(m).await.unwrap();
        }
        assert!(
            mq.claim_grouped(t, "billing", StartPosition::Latest, LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
        // Audit still has its two (leased) messages: nack makes them claimable now.
        for m in &audit {
            mq.nack(m).await.unwrap();
        }
        let audit_again = mq
            .claim_grouped(t, "audit", StartPosition::Latest, LEASE, 10, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&audit_again), vec![b"a".to_vec(), b"b".to_vec()]);
    }

    #[tokio::test]
    async fn consumer_group_start_position_latest_vs_earliest() {
        let mq = mq();
        let t = "bus/events";
        // A registered group turns on retention, then two events are published.
        assert!(
            mq.claim_grouped(t, "seed", StartPosition::Latest, LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
        mq.publish(t, b"a").await.unwrap();
        mq.publish(t, b"b").await.unwrap();

        // A NEW `earliest` group replays the retained backlog…
        let replay = mq
            .claim_grouped(t, "replay", StartPosition::Earliest, LEASE, 10, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&replay), vec![b"a".to_vec(), b"b".to_vec()]);
        // …while a NEW `latest` group starts empty (only events after it subscribes).
        let live = mq
            .claim_grouped(t, "live", StartPosition::Latest, LEASE, 10, 5)
            .await
            .unwrap();
        assert!(live.is_empty());
        mq.publish(t, b"c").await.unwrap();
        let live_after = mq
            .claim_grouped(t, "live", StartPosition::Latest, LEASE, 10, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&live_after), vec![b"c".to_vec()]);
    }

    #[tokio::test]
    async fn consumer_group_batches_backlog_by_max_batch() {
        // A group replays a backlog larger than one batch across successive claims,
        // advancing its high-water by at most `max_batch` each time (the bounded
        // range scan, not a full-log materialization).
        let mq = mq();
        let t = "bus/jobs";
        assert!(
            mq.claim_grouped(t, "worker", StartPosition::Earliest, LEASE, 2, 5)
                .await
                .unwrap()
                .is_empty()
        );
        for n in 0..5u8 {
            mq.publish(t, &[b'0' + n]).await.unwrap();
        }
        // Three claims of batch 2 drain 2 + 2 + 1, in order, with no overlap.
        let first = mq
            .claim_grouped(t, "worker", StartPosition::Earliest, LEASE, 2, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&first), vec![b"0".to_vec(), b"1".to_vec()]);
        let second = mq
            .claim_grouped(t, "worker", StartPosition::Earliest, LEASE, 2, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&second), vec![b"2".to_vec(), b"3".to_vec()]);
        let third = mq
            .claim_grouped(t, "worker", StartPosition::Earliest, LEASE, 2, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&third), vec![b"4".to_vec()]);
        // Caught up: the gate is closed, so a further claim scans nothing.
        assert!(
            mq.claim_grouped(t, "worker", StartPosition::Earliest, LEASE, 2, 5)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn consumer_group_dead_letters_after_max_attempts() {
        // A grouped message that never acks dead-letters after `max_attempts`
        // rather than redelivering forever, and is dropped from in-flight.
        let mq = mq();
        let t = "bus/flaky";
        assert!(
            mq.claim_grouped(t, "g", StartPosition::Earliest, LEASE, 10, 2)
                .await
                .unwrap()
                .is_empty()
        );
        mq.publish(t, b"x").await.unwrap();
        // Zero lease ⇒ each claim finds the in-flight entry immediately expired.
        for expected in 1..=2 {
            let batch = mq
                .claim_grouped(t, "g", StartPosition::Earliest, Duration::ZERO, 10, 2)
                .await
                .unwrap();
            assert_eq!(batch.len(), 1, "attempt {expected}");
            assert_eq!(batch[0].attempts, expected);
        }
        // Third claim exhausts attempts → dead-letter, deliver nothing, and stay empty.
        assert!(
            mq.claim_grouped(t, "g", StartPosition::Earliest, Duration::ZERO, 10, 2)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            mq.claim_grouped(t, "g", StartPosition::Earliest, Duration::ZERO, 10, 2)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn consumer_group_survives_restart() {
        // The group's compact state lives in the KV, so a fresh LogMessaging over
        // the same backends resumes at the same high-water — an already-acked
        // message is not redelivered, and un-acked work is.
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let t = "bus/resume";
        {
            let mq = LogMessaging::new(storage.clone(), kv.clone());
            assert!(
                mq.claim_grouped(t, "g", StartPosition::Earliest, LEASE, 10, 5)
                    .await
                    .unwrap()
                    .is_empty()
            );
            mq.publish(t, b"a").await.unwrap();
            mq.publish(t, b"b").await.unwrap();
            // Zero lease so the un-acked message is immediately re-claimable after
            // the restart (no need to wait out a real lease in a test).
            let batch = mq
                .claim_grouped(t, "g", StartPosition::Earliest, Duration::ZERO, 10, 5)
                .await
                .unwrap();
            assert_eq!(payloads(&batch), vec![b"a".to_vec(), b"b".to_vec()]);
            mq.ack(&batch[0]).await.unwrap(); // ack "a" only
        } // restart

        let mq = LogMessaging::new(storage, kv);
        // The resumed state still holds "b" in-flight with an expired lease → it
        // redelivers; "a" (acked, dropped from in-flight) never comes back.
        let redelivered = mq
            .claim_grouped(t, "g", StartPosition::Earliest, Duration::ZERO, 10, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&redelivered), vec![b"b".to_vec()]);
        assert_eq!(
            redelivered[0].attempts, 2,
            "redelivery re-charges the attempt"
        );
    }

    #[tokio::test]
    async fn gc_grouped_reclaims_only_fully_consumed_messages() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv);
        let t = "bus/retain";
        // Two groups; publish two messages both retain.
        for g in ["one", "two"] {
            assert!(
                mq.claim_grouped(t, g, StartPosition::Earliest, LEASE, 10, 5)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        mq.publish(t, b"a").await.unwrap();
        mq.publish(t, b"b").await.unwrap();

        // Group "one" claims + acks both; "two" hasn't consumed anything yet.
        let one = mq
            .claim_grouped(t, "one", StartPosition::Earliest, LEASE, 10, 5)
            .await
            .unwrap();
        for m in &one {
            mq.ack(m).await.unwrap();
        }
        // Nothing is reclaimable: "two" still needs both (id > its hwm of "").
        assert_eq!(mq.gc_grouped(t, GROUP_RETENTION_MS).await.unwrap(), 0);

        // "two" claims + acks both → now every group has consumed both.
        let two = mq
            .claim_grouped(t, "two", StartPosition::Earliest, LEASE, 10, 5)
            .await
            .unwrap();
        assert_eq!(payloads(&two), vec![b"a".to_vec(), b"b".to_vec()]);
        for m in &two {
            mq.ack(m).await.unwrap();
        }
        // Both are fully consumed → the sweep reclaims both log entries + payloads.
        assert_eq!(mq.gc_grouped(t, GROUP_RETENTION_MS).await.unwrap(), 2);
        let ids: Vec<String> = one.iter().map(|m| m.id.clone()).collect();
        for id in &ids {
            assert!(
                storage.head(&gpayload_key(t, id)).await.is_err(),
                "reclaimed payload for {id}"
            );
        }
        // A caught-up group still returns empty (state intact, log gone).
        assert!(
            mq.claim_grouped(t, "one", StartPosition::Earliest, LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn purge_topic_removes_every_durable_trace_incl_work_queue_and_ret_group() {
        // A run topic shape: a never-advanced `ret` retention group (pins the log for life) + emits.
        // A grouped publish writes BOTH a work-queue meta record AND a retained glog entry, so
        // `delete_group` + `retention_sweep` alone would leak the meta records + ready/logmax markers.
        // `purge_topic` must leave NOTHING behind.
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv.clone());
        let t = "acme/.boatramp-run/t_firm-a/run1";
        // Register the retention group (never advanced), then publish two retained events.
        assert!(
            mq.claim_grouped(t, "ret", StartPosition::Earliest, LEASE, 1, 1000)
                .await
                .unwrap()
                .is_empty()
        );
        mq.publish(t, b"progress").await.unwrap();
        mq.publish(t, b"result").await.unwrap();
        // Precondition: the work-queue meta records, the retained log, the `ret` group, and the
        // ready/logmax markers all exist (so the purge has something real to reclaim).
        assert_eq!(
            kv.list_prefix(&meta_prefix(t)).await.unwrap().len(),
            2,
            "two work-queue meta records (a grouped publish writes one each)"
        );
        assert_eq!(kv.list_prefix(&glog_prefix(t)).await.unwrap().len(), 2);
        assert_eq!(kv.list_prefix(&gstate_prefix(t)).await.unwrap().len(), 1);
        assert!(kv.get(&ready_key(t)).await.unwrap().is_some());
        assert!(kv.get(&logmax_key(t)).await.unwrap().is_some());

        mq.purge_topic(t).await.unwrap();

        // Every durable KV trace is gone — work-queue, grouped log, group state, markers.
        for prefix in [
            meta_prefix(t),
            glog_prefix(t),
            gstate_prefix(t),
            gdead_topic_prefix(t),
            dead_prefix(t),
        ] {
            assert!(
                kv.list_prefix(&prefix).await.unwrap().is_empty(),
                "purge left KV entries under {prefix}"
            );
        }
        for key in [ready_key(t), logmax_key(t), mqpolicy_key(t), pause_key(t)] {
            assert!(
                kv.get(&key).await.unwrap().is_none(),
                "purge left the marker {key}"
            );
        }
        // And the retained payloads are freed from object storage.
        assert!(
            storage
                .list(&format!("mqgp/{t}/"))
                .await
                .unwrap()
                .is_empty(),
            "purge left retained payloads in storage"
        );
        // Idempotent: a repeated purge is a clean no-op.
        mq.purge_topic(t).await.unwrap();
    }

    /// A `KvStore` over `MemoryKv` that counts `delete`s and fires `entered` on the very first one —
    /// so a test can observe `purge_topic` is mid-flight (has acquired the global `claim_lock` and
    /// begun deleting) and then prove a claim on ANOTHER topic interleaves (MEDIUM-1: the purge
    /// releases + re-acquires the lock between bounded chunks instead of holding it for the whole run).
    struct ChunkProbeKv {
        inner: MemoryKv,
        deletes: std::sync::atomic::AtomicUsize,
        /// Fired on the FIRST delete — "the purge is now inside chunk 1 holding the claim_lock".
        entered: Mutex<Option<futures::channel::oneshot::Sender<()>>>,
        /// Awaited on the FIRST delete (after `entered`) — holds the purge INSIDE chunk 1 (lock held)
        /// until the test releases it, so the test can deterministically park a competing claim as a
        /// waiter BEFORE the purge reaches the chunk-1 boundary.
        gate: Mutex<Option<futures::channel::oneshot::Receiver<()>>>,
    }
    #[async_trait]
    impl KvStore for ChunkProbeKv {
        async fn get(&self, k: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.inner.get(k).await
        }
        async fn put(&self, k: &str, v: Vec<u8>) -> Result<(), crate::kv::KvError> {
            self.inner.put(k, v).await
        }
        async fn delete(&self, k: &str) -> Result<(), crate::kv::KvError> {
            let n = self
                .deletes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                if let Some(tx) = self.entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                // Drop the std guard BEFORE awaiting (never hold it across an await).
                let gate = self.gate.lock().unwrap().take();
                if let Some(rx) = gate {
                    let _ = rx.await;
                }
            }
            self.inner.delete(k).await
        }
        async fn list_prefix(&self, p: &str) -> Result<Vec<String>, crate::kv::KvError> {
            self.inner.list_prefix(p).await
        }
        fn atomic_write_batch(&self) -> bool {
            self.inner.atomic_write_batch()
        }
        async fn write_batch(
            &self,
            ops: Vec<crate::kv::WriteOp>,
        ) -> Result<(), crate::kv::KvError> {
            self.inner.write_batch(ops).await
        }
    }

    /// MEDIUM-1: a big run's `purge_topic` RELEASES the instance-global `claim_lock` between bounded
    /// chunks (and YIELDS so a waiter is actually polled), so consumer delivery (a claim) on an
    /// UNRELATED topic is handed the lock at a chunk boundary instead of being starved for the whole
    /// ~Nk-key purge. Made deterministic on a single-threaded runtime: we hold the purge INSIDE chunk 1
    /// (lock held) until a competing claim has parked as a waiter, then release it. At the chunk-1
    /// boundary the purge drops the lock and yields; the parked claim (woken first) acquires the
    /// now-free lock BEFORE the purge re-takes it for chunk 2. We snapshot how many of the big topic's
    /// keys were deleted when the claim acquired: with the per-chunk release it is exactly ONE chunk's
    /// worth; an unchunked purge holding the lock throughout would force the claim to the very end
    /// (== the total). (Without the between-chunk yield the purge would steal the lock back via the
    /// `futures::lock::Mutex` fast path and the claim would never interleave — so this also guards the
    /// yield.)
    #[tokio::test]
    async fn purge_releases_claim_lock_between_chunks_so_other_topics_deliver() {
        let (entered_tx, entered_rx) = futures::channel::oneshot::channel();
        let (gate_tx, gate_rx) = futures::channel::oneshot::channel();
        let kv = Arc::new(ChunkProbeKv {
            inner: MemoryKv::new(),
            deletes: std::sync::atomic::AtomicUsize::new(0),
            entered: Mutex::new(Some(entered_tx)),
            gate: Mutex::new(Some(gate_rx)),
        });
        let mq = Arc::new(LogMessaging::new(
            Arc::new(MemStorage::default()),
            kv.clone(),
        ));
        let big = "acme/.boatramp-run/t_firm-a/runbig";
        let other = "orders/created";
        // Seed the big run topic with 2×PURGE_CHUNK direct work-queue records so the purge spans ≥2
        // bounded chunks (⇒ a chunk boundary). Seeded directly (fast) — the purge enumerates + deletes
        // them exactly as it would a real maxed run.
        const N: usize = 2 * 1024;
        for i in 0..N {
            kv.inner
                .put(&format!("{}{i:08}", meta_prefix(big)), b"x".to_vec())
                .await
                .unwrap();
        }
        // The unrelated topic has one claimable message.
        mq.publish(other, b"msg").await.unwrap();

        // Start the purge; it takes the claim_lock for chunk 1 and blocks at its FIRST delete (holding
        // the lock) until we release the gate.
        let mqp = mq.clone();
        let purge = tokio::spawn(async move { mqp.purge_topic(big).await.unwrap() });
        entered_rx.await.unwrap();

        // Spawn a claim on the UNRELATED topic; it parks as a waiter on the held claim_lock and returns
        // the delete-count it observes right after it acquires + completes.
        let mqc = mq.clone();
        let kvc = kv.clone();
        let claim = tokio::spawn(async move {
            let got = mqc.claim(other, LEASE, 10, 5).await.unwrap();
            (
                got.len(),
                kvc.deletes.load(std::sync::atomic::Ordering::SeqCst),
            )
        });
        // Let the claim task run up to the point where it parks on the (held) lock.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        // Release the purge: chunk 1 completes, drops the lock at the boundary + yields, and the parked
        // claim is handed the now-free lock before the purge re-acquires for chunk 2.
        let _ = gate_tx.send(());

        let (claimed, snapshot) = claim.await.unwrap();
        assert_eq!(claimed, 1, "the claim delivered during the big purge");
        assert!(
            snapshot < N,
            "the claim interleaved at the chunk boundary (deleted {snapshot}/{N} — an unchunked purge \
             holding the lock throughout would force the claim to {N})"
        );

        purge.await.unwrap();
        // COMPLETE across the chunk boundary: the big topic is fully reclaimed.
        assert!(
            kv.inner
                .list_prefix(&meta_prefix(big))
                .await
                .unwrap()
                .is_empty(),
            "chunked purge still reclaims every key"
        );
    }

    /// A `KvStore` over `MemoryKv` that fails the delete at a chosen index once, then (disarmed) lets
    /// every delete through — simulates a crash/error partway through a chunked purge.
    struct FlakyDeleteKv {
        inner: MemoryKv,
        deletes: std::sync::atomic::AtomicUsize,
        fail_at: std::sync::atomic::AtomicUsize,
    }
    #[async_trait]
    impl KvStore for FlakyDeleteKv {
        async fn get(&self, k: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.inner.get(k).await
        }
        async fn put(&self, k: &str, v: Vec<u8>) -> Result<(), crate::kv::KvError> {
            self.inner.put(k, v).await
        }
        async fn delete(&self, k: &str) -> Result<(), crate::kv::KvError> {
            let n = self
                .deletes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == self.fail_at.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(crate::kv::KvError::backend(
                    "simulated mid-purge interruption",
                ));
            }
            self.inner.delete(k).await
        }
        async fn list_prefix(&self, p: &str) -> Result<Vec<String>, crate::kv::KvError> {
            self.inner.list_prefix(p).await
        }
        fn atomic_write_batch(&self) -> bool {
            self.inner.atomic_write_batch()
        }
        async fn write_batch(
            &self,
            ops: Vec<crate::kv::WriteOp>,
        ) -> Result<(), crate::kv::KvError> {
            self.inner.write_batch(ops).await
        }
    }

    /// MEDIUM-1 idempotency: because the chunked purge can be interrupted mid-way (and because the
    /// caller — `reclaim_run` — deletes the run-state record only AFTER the purge returns Ok, so the
    /// next sweep re-runs it), the purge must FINISH a partially-purged topic on a re-run. We fail a
    /// delete in the middle of the second chunk, confirm the purge errored with the topic only
    /// partly drained, then re-run it (disarmed) and confirm it reclaims everything.
    #[tokio::test]
    async fn purge_is_idempotent_across_a_chunk_boundary_interruption() {
        let kv = Arc::new(FlakyDeleteKv {
            inner: MemoryKv::new(),
            deletes: std::sync::atomic::AtomicUsize::new(0),
            fail_at: std::sync::atomic::AtomicUsize::new(1500), // mid second chunk (PURGE_CHUNK=1024)
        });
        let mq = LogMessaging::new(Arc::new(MemStorage::default()), kv.clone());
        let t = "acme/.boatramp-run/t_firm-a/runflaky";
        const N: usize = 2 * 1024 + 500;
        for i in 0..N {
            kv.inner
                .put(&format!("{}{i:08}", meta_prefix(t)), b"x".to_vec())
                .await
                .unwrap();
        }
        // First pass: the armed KV errors mid second chunk ⇒ the purge fails with the topic only
        // partly drained (chunking means a crash leaves a partial).
        assert!(
            mq.purge_topic(t).await.is_err(),
            "the interruption surfaced"
        );
        let remaining = kv.inner.list_prefix(&meta_prefix(t)).await.unwrap().len();
        assert!(
            (1..N).contains(&remaining),
            "partly purged: {remaining} of {N} remain (neither untouched nor already complete)"
        );
        // Disarm and re-run: the purge finishes the partially-purged topic (COMPLETE + IDEMPOTENT).
        kv.fail_at
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
        mq.purge_topic(t).await.unwrap();
        assert!(
            kv.inner
                .list_prefix(&meta_prefix(t))
                .await
                .unwrap()
                .is_empty(),
            "the re-run reclaimed every remaining key"
        );
    }

    #[tokio::test]
    async fn publish_claim_ack_roundtrip_and_fifo() {
        let mq = mq();
        mq.publish("orders/created", b"a").await.unwrap();
        mq.publish("orders/created", b"b").await.unwrap();

        let batch = mq.claim("orders/created", LEASE, 10, 5).await.unwrap();
        assert_eq!(batch.len(), 2);
        // Best-effort FIFO: published order preserved.
        assert_eq!(batch[0].payload, b"a");
        assert_eq!(batch[1].payload, b"b");
        assert_eq!(batch[0].attempts, 1);

        // Leased: a second claim sees nothing until the lease lapses or an ack.
        assert!(
            mq.claim("orders/created", LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );

        for m in &batch {
            mq.ack(m).await.unwrap();
        }
        // Acked messages are gone.
        assert!(
            mq.claim("orders/created", LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn topic_scoping_excludes_subtopics() {
        let mq = mq();
        mq.publish("orders", b"top").await.unwrap();
        mq.publish("orders/created", b"sub").await.unwrap();
        let batch = mq.claim("orders", LEASE, 10, 5).await.unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].payload, b"top");
    }

    #[tokio::test]
    async fn lease_expiry_redelivers() {
        let mq = mq();
        mq.publish("t", b"x").await.unwrap();
        // Zero lease: the message is immediately re-claimable (redelivery).
        let first = mq.claim("t", Duration::ZERO, 10, 5).await.unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].attempts, 1);
        let second = mq.claim("t", LEASE, 10, 5).await.unwrap();
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].attempts, 2); // redelivered, attempt charged again
    }

    // P2 delivery modes: a far-future delay defers delivery; a no-delay companion is claimable now.
    // (Delivery AFTER the delay elapses is exercised in the cluster crate's conformance, which has a
    // tokio time driver; the mechanism — an expired not-before on an attempts-0 record — is the same
    // lease-expiry path as `lease_expiry_redelivers`.)
    #[tokio::test]
    async fn delayed_publish_defers_until_its_not_before() {
        let mq = mq();
        mq.publish_delayed_ctx("t", b"later", Duration::from_secs(3600), None)
            .await
            .unwrap();
        mq.publish_delayed_ctx("t", b"now", Duration::ZERO, None)
            .await
            .unwrap();
        assert_eq!(mq.backlog("t").await.unwrap(), 2, "both durably enqueued");
        let ready = mq.claim("t", LEASE, 10, 5).await.unwrap();
        assert_eq!(
            payloads(&ready),
            vec![b"now".to_vec()],
            "delayed one deferred"
        );
        assert_eq!(ready[0].attempts, 1);
    }

    // P2 delivery-mode TTL: plan_claim dead-letters an expired (past-`expires_at`) undelivered message
    // with reason `ttl-expired`, instead of leasing it; a live one leases normally. Pure + deterministic
    // (plan_claim takes `now_ms`), so no clock/sleep needed.
    #[test]
    fn plan_claim_dead_letters_an_expired_message() {
        let expired = Record {
            expires_at_ms: 100, // expired at t=100
            ..Record::fresh(None)
        };
        let live = Record::fresh(None); // no expiry
        let actions = plan_claim(
            vec![
                ("0000000000100-a".to_string(), expired),
                ("0000000000200-b".to_string(), live),
            ],
            1_000, // now = 1000 > 100 ⇒ the first is expired
            30_000,
            10,
            5,
        );
        assert!(
            matches!(&actions[0], ClaimAction::DeadLetter { record, .. }
                if record.last_error.as_deref() == Some("ttl-expired")),
            "the expired message dead-letters with the ttl-expired reason"
        );
        assert!(
            matches!(&actions[1], ClaimAction::Lease { .. }),
            "the live message leases normally"
        );
    }

    // P2 delivery-mode priority: plan_claim leases higher priority first, FIFO within a priority.
    // Pure + deterministic (a total sort order → same lease sequence on every replica).
    #[test]
    fn plan_claim_orders_by_priority_then_fifo() {
        let hi = Record {
            priority: 5,
            ..Record::fresh(None)
        };
        let actions = plan_claim(
            vec![
                ("0000000000001-a".to_string(), Record::fresh(None)), // id 1, prio 0
                ("0000000000002-b".to_string(), hi),                  // id 2, prio 5
                ("0000000000003-c".to_string(), Record::fresh(None)), // id 3, prio 0
            ],
            1_000,
            30_000,
            10,
            5,
        );
        let leased: Vec<&str> = actions
            .iter()
            .filter_map(|a| match a {
                ClaimAction::Lease { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            leased,
            vec!["0000000000002-b", "0000000000001-a", "0000000000003-c"],
            "high-priority b leases first, then a & c FIFO within the default priority"
        );
    }

    #[tokio::test]
    async fn nack_makes_claimable_again() {
        let mq = mq();
        mq.publish("t", b"x").await.unwrap();
        let m = mq.claim("t", LEASE, 10, 5).await.unwrap().pop().unwrap();
        mq.nack(&m).await.unwrap();
        let again = mq.claim("t", LEASE, 10, 5).await.unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].attempts, 2);
    }

    #[tokio::test]
    async fn subscribe_receives_live_broadcast() {
        use futures::StreamExt;
        let mq = mq();
        let mut sub = mq.subscribe("events", None);
        // A message published *before* subscribing isn't replayed (live only),
        // so publish after subscribing.
        mq.publish("events", b"hello").await.unwrap();
        mq.publish("events", b"world").await.unwrap();
        assert_eq!(&sub.next().await.unwrap().payload[..], b"hello");
        assert_eq!(&sub.next().await.unwrap().payload[..], b"world");
        // A different topic isn't delivered here.
        mq.publish("other", b"nope").await.unwrap();
        mq.publish("events", b"again").await.unwrap();
        assert_eq!(&sub.next().await.unwrap().payload[..], b"again");
    }

    #[tokio::test]
    async fn last_event_id_replays_recent_then_goes_live() {
        use futures::StreamExt;
        let mq = mq();
        // A first subscriber keeps the topic's hub (and ring) alive while three
        // events are published.
        let mut keepalive = mq.subscribe("events", None);
        mq.publish("events", b"one").await.unwrap();
        mq.publish("events", b"two").await.unwrap();
        mq.publish("events", b"three").await.unwrap();
        // Capture the id of the first event (the keepalive sub sees them live).
        let first = keepalive.next().await.unwrap();
        assert_eq!(&first.payload[..], b"one");

        // A late subscriber resuming from the first id gets the buffered tail
        // (two, three) before any live event.
        let mut resumed = mq.subscribe("events", Some(&first.id));
        assert_eq!(&resumed.next().await.unwrap().payload[..], b"two");
        assert_eq!(&resumed.next().await.unwrap().payload[..], b"three");
        // Then it switches to the live feed.
        mq.publish("events", b"four").await.unwrap();
        assert_eq!(&resumed.next().await.unwrap().payload[..], b"four");
    }

    /// A coordinator with no ephemeral rates (the bulk fan-out tests publish hundreds in a burst).
    fn unthrottled_mq() -> LogMessaging {
        mq().with_ephemeral_limits(
            EphemeralLimits::default()
                .with_per_topic_rate_per_sec(0)
                .with_per_project_rate_per_sec(0)
                .with_node_rate_per_sec(0),
        )
    }

    /// **Gate (E2-L1) — per-project fairness.** One project spreading over many topics is capped by
    /// its project bucket while another project still publishes; a project refused by its own bucket
    /// spends none of the node budget. (Mutation-verified: dropping the project bucket turns this
    /// red.)
    #[tokio::test]
    async fn ephemeral_publish_is_fair_across_projects() {
        let refused =
            |r: Result<u32, MessagingError>| matches!(r, Err(MessagingError::RateExceeded(_)));
        let m = mq().with_ephemeral_limits(
            EphemeralLimits::default()
                .with_per_topic_rate_per_sec(0)
                .with_per_project_rate_per_sec(2)
                .with_node_rate_per_sec(0),
        );
        assert!(m.publish_ephemeral("acme/bus/t1", b"x").await.is_ok());
        assert!(m.publish_ephemeral("acme/site/t2", b"x").await.is_ok());
        assert!(
            refused(m.publish_ephemeral("acme/bus/t3", b"x").await),
            "a third topic of the same project is over its project rate"
        );
        assert!(
            m.publish_ephemeral("globex/bus/t1", b"x").await.is_ok(),
            "another project is unaffected"
        );

        // A project refused by its own bucket keeps the node budget for the others.
        let m = mq().with_ephemeral_limits(
            EphemeralLimits::default()
                .with_per_topic_rate_per_sec(0)
                .with_per_project_rate_per_sec(1)
                .with_node_rate_per_sec(2),
        );
        assert!(m.publish_ephemeral("acme/bus/a", b"x").await.is_ok()); // node: 1 left
        assert!(refused(m.publish_ephemeral("acme/bus/b", b"x").await)); // project refuses
        assert!(m.publish_ephemeral("globex/bus/a", b"x").await.is_ok()); // node: 0 left
        assert!(refused(m.publish_ephemeral("initech/bus/a", b"x").await));
        assert_eq!(
            EphemeralLimits::default().per_project_rate_per_sec,
            DEFAULT_EPHEMERAL_PROJECT_RATE
        );
    }

    /// **Gate (E-M1a) — a default ephemeral rate applies with no topic policy.** Per topic (one
    /// noisy topic is refused while another still flows), and node-wide (many topics cannot add up
    /// past it). A topic refused by its own bucket spends none of the node budget; a topic policy's
    /// `max_rate_per_sec` replaces the per-topic default. (Mutation-verified: dropping the default
    /// topic bucket, or the node bucket, turns this red.)
    #[tokio::test]
    async fn ephemeral_publish_has_a_default_rate_per_topic_and_node_wide() {
        let rate = |topic: u32, node: u32| {
            mq().with_ephemeral_limits(
                EphemeralLimits::default()
                    .with_per_topic_rate_per_sec(topic)
                    .with_node_rate_per_sec(node),
            )
        };
        let refused =
            |r: Result<u32, MessagingError>| matches!(r, Err(MessagingError::RateExceeded(_)));

        // Per topic: a one-per-second default admits the first and refuses the second at once;
        // another topic still has its own token.
        let mq = rate(1, 0);
        assert!(mq.publish_ephemeral("a", b"1").await.is_ok());
        assert!(refused(mq.publish_ephemeral("a", b"2").await));
        assert!(mq.publish_ephemeral("b", b"1").await.is_ok());

        // Node-wide: two tokens across all topics; a topic refused by its own bucket spends none.
        let mq = rate(1, 2);
        assert!(mq.publish_ephemeral("a", b"1").await.is_ok()); // node: 1 left
        assert!(refused(mq.publish_ephemeral("a", b"2").await)); // topic refuses; node keeps 1
        assert!(mq.publish_ephemeral("b", b"1").await.is_ok()); // node: 0 left
        assert!(
            refused(mq.publish_ephemeral("c", b"1").await),
            "the node-wide rate caps the sum over topics"
        );

        // A topic policy's rate replaces the per-topic default (the node rate still applies).
        let mq = rate(1, 0);
        mq.set_topic_policy("hot", TopicPolicy::new().with_max_rate_per_sec(Some(3)))
            .await
            .unwrap();
        for _ in 0..3 {
            assert!(mq.publish_ephemeral("hot", b"x").await.is_ok());
        }
        assert!(refused(mq.publish_ephemeral("hot", b"x").await));

        // The defaults are on with no configuration at all.
        let d = EphemeralLimits::default();
        assert_eq!(d.per_topic_rate_per_sec, DEFAULT_EPHEMERAL_TOPIC_RATE);
        assert_eq!(d.node_rate_per_sec, DEFAULT_EPHEMERAL_NODE_RATE);
        assert_eq!(d.max_payload_bytes, 64 * 1024);
    }

    /// **Gate (E-M1b) — the ephemeral payload cap.** A payload over the cap is refused
    /// `PayloadTooLarge` (naming the size and the cap) and reaches no subscriber; one exactly at the
    /// cap is delivered. (Mutation-verified: dropping the check turns this red.)
    #[tokio::test]
    async fn ephemeral_publish_refuses_a_payload_over_the_cap() {
        use futures::StreamExt;
        let mq = mq().with_ephemeral_limits(EphemeralLimits::default().with_max_payload_bytes(8));
        let mut sub = mq.subscribe("presence", None);
        match mq.publish_ephemeral("presence", b"123456789").await {
            Err(MessagingError::PayloadTooLarge { len: 9, max: 8, .. }) => {}
            other => panic!("expected PayloadTooLarge, got {other:?}"),
        }
        assert_eq!(
            mq.publish_ephemeral("presence", b"12345678").await.unwrap(),
            1
        );
        assert_eq!(
            &sub.next().await.unwrap().payload[..],
            b"12345678",
            "only the in-cap one"
        );
        let err = mq
            .publish_ephemeral("presence", &[0; 9])
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("8-byte cap"), "{err}");
        // The default cap is 64 KiB.
        let mq = unthrottled_mq();
        assert!(mq.publish_ephemeral("t", &vec![0; 64 * 1024]).await.is_ok());
        assert!(
            mq.publish_ephemeral("t", &vec![0; 64 * 1024 + 1])
                .await
                .is_err()
        );
    }

    /// The exporter renders every ephemeral / relay counter by name.
    #[test]
    fn ephemeral_metrics_render_every_counter() {
        let text = ephemeral_metrics::render_prometheus();
        for name in [
            "boatramp_ephemeral_refused_total{reason=\"rate\"}",
            "boatramp_ephemeral_refused_total{reason=\"size\"}",
            "boatramp_stream_relay_dropped_total{kind=\"ephemeral\"}",
            "boatramp_stream_relay_dropped_total{kind=\"durable\"}",
            "boatramp_stream_relay_timeouts_total ",
            "boatramp_stream_relay_oversize_total ",
            "boatramp_stream_relay_peer_paused_total ",
            "# TYPE boatramp_stream_relay_queue_depth gauge",
            "boatramp_ephemeral_relay_local_only_total ",
        ] {
            assert!(text.contains(name), "{name} missing:\n{text}");
        }
    }

    /// The per-topic default buckets stay bounded: past the soft cap, idle (refilled) buckets are
    /// pruned, and a node whose budget is spent refuses before creating a bucket for a new topic.
    #[tokio::test]
    async fn ephemeral_topic_buckets_stay_bounded() {
        let gov = EphemeralGovernor::new(
            EphemeralLimits::default()
                .with_per_topic_rate_per_sec(1000)
                .with_node_rate_per_sec(0),
        );
        for i in 0..EPHEMERAL_BUCKETS_SOFT_MAX {
            gov.admit(&format!("t{i}"), 1, None, |_| true).unwrap();
        }
        assert_eq!(gov.topic_buckets(), EPHEMERAL_BUCKETS_SOFT_MAX);
        // A millisecond refills every bucket at 1000/s; the next new topic prunes them.
        std::thread::sleep(std::time::Duration::from_millis(20));
        gov.admit("fresh", 1, None, |_| true).unwrap();
        assert!(gov.topic_buckets() < 10, "{}", gov.topic_buckets());

        // An exhausted node refuses a new topic without creating its bucket.
        let gov = EphemeralGovernor::new(
            EphemeralLimits::default()
                .with_per_topic_rate_per_sec(1000)
                .with_node_rate_per_sec(1),
        );
        gov.admit("first", 1, None, |_| true).unwrap();
        assert!(gov.admit("second", 1, None, |_| true).is_err());
        assert_eq!(
            gov.topic_buckets(),
            1,
            "no bucket for a topic refused by the node"
        );
    }

    /// Every KV key and every stored object, for the "an ephemeral publish stores NOTHING" gates.
    async fn everything_stored(storage: &MemStorage, kv: &MemoryKv) -> (Vec<String>, Vec<String>) {
        use crate::kv::KvStore as _;
        let keys = kv.list_prefix("").await.unwrap();
        let objects = Storage::list(storage, "")
            .await
            .unwrap()
            .into_iter()
            .map(|o| o.key)
            .collect();
        (keys, objects)
    }

    /// **Gate — an ephemeral publish is never stored.** With NO subscriber it is dropped: zero KV
    /// records (no index, ready marker, due entry, retained log), zero payload objects, nothing ready,
    /// indexed, due or in the backlog, and the count is 0. With a subscriber it is delivered — and
    /// STILL nothing is stored. (Mutation-verified: routing `publish_ephemeral` through
    /// `publish_ctx` turns this red.)
    #[tokio::test]
    async fn ephemeral_publish_stores_nothing_and_drops_without_a_subscriber() {
        use futures::StreamExt;
        let storage = Arc::new(MemStorage::default());
        let kv = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv.clone());

        assert_eq!(
            mq.publish_ephemeral("presence/room-1", b"typing")
                .await
                .unwrap(),
            0,
            "nobody listening: handed to no one"
        );
        let mut sub = mq.subscribe("presence/room-1", None);
        assert_eq!(
            mq.publish_ephemeral("presence/room-1", b"here")
                .await
                .unwrap(),
            1
        );
        let got = sub.next().await.unwrap();
        assert_eq!(&got.payload[..], b"here");
        assert!(got.is_ephemeral(), "an ephemeral event carries no id");

        assert_eq!(
            everything_stored(&storage, &kv).await,
            (Vec::new(), Vec::new()),
            "an ephemeral publish must store nothing"
        );
        assert!(mq.ready_topics().await.unwrap().is_empty());
        assert!(mq.indexed_topics().await.unwrap().is_empty());
        assert!(mq.due_topics().await.unwrap().is_empty());
        assert_eq!(mq.backlog("presence/room-1").await.unwrap(), 0);
        assert!(
            mq.claim("presence/room-1", LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty(),
            "nothing to claim"
        );
    }

    /// The count is the number of live subscribers on this node it was handed to: each subscriber of
    /// the topic counts once, a subscriber of another topic does not, a dropped one does not, and a
    /// subscriber whose 64-slot buffer is full skips it (not counted, not blocked).
    #[tokio::test]
    async fn ephemeral_publish_counts_the_local_subscribers_it_reached() {
        use futures::StreamExt;
        let mq = unthrottled_mq();
        let mut a = mq.subscribe("presence", None);
        let mut b = mq.subscribe("presence", None);
        let _other = mq.subscribe("elsewhere", None);
        assert_eq!(mq.publish_ephemeral("presence", b"1").await.unwrap(), 2);
        assert_eq!(&a.next().await.unwrap().payload[..], b"1");
        assert_eq!(&b.next().await.unwrap().payload[..], b"1");
        drop(b);
        assert_eq!(mq.publish_ephemeral("presence", b"2").await.unwrap(), 1);
        assert_eq!(&a.next().await.unwrap().payload[..], b"2");

        // Fill `a`'s buffer without reading it; once full, a further event skips it.
        let mut handed = 0;
        for _ in 0..200 {
            handed += mq.publish_ephemeral("presence", b"x").await.unwrap();
        }
        assert!(handed < 200, "a full buffer skips the event: {handed}");
        assert_eq!(mq.publish_ephemeral("presence", b"y").await.unwrap(), 0);
    }

    /// An ephemeral event never enters the `Last-Event-ID` resume ring: a client resuming from the
    /// last DURABLE id is replayed only the durable events after it, never an ephemeral one — and a
    /// burst of ephemeral events (more than the ring holds) does not evict a durable event from it.
    #[tokio::test]
    async fn ephemeral_events_are_not_in_the_resume_ring() {
        use futures::StreamExt;
        let mq = unthrottled_mq();
        // Never read: it only keeps the topic's hub (and ring) alive; its buffer fills and skips.
        let _hub = mq.subscribe("events", None);
        let mut keepalive = mq.subscribe("events", None);
        mq.publish("events", b"durable-1").await.unwrap();
        let first = keepalive.next().await.unwrap();
        for _ in 0..(STREAM_RING * 2) {
            mq.publish_ephemeral("events", b"ephemeral").await.unwrap();
            keepalive.next().await.unwrap();
        }
        mq.publish("events", b"durable-2").await.unwrap();
        assert_eq!(&first.payload[..], b"durable-1");
        assert!(!first.is_ephemeral());

        let mut resumed = mq.subscribe("events", Some(&first.id));
        assert_eq!(
            &resumed.next().await.unwrap().payload[..],
            b"durable-2",
            "the ring replays durable events only"
        );
        // Resuming from the very start (an id below everything) replays only the two durable ones.
        let mut from_start = mq.subscribe("events", Some("0"));
        assert_eq!(&from_start.next().await.unwrap().payload[..], b"durable-1");
        assert_eq!(&from_start.next().await.unwrap().payload[..], b"durable-2");
        mq.publish("events", b"live").await.unwrap();
        assert_eq!(&from_start.next().await.unwrap().payload[..], b"live");
    }

    /// The topic's operator rate limit applies to an ephemeral publish exactly as to a publish (and
    /// draws from the same per-node bucket); its depth cap does not, since nothing is enqueued.
    #[tokio::test]
    async fn ephemeral_publish_honours_the_rate_limit_but_not_the_depth_cap() {
        let mq = mq();
        mq.set_topic_policy(
            "presence",
            TopicPolicy::new()
                .with_max_rate_per_sec(Some(2))
                .with_max_depth(Some(0)),
        )
        .await
        .unwrap();
        assert!(mq.publish_ephemeral("presence", b"1").await.is_ok());
        assert!(mq.publish_ephemeral("presence", b"2").await.is_ok());
        assert!(matches!(
            mq.publish_ephemeral("presence", b"3").await,
            Err(MessagingError::RateExceeded(_))
        ));
        assert!(
            matches!(
                mq.publish("presence", b"4").await,
                Err(MessagingError::DepthExceeded(_) | MessagingError::RateExceeded(_))
            ),
            "a durable publish is still capped"
        );
    }

    #[tokio::test]
    async fn dropped_subscriber_is_pruned_without_error() {
        let mq = mq();
        {
            let _sub = mq.subscribe("events", None);
        } // dropped
        // Publishing after the subscriber is gone must not error.
        mq.publish("events", b"x").await.unwrap();
    }

    #[tokio::test]
    async fn dead_letters_after_max_attempts() {
        let mq = mq();
        mq.publish("t", b"x").await.unwrap();
        // max_attempts = 2: deliver twice (re-claiming via zero lease), then the
        // third claim dead-letters instead of delivering.
        for expected in 1..=2 {
            let m = mq.claim("t", Duration::ZERO, 10, 2).await.unwrap();
            assert_eq!(m.len(), 1, "attempt {expected}");
            assert_eq!(m[0].attempts, expected);
        }
        let exhausted = mq.claim("t", Duration::ZERO, 10, 2).await.unwrap();
        assert!(
            exhausted.is_empty(),
            "should dead-letter, not deliver a 3rd time"
        );
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 1);
    }

    // A **grouped** (fan-out) consumer's poison message must land in an INSPECTABLE dead-letter
    // store — counted, redrivable (with its payload), purgeable — not silently invisible. Before
    // the fix, grouped dead-letters went to `mqgd/…` while the operator ops scanned only `mqdead/…`,
    // so `dead_letters` reported 0 for exactly this fan-out case. Mirrors the work-queue
    // DLQ tests, for a group.
    #[tokio::test]
    async fn grouped_dead_letters_are_visible_redrivable_and_purgeable() {
        let mq = mq();
        let t = "bus/sync";
        // Register the group (first claim), publish one poison message.
        assert!(
            mq.claim_grouped(t, "worker", StartPosition::Latest, Duration::ZERO, 10, 2)
                .await
                .unwrap()
                .is_empty()
        );
        mq.publish(t, b"poison").await.unwrap();
        // max_attempts = 2: two deliveries (ZERO lease ⇒ immediate re-claim), then the 3rd
        // dead-letters instead of delivering.
        for expected in 1..=2 {
            let m = mq
                .claim_grouped(t, "worker", StartPosition::Latest, Duration::ZERO, 10, 2)
                .await
                .unwrap();
            assert_eq!(m.len(), 1, "grouped attempt {expected}");
            assert_eq!(m[0].attempts, expected);
        }
        assert!(
            mq.claim_grouped(t, "worker", StartPosition::Latest, Duration::ZERO, 10, 2)
                .await
                .unwrap()
                .is_empty()
        );
        // VISIBLE: the grouped poison message is counted (the fix).
        assert_eq!(mq.dead_letter_count(t).await.unwrap(), 1);

        // REDRIVABLE: requeues exactly it, and it redelivers with its payload + fresh attempts.
        assert_eq!(mq.redrive_dead_letters(t).await.unwrap(), 1);
        assert_eq!(mq.dead_letter_count(t).await.unwrap(), 0);
        let again = mq
            .claim_grouped(t, "worker", StartPosition::Latest, Duration::ZERO, 10, 2)
            .await
            .unwrap();
        assert_eq!(payloads(&again), vec![b"poison".to_vec()]);
        assert_eq!(again[0].attempts, 1, "redrive reset the attempt count");

        // PURGEABLE: exhaust it again (attempt 2, then dead), then purge removes exactly it.
        assert_eq!(
            mq.claim_grouped(t, "worker", StartPosition::Latest, Duration::ZERO, 10, 2)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            mq.claim_grouped(t, "worker", StartPosition::Latest, Duration::ZERO, 10, 2)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(mq.dead_letter_count(t).await.unwrap(), 1);
        assert_eq!(mq.purge_dead_letters(t).await.unwrap(), 1);
        assert_eq!(mq.dead_letter_count(t).await.unwrap(), 0);
    }

    // P1 inspection stats: in-flight (leased-but-unacked) is a subset of backlog, and
    // oldest_pending_ms exposes the backlog frontier — so an operator can tell "draining" from
    // "wedged" and "how stale". Read-only; never mutate the queue.
    #[tokio::test]
    async fn stats_expose_in_flight_and_oldest_pending() {
        let mq = mq();
        // Empty topic: nothing pending, nothing in-flight.
        assert_eq!(mq.oldest_pending_ms("t").await.unwrap(), None);
        assert_eq!(mq.in_flight_count("t").await.unwrap(), 0);
        // Published but unclaimed: pending (an age exists — the id carries the publish time), but
        // nothing is leased yet.
        mq.publish("t", b"a").await.unwrap();
        mq.publish("t", b"b").await.unwrap();
        assert!(mq.oldest_pending_ms("t").await.unwrap().is_some());
        assert_eq!(mq.in_flight_count("t").await.unwrap(), 0);
        // Claim both with a long lease → in-flight == 2 (backlog also 2, still pending).
        let claimed = mq.claim("t", Duration::from_secs(60), 10, 5).await.unwrap();
        assert_eq!(claimed.len(), 2);
        assert_eq!(mq.in_flight_count("t").await.unwrap(), 2);
        assert_eq!(mq.backlog("t").await.unwrap(), 2);
        // Ack one → in-flight drops to 1 and backlog to 1.
        mq.ack(&claimed[0]).await.unwrap();
        assert_eq!(mq.in_flight_count("t").await.unwrap(), 1);
        assert_eq!(mq.backlog("t").await.unwrap(), 1);

        // Group lag: a group registered `earliest` then two messages published → lag 2; after it
        // leases them, lag 0 (they're beyond nothing / at its high-water).
        let g = "bus/lag";
        assert!(
            mq.claim_grouped(g, "w", StartPosition::Earliest, LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
        mq.publish(g, b"x").await.unwrap();
        mq.publish(g, b"y").await.unwrap();
        assert_eq!(
            mq.group_lag(g, "w").await.unwrap(),
            2,
            "two retained, none leased yet"
        );
        let got = mq
            .claim_grouped(g, "w", StartPosition::Earliest, LEASE, 10, 5)
            .await
            .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(
            mq.group_lag(g, "w").await.unwrap(),
            0,
            "caught up to the high-water"
        );
    }

    // A3: a small work-queue payload rides IN the index record (no object-store object), so publish
    // is one local durable write and claim needs no fetch; a large payload keeps the object path.
    #[tokio::test]
    async fn small_work_queue_payload_is_inlined_large_takes_object_store() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv);

        // Small → inlined.
        mq.publish("t", b"small").await.unwrap();
        let m = mq.claim("t", Duration::from_secs(60), 10, 5).await.unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].payload, b"small");
        assert!(m[0].inline, "small payload inlined into the record");
        assert!(
            storage.head(&payload_key("t", &m[0].id)).await.is_err(),
            "inlined ⇒ no object-store object written"
        );
        // Ack cleans up (no object-store object to free); nothing left.
        mq.ack(&m[0]).await.unwrap();
        assert_eq!(mq.backlog("t").await.unwrap(), 0);

        // Larger than INLINE_MAX → object-store path (boatramp's large-blob strength).
        let big = vec![7u8; INLINE_MAX + 1];
        mq.publish("t", &big).await.unwrap();
        let m = mq.claim("t", Duration::from_secs(60), 10, 5).await.unwrap();
        assert_eq!(m[0].payload, big);
        assert!(!m[0].inline, "large payload not inlined");
        assert!(
            storage.head(&payload_key("t", &m[0].id)).await.is_ok(),
            "large payload lives in object storage"
        );
    }

    // SA1: the aggregate-inline budget bounds inline bytes in-flight — past it, publishes fall back
    // to the object-store path; acking an inline message frees budget so later publishes inline again.
    #[tokio::test]
    async fn inline_budget_falls_back_to_object_store_when_exhausted() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        // Budget = 10 bytes: the first 5-byte payload inlines; the second would exceed it → object store.
        let mq = LogMessaging::new(storage.clone(), kv).with_inline_budget(10);
        mq.publish("t", b"aaaaa").await.unwrap(); // 5 bytes inline (5 <= 10)
        mq.publish("t", b"bbbbb").await.unwrap(); // 5 + 5 = 10 <= 10 → inline
        mq.publish("t", b"ccccc").await.unwrap(); // 10 + 5 = 15 > 10 → object store
        let got = mq.claim("t", Duration::from_secs(60), 10, 5).await.unwrap();
        assert_eq!(got.len(), 3);
        let inline_count = got.iter().filter(|m| m.inline).count();
        assert_eq!(
            inline_count, 2,
            "budget admitted exactly two inline messages"
        );
        // The third rode object storage.
        let obj = got.iter().find(|m| !m.inline).unwrap();
        assert!(
            storage.head(&payload_key("t", &obj.id)).await.is_ok(),
            "the over-budget message fell back to the object store"
        );
        // Ack an inline message → frees budget → a new small publish inlines again.
        let inline_msg = got.iter().find(|m| m.inline).unwrap().clone();
        mq.ack(&inline_msg).await.unwrap();
        mq.publish("t", b"ddddd").await.unwrap();
        let more = mq.claim("t", Duration::from_secs(60), 10, 5).await.unwrap();
        assert!(
            more.iter().any(|m| m.payload == b"ddddd" && m.inline),
            "after ack freed budget, the next small publish inlines again"
        );
    }

    // M-A: a non-empty consumer `group` must be a single clean key segment. A `/`-bearing group is
    // refused fail-closed by claim_grouped / ack / nack(_after) BEFORE it keys `mqgstate/{topic}/…`,
    // so it can neither collide another group's per-topic keyspace nor cross the per-topic authz
    // grain. (`validate_object_key` is insufficient — it permits `/`.)
    #[tokio::test]
    async fn grouped_ops_reject_a_slash_bearing_group() {
        let mq = mq();
        mq.publish("orders", b"x").await.unwrap();
        // claim_grouped refuses a `/`-group…
        let claim = mq
            .claim_grouped(
                "orders",
                "created/evil",
                StartPosition::Latest,
                LEASE,
                10,
                5,
            )
            .await;
        assert!(
            claim.is_err(),
            "claim_grouped must refuse a '/'-bearing group"
        );
        // …as do ack / nack / nack_after when a forged handle reconstructs such a group.
        let forged = ClaimedMessage {
            id: "1-ab".into(),
            topic: "orders".into(),
            payload: Vec::new(),
            attempts: 1,
            group: "created/evil".into(),
            signed_context: None,
            inline: false,
        };
        assert!(
            mq.ack(&forged).await.is_err(),
            "ack must refuse a '/'-group"
        );
        assert!(
            mq.nack(&forged).await.is_err(),
            "nack must refuse a '/'-group"
        );
        assert!(
            mq.nack_after(&forged, 1000).await.is_err(),
            "nack_after must refuse a '/'-group"
        );
        // The empty group (default work-queue) and a clean group are still accepted.
        assert!(
            mq.claim_grouped("orders", "", StartPosition::Latest, LEASE, 10, 5)
                .await
                .is_ok(),
            "the default work-queue (empty group) is unaffected"
        );
        assert!(
            mq.claim_grouped("orders", "created", StartPosition::Latest, LEASE, 10, 5)
                .await
                .is_ok(),
            "a clean single-segment group is accepted"
        );
    }

    // M-A (collision scenario): a victim consumes topic `orders` under group `created`; its durable
    // state keys `mqgstate/orders/created`. An attacker scoped to topic `orders` cannot forge a
    // group `created/evil` on topic `orders` to reshape that SAME key — the op is refused before any
    // key is composed, so the victim's group state is never touched.
    #[tokio::test]
    async fn slash_group_cannot_collide_a_victim_group_keyspace() {
        let mq = mq();
        // Register the victim group FIRST (grouped publish-time retention turns on at registration),
        // then publish, then claim — so the fan-out message is retained for the group.
        let _ = mq
            .claim_grouped("orders", "created", StartPosition::Earliest, LEASE, 10, 5)
            .await
            .unwrap();
        mq.publish("orders", b"legit").await.unwrap();
        let v = mq
            .claim_grouped("orders", "created", StartPosition::Earliest, LEASE, 10, 5)
            .await
            .unwrap();
        assert_eq!(v.len(), 1, "victim claims its one message");
        let victim_state_key = gstate_key("orders", "created");
        let before = mq.kv.get(&victim_state_key).await.unwrap();
        assert!(before.is_some(), "victim group state exists");
        // Attacker attempts a `/`-group that would key into the victim's per-topic keyspace.
        assert!(
            mq.claim_grouped(
                "orders",
                "created/evil",
                StartPosition::Earliest,
                LEASE,
                10,
                5
            )
            .await
            .is_err(),
            "a '/'-group claim is refused"
        );
        // The victim's group state is byte-identical — never corrupted.
        let after = mq.kv.get(&victim_state_key).await.unwrap();
        assert_eq!(before, after, "the victim group state is untouched");
    }

    // M-1: `ack`'s node-global inline-budget decrement must come from the AUTHORITATIVE stored record,
    // never from the client-forgeable `AckHandle` fields. A forged ack claiming `inline:true` + a huge
    // payload for a NONEXISTENT id must not free any budget (which would otherwise pin the cross-tenant
    // inline soft-guard at 0); a LEGIT ack of a real inline message still frees exactly its real bytes.
    #[tokio::test]
    async fn ack_inline_budget_uses_stored_record_not_forged_handle() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv).with_inline_budget(10);
        mq.publish("t", b"aaaaa").await.unwrap(); // inline, used = 5
        mq.publish("t", b"bbbbb").await.unwrap(); // inline, used = 10 (full)
        let got = mq.claim("t", Duration::from_secs(60), 10, 5).await.unwrap();
        assert_eq!(got.iter().filter(|m| m.inline).count(), 2, "both inlined");

        // Forged ack: a nonexistent id, inline:true, 1000-byte payload. The OLD code would decrement
        // the counter by 1000 (saturating to 0 used) and wrongly free the whole budget.
        let forged = ClaimedMessage {
            id: "forged-nonexistent".into(),
            topic: "t".into(),
            payload: vec![7u8; 1000],
            attempts: 1,
            group: String::new(),
            signed_context: None,
            inline: true,
        };
        mq.ack(&forged).await.unwrap();

        // Budget must still be full (10/10): a new 5-byte publish falls back to the object store.
        mq.publish("t", b"ccccc").await.unwrap();
        let after = mq.claim("t", Duration::from_secs(60), 10, 5).await.unwrap();
        let ccc = after.iter().find(|m| m.payload == b"ccccc").unwrap();
        assert!(
            !ccc.inline,
            "the forged ack must NOT free budget — the next publish still falls back to object store"
        );

        // A LEGIT ack of a real inline message frees exactly its 5 bytes, so the next small publish
        // inlines again (proving the authoritative path still decrements correctly).
        let real_inline = got.iter().find(|m| m.inline).unwrap().clone();
        mq.ack(&real_inline).await.unwrap();
        mq.publish("t", b"ddddd").await.unwrap();
        let more = mq.claim("t", Duration::from_secs(60), 10, 5).await.unwrap();
        assert!(
            more.iter().any(|m| m.payload == b"ddddd" && m.inline),
            "a legit ack frees the real inline bytes → the next small publish inlines again"
        );
    }

    // L-2: the node `Wake` is MULTI-WAITER — a single `notify` wakes EVERY concurrently-parked
    // `notified()` (the scheduler + every long-poll + every stream), not just the last to register as
    // the old single `AtomicWaker` did. Both waiters here must resolve from ONE notify.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wake_wakes_all_concurrent_waiters() {
        let wake = Wake::new();
        let (w1, w2) = (wake.clone(), wake.clone());
        let a = tokio::spawn(async move { w1.notified().await });
        let b = tokio::spawn(async move { w2.notified().await });
        // Give both tasks a moment to park, then fire ONE notify.
        tokio::time::sleep(Duration::from_millis(50)).await;
        wake.notify();
        // BOTH must complete (not just one) within a bounded time.
        let both = tokio::time::timeout(Duration::from_secs(2), async {
            a.await.unwrap();
            b.await.unwrap();
        })
        .await;
        assert!(both.is_ok(), "one notify must wake BOTH parked waiters");
    }

    // L-2: coalescing / no-lost-wake from the await onward — a `notify` that fires while no one is
    // parked still completes the NEXT `notified()` immediately (the generation advanced), and a burst
    // of notifies wakes a single waiter once.
    #[tokio::test]
    async fn wake_is_coalescing_and_not_lost() {
        let wake = Wake::new();
        // A `notify` with no waiter parked: the next `notified()` still returns promptly.
        wake.notify();
        let got = tokio::time::timeout(Duration::from_secs(1), wake.notified()).await;
        assert!(
            got.is_ok(),
            "a notify advances the generation; the next notified completes"
        );
        // A burst coalesces: several notifies then one notified completes once.
        wake.notify();
        wake.notify();
        wake.notify();
        let got = tokio::time::timeout(Duration::from_secs(1), wake.notified()).await;
        assert!(
            got.is_ok(),
            "a burst of notifies coalesces into one completion"
        );
    }

    // L-2: a timed-out / cancelled `notified()` future deregisters its waker (no leak) — after many
    // cancelled waiters with NO intervening notify, the registry does not grow, and a later waiter
    // still wakes correctly on a notify.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wake_cancelled_waiters_do_not_leak() {
        let wake = Wake::new();
        for _ in 0..1000 {
            // Each `notified()` is created, parked (first poll), then dropped by the timeout — its
            // guard must remove its registry entry.
            let _ = tokio::time::timeout(Duration::from_millis(1), wake.notified()).await;
        }
        // The registry is back to empty (no leaked wakers), and a fresh waiter still wakes on notify.
        assert_eq!(
            wake.inner.waiters.lock().unwrap().parked.len(),
            0,
            "cancelled waiters left no registry entries"
        );
        let w = wake.clone();
        let h = tokio::spawn(async move { w.notified().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        wake.notify();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), h)
                .await
                .is_ok(),
            "a waiter after churn still wakes on notify"
        );
    }

    // A2: many concurrent publishes coalesce through the group-commit gate; each returns Ok ONLY
    // after its group is durably committed (at-least-once), and every message is claimable.
    #[tokio::test]
    async fn group_commit_coalesces_concurrent_publishes() {
        let mq = Arc::new(mq());
        let mut handles = Vec::new();
        for i in 0..64u32 {
            let mq = mq.clone();
            handles.push(tokio::spawn(async move {
                mq.publish("t", format!("m{i}").as_bytes()).await
            }));
        }
        for h in handles {
            h.await
                .unwrap()
                .expect("each publish returns Ok after its durable group commit");
        }
        // All 64 are durably enqueued and claimable (nothing lost, no double-count).
        let mut seen = 0;
        loop {
            let batch = mq
                .claim("t", Duration::from_secs(60), 100, 5)
                .await
                .unwrap();
            if batch.is_empty() {
                break;
            }
            seen += batch.len();
        }
        assert_eq!(
            seen, 64,
            "all concurrent publishes were durably committed and claimable"
        );
    }

    // A2 fail-all: when the group's durable commit fails, EVERY member publish fails — no partial
    // success (a publisher never believes it succeeded when its message wasn't committed).
    #[tokio::test]
    async fn group_commit_fails_all_members_when_the_commit_fails() {
        let mq = Arc::new(LogMessaging::new(
            Arc::new(MemStorage::default()),
            Arc::new(FailingKv),
        ));
        // A single publish surfaces the group-commit failure.
        assert!(
            mq.publish("t", b"x").await.is_err(),
            "a failed group commit fails the publish"
        );
        // Concurrent publishes ALL fail — fail-all, no partial success.
        let mut handles = Vec::new();
        for i in 0..16u32 {
            let mq = mq.clone();
            handles.push(tokio::spawn(async move {
                mq.publish("t", format!("m{i}").as_bytes()).await
            }));
        }
        for h in handles {
            assert!(
                h.await.unwrap().is_err(),
                "every member of a failed group commit fails (fail-all)"
            );
        }
    }

    // A4: a publish_batch commits the WHOLE batch in ONE durable write_batch (not one per message),
    // across mixed topics, and every message is claimable carrying the shared producer context.
    #[tokio::test]
    async fn publish_batch_commits_all_messages_in_one_write_batch() {
        use std::sync::atomic::Ordering as O;
        let kv = Arc::new(CountingKv {
            inner: MemoryKv::new(),
            batches: std::sync::atomic::AtomicUsize::new(0),
            relaxed: std::sync::atomic::AtomicUsize::new(0),
        });
        let mq = LogMessaging::new(Arc::new(MemStorage::default()), kv.clone());
        // Five messages across two topics in one batch.
        let msgs: Vec<(String, Vec<u8>)> = (0..5)
            .map(|i| (format!("t{}", i % 2), format!("m{i}").into_bytes()))
            .collect();
        mq.publish_batch_ctx(&msgs, Some("ctx-1")).await.unwrap();
        assert_eq!(
            kv.batches.load(O::Relaxed),
            1,
            "the whole batch was durably committed in ONE write_batch"
        );
        // Every message is durably enqueued on its topic, carrying the shared host context.
        let t0 = mq.claim("t0", LEASE, 10, 5).await.unwrap();
        let t1 = mq.claim("t1", LEASE, 10, 5).await.unwrap();
        assert_eq!(
            t0.len() + t1.len(),
            5,
            "all batch messages durably enqueued and claimable"
        );
        assert!(
            t0.iter()
                .chain(&t1)
                .all(|m| m.signed_context.as_deref() == Some("ctx-1")),
            "every message carries the one shared producer context"
        );
    }

    // A4 fail-all: a failed durable commit fails the WHOLE batch — nothing is enqueued (all-or-nothing,
    // the same contract the single group-commit gives, extended to the batch primitive).
    #[tokio::test]
    async fn publish_batch_fails_whole_when_the_commit_fails() {
        let mq = LogMessaging::new(Arc::new(MemStorage::default()), Arc::new(FailingKv));
        let msgs: Vec<(String, Vec<u8>)> =
            (0..8).map(|i| ("t".to_string(), vec![i as u8])).collect();
        assert!(
            mq.publish_batch_ctx(&msgs, None).await.is_err(),
            "a failed commit fails the whole batch"
        );
    }

    // A4: publish_batch preserves publish order — claim returns the batch in the order it was handed
    // in (a durable work-queue must not reorder a producer's own batch). JetStream: stream order.
    #[tokio::test]
    async fn publish_batch_preserves_publish_order() {
        let mq = mq();
        let msgs: Vec<(String, Vec<u8>)> = (0..20)
            .map(|i| ("t".to_string(), format!("m{i:02}").into_bytes()))
            .collect();
        mq.publish_batch_ctx(&msgs, None).await.unwrap();
        let got = mq.claim("t", LEASE, 100, 5).await.unwrap();
        assert_eq!(
            payloads(&got),
            msgs.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>(),
            "the batch is claimable in publish order"
        );
    }

    // A2/A4 op-bounded drain: a single batch whose op count exceeds GROUP_COMMIT_MAX is still taken
    // WHOLE and committed in ONE write_batch — proves the drain always makes progress on an oversized
    // single job (the `n > 0` guard) rather than starving it.
    #[tokio::test]
    async fn oversized_single_batch_commits_whole_in_one_write_batch() {
        use std::sync::atomic::Ordering as O;
        let kv = Arc::new(CountingKv {
            inner: MemoryKv::new(),
            batches: std::sync::atomic::AtomicUsize::new(0),
            relaxed: std::sync::atomic::AtomicUsize::new(0),
        });
        let mq = LogMessaging::new(Arc::new(MemStorage::default()), kv.clone());
        // GROUP_COMMIT_MAX + 100 messages = one PublishJob whose op count exceeds the per-turn budget.
        let n = GROUP_COMMIT_MAX + 100;
        let msgs: Vec<(String, Vec<u8>)> =
            (0..n).map(|i| ("t".to_string(), vec![i as u8])).collect();
        mq.publish_batch_ctx(&msgs, None).await.unwrap();
        assert_eq!(
            kv.batches.load(O::Relaxed),
            1,
            "the oversized single batch committed in exactly one write_batch (drain took it whole)"
        );
        let mut seen = 0;
        loop {
            let b = mq.claim("t", LEASE, 10_000, 5).await.unwrap();
            if b.is_empty() {
                break;
            }
            seen += b.len();
        }
        assert_eq!(
            seen, n,
            "every message in the oversized batch is durably enqueued"
        );
    }

    // A2 durability edge (JetStream-parity: at-least-once never loses an in-flight write): a publisher
    // CANCELLED after pushing its group-commit job but before taking the gate is still committed by a
    // LATER gate-holder. A cancelled publish may thus still deliver (the safe direction) — it must
    // NEVER silently vanish mid-commit.
    #[tokio::test]
    async fn cancelled_publisher_is_still_committed_by_a_later_gate_holder() {
        let (kv, entered_rx, release_tx) = GateKv::new();
        let mq = Arc::new(LogMessaging::new(Arc::new(MemStorage::default()), kv));

        // Q: a publish that blocks inside its durable commit → holds the group-commit gate.
        let q = {
            let mq = mq.clone();
            tokio::spawn(async move { mq.publish("t", b"Q").await })
        };
        entered_rx.await.unwrap(); // Q is now inside write_batch, holding the gate.

        // P: drive one poll so it builds its ops and PUSHES its job, then blocks on the held gate —
        // then drop the future (cancel P after it enqueued but before it could commit).
        {
            let mut p = std::pin::pin!(mq.publish("t", b"P"));
            let polled = futures::poll!(p.as_mut());
            assert!(
                polled.is_pending(),
                "P pushed its job and is now blocked on the gate Q holds"
            );
        } // P dropped — cancelled after pushing.

        // Release Q: it commits its own job; P's job stays queued (its owner is gone).
        release_tx.send(()).unwrap();
        q.await.unwrap().unwrap();

        // R: a later publisher drains the queue — including P's orphaned job — and commits both.
        mq.publish("t", b"R").await.unwrap();

        let mut seen = Vec::new();
        loop {
            let b = mq.claim("t", LEASE, 100, 5).await.unwrap();
            if b.is_empty() {
                break;
            }
            seen.extend(b.into_iter().map(|m| m.payload));
        }
        assert!(seen.contains(&b"Q".to_vec()), "Q committed");
        assert!(seen.contains(&b"R".to_vec()), "R committed");
        assert!(
            seen.contains(&b"P".to_vec()),
            "the cancelled publisher's message was still durably committed (never silently lost)"
        );
    }

    /// Leader-only group-commit gate (the fix for the steady-state coalesce-depth-1 bug): while a
    /// leader is blocked inside its durable commit HOLDING the gate, other publishers pile up as
    /// WAITERS — they push their job and park WITHOUT each acquiring the gate — and the leader's drain
    /// loop commits ALL of them in ONE further `write_batch`. So K piled-up publishes cost the
    /// leader's own commit + ONE coalesced commit, never K separate commits, and no waiter is stranded
    /// or lost. (This is a single-burst guard exercising the `select`+drain-loop path; steady-state
    /// coalescing DEPTH across many rounds is guarded empirically by the messaging bench —
    /// `crates/boatramp-storage/examples/messaging_bench.rs` — since a timer-free unit test cannot
    /// stage repeated flush windows.)
    #[tokio::test]
    async fn group_commit_coalesces_piled_up_waiters_into_one_batch() {
        use std::sync::atomic::Ordering;
        let (kv, entered_rx, release_tx) = GateKv::new();
        let mq = Arc::new(LogMessaging::new(
            Arc::new(MemStorage::default()),
            kv.clone(),
        ));

        // Leader L: blocks inside its first `write_batch`, holding the gate.
        let l = {
            let mq = mq.clone();
            tokio::spawn(async move { mq.publish("t", b"L").await })
        };
        entered_rx.await.unwrap(); // L is now inside write_batch, holding the gate.

        // K waiters: drive each ONE poll so it pushes its job and parks (Pending) — it registers as a
        // gate-waiter but does NOT hold the gate L holds. Keep the pinned futures to finish later.
        const K: usize = 8;
        let mut waiters = Vec::new();
        for i in 0..K {
            let mut w = Box::pin({
                let mq = mq.clone();
                async move { mq.publish("t", format!("w{i}").as_bytes()).await }
            });
            assert!(
                futures::poll!(w.as_mut()).is_pending(),
                "waiter {i} pushed its job and parked without taking the gate L holds"
            );
            waiters.push(w);
        }

        // Release L: its first write_batch (its own job) completes, then its drain loop finds the K
        // piled-up waiters and commits them in ONE further write_batch.
        release_tx.send(()).unwrap();
        l.await.unwrap().expect("leader publish ok");
        for w in waiters {
            w.await
                .expect("a piled-up waiter completes (never stranded)");
        }

        // Exactly two durable commits: L's own + one coalesced batch of all K waiters (NOT K commits).
        assert_eq!(
            kv.calls.load(Ordering::Relaxed),
            2,
            "the K piled-up waiters coalesced into ONE write_batch after the leader's own commit"
        );
        // Nothing stranded or lost: leader + all K waiters are durably claimable.
        let mut seen = 0;
        loop {
            let b = mq.claim("t", LEASE, 100, 5).await.unwrap();
            if b.is_empty() {
                break;
            }
            seen += b.len();
        }
        assert_eq!(seen, K + 1, "leader + all K waiters were durably committed");
    }

    /// The DEFAULT (`max_unflushed = 0`) is byte-for-byte Option B (strong durability): every publish
    /// goes through the durable `write_batch`, the relaxed path is NEVER taken. Guards the owner's
    /// requirement that relaxed-with-budget-0 == strong.
    #[tokio::test]
    async fn max_unflushed_zero_is_strong_durability() {
        use std::sync::atomic::Ordering as O;
        let kv = Arc::new(CountingKv {
            inner: MemoryKv::new(),
            batches: std::sync::atomic::AtomicUsize::new(0),
            relaxed: std::sync::atomic::AtomicUsize::new(0),
        });
        // Default construction — no with_max_unflushed → max_unflushed == 0.
        let mq = LogMessaging::new(Arc::new(MemStorage::default()), kv.clone());
        for i in 0..20u32 {
            mq.publish("t", format!("m{i}").as_bytes()).await.unwrap();
        }
        assert_eq!(
            kv.relaxed.load(O::Relaxed),
            0,
            "strong default NEVER acks on the relaxed (memtable) path"
        );
        assert_eq!(
            kv.batches.load(O::Relaxed),
            20,
            "every publish took the durable write_batch (== Option B)"
        );
    }

    /// With `max_unflushed = N > 0`, sequential publishes fast-ack on the relaxed path and force a
    /// durable checkpoint every N messages — so the un-durable (crash-loss) window is bounded to ≤ N,
    /// and every message is still durably present. Guards the checkpoint cadence + the bound.
    #[tokio::test]
    async fn relaxed_durability_checkpoints_every_n_messages() {
        use std::sync::atomic::Ordering as O;
        let kv = Arc::new(CountingKv {
            inner: MemoryKv::new(),
            batches: std::sync::atomic::AtomicUsize::new(0),
            relaxed: std::sync::atomic::AtomicUsize::new(0),
        });
        let mq =
            LogMessaging::new(Arc::new(MemStorage::default()), kv.clone()).with_max_unflushed(4);
        // 12 sequential single publishes, each committing 1 message. Cadence with budget 4: 4 relaxed
        // acks fill the budget, the 5th would exceed it → durable checkpoint (resets to 0), repeat.
        // So publishes 1-4 relaxed, 5 durable, 6-9 relaxed, 10 durable, 11-12 relaxed = 10 relaxed +
        // 2 durable. The un-durable count never exceeds 4 at any instant (the assertions below only
        // pin the floors — ≥2 durable, ≥8 relaxed — so the test is robust to drain-grouping).
        for i in 0..12u32 {
            mq.publish("t", format!("m{i}").as_bytes()).await.unwrap();
        }
        let relaxed = kv.relaxed.load(O::Relaxed);
        let durable = kv.batches.load(O::Relaxed);
        assert_eq!(
            relaxed + durable,
            12,
            "every message was committed exactly once"
        );
        // A durable checkpoint fired at least floor(12/ (4+1)) times → un-flushed never exceeded 4.
        assert!(
            durable >= 2,
            "durable checkpoints bounded the un-flushed window (got {durable} durable, {relaxed} relaxed)"
        );
        assert!(
            relaxed >= 8,
            "most publishes fast-acked on the relaxed path (got {relaxed} relaxed, {durable} durable)"
        );
        // All 12 are durably claimable (nothing lost — MemoryKv is durable, so this checks the queue
        // index is intact regardless of ack path).
        let mut seen = 0;
        loop {
            let b = mq.claim("t", LEASE, 100, 5).await.unwrap();
            if b.is_empty() {
                break;
            }
            seen += b.len();
        }
        assert_eq!(
            seen, 12,
            "every relaxed-and-checkpointed publish is claimable"
        );
    }

    // ---- Feature A/B/C: per-topic operator policy (v0.4.24) -----------------

    /// Feature A roundtrip: set_topic_policy persists + topic_policy reads it back (through the
    /// cache), and set invalidates the cache so the fresh value is seen.
    #[tokio::test]
    async fn topic_policy_set_and_get_roundtrips_and_invalidates_cache() {
        let mq = mq();
        assert_eq!(
            mq.topic_policy("t").await.unwrap(),
            None,
            "no policy initially"
        );
        mq.set_topic_policy(
            "t",
            TopicPolicy {
                max_depth: Some(5),
                max_rate_per_sec: None,
                max_unflushed: Some(3),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let got = mq.topic_policy("t").await.unwrap().expect("policy set");
        assert_eq!(got.max_depth, Some(5));
        assert_eq!(got.max_unflushed, Some(3));
        // Overwrite → the cache must not serve the stale value.
        mq.set_topic_policy(
            "t",
            TopicPolicy {
                max_depth: Some(9),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            mq.topic_policy("t").await.unwrap().unwrap().max_depth,
            Some(9),
            "set invalidated the cache; the fresh cap is read"
        );
    }

    /// Feature B `max_depth` (fail-closed): a publish is rejected once the backlog is at the cap, and
    /// nothing is enqueued by the rejected call; publishes strictly under the cap succeed.
    #[tokio::test]
    async fn max_depth_rejects_publish_at_cap() {
        let mq = mq();
        mq.set_topic_policy(
            "t",
            TopicPolicy {
                max_depth: Some(3),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // Backlog 0,1,2 → all under the cap of 3, admitted.
        for i in 0..3u32 {
            mq.publish("t", format!("m{i}").as_bytes())
                .await
                .unwrap_or_else(|e| panic!("under-cap publish {i} should pass, got {e:?}"));
        }
        assert_eq!(mq.backlog("t").await.unwrap(), 3);
        // Backlog is now 3 == max_depth → the next publish is rejected, fail-closed.
        let err = mq.publish("t", b"overflow").await.unwrap_err();
        assert!(
            matches!(err, MessagingError::DepthExceeded(ref topic) if topic == "t"),
            "publish at the cap is rejected with DepthExceeded, got {err:?}"
        );
        assert_eq!(
            mq.backlog("t").await.unwrap(),
            3,
            "the rejected publish enqueued nothing (backlog unchanged)"
        );
        // Draining below the cap re-opens the topic.
        let claimed = mq.claim("t", LEASE, 1, 5).await.unwrap();
        mq.ack(&claimed[0]).await.unwrap();
        assert_eq!(mq.backlog("t").await.unwrap(), 2);
        mq.publish("t", b"now-fits")
            .await
            .expect("under-cap again after a drain");
    }

    /// Feature B `max_depth` uncapped fast path: with no policy (or a `None` depth), a publish never
    /// consults the backlog cap — an uncapped topic accepts unboundedly (regression guard).
    #[tokio::test]
    async fn no_policy_leaves_publishing_unbounded() {
        let mq = mq();
        for i in 0..50u32 {
            mq.publish("t", format!("m{i}").as_bytes()).await.unwrap();
        }
        assert_eq!(mq.backlog("t").await.unwrap(), 50);
    }

    /// Feature B `max_rate_per_sec` (best-effort): a fresh bucket admits a burst up to the rate, then
    /// rejects with RateExceeded once the tokens are spent (no real time elapses in the test, so no
    /// refill happens between the tightly-looped publishes).
    #[tokio::test]
    async fn max_rate_rejects_when_tokens_exhausted() {
        let mq = mq();
        mq.set_topic_policy(
            "t",
            TopicPolicy {
                max_rate_per_sec: Some(3),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        // Burst of 3 fits the full bucket.
        let mut ok = 0;
        let mut rate_rejected = 0;
        for i in 0..8u32 {
            match mq.publish("t", format!("m{i}").as_bytes()).await {
                Ok(()) => ok += 1,
                Err(MessagingError::RateExceeded(_)) => rate_rejected += 1,
                Err(e) => panic!("unexpected error {e:?}"),
            }
        }
        assert!(
            ok >= 3,
            "the initial burst up to the rate was admitted (got {ok})"
        );
        assert!(
            rate_rejected > 0,
            "once the bucket drained, further publishes were rate-rejected (got {rate_rejected})"
        );
        assert_eq!(ok + rate_rejected, 8);
    }

    /// Feature C: a per-topic `max_unflushed` OVERRIDES the node default in `commit_group`. A STRONG
    /// per-topic override (0) forces durable even when the node is relaxed — asserted via the
    /// CountingKv write_batch-vs-write_batch_relaxed counters (mirrors the durability tests).
    #[tokio::test]
    async fn per_topic_max_unflushed_override_forces_durable() {
        use std::sync::atomic::Ordering as O;
        let kv = Arc::new(CountingKv {
            inner: MemoryKv::new(),
            batches: std::sync::atomic::AtomicUsize::new(0),
            relaxed: std::sync::atomic::AtomicUsize::new(0),
        });
        // Node is RELAXED (budget 8) — absent a policy, publishes fast-ack on the relaxed path.
        let mq =
            LogMessaging::new(Arc::new(MemStorage::default()), kv.clone()).with_max_unflushed(8);
        // A per-topic STRONG override (0) on topic "s".
        mq.set_topic_policy(
            "s",
            TopicPolicy {
                max_unflushed: Some(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        for i in 0..6u32 {
            mq.publish("s", format!("m{i}").as_bytes()).await.unwrap();
        }
        assert_eq!(
            kv.relaxed.load(O::Relaxed),
            0,
            "the strong per-topic override NEVER took the relaxed path (durable, like budget 0)"
        );
        assert_eq!(
            kv.batches.load(O::Relaxed),
            6,
            "every publish on the strong-override topic took a durable write_batch"
        );
        // A topic WITHOUT an override inherits the relaxed node default → fast-acks.
        for i in 0..6u32 {
            mq.publish("r", format!("m{i}").as_bytes()).await.unwrap();
        }
        assert!(
            kv.relaxed.load(O::Relaxed) > 0,
            "a topic with no override inherits the node's relaxed budget (fast-acked at least once)"
        );
    }

    /// Feature C min-over-batch: a single `publish_batch` mixing a STRONG-override topic (0) with a
    /// relaxed topic commits the WHOLE coalesced batch durably — the minimum budget across the
    /// batch's topics wins (the safe over-approximation), so the strong topic anywhere forces durable.
    #[tokio::test]
    async fn batch_min_over_topics_forces_durable_when_any_is_strong() {
        use std::sync::atomic::Ordering as O;
        let kv = Arc::new(CountingKv {
            inner: MemoryKv::new(),
            batches: std::sync::atomic::AtomicUsize::new(0),
            relaxed: std::sync::atomic::AtomicUsize::new(0),
        });
        // Node relaxed (budget 100 — a batch of 4 would otherwise fast-ack).
        let mq =
            LogMessaging::new(Arc::new(MemStorage::default()), kv.clone()).with_max_unflushed(100);
        // Topic "strong" pins the whole batch durable via its 0 override; "relaxed" has none.
        mq.set_topic_policy(
            "strong",
            TopicPolicy {
                max_unflushed: Some(0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let msgs: Vec<(String, Vec<u8>)> = vec![
            ("relaxed".into(), b"a".to_vec()),
            ("strong".into(), b"b".to_vec()),
            ("relaxed".into(), b"c".to_vec()),
            ("relaxed".into(), b"d".to_vec()),
        ];
        mq.publish_batch_ctx(&msgs, None).await.unwrap();
        assert_eq!(
            kv.relaxed.load(O::Relaxed),
            0,
            "the strong-override topic in the batch forced the whole coalesced batch durable"
        );
        assert_eq!(
            kv.batches.load(O::Relaxed),
            1,
            "still ONE coalesced durable write_batch for the batch"
        );
    }

    /// Fail-closed: an unsupported backend (the trait default) REFUSES set_topic_policy with
    /// Unsupported, so an operator's cap is never silently dropped. A bare Messaging impl (only the
    /// required methods) inherits the defaults.
    #[tokio::test]
    async fn unsupported_backend_refuses_set_topic_policy() {
        struct BareBackend;
        #[async_trait]
        impl Messaging for BareBackend {
            async fn publish(&self, _: &str, _: &[u8]) -> Result<(), MessagingError> {
                Ok(())
            }
            async fn claim(
                &self,
                _: &str,
                _: Duration,
                _: usize,
                _: u32,
            ) -> Result<Vec<ClaimedMessage>, MessagingError> {
                Ok(Vec::new())
            }
            async fn ack(&self, _: &ClaimedMessage) -> Result<(), MessagingError> {
                Ok(())
            }
            async fn nack(&self, _: &ClaimedMessage) -> Result<(), MessagingError> {
                Ok(())
            }
        }
        let mq = BareBackend;
        let err = mq
            .set_topic_policy("t", TopicPolicy::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, MessagingError::Unsupported(_)),
            "the default set_topic_policy fails closed, got {err:?}"
        );
        assert_eq!(
            mq.topic_policy("t").await.unwrap(),
            None,
            "the default topic_policy reads None"
        );
    }

    // A3 × DLQ: an inlined message that dead-letters keeps its payload in the record, so redrive
    // redelivers it with its body and purge needs no object-store touch.
    #[tokio::test]
    async fn inlined_message_dead_letters_and_redrives_with_its_payload() {
        let mq = mq();
        mq.publish("t", b"poison").await.unwrap();
        // max_attempts=1: one delivery, next claim dead-letters.
        let m = mq.claim("t", Duration::ZERO, 10, 1).await.unwrap();
        assert!(m[0].inline);
        assert!(
            mq.claim("t", Duration::ZERO, 10, 1)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 1);
        // Redrive → redelivers with the inlined payload intact.
        assert_eq!(mq.redrive_dead_letters("t").await.unwrap(), 1);
        let back = mq.claim("t", Duration::from_secs(60), 10, 1).await.unwrap();
        assert_eq!(back[0].payload, b"poison");
        assert!(back[0].inline);
    }

    #[tokio::test]
    async fn purge_dead_letters_clears_records_and_payloads() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv);
        mq.publish("t", b"x").await.unwrap();
        // max_attempts = 1: deliver once, then the next claim dead-letters.
        let id = mq.claim("t", Duration::ZERO, 10, 1).await.unwrap()[0]
            .id
            .clone();
        assert!(
            mq.claim("t", Duration::ZERO, 10, 1)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 1);

        let purged = mq.purge_dead_letters("t").await.unwrap();
        assert_eq!(purged, 1);
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 0);
        // The payload is reclaimed too, not just the index record.
        assert!(
            storage.head(&payload_key("t", &id)).await.is_err(),
            "purge frees the dead-lettered payload"
        );
    }

    // The operator work-queue RECOVERY primitive: `purge_work_queue` drops every live work-queue
    // record, its payload (inline-budget release OR object-store delete), and the ready marker — the
    // only way to reclaim an ungrouped work-queue topic that has no consumer.
    #[tokio::test]
    async fn purge_work_queue_deletes_records_payloads_and_marker() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv.clone());

        // One small (inlined into the record) + one large (object-store payload) work-queue message,
        // never claimed — the immortal-backlog shape (a producer with no consumer).
        mq.publish("t", b"small").await.unwrap();
        let big = vec![7u8; INLINE_MAX + 1];
        mq.publish("t", &big).await.unwrap();
        assert_eq!(mq.backlog("t").await.unwrap(), 2);
        assert!(
            kv.get(&ready_key("t")).await.unwrap().is_some(),
            "publish armed the ready marker"
        );
        assert_eq!(
            storage.list("mqp/t/").await.unwrap().len(),
            1,
            "only the large (non-inline) payload lives in object storage"
        );

        let purged = mq.purge_work_queue("t").await.unwrap();
        assert_eq!(purged, 2);
        assert_eq!(mq.backlog("t").await.unwrap(), 0, "records purged");
        assert!(
            kv.get(&ready_key("t")).await.unwrap().is_none(),
            "the ready marker was dropped"
        );
        assert!(
            storage.list("mqp/t/").await.unwrap().is_empty(),
            "the object-store payload was reclaimed"
        );
        // The inline budget was released, so a fresh small publish inlines again.
        mq.publish("t", b"again").await.unwrap();
        let got = mq.claim("t", LEASE, 10, 5).await.unwrap();
        assert_eq!(got.len(), 1);
        assert!(got[0].inline, "inline budget released by the purge");
    }

    // `purge_work_queue` is scoped to EXACTLY the work-queue lane: it leaves the DEAD-LETTER store and
    // every GROUPED (fan-out) state — group registration, retained log, retained payloads — intact.
    #[tokio::test]
    async fn purge_work_queue_leaves_dlq_and_grouped_state_intact() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv.clone());

        // Register a consumer group FIRST, so subsequent publishes retain the fan-out log/payload
        // ALONGSIDE the work-queue record (a grouped topic carries BOTH lanes).
        assert!(
            mq.claim_grouped("t", "g", StartPosition::Earliest, LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
        for _ in 0..3 {
            mq.publish("t", b"x").await.unwrap();
        }
        // Land one message in the work-queue DLQ (terminal quarantine of a claimed message).
        let claimed = mq.claim("t", LEASE, 1, 5).await.unwrap();
        assert_eq!(claimed.len(), 1);
        let dead_id = claimed[0].id.clone();
        mq.dead_letter(&claimed[0], "boom").await.unwrap();
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 1);
        // Two live work-queue records remain (the un-claimed ones); 3 grouped log entries + payloads.
        assert_eq!(mq.backlog("t").await.unwrap(), 2);
        assert_eq!(storage.list("mqgp/t/").await.unwrap().len(), 3);

        let purged = mq.purge_work_queue("t").await.unwrap();
        assert_eq!(purged, 2, "only the two LIVE work-queue records are purged");

        // Work-queue lane cleared…
        assert_eq!(mq.backlog("t").await.unwrap(), 0);
        assert!(kv.get(&ready_key("t")).await.unwrap().is_none());
        // …but the DLQ survives (record + its preserved payload, still redrivable)…
        assert_eq!(
            mq.dead_letter_count("t").await.unwrap(),
            1,
            "the dead-letter store is untouched by a work-queue purge"
        );
        assert!(
            storage.head(&payload_key("t", &dead_id)).await.is_ok(),
            "the dead-lettered message's payload is preserved"
        );
        // …and so does every grouped (fan-out) lane.
        assert_eq!(
            mq.list_groups("t").await.unwrap().len(),
            1,
            "the registered consumer group is untouched"
        );
        assert_eq!(
            kv.list_prefix(&glog_prefix("t")).await.unwrap().len(),
            3,
            "the grouped retained log is untouched"
        );
        assert_eq!(
            storage.list("mqgp/t/").await.unwrap().len(),
            3,
            "the grouped retained payloads are untouched"
        );
    }

    /// Build a work-queue index record directly in the KV with an explicit id (so its embedded
    /// publish-millis — hence age — is deterministic) and inline payload. The retention-sweep tests
    /// craft records this way because `publish` always stamps `now`, which can't be aged in a test.
    #[cfg(test)]
    async fn craft_wq_record(
        kv: &Arc<dyn KvStore>,
        topic: &str,
        id: &str,
        body: &[u8],
        expires_at_ms: u64,
        lease_until_ms: u64,
    ) {
        let mut rec = Record::fresh(None);
        rec.inline = Some(body.to_vec());
        rec.expires_at_ms = expires_at_ms;
        rec.lease_until_ms = lease_until_ms;
        kv.put(&meta_key(topic, id), serde_json::to_vec(&rec).unwrap())
            .await
            .unwrap();
    }

    /// v0.77.0 (ROADMAP #15/#17b) — TIME axis: a never-claimed orphan record older than the window is
    /// DEAD-LETTERED (recoverable, reason `retention-expired`); a fresh one is kept live.
    #[tokio::test]
    async fn work_queue_retention_sweep_dead_letters_aged_live_records_and_keeps_fresh() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv.clone());
        let fresh_id = format!("{}-bbbb", now_unix_ms());
        craft_wq_record(&kv, "t", "1000-aaaa", b"old", 0, 0).await;
        craft_wq_record(&kv, "t", &fresh_id, b"fresh", 0, 0).await;

        let out = mq
            .work_queue_retention_sweep("t", Some(60 * 60 * 1000), None)
            .await
            .unwrap();
        assert_eq!(
            out.dead_lettered, 1,
            "only the aged record is dead-lettered"
        );
        assert_eq!(out.dropped, 0, "nothing hard-dropped (no size cap)");
        assert!(
            kv.get(&meta_key("t", "1000-aaaa")).await.unwrap().is_none(),
            "the aged live record left the mq/ lane"
        );
        let dead = kv.get(&dead_key("t", "1000-aaaa")).await.unwrap();
        assert!(
            dead.is_some(),
            "the aged record is now in the DLQ (recoverable/redrivable)"
        );
        let dead: Record = serde_json::from_slice(&dead.unwrap()).unwrap();
        assert_eq!(dead.last_error.as_deref(), Some("retention-expired"));
        assert!(
            kv.get(&meta_key("t", &fresh_id)).await.unwrap().is_some(),
            "the fresh record is kept live"
        );
    }

    /// The per-message TTL takes precedence when shorter: a record whose `expires_at_ms` has passed is
    /// dead-lettered `ttl-expired` even well inside the (longer) retention window.
    #[tokio::test]
    async fn work_queue_retention_sweep_honors_a_shorter_per_message_ttl() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv.clone());
        let id = format!("{}-cccc", now_unix_ms()); // fresh publish-millis (inside any window)
        craft_wq_record(&kv, "t", &id, b"ttl", 1, 0).await; // ...but a long-passed TTL
        let out = mq
            .work_queue_retention_sweep("t", Some(7 * 24 * 60 * 60 * 1000), None)
            .await
            .unwrap();
        assert_eq!(out.dead_lettered, 1);
        let dead: Record =
            serde_json::from_slice(&kv.get(&dead_key("t", &id)).await.unwrap().unwrap()).unwrap();
        assert_eq!(
            dead.last_error.as_deref(),
            Some("ttl-expired"),
            "the shorter per-message TTL reason wins over the window"
        );
    }

    /// SIZE axis: hard-drop OLDEST-first until under the cap, freeing real bytes (NOT relocating to the
    /// DLQ), leaving the newest.
    #[tokio::test]
    async fn work_queue_retention_sweep_size_cap_hard_drops_oldest_first() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv.clone());
        for id in ["1000-a", "2000-b", "3000-c", "4000-d"] {
            craft_wq_record(&kv, "t", id, &[0u8; 100], 0, 0).await; // footprint 100 bytes each
        }
        // 4×100 = 400 over a 250 cap → drop the two oldest (→ 200 ≤ 250), keep the two newest.
        let out = mq
            .work_queue_retention_sweep("t", None, Some(250))
            .await
            .unwrap();
        assert_eq!(out.dropped, 2, "oldest-first until under the cap");
        assert_eq!(
            out.dead_lettered, 0,
            "the size axis drops, it does not dead-letter"
        );
        assert!(kv.get(&meta_key("t", "1000-a")).await.unwrap().is_none());
        assert!(kv.get(&meta_key("t", "2000-b")).await.unwrap().is_none());
        assert!(
            kv.get(&meta_key("t", "3000-c")).await.unwrap().is_some(),
            "newer survives"
        );
        assert!(
            kv.get(&meta_key("t", "4000-d")).await.unwrap().is_some(),
            "newest survives"
        );
        assert!(
            kv.get(&dead_key("t", "1000-a")).await.unwrap().is_none(),
            "a size-dropped record is NOT relocated to the DLQ — its bytes are reclaimed"
        );
    }

    /// Data-loss guard (defensive): a record with a LIVE lease (in-flight) is never reclaimed on either
    /// axis, even when aged and over the cap — belt-and-braces beneath the caller's live-topic exclusion.
    #[tokio::test]
    async fn work_queue_retention_sweep_skips_a_leased_record() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv.clone());
        craft_wq_record(&kv, "t", "1000-leased", b"busy", 0, now_unix_ms() + 60_000).await;
        let out = mq
            .work_queue_retention_sweep("t", Some(1000), Some(1))
            .await
            .unwrap();
        assert!(
            out.is_empty(),
            "a leased in-flight record is reclaimed on neither axis"
        );
        assert!(
            kv.get(&meta_key("t", "1000-leased"))
                .await
                .unwrap()
                .is_some(),
            "the leased record is untouched"
        );
    }

    /// Both axes disabled (`None` or `Some(0)`) ⇒ a pure no-op, even over an aged backlog.
    #[tokio::test]
    async fn work_queue_retention_sweep_noop_when_both_axes_disabled() {
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let mq = LogMessaging::new(storage.clone(), kv.clone());
        craft_wq_record(&kv, "t", "1000-x", b"keep", 0, 0).await;
        assert!(
            mq.work_queue_retention_sweep("t", None, None)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            mq.work_queue_retention_sweep("t", Some(0), Some(0))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            kv.get(&meta_key("t", "1000-x")).await.unwrap().is_some(),
            "nothing touched when retention is disabled"
        );
    }

    #[tokio::test]
    async fn redrive_dead_letters_requeues_with_fresh_attempts() {
        let mq = mq();
        mq.publish("t", b"x").await.unwrap();
        assert_eq!(mq.claim("t", Duration::ZERO, 10, 1).await.unwrap().len(), 1);
        assert!(
            mq.claim("t", Duration::ZERO, 10, 1)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 1);

        let redriven = mq.redrive_dead_letters("t").await.unwrap();
        assert_eq!(redriven, 1);
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 0);
        assert_eq!(mq.backlog("t").await.unwrap(), 1);
        // Claimable again — original payload, attempt count reset to fresh.
        let again = mq.claim("t", LEASE, 10, 5).await.unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(again[0].payload, b"x");
        assert_eq!(again[0].attempts, 1, "fresh attempts after redrive");
    }

    // P1 selective DLQ: last_error capture (sanitized), list/show, and redrive/discard by an
    // AND-composed filter (--id / --match / --limit), work-queue lane.
    #[tokio::test]
    async fn selective_dlq_list_show_redrive_discard_by_filter() {
        let mq = mq();
        for p in [b"aaa".as_slice(), b"bbb", b"ccc"] {
            mq.publish("t", p).await.unwrap();
        }
        // Deliver once (attempt 1, max_attempts=1), annotate "bbb" with a host failure reason that
        // includes control characters (must be sanitized), then the next claim dead-letters all three.
        let first = mq.claim("t", Duration::ZERO, 10, 1).await.unwrap();
        let bbb = first.iter().find(|m| m.payload == b"bbb").unwrap().clone();
        mq.set_last_error(&bbb, "guest-trap:\n injected\u{7} reason")
            .await
            .unwrap();
        assert!(
            mq.claim("t", Duration::ZERO, 10, 1)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 3);

        // list: metadata only (no payloads); "bbb" carries the SANITIZED reason (control chars gone).
        let all = mq
            .list_dead_letters("t", &DeadLetterFilter::default())
            .await
            .unwrap();
        assert_eq!(all.len(), 3);
        assert!(all.iter().all(|d| d.payload.is_none()));
        let bbb_dl = all.iter().find(|d| d.id == bbb.id).unwrap();
        let err = bbb_dl.last_error.as_deref().unwrap();
        assert!(err.contains("guest-trap"));
        assert!(
            !err.contains('\n') && !err.contains('\u{7}'),
            "control characters are sanitized out of last_error"
        );

        // --match (substring on last_error) → only bbb.
        let matched = mq
            .list_dead_letters(
                "t",
                &DeadLetterFilter {
                    match_last_error: Some("guest-trap".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id, bbb.id);

        // --limit caps the (id-ordered) result.
        let limited = mq
            .list_dead_letters(
                "t",
                &DeadLetterFilter {
                    limit: Some(2),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(limited.len(), 2);

        // show returns the full body + reason.
        let shown = mq
            .show_dead_letter("t", "", &bbb.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shown.payload.as_deref(), Some(b"bbb".as_slice()));
        assert!(shown.last_error.as_deref().unwrap().contains("guest-trap"));

        // redrive ONLY bbb (by id) → back on the live queue with a fresh life; DLQ now 2.
        let n = mq
            .redrive_dead_letters_filtered(
                "t",
                &DeadLetterFilter {
                    id: Some(bbb.id.clone()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 2);
        let back = mq.claim("t", LEASE, 10, 5).await.unwrap();
        let revived = back.iter().find(|m| m.payload == b"bbb").unwrap();
        assert_eq!(revived.attempts, 1, "redrive resets attempts");

        // discard the remaining two (all-match filter) → DLQ empty.
        let d = mq
            .discard_dead_letters("t", &DeadLetterFilter::default())
            .await
            .unwrap();
        assert_eq!(d, 2);
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 0);
    }

    // P1 selective DLQ: --older-than filters by the message's own age (derived from its time-ordered
    // id), and a foreign/unparseable id is never swept by an age filter (fail-closed).
    #[tokio::test]
    async fn selective_dlq_older_than_uses_id_age() {
        let mq = mq();
        mq.publish("t", b"recent").await.unwrap();
        assert_eq!(mq.claim("t", Duration::ZERO, 10, 1).await.unwrap().len(), 1);
        assert!(
            mq.claim("t", Duration::ZERO, 10, 1)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(mq.dead_letter_count("t").await.unwrap(), 1);
        // The message was published moments ago, so a 1-hour `older_than` matches nothing…
        let none = mq
            .list_dead_letters(
                "t",
                &DeadLetterFilter {
                    older_than_ms: Some(3_600_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(
            none.is_empty(),
            "a just-published dead-letter isn't 'older than' 1h"
        );
        // …but `older_than: 0` matches it (age >= 0).
        let any = mq
            .list_dead_letters(
                "t",
                &DeadLetterFilter {
                    older_than_ms: Some(0),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(any.len(), 1);
    }

    // P2 security: group + pause ops are confined to their namespaced topic — a delete/pause on one
    // site's namespace never touches another site's group state or pause marker (literal KV keys).
    #[tokio::test]
    async fn group_and_pause_ops_are_confined_to_their_namespaced_topic() {
        let mq = mq();
        for t in ["siteA/ev", "siteB/ev"] {
            assert!(
                mq.claim_grouped(t, "g", StartPosition::Earliest, LEASE, 10, 5)
                    .await
                    .unwrap()
                    .is_empty()
            );
            mq.publish(t, b"m").await.unwrap();
        }
        // Pausing siteA does NOT pause siteB.
        mq.set_paused("siteA/ev", true).await.unwrap();
        assert!(mq.is_paused("siteA/ev").await.unwrap());
        assert!(
            !mq.is_paused("siteB/ev").await.unwrap(),
            "pausing one site's topic never pauses another's"
        );
        // Deleting siteA's group leaves siteB's group intact.
        mq.delete_group("siteA/ev", "g").await.unwrap();
        assert!(mq.list_groups("siteA/ev").await.unwrap().is_empty());
        assert_eq!(
            mq.list_groups("siteB/ev").await.unwrap().len(),
            1,
            "another site's group is untouched by a delete"
        );
        // siteB (unpaused) still delivers; siteA (paused) delivers nothing.
        assert!(
            mq.claim_grouped("siteA/ev", "g", StartPosition::Earliest, LEASE, 10, 5)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            mq.claim_grouped("siteB/ev", "g", StartPosition::Earliest, LEASE, 10, 5)
                .await
                .unwrap()
                .len(),
            1,
            "the other site's grouped delivery is unaffected"
        );
    }

    // SEC6: sanitize_reason strips control characters (no log/JSON injection) and byte-bounds to
    // LAST_ERROR_MAX without splitting a multi-byte char (the security review's UTF-8-boundary note).
    #[test]
    fn sanitize_reason_strips_control_chars_and_bounds_bytes() {
        let s = sanitize_reason("guest-trap:\n\t\u{7}boom");
        assert!(s.contains("guest-trap") && s.contains("boom"));
        assert!(!s.chars().any(char::is_control), "no control chars survive");
        // 4-byte chars: 100 emoji = 400 bytes → bounded to <=256, still valid UTF-8 (a String always
        // is; the point is the boundary check never panics or truncates mid-char).
        let emoji = sanitize_reason(&"😀".repeat(100));
        assert!(emoji.len() <= LAST_ERROR_MAX);
        assert_eq!(
            emoji.len() % 4,
            0,
            "bounded on a whole 4-byte char boundary"
        );
        // 3-byte chars.
        assert!(sanitize_reason(&"€".repeat(200)).len() <= LAST_ERROR_MAX);
        // All-control input collapses to empty (trimmed).
        assert_eq!(sanitize_reason("\n\r\t\u{0}"), "");
    }

    // Site-confinement underpinning (the review's traversal note): a DLQ op is confined to its
    // namespaced topic — listing/discarding one site's queue never sees or touches another's, because
    // the KV keyspace is literal-prefixed (no path normalization). Proven at the substrate that the
    // operator's `{site}/…` namespacing relies on.
    #[tokio::test]
    async fn dead_letter_ops_are_confined_to_their_namespaced_topic() {
        let mq = mq();
        for t in ["siteA/orders", "siteB/orders"] {
            mq.publish(t, format!("{t}-poison").as_bytes())
                .await
                .unwrap();
            assert_eq!(mq.claim(t, Duration::ZERO, 10, 1).await.unwrap().len(), 1);
            assert!(mq.claim(t, Duration::ZERO, 10, 1).await.unwrap().is_empty());
        }
        // A list on site A sees ONLY A's dead-letter.
        let a = mq
            .list_dead_letters("siteA/orders", &DeadLetterFilter::default())
            .await
            .unwrap();
        assert_eq!(a.len(), 1);
        assert!(!a[0].id.is_empty() && a.iter().all(|d| !d.id.contains("siteB")));
        // A discard on site A leaves site B's dead-letter untouched.
        assert_eq!(
            mq.discard_dead_letters("siteA/orders", &DeadLetterFilter::default())
                .await
                .unwrap(),
            1
        );
        assert_eq!(mq.dead_letter_count("siteA/orders").await.unwrap(), 0);
        assert_eq!(
            mq.dead_letter_count("siteB/orders").await.unwrap(),
            1,
            "another site's DLQ is untouched"
        );
    }

    /// The "survives restart" guarantee: queue state
    /// lives in `Storage`/`KvStore`, so a fresh `LogMessaging` over the same
    /// backends still has the un-acked message (re-claimable) and not the acked
    /// one.
    #[tokio::test]
    async fn survives_restart_over_shared_backends() {
        // Shared durable backends across the simulated restart.
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let kv: Arc<dyn KvStore> = Arc::new(MemoryKv::new());

        // First "process": publish two, claim both (zero lease → still
        // claimable), ack only the first, then drop the messaging instance.
        {
            let mq = LogMessaging::new(storage.clone(), kv.clone());
            mq.publish("orders", b"a").await.unwrap();
            mq.publish("orders", b"b").await.unwrap();
            let batch = mq.claim("orders", Duration::ZERO, 10, 5).await.unwrap();
            assert_eq!(batch.len(), 2);
            mq.ack(&batch[0]).await.unwrap(); // ack "a"
        } // mq dropped — simulate a restart

        // Second "process" over the same backends: the durable index/payload
        // survived. "a" is gone (acked); "b" is re-claimable (attempt re-charged).
        let mq = LogMessaging::new(storage, kv);
        let batch = mq.claim("orders", LEASE, 10, 5).await.unwrap();
        assert_eq!(batch.len(), 1, "only the un-acked message survives");
        assert_eq!(batch[0].payload, b"b");
        assert_eq!(batch[0].attempts, 2, "redelivery re-charges the attempt");
    }

    // --- event-driven delivery (Phase A) unit tests -------------------------------------------

    /// A non-atomic `KvStore` (the DEFAULT sequential `write_batch`, `atomic_write_batch == false`)
    /// wrapping an in-memory map — proves the ready-set fast path is REFUSED on it (B2/gate 3).
    struct NonAtomicKv {
        inner: MemoryKv,
    }
    #[async_trait]
    impl KvStore for NonAtomicKv {
        async fn get(&self, k: &str) -> Result<Option<Vec<u8>>, crate::kv::KvError> {
            self.inner.get(k).await
        }
        async fn put(&self, k: &str, v: Vec<u8>) -> Result<(), crate::kv::KvError> {
            self.inner.put(k, v).await
        }
        async fn delete(&self, k: &str) -> Result<(), crate::kv::KvError> {
            self.inner.delete(k).await
        }
        async fn list_prefix(&self, p: &str) -> Result<Vec<String>, crate::kv::KvError> {
            self.inner.list_prefix(p).await
        }
        // Deliberately does NOT override `atomic_write_batch` (inherits the `false` default) and does
        // NOT override `write_batch` (inherits the sequential, non-atomic default). This is exactly a
        // backend on which the ready-set fast path must fall back to the full poll.
    }

    /// B2 / gate 3: `supports_ready_set` keys on the backend's `atomic_write_batch`. An atomic
    /// backend (MemoryKv) enables the fast path; a sequential (default) backend refuses it.
    #[tokio::test]
    async fn ready_set_fast_path_refused_on_non_atomic_backend() {
        let atomic = LogMessaging::new(Arc::new(MemStorage::default()), Arc::new(MemoryKv::new()));
        assert!(
            atomic.supports_ready_set(),
            "an atomic write_batch backend supports the ready-set fast path"
        );
        let seq = LogMessaging::new(
            Arc::new(MemStorage::default()),
            Arc::new(NonAtomicKv {
                inner: MemoryKv::new(),
            }),
        );
        assert!(
            !seq.supports_ready_set(),
            "a sequential (non-atomic) write_batch backend MUST refuse the fast path (B2)"
        );
    }

    /// A publish flags its topic in the durable ready-set; a claim that drains the topic prunes it.
    #[tokio::test]
    async fn publish_adds_ready_marker_and_claim_drain_prunes_it() {
        let mq = mq();
        assert!(
            mq.ready_topics().await.unwrap().is_empty(),
            "idle: no ready markers"
        );
        mq.publish("t", b"a").await.unwrap();
        assert_eq!(
            mq.ready_topics().await.unwrap(),
            vec!["t".to_string()],
            "a publish flags the topic ready (B1)"
        );
        // Claim the only message: the marker STAYS (a leased-but-unacked message is still pending
        // work — it will need redelivery if the lease expires unacked). Pruning here would be unsafe.
        let batch = mq.claim("t", LEASE, 16, 5).await.unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(
            mq.ready_topics().await.unwrap(),
            vec!["t".to_string()],
            "a leased-but-unacked message keeps the marker (still pending work)"
        );
        // Ack it → the work-queue is now EMPTY → the NEXT claim's gated re-verify prunes the marker.
        mq.ack(&batch[0]).await.unwrap();
        let empty = mq.claim("t", LEASE, 16, 5).await.unwrap();
        assert!(empty.is_empty(), "nothing left to claim");
        assert!(
            mq.ready_topics().await.unwrap().is_empty(),
            "a claim over the now-empty work-queue prunes the ready marker (B4)"
        );
    }

    /// Gate 3 (core): a crash between the index put and the ready-set put strands the marker (not the
    /// message). Simulate by deleting the marker out from under a live record; `rebuild_ready_set`
    /// re-derives it from the authoritative index (B6/B18) — no message lost.
    #[tokio::test]
    async fn rebuild_recovers_a_lost_ready_marker() {
        let mq = mq();
        mq.publish("t", b"a").await.unwrap();
        // Simulate the crash window: the message-index record is durable, but its ready marker was
        // never applied (or was lost). Delete the marker directly.
        mq.kv.delete(&ready_key("t")).await.unwrap();
        assert!(
            mq.ready_topics().await.unwrap().is_empty(),
            "marker lost — the drainer would skip this topic on the fast path"
        );
        // The message is NOT lost — it is still in the authoritative index.
        assert_eq!(mq.backlog("t").await.unwrap(), 1);
        // The safety-net rebuild re-derives the marker from the index.
        let n = mq.rebuild_ready_set().await.unwrap();
        assert_eq!(n, 1, "rebuild finds the one topic with work");
        assert_eq!(
            mq.ready_topics().await.unwrap(),
            vec!["t".to_string()],
            "rebuild re-adds the lost marker (B6/B18)"
        );
        // And it is now claimable via the fast path.
        assert_eq!(mq.claim("t", LEASE, 16, 5).await.unwrap().len(), 1);
    }

    /// Security review A-1: `rebuild_ready_set` is ADD-ONLY — it heals a MISSING marker but never
    /// PRUNES a stale one. A rebuild prune would be the same race class H-1 closed for the claim path
    /// (a publish committing `{record, marker}` between the rebuild's scan and its delete could be
    /// clobbered + stranded ~one rebuild interval). Pruning is owned solely by the gated claim path;
    /// a stale marker just costs one cheap empty claim that then prunes it.
    #[tokio::test]
    async fn rebuild_is_add_only_never_prunes_a_stale_marker() {
        let mq = mq();
        // A STALE marker: a ready marker for a topic with NO work (no records).
        mq.kv.put(&ready_key("stale"), Vec::new()).await.unwrap();
        // A REAL topic with work whose marker was lost (rebuild must heal it).
        mq.publish("real", b"a").await.unwrap();
        mq.kv.delete(&ready_key("real")).await.unwrap();

        let _ = mq.rebuild_ready_set().await.unwrap();
        let ready: std::collections::HashSet<String> =
            mq.ready_topics().await.unwrap().into_iter().collect();
        assert!(
            ready.contains("real"),
            "rebuild HEALS the missing marker for a topic with work"
        );
        assert!(
            ready.contains("stale"),
            "rebuild does NOT prune the stale marker (A-1: pruning is the gated claim path's job, \
             never the racy rebuild)"
        );
        // The stale marker self-heals via the claim path: a claim over the empty topic prunes it.
        assert!(mq.claim("stale", LEASE, 16, 5).await.unwrap().is_empty());
        assert!(
            !mq.ready_topics()
                .await
                .unwrap()
                .contains(&"stale".to_string()),
            "a cheap empty claim over the stale-marked topic prunes it (B5)"
        );
    }

    /// Gate 4 (core), REAL race: many lock-free publishers hammering a topic CONCURRENTLY with a
    /// draining claim/ack loop that prunes the marker whenever the topic empties. Every published
    /// message MUST end up delivered (acked) with NO reliance on a rebuild — proving the claim's
    /// gated re-verify closes the prune-vs-publish stranding window DIRECTLY (a publish committing its
    /// `{record, marker}` between a claim's scan and its prune must never have its marker clobbered).
    /// This genuinely interleaves the lock-free publish path against the prune, on a multi-thread
    /// runtime — the test the earlier gen-guard version could not provide.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_publish_is_never_stranded_by_a_draining_prune() {
        let mq = Arc::new(mq());
        const PUBLISHERS: u32 = 8;
        const PER: u32 = 60;
        let total = PUBLISHERS * PER;

        // Publishers: fire lock-free publishes as fast as possible (contending the prune window).
        let mut pubs = Vec::new();
        for p in 0..PUBLISHERS {
            let mq = mq.clone();
            pubs.push(tokio::spawn(async move {
                for i in 0..PER {
                    mq.publish("t", format!("{p}-{i}").as_bytes())
                        .await
                        .unwrap();
                    tokio::task::yield_now().await;
                }
            }));
        }
        // Drainer: claim + ack in a tight loop (each drain that empties the topic runs the gated
        // prune). Runs until every message is delivered — WITHOUT ever calling `rebuild_ready_set`.
        let mq_drain = mq.clone();
        let drainer = tokio::spawn(async move {
            let mut delivered = std::collections::HashSet::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while delivered.len() < total as usize {
                if std::time::Instant::now() > deadline {
                    break;
                }
                let batch = mq_drain.claim("t", LEASE, 8, 5).await.unwrap();
                if batch.is_empty() {
                    // Nothing claimable right now. If publishers are done and we're still short, the
                    // ready marker + a re-claim must still find any straggler — loop again (the marker
                    // is our only guide; if it was wrongly pruned, this would spin to the deadline).
                    tokio::task::yield_now().await;
                    continue;
                }
                for m in batch {
                    delivered.insert(String::from_utf8(m.payload.clone()).unwrap());
                    mq_drain.ack(&m).await.unwrap();
                }
            }
            delivered
        });
        for h in pubs {
            h.await.unwrap();
        }
        let delivered = drainer.await.unwrap();
        assert_eq!(
            delivered.len(),
            total as usize,
            "gate 4: every published message was delivered with NO stranding (no rebuild used) — \
             the prune-vs-publish race is closed directly"
        );
    }

    /// Gate 7 (core): two distinct topics (e.g. two projects' same-named topic, namespaced by the
    /// caller) get DISTINCT ready-set keys — no cross-topic bleed.
    #[tokio::test]
    async fn ready_set_keys_are_per_topic_isolated() {
        let mq = mq();
        mq.publish("projA/orders", b"a").await.unwrap();
        mq.publish("projB/orders", b"b").await.unwrap();
        let mut topics = mq.ready_topics().await.unwrap();
        topics.sort();
        assert_eq!(
            topics,
            vec!["projA/orders".to_string(), "projB/orders".to_string()],
            "same-named topics in two namespaces have distinct ready keys (gate 7)"
        );
        assert_eq!(ready_key("projA/orders"), "mqready/projA/orders");
        assert_ne!(ready_key("projA/orders"), ready_key("projB/orders"));
        // Fully drain projA (claim + ack → empty → next claim prunes ITS marker only); projB's marker
        // is never touched — the prune is per-topic-key.
        let a = mq.claim("projA/orders", LEASE, 16, 5).await.unwrap();
        assert_eq!(a.len(), 1);
        mq.ack(&a[0]).await.unwrap();
        assert!(
            mq.claim("projA/orders", LEASE, 16, 5)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            mq.ready_topics().await.unwrap(),
            vec!["projB/orders".to_string()],
            "draining projA prunes only projA's key; projB's marker is untouched (gate 7)"
        );
    }

    /// B3 / relaxed sole-caller guard (extended): the ready-set removals + re-adds (claim-drain prune,
    /// nack re-add) travel ONLY the durable `write_batch`, NEVER `write_batch_relaxed`. With relaxed
    /// durability opted in (`max_unflushed > 0`), a publish MAY fast-ack via the relaxed path (its
    /// ready ADD rides with it, shared fate), but a nack and a claim-drain must be durable.
    #[tokio::test]
    async fn ready_set_removals_and_readds_are_never_relaxed() {
        let counting = Arc::new(CountingKv {
            inner: MemoryKv::new(),
            batches: std::sync::atomic::AtomicUsize::new(0),
            relaxed: std::sync::atomic::AtomicUsize::new(0),
        });
        let mq = LogMessaging::new(Arc::new(MemStorage::default()), counting.clone())
            .with_max_unflushed(100); // relaxed opt-in, so a publish CAN take the relaxed path
        mq.publish("t", b"a").await.unwrap();
        let relaxed_after_publish = counting.relaxed.load(std::sync::atomic::Ordering::Relaxed);
        let batches_before = counting.batches.load(std::sync::atomic::Ordering::Relaxed);
        // Claim (drains → prune) then nack a message: both must be DURABLE write_batch, never relaxed.
        let batch = mq.claim("t", LEASE, 16, 5).await.unwrap();
        assert_eq!(batch.len(), 1);
        mq.nack(&batch[0]).await.unwrap();
        let relaxed_after = counting.relaxed.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            relaxed_after, relaxed_after_publish,
            "claim-drain prune + nack re-add must NEVER use write_batch_relaxed (B3)"
        );
        assert!(
            counting.batches.load(std::sync::atomic::Ordering::Relaxed) > batches_before,
            "the claim + nack committed via the DURABLE write_batch"
        );
    }

    /// The delivery-plane stats block (B14) reports the ready-set size + this node.
    #[tokio::test]
    async fn delivery_stats_report_ready_set_size() {
        let mq = mq();
        mq.publish("a", b"1").await.unwrap();
        mq.publish("b", b"2").await.unwrap();
        let stats = mq.delivery_stats("node-1").await.unwrap();
        assert_eq!(stats.ready_set_size, 2, "two topics flagged ready");
        assert_eq!(stats.this_node, "node-1");
        // A rebuild stamps the last-rebuild age.
        mq.rebuild_ready_set().await.unwrap();
        let stats = mq.delivery_stats("node-1").await.unwrap();
        assert!(
            stats.last_rebuild_age_ms.is_some(),
            "a completed rebuild stamps the age"
        );
    }

    /// The due-heap source (B6) reports a topic's earliest future lease deadline, and omits a topic
    /// whose work is claimable now (that is the ready-set's job, not the redelivery heap's).
    #[tokio::test]
    async fn due_topics_report_leased_deadlines_only() {
        let mq = mq();
        mq.publish("t", b"a").await.unwrap();
        // Claimable-now: not on the due-heap (ready-set covers it).
        assert!(
            mq.due_topics().await.unwrap().is_empty(),
            "a claimable-now topic is not on the redelivery due-heap"
        );
        // Lease it (future deadline) → it appears on the due-heap.
        let batch = mq.claim("t", Duration::from_secs(60), 16, 5).await.unwrap();
        assert_eq!(batch.len(), 1);
        let due = mq.due_topics().await.unwrap();
        assert_eq!(due.len(), 1, "the leased topic has a future deadline");
        assert_eq!(due[0].0, "t");
        assert!(due[0].1 > now_unix_ms(), "the deadline is in the future");
        mq.ack(&batch[0]).await.unwrap();
    }

    /// A grouped topic keeps its ready marker across a work-queue-style path and rebuild prunes it
    /// only when ALL lanes drain (B5): a work-queue claim must NOT prune a topic that has groups.
    #[tokio::test]
    async fn grouped_topic_marker_not_pruned_by_workqueue_claim() {
        let mq = mq();
        // Register a group + publish (retained). The publish adds the marker.
        mq.publish("g", b"x").await.unwrap();
        let _ = mq
            .claim_grouped("g", "workers", StartPosition::Earliest, LEASE, 16, 5)
            .await
            .unwrap();
        // Publish another; a work-queue claim on this grouped topic must not prune the marker
        // (the group lane may still have work — B5 keeps one per-topic marker, rebuild is the pruner).
        mq.publish("g", b"y").await.unwrap();
        assert_eq!(mq.ready_topics().await.unwrap(), vec!["g".to_string()]);
        let _ = mq.claim("g", LEASE, 16, 5).await.unwrap();
        assert_eq!(
            mq.ready_topics().await.unwrap(),
            vec!["g".to_string()],
            "a work-queue claim never prunes a grouped topic's shared marker (B5)"
        );
    }
}
