//! `messaging` — publish to topics, consume deliveries, and read topic gauges.
//!
//! - **Produce** over `boatramp:handlers/messaging-producer`: [`publish`] / [`publish_json`], a
//!   [`Message`] with one delivery option ([`delay`](Message::delay), [`ttl`](Message::ttl) or
//!   [`priority`](Message::priority)), and an all-or-nothing [`batch`].
//! - **Fan out live, store nothing** with [`publish_ephemeral`] / [`publish_ephemeral_json`]: the
//!   message goes only to the stream subscribers attached right now (presence, live typing) and is
//!   dropped when nobody listens. Needs the host's `messaging-ephemeral` feature.
//! - **Consume** with [`#[consumer]`](macro@crate::consumer): the host calls the component once per
//!   delivered message; `Ok` acks, `Err` (or a trap) redelivers and eventually dead-letters. A
//!   component that declares a consumer exposes the `boatramp:handlers/messaging-handler` entry
//!   point — and a component that declares none does not.
//! - **Observe** with [`stats`] (`boatramp:handlers/messaging-stats`): read-only per-topic gauges.
//!
//! Topics are host-namespaced: a guest names topics relative to its own namespace (a `bus:` topic
//! addresses the shared bus through the component's declared templates).
//!
//! ```ignore
//! use boatramp_sdk::{consumer, messaging, Result};
//! use std::time::Duration;
//!
//! messaging::publish("orders/created", b"42")?;
//! messaging::Message::json("orders/reminder", &order)?.delay(Duration::from_secs(3600)).send()?;
//!
//! #[consumer(topic = "orders/*")]
//! fn on_order(msg: messaging::Delivered) -> Result<()> {
//!     let order: Order = msg.json()?;
//!     Ok(())
//! }
//! ```

use std::time::Duration;

use crate::error::{Error, Result};
use crate::router::{Pattern, Specificity};

/// Why a publish failed (the host's `messaging-types.error`, every case kept).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessagingError {
    /// The messaging capability was not granted to this component.
    AccessDenied,
    /// Any other backend error (including a batch over the host's limit).
    Other(String),
    /// The message was refused by the SDK before reaching the host (e.g. two delivery options on
    /// one message, which no host verb carries).
    Invalid(String),
}

impl std::fmt::Display for MessagingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "messaging capability not granted"),
            Self::Other(m) => write!(f, "{m}"),
            Self::Invalid(m) => write!(f, "invalid message: {m}"),
        }
    }
}

impl std::error::Error for MessagingError {}

impl From<MessagingError> for Error {
    fn from(e: MessagingError) -> Self {
        Self::Messaging(e)
    }
}

/// When a published message becomes deliverable, and for how long it stays so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Delivery {
    /// Deliverable now, no expiry, normal priority.
    #[default]
    Now,
    /// Enqueued now, deliverable after the delay.
    Delayed(Duration),
    /// Dead-lettered (`ttl-expired`) if not consumed within the TTL.
    Ttl(Duration),
    /// Delivered before lower priorities (FIFO within one priority; `0` is normal).
    Priority(u8),
}

/// One outgoing message: a topic, its payload, and at most one [`Delivery`] option.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Message {
    /// The (guest-relative) topic.
    pub topic: String,
    /// The payload.
    pub data: Vec<u8>,
    /// The delivery option.
    pub delivery: Delivery,
    conflict: Option<&'static str>,
}

impl Message {
    /// A message with raw bytes.
    #[must_use]
    pub fn new(topic: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            topic: topic.into(),
            data: data.into(),
            delivery: Delivery::Now,
            conflict: None,
        }
    }

    /// A message whose payload is `value` serialized as JSON.
    pub fn json<T: serde::Serialize + ?Sized>(topic: impl Into<String>, value: &T) -> Result<Self> {
        Ok(Self::new(topic, serde_json::to_vec(value)?))
    }

    fn set(mut self, d: Delivery, what: &'static str) -> Self {
        if self.delivery != Delivery::Now && self.conflict.is_none() {
            self.conflict = Some(what);
        }
        self.delivery = d;
        self
    }

    /// Deliverable only after `delay` (scheduled / delayed work). One delivery option per message.
    #[must_use]
    pub fn delay(self, delay: Duration) -> Self {
        self.set(Delivery::Delayed(delay), "delay")
    }

    /// Dead-lettered if not consumed within `ttl`. One delivery option per message.
    #[must_use]
    pub fn ttl(self, ttl: Duration) -> Self {
        self.set(Delivery::Ttl(ttl), "ttl")
    }

    /// Delivered before lower priorities. One delivery option per message.
    #[must_use]
    pub fn priority(self, priority: u8) -> Self {
        self.set(Delivery::Priority(priority), "priority")
    }

    fn check(&self) -> Result<(), MessagingError> {
        match self.conflict {
            Some(second) => Err(MessagingError::Invalid(format!(
                "a message carries ONE delivery option (delay, ttl or priority); `{second}` was \
                 set on top of another"
            ))),
            None => Ok(()),
        }
    }

    /// Publish it; returns once it is durably enqueued.
    pub fn send(self) -> Result<(), MessagingError> {
        self.check()?;
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        match self.delivery {
            Delivery::Now => host::publish(&self.topic, &self.data),
            Delivery::Delayed(d) => host::publish_delayed(&self.topic, &self.data, ms(d)),
            Delivery::Ttl(d) => host::publish_with_ttl(&self.topic, &self.data, ms(d)),
            Delivery::Priority(p) => host::publish_with_priority(&self.topic, &self.data, p),
        }
    }
}

/// Publish `data` to `topic`; returns once it is durably enqueued.
pub fn publish(topic: &str, data: impl AsRef<[u8]>) -> Result<(), MessagingError> {
    host::publish(topic, data.as_ref())
}

/// Publish `value` serialized as JSON to `topic`.
pub fn publish_json<T: serde::Serialize + ?Sized>(topic: &str, value: &T) -> Result<()> {
    Ok(host::publish(topic, &serde_json::to_vec(value)?)?)
}

/// Publish `data` to `topic` **ephemerally**: hand it to the live stream subscribers attached right
/// now (an SSE / WebSocket / Connect / GraphQL-subscription stream over the topic) and store
/// nothing — no queue record, no consumer delivery, no TTL or dead-letter. If nobody is listening it
/// is dropped. Meant for presence and live-typing data that is worthless once stale; anything that
/// must arrive goes through [`publish`].
///
/// Returns how many live subscribers **on this node** it was handed to (`0` = nobody here was
/// listening). Best effort and at most once: a subscriber whose buffer is full skips it, and in a
/// cluster the copies relayed to other nodes' subscribers are not counted. An ephemeral event has
/// no event id, so a client reconnecting with `Last-Event-ID` is never replayed it. Same topic
/// namespacing, grant and rate limit as [`publish`].
///
/// Requires the host's `messaging-ephemeral` feature (`boatramp function build` derives it).
///
/// ```ignore
/// let watching = messaging::publish_ephemeral("bus:doc/42/presence", br#"{"user":"ada","typing":true}"#)?;
/// ```
pub fn publish_ephemeral(topic: &str, data: impl AsRef<[u8]>) -> Result<u32, MessagingError> {
    host::publish_ephemeral(topic, data.as_ref())
}

/// [`publish_ephemeral`] with `value` serialized as JSON.
pub fn publish_ephemeral_json<T: serde::Serialize + ?Sized>(topic: &str, value: &T) -> Result<u32> {
    Ok(host::publish_ephemeral(topic, &serde_json::to_vec(value)?)?)
}

/// Publish many messages in ONE durable write: all are enqueued, or none is. Each message may
/// target a different topic; a batch over the host's limit is refused whole. Batched messages are
/// plain (a [`Delivery`] option other than [`Delivery::Now`] is refused — publish those one by one).
pub fn batch(messages: impl IntoIterator<Item = Message>) -> Result<(), MessagingError> {
    let mut out = Vec::new();
    for m in messages {
        m.check()?;
        if m.delivery != Delivery::Now {
            return Err(MessagingError::Invalid(format!(
                "a batch carries plain messages; `{}` has a delivery option — publish it alone",
                m.topic
            )));
        }
        out.push((m.topic, m.data));
    }
    host::publish_batch(out)
}

// ---- consumer -----------------------------------------------------------------------------------

/// One delivered message, as a [`#[consumer]`](macro@crate::consumer) receives it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Delivered {
    /// The (guest-relative) topic it was published to.
    pub topic: String,
    /// The payload.
    pub data: Vec<u8>,
}

impl Delivered {
    /// A delivered message (for tests: `boatramp_sdk::testing::deliver`).
    #[must_use]
    pub fn new(topic: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            topic: topic.into(),
            data: data.into(),
        }
    }

    /// The topic.
    #[must_use]
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// The payload bytes.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The payload as UTF-8 text.
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.data)
            .map_err(|e| Error::internal(format!("message payload is not UTF-8: {e}")))
    }

    /// The payload parsed as JSON.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_json::from_slice(&self.data)?)
    }
}

/// A consumer entry (what `#[consumer]` registers).
pub type ConsumerFn = fn(Delivered) -> Result<()>;

/// One registered consumer (what `#[consumer]` submits).
#[derive(Clone, Copy)]
pub struct ConsumerDef {
    topic: Option<&'static str>,
    name: &'static str,
    entry: ConsumerFn,
    file: &'static str,
    line: u32,
}

impl ConsumerDef {
    pub(crate) const fn new(
        topic: Option<&'static str>,
        name: &'static str,
        entry: ConsumerFn,
        file: &'static str,
        line: u32,
    ) -> Self {
        Self {
            topic,
            name,
            entry,
            file,
            line,
        }
    }

    /// The topic pattern (`None`: receives every delivery).
    #[must_use]
    pub fn topic(&self) -> Option<&'static str> {
        self.topic
    }

    /// `module::fn` of the consumer.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Source file and line.
    #[must_use]
    pub fn location(&self) -> (&'static str, u32) {
        (self.file, self.line)
    }
}

inventory::collect!(ConsumerDef);

/// Every registered consumer, sorted by name.
#[must_use]
pub fn consumers() -> Vec<&'static ConsumerDef> {
    let mut v: Vec<_> = inventory::iter::<ConsumerDef>.into_iter().collect();
    v.sort_by_key(|d| d.name);
    v
}

/// Route one delivery to `defs`: the most specific matching topic pattern wins, a consumer without
/// a topic receives what no pattern matches. No match, two equally specific matches, or a pattern
/// that does not compile is an error (the message is redelivered and eventually dead-lettered —
/// never silently acked).
pub(crate) fn dispatch_to(defs: &[&'static ConsumerDef], msg: Delivered) -> Result<()> {
    let mut best: Option<(&ConsumerDef, Specificity)> = None;
    let mut tied = false;
    let mut fallback = None;
    for d in defs {
        let Some(t) = d.topic else {
            if fallback.is_some() {
                return Err(Error::internal(
                    "more than one #[consumer] without a topic: give each a `topic`",
                ));
            }
            fallback = Some(*d);
            continue;
        };
        let p = Pattern::compile(t)
            .map_err(|e| Error::internal(format!("consumer topic pattern: {e}")))?;
        if p.matches(&msg.topic).is_none() {
            continue;
        }
        let spec = p.specificity();
        match &best {
            Some((_, s)) if spec < *s => {}
            Some((_, s)) if spec == *s => tied = true,
            _ => {
                best = Some((d, spec));
                tied = false;
            }
        }
    }
    if tied {
        return Err(Error::internal(format!(
            "two #[consumer] topic patterns match `{}` equally: make one more specific",
            msg.topic
        )));
    }
    match best.map(|(d, _)| d).or(fallback) {
        Some(d) => (d.entry)(msg),
        None => Err(Error::internal(format!(
            "no #[consumer] matches topic `{}`",
            msg.topic
        ))),
    }
}

/// Route one delivery to the registered consumers.
pub(crate) fn dispatch(msg: Delivered) -> Result<()> {
    dispatch_to(&consumers(), msg)
}

// ---- stats --------------------------------------------------------------------------------------

/// Read-only per-topic gauges (`boatramp:handlers/messaging-stats`): dead letters, backlog,
/// in-flight, and per-consumer-group depths. Deny-by-default; tenant-scoped by the host.
///
/// A plain topic names the component's own namespace; a `bus:` topic must be one of the
/// component's declared `stats_topics` templates, written WITH its literal `{tenant}` placeholder —
/// the host substitutes this invocation's tenant.
pub mod stats {
    /// A topic's gauges.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct TopicStats {
        /// Dead-lettered messages retained on the topic.
        pub dead_letter_count: u64,
        /// Queued messages (claimable or leased) — the backlog.
        pub backlog: u64,
        /// Leased-but-unacked messages.
        pub in_flight: u64,
    }

    /// One consumer group's gauges on a grouped topic.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct GroupStats {
        /// The group name.
        pub group: String,
        /// Leased-but-unacked messages of the group.
        pub in_flight: u64,
        /// Retained-but-unleased messages of the group.
        pub lag: u64,
    }

    /// Why a stats read was refused (the host's `stats-error`, every case kept).
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum StatsError {
        /// The `messaging-stats` capability was not granted.
        AccessDenied,
        /// The topic is not one of the component's declared templates (or a `bus:` template was
        /// read without a resolved tenant).
        NotDeclared,
        /// Any other backend error.
        Other(String),
    }

    impl std::fmt::Display for StatsError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::AccessDenied => write!(f, "messaging-stats capability not granted"),
                Self::NotDeclared => write!(f, "topic is not a declared stats template"),
                Self::Other(m) => write!(f, "{m}"),
            }
        }
    }

    impl std::error::Error for StatsError {}

    impl From<StatsError> for crate::Error {
        fn from(e: StatsError) -> Self {
            Self::Stats(e)
        }
    }

    /// The gauges for `topic`.
    pub fn get(topic: &str) -> Result<TopicStats, StatsError> {
        super::host::stats_get(topic)
    }

    /// The per-group gauges for a grouped `topic` (empty for a work-queue topic).
    pub fn groups(topic: &str) -> Result<Vec<GroupStats>, StatsError> {
        super::host::stats_groups(topic)
    }
}

// ---- host calls ---------------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod host {
    use super::MessagingError;
    use super::stats::{GroupStats, StatsError, TopicStats};
    use crate::raw::boatramp::handlers::messaging_producer as p;
    use crate::raw::boatramp::handlers::messaging_stats as s;
    use crate::raw::boatramp::handlers::messaging_stats_types as st;
    use crate::raw::boatramp::handlers::messaging_types as t;

    fn err(e: t::Error) -> MessagingError {
        match e {
            t::Error::AccessDenied => MessagingError::AccessDenied,
            t::Error::Other(m) => MessagingError::Other(m),
        }
    }

    pub(super) fn publish(topic: &str, data: &[u8]) -> Result<(), MessagingError> {
        p::publish(topic, data).map_err(err)
    }
    pub(super) fn publish_delayed(topic: &str, data: &[u8], ms: u64) -> Result<(), MessagingError> {
        p::publish_delayed(topic, data, ms).map_err(err)
    }
    pub(super) fn publish_with_ttl(
        topic: &str,
        data: &[u8],
        ms: u64,
    ) -> Result<(), MessagingError> {
        p::publish_with_ttl(topic, data, ms).map_err(err)
    }
    pub(super) fn publish_with_priority(
        topic: &str,
        data: &[u8],
        priority: u8,
    ) -> Result<(), MessagingError> {
        p::publish_with_priority(topic, data, priority).map_err(err)
    }
    pub(super) fn publish_ephemeral(topic: &str, data: &[u8]) -> Result<u32, MessagingError> {
        crate::raw::boatramp::handlers::messaging_ephemeral::publish_ephemeral(topic, data)
            .map_err(err)
    }
    pub(super) fn publish_batch(messages: Vec<(String, Vec<u8>)>) -> Result<(), MessagingError> {
        let out: Vec<t::Outgoing> = messages
            .into_iter()
            .map(|(topic, data)| t::Outgoing { topic, data })
            .collect();
        p::publish_batch(&out).map_err(err)
    }

    fn stats_err(e: st::StatsError) -> StatsError {
        match e {
            st::StatsError::AccessDenied => StatsError::AccessDenied,
            st::StatsError::NotDeclared => StatsError::NotDeclared,
            st::StatsError::Other(m) => StatsError::Other(m),
        }
    }

    pub(super) fn stats_get(topic: &str) -> Result<TopicStats, StatsError> {
        s::get(topic)
            .map(|x| TopicStats {
                dead_letter_count: x.dead_letter_count,
                backlog: x.backlog,
                in_flight: x.in_flight,
            })
            .map_err(stats_err)
    }
    pub(super) fn stats_groups(topic: &str) -> Result<Vec<GroupStats>, StatsError> {
        s::groups(topic)
            .map(|v| {
                v.into_iter()
                    .map(|g| GroupStats {
                        group: g.group,
                        in_flight: g.in_flight,
                        lag: g.lag,
                    })
                    .collect()
            })
            .map_err(stats_err)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod host {
    use super::MessagingError;
    use super::stats::{GroupStats, StatsError, TopicStats};

    const PRODUCER: &str =
        "boatramp:handlers/messaging-producer is only available inside a boatramp host";
    const STATS: &str =
        "boatramp:handlers/messaging-stats is only available inside a boatramp host";

    pub(super) fn publish(_: &str, _: &[u8]) -> Result<(), MessagingError> {
        Err(MessagingError::Other(PRODUCER.into()))
    }
    pub(super) fn publish_delayed(_: &str, _: &[u8], _: u64) -> Result<(), MessagingError> {
        Err(MessagingError::Other(PRODUCER.into()))
    }
    pub(super) fn publish_with_ttl(_: &str, _: &[u8], _: u64) -> Result<(), MessagingError> {
        Err(MessagingError::Other(PRODUCER.into()))
    }
    pub(super) fn publish_with_priority(_: &str, _: &[u8], _: u8) -> Result<(), MessagingError> {
        Err(MessagingError::Other(PRODUCER.into()))
    }
    pub(super) fn publish_ephemeral(_: &str, _: &[u8]) -> Result<u32, MessagingError> {
        Err(MessagingError::Other(PRODUCER.into()))
    }
    pub(super) fn publish_batch(_: Vec<(String, Vec<u8>)>) -> Result<(), MessagingError> {
        Err(MessagingError::Other(PRODUCER.into()))
    }
    pub(super) fn stats_get(_: &str) -> Result<TopicStats, StatsError> {
        Err(StatsError::Other(STATS.into()))
    }
    pub(super) fn stats_groups(_: &str) -> Result<Vec<GroupStats>, StatsError> {
        Err(StatsError::Other(STATS.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(_: Delivered) -> Result<()> {
        Ok(())
    }
    fn fail(_: Delivered) -> Result<()> {
        Err(Error::internal("chosen: fail"))
    }

    static ORDERS: ConsumerDef = ConsumerDef::new(Some("orders/*"), "app::orders", fail, "x.rs", 1);
    static CREATED: ConsumerDef =
        ConsumerDef::new(Some("orders/created"), "app::created", ok, "x.rs", 2);
    static ANY: ConsumerDef = ConsumerDef::new(None, "app::any", ok, "x.rs", 3);
    static ANY2: ConsumerDef = ConsumerDef::new(None, "app::any2", ok, "x.rs", 4);
    static ORDERS2: ConsumerDef =
        ConsumerDef::new(Some("orders/:kind"), "app::orders2", ok, "x.rs", 5);

    fn to(defs: &[&'static ConsumerDef], topic: &str) -> Result<()> {
        dispatch_to(defs, Delivered::new(topic, b"x".to_vec()))
    }

    /// The most specific topic pattern wins; the topic-less consumer takes the rest; nothing
    /// matching, two topic-less consumers and an equal-specificity tie are errors (redelivered, never acked).
    #[test]
    fn deliveries_route_by_topic() {
        let all = [&ORDERS, &CREATED, &ANY];
        assert!(
            to(&all, "orders/created").is_ok(),
            "the literal topic beats `*`"
        );
        assert!(
            to(&all, "orders/paid").is_err(),
            "`orders/*` (fail) is chosen"
        );
        assert!(
            to(&all, "invoices/1").is_ok(),
            "the catch-all takes the rest"
        );
        let none = to(&[&ORDERS], "invoices/1").unwrap_err().to_string();
        assert!(
            none.contains("no #[consumer] matches topic `invoices/1`"),
            "{none}"
        );
        assert!(to(&[&ANY, &ANY2], "x").is_err());
        let tie = to(&[&ORDERS, &ORDERS2], "orders/paid")
            .unwrap_err()
            .to_string();
        assert!(tie.contains("equally"), "{tie}");
    }

    #[test]
    fn one_delivery_option_per_message() {
        let m = Message::new("t", b"x".to_vec())
            .delay(Duration::from_secs(1))
            .ttl(Duration::from_secs(2));
        assert!(matches!(m.check(), Err(MessagingError::Invalid(_))));
        let m = Message::new("t", b"x".to_vec()).priority(3);
        assert!(m.check().is_ok());
        assert_eq!(m.delivery, Delivery::Priority(3));
        let batched = batch([Message::new("t", b"x".to_vec()).priority(1)]);
        assert!(matches!(batched, Err(MessagingError::Invalid(_))));
    }

    #[test]
    fn deliveries_decode() {
        let d = Delivered::new("t", br#"{"id":7}"#.to_vec());
        assert_eq!(d.json::<serde_json::Value>().unwrap()["id"], 7);
        assert_eq!(d.text().unwrap(), r#"{"id":7}"#);
    }
}
