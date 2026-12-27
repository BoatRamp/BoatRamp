//! The cross-node **live-stream relay**: what the HTTP and overlay [`StreamBus`]es share when they
//! hand a published live event (a durable publish's live copy, or an ephemeral publish) to the
//! other nodes' [`StreamHubs`].
//!
//! - **One wire shape** ([`StreamBroadcast`]), encoded ONCE per event and shared by every peer. From
//!   cluster protocol [`STREAM_RELAY_MIN_PROTOCOL`] the payload travels base64 (`b64`) and events
//!   travel in **batches** ([`RelayMessage::Batch`]); below it, one event per request with the
//!   legacy JSON number array (`payload`) an older peer decodes. A receiver accepts all three.
//! - **Below protocol 2, durable live copies keep the 0.80 relay exactly**: one fire-and-forget
//!   task per event per peer, unbounded, no timeout ([`RelayQueues::spawn_each`]). A durable publish
//!   is paced by its commit, so it was never the amplifier, and a mixed cluster must not drop
//!   durable live copies that 0.80 would have delivered. (Ephemeral events stay local below 2.)
//! - **From protocol 2: two bounded queues per peer** ([`RelayQueues`]), one for durable live copies and one for
//!   ephemeral events, drained by one sender task per peer that takes the DURABLE queue first. An
//!   ephemeral flood fills only the ephemeral queue, so it never displaces a durable live copy (which
//!   a remote resume ring needs). A full queue drops the event for that peer, counted per kind in
//!   `boatramp_stream_relay_dropped_total{kind}`; the durable queue is sized so a healthy peer never
//!   fills it, and a drop there is explicit back-pressure.
//! - **Batched sends**: the sender drains up to [`RelayConfig::batch_max_events`] events (or
//!   [`RelayConfig::batch_max_bytes`]) into one request, so throughput is a batch per round trip,
//!   not an event. One request in flight per peer keeps each kind in order.
//! - **A per-request timeout** ([`RelayConfig::send_timeout`]), so a stuck peer cannot stall its
//!   queue forever; an abandoned request is counted in `boatramp_stream_relay_timeouts_total`.
//! - **The ephemeral gate**: an ephemeral event (empty id) is relayed only once the cluster's active
//!   protocol is at least [`STREAM_RELAY_MIN_PROTOCOL`]. A 0.80 peer would ring it under the empty
//!   id and frame it with an empty SSE `id:`, which resets a browser's `Last-Event-ID`; below the
//!   gate it is delivered on the publishing node only.
//!
//! Not interest-gated: every peer gets every relayed event. Skipping peers with no subscriber
//! would need each node to publish its subscribed-topic set and keep it current on every
//! attach/detach (a new mesh exchange, and a race where an event published right after a remote
//! attach is skipped); the ephemeral rates (topic, project, node) plus these bounded queues bound
//! the fan-out instead.
//!
//! [`StreamBus`]: crate::messaging::StreamBus

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use boatramp_core::messaging::{EPHEMERAL_EVENT_ID, StreamHubs, ephemeral_metrics};

use crate::raft::{NodeId, ProtocolView};

/// The cluster protocol from which the relay carries ephemeral events, encodes payloads compactly
/// and batches (see [`crate::raft::PROTOCOL`]).
pub const STREAM_RELAY_MIN_PROTOCOL: u32 = 2;

/// The largest relay request a protocol-2 sender sends over the HTTP mesh, and the body limit its
/// `/stream/broadcast` accepts. The overlay mesh's stream frame is smaller (4 MiB, unchunked), so the
/// overlay bus bounds its relay to that instead. A batch never exceeds
/// [`RelayConfig::batch_max_bytes`]; a single encoded event above this is not relayed (counted in
/// `boatramp_stream_relay_oversize_total`) rather than sent and refused.
pub const RELAY_MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

/// A live stream event relayed between nodes (JSON over the HTTP mesh's `/stream/broadcast`, or
/// the overlay's `K_STREAM` RPC).
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamBroadcast {
    /// The (namespaced) topic.
    pub topic: String,
    /// The durable message id, or empty for an ephemeral event.
    pub id: String,
    /// The payload as a JSON number array (the pre-protocol-2 encoding).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payload: Vec<u8>,
    /// The payload as standard base64 (protocol 2+).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b64: Option<String>,
}

/// The pre-protocol-2 wire shape, which an older peer requires `payload` in (even when empty).
#[derive(serde::Serialize)]
struct LegacyBroadcast<'a> {
    topic: &'a str,
    id: &'a str,
    payload: &'a [u8],
}

impl StreamBroadcast {
    /// An event for `topic` (`id` empty for an ephemeral one) carrying `payload` (the compact
    /// protocol-2 encoding).
    #[must_use]
    pub fn new(topic: impl Into<String>, id: impl Into<String>, payload: &[u8]) -> Self {
        Self {
            topic: topic.into(),
            id: id.into(),
            payload: Vec::new(),
            b64: Some(base64::engine::general_purpose::STANDARD.encode(payload)),
        }
    }

    /// Encode an event for the wire: compact (base64) when `compact`, else the legacy shape.
    pub fn encode(topic: &str, id: &str, payload: &[u8], compact: bool) -> bytes::Bytes {
        let json = if compact {
            serde_json::to_vec(&Self {
                topic: topic.to_string(),
                id: id.to_string(),
                payload: Vec::new(),
                b64: Some(base64::engine::general_purpose::STANDARD.encode(payload)),
            })
        } else {
            serde_json::to_vec(&LegacyBroadcast { topic, id, payload })
        };
        bytes::Bytes::from(json.unwrap_or_default())
    }

    /// Deliver a received event into this node's hubs (an ephemeral one stays out of the ring —
    /// [`StreamHubs::broadcast`] keys that on the empty id). A malformed `b64` is dropped.
    pub fn deliver(self, hubs: &StreamHubs) {
        let payload = match self.b64 {
            Some(b64) => match base64::engine::general_purpose::STANDARD.decode(b64) {
                Ok(p) => p,
                Err(_) => return,
            },
            None => self.payload,
        };
        hubs.broadcast(&self.topic, &self.id, &payload);
    }
}

/// A relayed message on the wire: one event (every protocol), or a batch (protocol 2+).
#[derive(serde::Deserialize, Debug)]
#[serde(untagged)]
#[non_exhaustive]
pub enum RelayMessage {
    /// Several events in one request (protocol 2+).
    #[non_exhaustive]
    Batch {
        /// The events, in order.
        batch: Vec<StreamBroadcast>,
    },
    /// One event.
    #[non_exhaustive]
    Single(StreamBroadcast),
}

impl RelayMessage {
    /// A batch of events (protocol 2+).
    #[must_use]
    pub fn batch(events: Vec<StreamBroadcast>) -> Self {
        Self::Batch { batch: events }
    }

    /// One event.
    #[must_use]
    pub fn single(event: StreamBroadcast) -> Self {
        Self::Single(event)
    }

    /// Deliver every event into this node's hubs, in order.
    pub fn deliver(self, hubs: &StreamHubs) {
        match self {
            Self::Batch { batch } => batch.into_iter().for_each(|ev| ev.deliver(hubs)),
            Self::Single(ev) => ev.deliver(hubs),
        }
    }
}

/// How a relay queue's sender task delivers one request body to its peer.
pub type RelaySend =
    Arc<dyn Fn(NodeId, bytes::Bytes) -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

/// The relay's queue, batch and timeout bounds.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct RelayConfig {
    /// Durable live copies one peer's queue holds.
    pub durable_capacity: usize,
    /// Ephemeral events one peer's queue holds.
    pub ephemeral_capacity: usize,
    /// The most events in one batched request.
    pub batch_max_events: usize,
    /// The most encoded bytes in one batched request (a single larger event still goes alone).
    pub batch_max_bytes: usize,
    /// How long one request may take before it is abandoned.
    pub send_timeout: Duration,
    /// The largest single encoded event relayed (at most [`RELAY_MAX_REQUEST_BYTES`]).
    pub max_event_bytes: usize,
    /// Consecutive timeouts after which a peer is paused: its ephemeral events (queued and arriving)
    /// are dropped until the pause ends, while durable live copies stay queued; then the next batch
    /// is the probe.
    pub pause_after_timeouts: u32,
    /// The first pause; each further consecutive pause doubles it, up to `pause_max`.
    pub pause_initial: Duration,
    /// The longest pause.
    pub pause_max: Duration,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            durable_capacity: 8192,
            ephemeral_capacity: 1024,
            batch_max_events: 256,
            batch_max_bytes: 1024 * 1024,
            send_timeout: Duration::from_secs(2),
            max_event_bytes: RELAY_MAX_REQUEST_BYTES,
            pause_after_timeouts: 3,
            pause_initial: Duration::from_secs(1),
            pause_max: Duration::from_secs(30),
        }
    }
}

/// Which queue an event rides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelayKind {
    /// A durable publish's live copy.
    Durable,
    /// An ephemeral publish.
    Ephemeral,
}

/// One queued event: its single-event wire body, and whether that body is compact (batchable).
#[derive(Debug, Clone)]
pub struct RelayItem {
    body: bytes::Bytes,
    compact: bool,
}

impl RelayItem {
    /// An item for `topic`'s event `id` (empty for ephemeral) carrying `payload`, encoded once
    /// (compact — batchable — when `compact`, else the pre-protocol-2 shape).
    #[must_use]
    pub fn new(topic: &str, id: &str, payload: &[u8], compact: bool) -> Self {
        Self {
            body: StreamBroadcast::encode(topic, id, payload, compact),
            compact,
        }
    }
}

struct PeerQueues {
    durable: tokio::sync::mpsc::Sender<RelayItem>,
    ephemeral: tokio::sync::mpsc::Sender<RelayItem>,
    depth: Arc<ephemeral_metrics::QueueDepth>,
}

fn depth_of(
    depth: &ephemeral_metrics::QueueDepth,
    kind: RelayKind,
) -> &std::sync::atomic::AtomicU64 {
    match kind {
        RelayKind::Durable => &depth.durable,
        RelayKind::Ephemeral => &depth.ephemeral,
    }
}

fn dropped_counter(kind: RelayKind) -> &'static std::sync::atomic::AtomicU64 {
    match kind {
        RelayKind::Durable => &ephemeral_metrics::RELAY_DROPPED_DURABLE,
        RelayKind::Ephemeral => &ephemeral_metrics::RELAY_DROPPED_EPHEMERAL,
    }
}

/// Per-peer relay queues (durable and ephemeral), each peer drained by one batching sender task.
pub struct RelayQueues {
    send: RelaySend,
    config: RelayConfig,
    peers: Mutex<HashMap<NodeId, PeerQueues>>,
}

impl RelayQueues {
    /// Queues delivering through `send`, bounded by `config`.
    pub fn new(send: RelaySend, config: RelayConfig) -> Self {
        Self {
            send,
            config,
            peers: Mutex::new(HashMap::new()),
        }
    }

    /// Queue `item` (of `kind`) for each of `peers`. A peer whose queue for that kind is full drops
    /// it (counted per kind); a peer that left the directory has its queues (and task) closed.
    pub fn relay(&self, peers: &[NodeId], kind: RelayKind, item: &RelayItem) {
        let mut map = self.peers.lock().unwrap();
        map.retain(|peer, _| peers.contains(peer));
        for &peer in peers {
            let queues = map.entry(peer).or_insert_with(|| self.spawn(peer));
            let tx = match kind {
                RelayKind::Durable => &queues.durable,
                RelayKind::Ephemeral => &queues.ephemeral,
            };
            // Count it BEFORE the send, so the sender task (which decrements on take) can never
            // see it first and wrap the gauge below zero; undo it if the send fails.
            let gauge = depth_of(&queues.depth, kind);
            gauge.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dropped = match tx.try_send(item.clone()) {
                Ok(()) => false,
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    gauge.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    true
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    gauge.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                    // The sender task ended (its runtime shut down): start a fresh one next time.
                    map.remove(&peer);
                    true
                }
            };
            if dropped {
                ephemeral_metrics::inc(dropped_counter(kind));
            }
        }
    }

    /// The pre-protocol-2 durable path, exactly as 0.80 relayed: one fire-and-forget task per event
    /// per peer, unbounded, with no timeout and no queue (so nothing is ever dropped here).
    pub fn spawn_each(&self, peers: &[NodeId], body: &bytes::Bytes) {
        for &peer in peers {
            tokio::spawn((self.send)(peer, body.clone()));
        }
    }

    fn spawn(&self, peer: NodeId) -> PeerQueues {
        let (durable_tx, durable_rx) =
            tokio::sync::mpsc::channel(self.config.durable_capacity.max(1));
        let (ephemeral_tx, ephemeral_rx) =
            tokio::sync::mpsc::channel(self.config.ephemeral_capacity.max(1));
        let depth = ephemeral_metrics::register_queue(peer);
        tokio::spawn(sender_task(
            peer,
            self.send.clone(),
            self.config,
            depth.clone(),
            durable_rx,
            ephemeral_rx,
        ));
        PeerQueues {
            durable: durable_tx,
            ephemeral: ephemeral_tx,
            depth,
        }
    }
}

/// One peer's sender (it exits when the peer leaves the directory, counting what it still held as
/// dropped): wait for any event (durable first), drain more — durable before ephemeral —
/// up to the batch bounds (an event that would push a batch past `batch_max_bytes` waits for the
/// next one), and send them: compact events as ONE batched request, legacy ones one request each.
/// Every request is bounded by the send timeout. After `pause_after_timeouts` consecutive timeouts
/// the peer is paused: its queued and arriving EPHEMERAL events are dropped (counted), while durable
/// live copies stay queued in their bounded queue; when the pause ends the next batch is the probe — a success resumes
/// normal relaying, another timeout pauses it again for twice as long (up to `pause_max`).
async fn sender_task(
    peer: NodeId,
    send: RelaySend,
    config: RelayConfig,
    depth: Arc<ephemeral_metrics::QueueDepth>,
    mut durable: tokio::sync::mpsc::Receiver<RelayItem>,
    mut ephemeral: tokio::sync::mpsc::Receiver<RelayItem>,
) {
    use std::sync::atomic::Ordering::Relaxed;
    let taken = |kind: RelayKind| {
        depth_of(&depth, kind).fetch_sub(1, Relaxed);
    };
    let mut carry: Option<(RelayKind, RelayItem)> = None;
    let mut timeouts: u32 = 0;
    let mut pause = config.pause_initial;
    let mut paused_until: Option<tokio::time::Instant> = None;
    // The peer left the directory (its queues' senders are gone): everything still queued for it
    // is lost — count each item, per kind, so the drop metric accounts for every loss.
    let departed = |durable: &mut tokio::sync::mpsc::Receiver<RelayItem>,
                    ephemeral: &mut tokio::sync::mpsc::Receiver<RelayItem>,
                    carry: Option<(RelayKind, RelayItem)>| {
        if let Some((kind, _)) = carry {
            ephemeral_metrics::inc(dropped_counter(kind));
        }
        while durable.try_recv().is_ok() {
            taken(RelayKind::Durable);
            ephemeral_metrics::inc(dropped_counter(RelayKind::Durable));
        }
        while ephemeral.try_recv().is_ok() {
            taken(RelayKind::Ephemeral);
            ephemeral_metrics::inc(dropped_counter(RelayKind::Ephemeral));
        }
    };
    loop {
        if durable.is_closed() && ephemeral.is_closed() {
            departed(&mut durable, &mut ephemeral, carry.take());
            return;
        }
        if let Some(until) = paused_until {
            // The pause window: durable live copies stay QUEUED (their bounded queue is the only
            // thing that can drop them — a remote resume ring can't fill a gap), ephemeral events
            // are dropped as they arrive. When the window ends, the next batch is the probe.
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(until) => paused_until = None,
                item = ephemeral.recv() => match item {
                    Some(_) => {
                        taken(RelayKind::Ephemeral);
                        ephemeral_metrics::inc(dropped_counter(RelayKind::Ephemeral));
                    }
                    None => {
                        // The peer left the directory (both queues closed).
                        departed(&mut durable, &mut ephemeral, carry.take());
                        return;
                    }
                },
            }
            continue;
        }
        let (_, first) = match carry.take() {
            Some(c) => c,
            None => {
                let next = tokio::select! {
                    biased;
                    Some(item) = durable.recv() => (RelayKind::Durable, item),
                    Some(item) = ephemeral.recv() => (RelayKind::Ephemeral, item),
                    else => return, // both queues closed: the peer left
                };
                taken(next.0);
                next
            }
        };
        let mut items = vec![first];
        let mut bytes = items[0].body.len();
        while items.len() < config.batch_max_events.max(1) {
            let (kind, next) = match durable.try_recv() {
                Ok(item) => (RelayKind::Durable, item),
                Err(_) => match ephemeral.try_recv() {
                    Ok(item) => (RelayKind::Ephemeral, item),
                    Err(_) => break,
                },
            };
            taken(kind);
            if bytes + next.body.len() > config.batch_max_bytes {
                carry = Some((kind, next)); // it starts the next batch
                break;
            }
            bytes += next.body.len();
            items.push(next);
        }
        let (compact, legacy): (Vec<_>, Vec<_>) = items.into_iter().partition(|i| i.compact);
        let mut requests: Vec<bytes::Bytes> = legacy.into_iter().map(|i| i.body).collect();
        match compact.len() {
            0 => {}
            1 => requests.push(compact[0].body.clone()),
            _ => requests.push(batch_body(&compact)),
        }
        for body in requests {
            if tokio::time::timeout(config.send_timeout, send(peer, body))
                .await
                .is_err()
            {
                ephemeral_metrics::inc(&ephemeral_metrics::RELAY_TIMEOUTS);
                timeouts += 1;
            } else {
                timeouts = 0;
                pause = config.pause_initial;
            }
        }
        if config.pause_after_timeouts > 0 && timeouts >= config.pause_after_timeouts {
            // Pause the stuck peer: shed its queued EPHEMERAL events; durable live copies (and a
            // carried-over durable one) stay queued for when it answers again.
            if let Some((RelayKind::Ephemeral, _)) = carry {
                carry = None;
                ephemeral_metrics::inc(dropped_counter(RelayKind::Ephemeral));
            }
            while ephemeral.try_recv().is_ok() {
                taken(RelayKind::Ephemeral);
                ephemeral_metrics::inc(dropped_counter(RelayKind::Ephemeral));
            }
            ephemeral_metrics::inc(&ephemeral_metrics::RELAY_PEER_PAUSES);
            paused_until = Some(tokio::time::Instant::now() + pause);
            pause = (pause * 2).min(config.pause_max);
            // One more timeout on the probe pauses it again at once.
            timeouts = config.pause_after_timeouts - 1;
        }
    }
}

/// `{"batch":[<event>,<event>,…]}` from already-encoded single-event bodies (no re-encoding).
fn batch_body(items: &[RelayItem]) -> bytes::Bytes {
    let len = items.iter().map(|i| i.body.len() + 1).sum::<usize>() + 12;
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(b"{\"batch\":[");
    for (n, item) in items.iter().enumerate() {
        if n > 0 {
            out.push(b',');
        }
        out.extend_from_slice(&item.body);
    }
    out.extend_from_slice(b"]}");
    bytes::Bytes::from(out)
}

/// The relay decision shared by both mesh buses: encode once, gate ephemeral events on the active
/// protocol, and queue for every peer but this node.
pub struct Relay {
    self_id: NodeId,
    protocol: std::sync::OnceLock<ProtocolView>,
    queues: RelayQueues,
}

impl Relay {
    /// A relay for node `self_id` delivering through `send`.
    pub fn new(self_id: NodeId, send: RelaySend) -> Self {
        Self::with_config(self_id, send, RelayConfig::default())
    }

    /// [`new`](Self::new) with explicit bounds.
    pub fn with_config(self_id: NodeId, send: RelaySend, config: RelayConfig) -> Self {
        Self {
            self_id,
            protocol: std::sync::OnceLock::new(),
            queues: RelayQueues::new(send, config),
        }
    }

    /// Gate on the cluster's active protocol (set once; without a view the relay assumes
    /// protocol `0`: legacy encoding, no batching, and ephemeral events stay local).
    pub fn set_protocol_view(&self, view: ProtocolView) {
        let _ = self.protocol.set(view);
    }

    fn active(&self) -> u32 {
        self.protocol.get().map_or(0, ProtocolView::active)
    }

    /// Relay one event to every peer in `directory` except this node.
    pub fn relay(
        &self,
        directory: impl IntoIterator<Item = NodeId>,
        topic: &str,
        id: &str,
        payload: &[u8],
    ) {
        let protocol_2 = self.active() >= STREAM_RELAY_MIN_PROTOCOL;
        let kind = if id == EPHEMERAL_EVENT_ID {
            RelayKind::Ephemeral
        } else {
            RelayKind::Durable
        };
        if kind == RelayKind::Ephemeral && !protocol_2 {
            ephemeral_metrics::inc(&ephemeral_metrics::RELAY_LOCAL_ONLY);
            return;
        }
        let peers: Vec<NodeId> = directory
            .into_iter()
            .filter(|p| *p != self.self_id)
            .collect();
        if peers.is_empty() {
            return;
        }
        let body = StreamBroadcast::encode(topic, id, payload, protocol_2);
        if !protocol_2 {
            // Below protocol 2 only durable copies get here (ephemeral ones returned above): keep
            // the 0.80 behaviour exactly.
            self.queues.spawn_each(&peers, &body);
            return;
        }
        if body.len()
            > self
                .queues
                .config
                .max_event_bytes
                .min(RELAY_MAX_REQUEST_BYTES)
        {
            // The receiver would refuse it: count it here instead of sending it to be lost.
            ephemeral_metrics::inc(&ephemeral_metrics::RELAY_OVERSIZE);
            return;
        }
        let item = RelayItem {
            body,
            compact: true,
        };
        self.queues.relay(&peers, kind, &item);
    }
}

#[cfg(test)]
mod tests {
    /// The public wire types build through their constructors (they are `#[non_exhaustive]`), and
    /// what they build round-trips through the wire decoding.
    #[test]
    fn the_wire_types_build_through_constructors() {
        let ev = super::StreamBroadcast::new("acme/bus/t", "", b"typing");
        let json = serde_json::to_vec(&ev).unwrap();
        let back: super::StreamBroadcast = serde_json::from_slice(&json).unwrap();
        assert_eq!(back, ev);
        let batch = super::RelayMessage::batch(vec![super::StreamBroadcast::new("a", "1", b"x")]);
        assert!(matches!(batch, super::RelayMessage::Batch { ref batch } if batch.len() == 1));
        let single = super::RelayMessage::single(ev);
        assert!(matches!(single, super::RelayMessage::Single(_)));
        let item = super::RelayItem::new("acme/bus/t", "", b"x", true);
        assert!(item.compact);
        let decoded: super::RelayMessage = serde_json::from_slice(&item.body).unwrap();
        assert!(matches!(decoded, super::RelayMessage::Single(e) if e.topic == "acme/bus/t"));
    }

    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn decoded(body: &[u8]) -> Vec<StreamBroadcast> {
        match serde_json::from_slice::<RelayMessage>(body).unwrap() {
            RelayMessage::Batch { batch } => batch,
            RelayMessage::Single(ev) => vec![ev],
        }
    }

    fn compact_item(id: &str, payload: &[u8]) -> RelayItem {
        RelayItem {
            body: StreamBroadcast::encode("t", id, payload, true),
            compact: true,
        }
    }

    async fn settle_until(mut done: impl FnMut() -> bool) {
        for _ in 0..10_000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Protocol 2 sends base64; below it, the legacy array an older peer decodes (with `payload`
    /// present even when empty). A receiver decodes both — and a batch — into the same events.
    #[test]
    fn the_payload_is_compact_from_protocol_2_and_legacy_below() {
        let payload = vec![0u8, 1, 2, 250, 255];
        let compact = StreamBroadcast::encode("t", "id-1", &payload, true);
        let text = std::str::from_utf8(&compact).unwrap();
        assert!(text.contains("\"b64\":\"AAEC+v8=\""), "{text}");
        assert!(!text.contains("\"payload\""), "{text}");
        let legacy = StreamBroadcast::encode("t", "id-1", &payload, false);
        let text = std::str::from_utf8(&legacy).unwrap();
        assert!(text.contains("\"payload\":[0,1,2,250,255]"), "{text}");
        let empty = StreamBroadcast::encode("t", "id-1", b"", false);
        assert!(
            std::str::from_utf8(&empty)
                .unwrap()
                .contains("\"payload\":[]")
        );
        let batch = batch_body(&[
            compact_item("id-1", &payload),
            compact_item("id-1", &payload),
        ]);

        for body in [compact, legacy, batch] {
            let hubs = StreamHubs::new();
            let mut sub = hubs.subscribe("t", None);
            serde_json::from_slice::<RelayMessage>(&body)
                .unwrap()
                .deliver(&hubs);
            let got = futures::executor::block_on(futures::StreamExt::next(&mut sub)).unwrap();
            assert_eq!(&got.payload[..], &payload[..]);
            assert_eq!(got.id, "id-1");
        }
        // A large payload costs ~4/3 its size, not 3–4x.
        let big = vec![200u8; 30_000];
        assert!(StreamBroadcast::encode("t", "i", &big, true).len() < 30_000 * 4 / 3 + 100);
    }

    /// Below protocol 2 an ephemeral event is not relayed at all (counted), while a durable live
    /// copy still is (one legacy request each); from protocol 2 both are, compactly.
    #[tokio::test]
    async fn ephemeral_events_are_relayed_only_from_protocol_2() {
        let sent = Arc::new(Mutex::new(Vec::<(NodeId, StreamBroadcast)>::new()));
        let sink = sent.clone();
        let send: RelaySend = Arc::new(move |peer, body| {
            let mut got = sink.lock().unwrap();
            for ev in decoded(&body) {
                got.push((peer, ev));
            }
            Box::pin(async {})
        });
        let view = ProtocolView::default();
        let relay = Relay::new(1, send);
        relay.set_protocol_view(view.clone());
        let before = ephemeral_metrics::get(&ephemeral_metrics::RELAY_LOCAL_ONLY);

        relay.relay([1, 2, 3], "t", EPHEMERAL_EVENT_ID, b"typing");
        relay.relay([1, 2, 3], "t", "0001-a", b"durable");
        settle_until(|| sent.lock().unwrap().len() >= 2).await;
        {
            let got = sent.lock().unwrap();
            assert!(
                got.iter().all(|(_, e)| e.id == "0001-a" && e.b64.is_none()),
                "no ephemeral relay below protocol 2, and legacy encoding: {got:?}"
            );
            let mut peers: Vec<NodeId> = got.iter().map(|(p, _)| *p).collect();
            peers.sort_unstable();
            assert_eq!(peers, vec![2, 3], "every peer but this node");
        }
        assert!(ephemeral_metrics::get(&ephemeral_metrics::RELAY_LOCAL_ONLY) > before);

        view.set(STREAM_RELAY_MIN_PROTOCOL);
        relay.relay([1, 2, 3], "t", EPHEMERAL_EVENT_ID, b"typing");
        settle_until(|| {
            sent.lock()
                .unwrap()
                .iter()
                .filter(|(_, e)| e.id.is_empty())
                .count()
                == 2
        })
        .await;
        let got = sent.lock().unwrap();
        let ephemeral: Vec<_> = got.iter().filter(|(_, e)| e.id.is_empty()).collect();
        assert_eq!(ephemeral.len(), 2, "relayed to both peers from protocol 2");
        assert!(ephemeral.iter().all(|(_, e)| e.b64.is_some()), "compactly");
    }

    /// **Gate (E2-M1a) — an ephemeral flood never displaces a durable live copy.** A slow peer is
    /// flooded with ephemeral events (far past its ephemeral queue) interleaved with durable ones:
    /// every durable copy still arrives, and only ephemeral events are dropped. (Mutation-verified:
    /// one shared queue for both kinds turns this red.)
    #[tokio::test]
    async fn an_ephemeral_flood_drops_no_durable_live_copy() {
        let durable_seen = Arc::new(AtomicUsize::new(0));
        let seen = durable_seen.clone();
        let send: RelaySend = Arc::new(move |_peer, body| {
            let seen = seen.clone();
            Box::pin(async move {
                // A slow peer: a round trip per request.
                tokio::time::sleep(Duration::from_millis(5)).await;
                let n = decoded(&body).iter().filter(|e| !e.id.is_empty()).count();
                seen.fetch_add(n, Ordering::Relaxed);
            })
        });
        let queues = RelayQueues::new(
            send,
            RelayConfig {
                durable_capacity: 1024,
                ephemeral_capacity: 64,
                batch_max_events: 8,
                ..RelayConfig::default()
            },
        );
        let before = ephemeral_metrics::get(&ephemeral_metrics::RELAY_DROPPED_EPHEMERAL);
        const DURABLE: usize = 200;
        for i in 0..5000 {
            queues.relay(&[2], RelayKind::Ephemeral, &compact_item("", b"typing"));
            if i % 25 == 0 {
                queues.relay(
                    &[2],
                    RelayKind::Durable,
                    &compact_item(&format!("{i:08}"), b"d"),
                );
            }
        }
        settle_until(|| durable_seen.load(Ordering::Relaxed) >= DURABLE).await;
        assert_eq!(
            durable_seen.load(Ordering::Relaxed),
            DURABLE,
            "every durable live copy reached the slow peer"
        );
        assert!(
            ephemeral_metrics::get(&ephemeral_metrics::RELAY_DROPPED_EPHEMERAL) - before > 1000,
            "the flood was shed from the ephemeral queue"
        );
    }

    /// **Gate — no durable regression in a mixed cluster.** Below protocol 2 a burst of durable live
    /// copies to a slow peer is relayed exactly as 0.80 did (a task per event, unbounded): every one
    /// arrives, none is dropped, even far past the from-protocol-2 queue sizes. (Mutation-verified:
    /// routing them through the bounded queue turns this red.)
    #[tokio::test]
    async fn below_protocol_2_a_durable_burst_to_a_slow_peer_drops_none() {
        let delivered = Arc::new(AtomicUsize::new(0));
        let d = delivered.clone();
        let send: RelaySend = Arc::new(move |_peer, body| {
            let d = d.clone();
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                d.fetch_add(decoded(&body).len(), Ordering::Relaxed);
            })
        });
        // Tiny bounded queues, so a queued path would visibly drop.
        let relay = Relay::with_config(
            1,
            send,
            RelayConfig {
                durable_capacity: 8,
                ephemeral_capacity: 8,
                batch_max_events: 1,
                ..RelayConfig::default()
            },
        );
        relay.set_protocol_view(ProtocolView::default()); // active protocol 0/1
        const BURST: usize = 2000;
        for i in 0..BURST {
            relay.relay([1, 2], "t", &format!("{i:08}"), b"durable");
        }
        settle_until(|| delivered.load(Ordering::Relaxed) == BURST).await;
        assert_eq!(
            delivered.load(Ordering::Relaxed),
            BURST,
            "every durable copy arrived"
        );
    }

    /// **Gate (E3-L1) — large durable live copies.** The HTTP receiver accepts a request up to
    /// [`RELAY_MAX_REQUEST_BYTES`] (a 3 MiB durable copy, past axum's 2 MiB default, arrives), a
    /// batch never exceeds `batch_max_bytes`, and a single event over `max_event_bytes` is not sent
    /// but counted (so nothing is sent only to be refused).
    #[tokio::test]
    async fn large_live_copies_are_received_bounded_or_counted() {
        // The receiver: a 3 MiB durable copy is accepted and delivered.
        let hubs = Arc::new(StreamHubs::new());
        let mut sub = hubs.subscribe("t", None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = crate::http::stream_router(hubs.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let big = vec![7u8; 3 * 1024 * 1024];
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/stream/broadcast"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(StreamBroadcast::encode("t", "0001-big", &big, true))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{}", resp.status());
        let got = tokio::time::timeout(Duration::from_secs(30), futures::StreamExt::next(&mut sub))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.payload.len(), big.len());

        // The sender: batches stay within batch_max_bytes; an over-bound event is counted, not sent.
        let largest = Arc::new(AtomicUsize::new(0));
        let events = Arc::new(AtomicUsize::new(0));
        let (l, e) = (largest.clone(), events.clone());
        let send: RelaySend = Arc::new(move |_peer, body| {
            l.fetch_max(body.len(), Ordering::Relaxed);
            e.fetch_add(decoded(&body).len(), Ordering::Relaxed);
            Box::pin(async {})
        });
        let relay = Relay::with_config(
            1,
            send,
            RelayConfig {
                batch_max_bytes: 2000,
                max_event_bytes: 1500,
                ..RelayConfig::default()
            },
        );
        let view = ProtocolView::default();
        view.set(STREAM_RELAY_MIN_PROTOCOL);
        relay.set_protocol_view(view);
        let oversize = ephemeral_metrics::get(&ephemeral_metrics::RELAY_OVERSIZE);
        for i in 0..20 {
            relay.relay([1, 2], "t", &format!("{i:08}"), &[1u8; 400]);
        }
        relay.relay([1, 2], "t", "too-big", &[1u8; 2000]);
        settle_until(|| events.load(Ordering::Relaxed) == 20).await;
        assert_eq!(
            events.load(Ordering::Relaxed),
            20,
            "every in-bound event arrived"
        );
        assert!(
            largest.load(Ordering::Relaxed) <= 2000,
            "{}",
            largest.load(Ordering::Relaxed)
        );
        assert!(ephemeral_metrics::get(&ephemeral_metrics::RELAY_OVERSIZE) > oversize);
    }

    /// **Gate (E3-L3 + E4-L1) — a peer that keeps timing out is paused, without losing durable
    /// copies.** After `pause_after_timeouts` consecutive timeouts the peer is paused: its queued
    /// ephemeral events are shed, no further sends are attempted during the window, but every
    /// durable live copy stays QUEUED — and once the peer answers again they are all delivered.
    /// (Mutation-verified: without the pause every queued event is attempted; dropping durable
    /// copies at the pause loses them.)
    #[tokio::test]
    async fn a_paused_peer_sheds_ephemeral_but_keeps_durable_queued() {
        let healthy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let attempts = Arc::new(AtomicUsize::new(0));
        let durable_delivered = Arc::new(AtomicUsize::new(0));
        let (h, a, d) = (healthy.clone(), attempts.clone(), durable_delivered.clone());
        let send: RelaySend = Arc::new(move |_peer, body| {
            a.fetch_add(1, Ordering::Relaxed);
            let up = h.load(Ordering::Relaxed);
            let d = d.clone();
            Box::pin(async move {
                if up {
                    let n = decoded(&body).iter().filter(|e| !e.id.is_empty()).count();
                    d.fetch_add(n, Ordering::Relaxed);
                } else {
                    std::future::pending::<()>().await;
                }
            })
        });
        let queues = RelayQueues::new(
            send,
            RelayConfig {
                send_timeout: Duration::from_millis(10),
                batch_max_events: 1,
                pause_after_timeouts: 2,
                pause_initial: Duration::from_millis(100),
                pause_max: Duration::from_millis(200),
                ..RelayConfig::default()
            },
        );
        const PEER: NodeId = 90_002;
        let depth = || {
            ephemeral_metrics::queue_depths()
                .into_iter()
                .find(|(p, _, _)| *p == PEER)
                .map(|(_, d, e)| (d, e))
        };
        let pauses = ephemeral_metrics::get(&ephemeral_metrics::RELAY_PEER_PAUSES);
        for i in 0..20 {
            queues.relay(
                &[PEER],
                RelayKind::Durable,
                &compact_item(&format!("{i:04}"), b"x"),
            );
            queues.relay(&[PEER], RelayKind::Ephemeral, &compact_item("", b"typing"));
        }
        settle_until(|| ephemeral_metrics::get(&ephemeral_metrics::RELAY_PEER_PAUSES) > pauses)
            .await;
        // Paused after the first two durable sends timed out: the 18 other durable copies wait,
        // the ephemeral ones are gone, and nothing more is attempted.
        settle_until(|| depth() == Some((18, 0))).await;
        assert_eq!(
            depth(),
            Some((18, 0)),
            "durable stays queued, ephemeral is shed"
        );
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            2,
            "no sends during the pause"
        );
        // Ephemeral events published during the pause are shed as they arrive; durable ones queue.
        queues.relay(&[PEER], RelayKind::Ephemeral, &compact_item("", b"typing"));
        queues.relay(&[PEER], RelayKind::Durable, &compact_item("late", b"x"));
        settle_until(|| depth() == Some((19, 0))).await;
        assert_eq!(depth(), Some((19, 0)));

        // The peer recovers: when the pause ends the probe succeeds and every queued durable copy
        // (the 18 plus the late one) is delivered.
        healthy.store(true, Ordering::Relaxed);
        settle_until(|| durable_delivered.load(Ordering::Relaxed) == 19).await;
        assert_eq!(
            durable_delivered.load(Ordering::Relaxed),
            19,
            "no durable copy lost"
        );
        assert_eq!(depth(), Some((0, 0)));
    }

    /// A peer that leaves the directory while events are queued for it: every one is counted as
    /// dropped (per kind), and its depth gauge returns to zero.
    #[tokio::test]
    async fn a_departed_peers_queued_events_are_counted_as_dropped() {
        let send: RelaySend = Arc::new(|_peer, _body| Box::pin(std::future::pending::<()>()));
        let queues = RelayQueues::new(
            send,
            RelayConfig {
                batch_max_events: 1,
                send_timeout: Duration::from_millis(30),
                pause_after_timeouts: 0,
                ..RelayConfig::default()
            },
        );
        const PEER: NodeId = 90_003;
        let depth = || {
            ephemeral_metrics::queue_depths()
                .into_iter()
                .find(|(p, _, _)| *p == PEER)
                .map(|(_, d, e)| (d, e))
        };
        for i in 0..5 {
            queues.relay(
                &[PEER],
                RelayKind::Durable,
                &compact_item(&format!("{i}"), b"x"),
            );
        }
        for _ in 0..3 {
            queues.relay(&[PEER], RelayKind::Ephemeral, &compact_item("", b"x"));
        }
        settle_until(|| depth() == Some((4, 3))).await; // one durable in flight
        let (d0, e0) = (
            ephemeral_metrics::get(&ephemeral_metrics::RELAY_DROPPED_DURABLE),
            ephemeral_metrics::get(&ephemeral_metrics::RELAY_DROPPED_EPHEMERAL),
        );
        queues.relay(&[], RelayKind::Durable, &compact_item("x", b"x")); // the peer left
        settle_until(|| depth().is_none_or(|d| d == (0, 0))).await;
        assert!(ephemeral_metrics::get(&ephemeral_metrics::RELAY_DROPPED_DURABLE) - d0 >= 4);
        assert!(ephemeral_metrics::get(&ephemeral_metrics::RELAY_DROPPED_EPHEMERAL) - e0 >= 3);
    }

    /// **Gate (E3-L2) — the queue-depth gauge.** Events waiting for a stuck peer show up per kind.
    #[tokio::test]
    async fn the_queue_depth_gauge_counts_waiting_events_per_kind() {
        let send: RelaySend = Arc::new(|_peer, _body| Box::pin(std::future::pending::<()>()));
        let queues = RelayQueues::new(
            send,
            RelayConfig {
                batch_max_events: 1,
                send_timeout: Duration::from_secs(3600),
                pause_after_timeouts: 0,
                ..RelayConfig::default()
            },
        );
        const PEER: NodeId = 90_001;
        for i in 0..5 {
            queues.relay(
                &[PEER],
                RelayKind::Durable,
                &compact_item(&format!("{i}"), b"x"),
            );
        }
        for _ in 0..3 {
            queues.relay(&[PEER], RelayKind::Ephemeral, &compact_item("", b"x"));
        }
        let depth = || {
            ephemeral_metrics::queue_depths()
                .into_iter()
                .find(|(p, _, _)| *p == PEER)
                .map(|(_, d, e)| (d, e))
        };
        // One durable event is in flight (taken off the queue); the rest wait.
        settle_until(|| depth() == Some((4, 3))).await;
        assert_eq!(depth(), Some((4, 3)));
        assert!(
            ephemeral_metrics::render_prometheus()
                .contains("boatramp_stream_relay_queue_depth{peer=\"90001\",kind=\"ephemeral\"} 3")
        );
    }

    /// **Gate (E2-M1b) — batching.** A thousand events reach the peer in a handful of requests, not
    /// a thousand. (Mutation-verified: a batch size of one turns this red.)
    #[tokio::test]
    async fn the_sender_batches_many_events_into_few_requests() {
        let requests = Arc::new(AtomicUsize::new(0));
        let events = Arc::new(AtomicUsize::new(0));
        let (r, e) = (requests.clone(), events.clone());
        let send: RelaySend = Arc::new(move |_peer, body| {
            let (r, e) = (r.clone(), e.clone());
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(5)).await;
                r.fetch_add(1, Ordering::Relaxed);
                e.fetch_add(decoded(&body).len(), Ordering::Relaxed);
            })
        });
        let queues = RelayQueues::new(send, RelayConfig::default());
        for i in 0..1000 {
            queues.relay(
                &[2],
                RelayKind::Durable,
                &compact_item(&format!("{i:08}"), b"x"),
            );
        }
        settle_until(|| events.load(Ordering::Relaxed) == 1000).await;
        assert_eq!(events.load(Ordering::Relaxed), 1000);
        let n = requests.load(Ordering::Relaxed);
        assert!(n <= 1000 / 256 + 3, "{n} requests for 1000 events");
    }

    /// **Gate (E2-L2) — the per-request timeout.** A peer that never answers costs one timeout per
    /// request (counted), and its sender moves on to the next events instead of stalling forever.
    #[tokio::test]
    async fn a_stuck_peer_times_out_and_the_queue_moves_on() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let a = attempts.clone();
        let send: RelaySend = Arc::new(move |_peer, _body| {
            a.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::pending::<()>())
        });
        let queues = RelayQueues::new(
            send,
            RelayConfig {
                send_timeout: Duration::from_millis(20),
                batch_max_events: 1,
                ..RelayConfig::default()
            },
        );
        let before = ephemeral_metrics::get(&ephemeral_metrics::RELAY_TIMEOUTS);
        for i in 0..3 {
            queues.relay(
                &[2],
                RelayKind::Durable,
                &compact_item(&format!("{i}"), b"x"),
            );
        }
        settle_until(|| attempts.load(Ordering::Relaxed) == 3).await;
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            3,
            "each queued request was tried"
        );
        assert!(ephemeral_metrics::get(&ephemeral_metrics::RELAY_TIMEOUTS) - before >= 2);
        // Removing a peer from the directory closes its queues.
        queues.relay(&[3], RelayKind::Durable, &compact_item("x", b"x"));
        assert_eq!(queues.peers.lock().unwrap().len(), 1);
    }
}
