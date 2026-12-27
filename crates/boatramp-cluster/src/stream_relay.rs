//! The cross-node **live-stream relay**: what the HTTP and overlay [`StreamBus`]es share when they
//! hand a published live event (a durable publish's live copy, or an ephemeral publish) to the
//! other nodes' [`StreamHubs`].
//!
//! - **One wire shape** ([`StreamBroadcast`]), encoded ONCE per event and shared by every peer. From
//!   cluster protocol [`STREAM_RELAY_MIN_PROTOCOL`] the payload travels base64 (`b64`); below it,
//!   as the legacy JSON number array (`payload`) an older peer decodes. A receiver accepts both.
//! - **Bounded per-peer queues** ([`RelayQueues`]): one queue + one sender task per peer, instead of
//!   a task per event per peer. A full queue drops the event for that peer (best-effort, like a full
//!   subscriber buffer) and counts it in
//!   [`ephemeral_metrics::RELAY_DROPPED`](boatramp_core::messaging::ephemeral_metrics::RELAY_DROPPED).
//! - **The ephemeral gate**: an ephemeral event (empty id) is relayed only once the cluster's active
//!   protocol is at least [`STREAM_RELAY_MIN_PROTOCOL`]. A 0.80 peer would ring it under the empty
//!   id and frame it with an empty SSE `id:`, which resets a browser's `Last-Event-ID`; below the
//!   gate it is delivered on the publishing node only.
//!
//! Not interest-gated: every peer gets every relayed event. Skipping peers with no subscriber
//! would need each node to publish its subscribed-topic set and keep it current on every
//! attach/detach (a new mesh exchange, and a race where an event published right after a remote
//! attach is skipped); the per-topic and node-wide ephemeral rates plus these bounded queues bound
//! the fan-out instead.
//!
//! [`StreamBus`]: crate::messaging::StreamBus

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use boatramp_core::messaging::{EPHEMERAL_EVENT_ID, StreamHubs, ephemeral_metrics};

use crate::raft::{NodeId, ProtocolView};

/// The cluster protocol from which the relay carries ephemeral events and encodes payloads
/// compactly (see [`crate::raft::PROTOCOL`]).
pub const STREAM_RELAY_MIN_PROTOCOL: u32 = 2;

/// Events one peer's relay queue holds before further events for that peer are dropped.
pub const RELAY_QUEUE_CAPACITY: usize = 1024;

/// A live stream event relayed between nodes (JSON over the HTTP mesh's `/stream/broadcast`, or
/// the overlay's `K_STREAM` RPC).
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, PartialEq, Eq)]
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

/// How a relay queue's sender task delivers one encoded event to its peer.
pub type RelaySend =
    Arc<dyn Fn(NodeId, bytes::Bytes) -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

/// Bounded per-peer relay queues, each drained by one sender task.
pub struct RelayQueues {
    send: RelaySend,
    capacity: usize,
    queues: Mutex<HashMap<NodeId, tokio::sync::mpsc::Sender<bytes::Bytes>>>,
}

impl RelayQueues {
    /// Queues delivering through `send`, each holding up to `capacity` events.
    pub fn new(send: RelaySend, capacity: usize) -> Self {
        Self {
            send,
            capacity: capacity.max(1),
            queues: Mutex::new(HashMap::new()),
        }
    }

    /// Queue `body` for each of `peers`. A peer whose queue is full drops it (counted); a peer that
    /// left the directory has its queue (and sender task) closed.
    pub fn relay(&self, peers: &[NodeId], body: &bytes::Bytes) {
        let mut queues = self.queues.lock().unwrap();
        queues.retain(|peer, _| peers.contains(peer));
        for &peer in peers {
            let tx = queues.entry(peer).or_insert_with(|| self.spawn(peer));
            match tx.try_send(body.clone()) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    ephemeral_metrics::inc(&ephemeral_metrics::RELAY_DROPPED);
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    // The sender task ended (its runtime shut down): start a fresh one next time.
                    queues.remove(&peer);
                    ephemeral_metrics::inc(&ephemeral_metrics::RELAY_DROPPED);
                }
            }
        }
    }

    fn spawn(&self, peer: NodeId) -> tokio::sync::mpsc::Sender<bytes::Bytes> {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(self.capacity);
        let send = self.send.clone();
        tokio::spawn(async move {
            while let Some(body) = rx.recv().await {
                send(peer, body).await;
            }
        });
        tx
    }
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
        Self {
            self_id,
            protocol: std::sync::OnceLock::new(),
            queues: RelayQueues::new(send, RELAY_QUEUE_CAPACITY),
        }
    }

    /// Gate on the cluster's active protocol (set once; without a view the relay assumes
    /// protocol `0`: legacy encoding, and ephemeral events stay local).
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
        if id == EPHEMERAL_EVENT_ID && !protocol_2 {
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
        self.queues.relay(&peers, &body);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn decoded(body: &[u8]) -> StreamBroadcast {
        serde_json::from_slice(body).unwrap()
    }

    /// Protocol 2 sends base64; below it, the legacy array an older peer decodes (with `payload`
    /// present even when empty). A receiver decodes both into the same event.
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

        for body in [compact, legacy] {
            let hubs = StreamHubs::new();
            let mut sub = hubs.subscribe("t", None);
            decoded(&body).deliver(&hubs);
            let got = futures::executor::block_on(futures::StreamExt::next(&mut sub)).unwrap();
            assert_eq!(&got.payload[..], &payload[..]);
            assert_eq!(got.id, "id-1");
        }
        // A large payload costs ~4/3 its size, not 3–4x.
        let big = vec![200u8; 30_000];
        assert!(StreamBroadcast::encode("t", "i", &big, true).len() < 30_000 * 4 / 3 + 100);
    }

    /// Below protocol 2 an ephemeral event is not relayed at all (counted), while a durable live
    /// copy still is; from protocol 2 both are.
    #[tokio::test]
    async fn ephemeral_events_are_relayed_only_from_protocol_2() {
        let sent = Arc::new(Mutex::new(Vec::<(NodeId, StreamBroadcast)>::new()));
        let sink = sent.clone();
        let send: RelaySend = Arc::new(move |peer, body| {
            sink.lock().unwrap().push((peer, decoded(&body)));
            Box::pin(async {})
        });
        let view = ProtocolView::default();
        let relay = Relay::new(1, send);
        relay.set_protocol_view(view.clone());
        let before = ephemeral_metrics::get(&ephemeral_metrics::RELAY_LOCAL_ONLY);

        relay.relay([1, 2, 3], "t", EPHEMERAL_EVENT_ID, b"typing");
        relay.relay([1, 2, 3], "t", "0001-a", b"durable");
        let settle = || async {
            for _ in 0..2000 {
                tokio::task::yield_now().await;
            }
        };
        settle().await;
        {
            let got = sent.lock().unwrap();
            assert!(
                got.iter().all(|(_, e)| e.id == "0001-a"),
                "no ephemeral relay below protocol 2: {got:?}"
            );
            let mut peers: Vec<NodeId> = got.iter().map(|(p, _)| *p).collect();
            peers.sort_unstable();
            assert_eq!(peers, vec![2, 3], "every peer but this node");
        }
        assert!(ephemeral_metrics::get(&ephemeral_metrics::RELAY_LOCAL_ONLY) > before);

        view.set(STREAM_RELAY_MIN_PROTOCOL);
        relay.relay([1, 2, 3], "t", EPHEMERAL_EVENT_ID, b"typing");
        for _ in 0..200 {
            if sent
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, e)| e.id.is_empty())
                .count()
                == 2
            {
                break;
            }
            settle().await;
        }
        let got = sent.lock().unwrap();
        let ephemeral: Vec<_> = got.iter().filter(|(_, e)| e.id.is_empty()).collect();
        assert_eq!(ephemeral.len(), 2, "relayed to both peers from protocol 2");
        assert!(ephemeral.iter().all(|(_, e)| e.b64.is_some()), "compactly");
    }

    /// A peer whose sender is stuck fills its queue; further events for it are dropped and
    /// counted — never an unbounded pile of tasks — while another peer keeps flowing.
    #[tokio::test]
    async fn a_full_peer_queue_drops_and_counts_instead_of_spawning() {
        let delivered_to_3 = Arc::new(AtomicUsize::new(0));
        let counter = delivered_to_3.clone();
        let (_block_tx, block_rx) = tokio::sync::watch::channel(());
        let send: RelaySend = Arc::new(move |peer, _body| {
            let counter = counter.clone();
            let mut block = block_rx.clone();
            Box::pin(async move {
                if peer == 2 {
                    // Peer 2 never answers: its sender task parks on the first event.
                    let _ = block.changed().await;
                    std::future::pending::<()>().await;
                } else {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            })
        });
        let queues = RelayQueues::new(send, 4);
        let before = ephemeral_metrics::get(&ephemeral_metrics::RELAY_DROPPED);
        let body = bytes::Bytes::from_static(b"{}");
        for _ in 0..50 {
            queues.relay(&[2, 3], &body);
            tokio::task::yield_now().await;
        }
        let dropped = ephemeral_metrics::get(&ephemeral_metrics::RELAY_DROPPED) - before;
        // Peer 2 holds at most one in flight + 4 queued; the rest of its 50 are dropped.
        assert!(dropped >= 50 - 5, "dropped {dropped}");
        for _ in 0..2000 {
            if delivered_to_3.load(Ordering::Relaxed) == 50 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            delivered_to_3.load(Ordering::Relaxed),
            50,
            "a healthy peer is unaffected by a stuck one"
        );
        // Removing a peer from the directory closes its queue.
        queues.relay(&[3], &body);
        assert_eq!(queues.queues.lock().unwrap().len(), 1);
    }
}
