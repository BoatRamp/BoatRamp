//! The **cluster protocol gate**: how a replicated op that older binaries can't decode is
//! introduced without breaking a mixed-version cluster.
//!
//! Every node advertises the highest wire protocol its binary supports ([`raft::PROTOCOL`]) at
//! [`raft::protocol_node_key`]. The leader raises the cluster's **active** protocol
//! ([`raft::PROTOCOL_ACTIVE_KEY`]) to the lowest protocol advertised by every node that can receive
//! log entries — never downward on its own, so a node whose advertisement goes missing never flips
//! writers back to an older path mid-flight. Writers read the active protocol from replicated
//! state on each proposal ([`RaftKv::active_protocol`]); an op newer than it is not proposed.
//! Admission refuses a joiner whose protocol is below the active one, under the same leader-local
//! lock the raise takes — so a node that can't decode the log either became a member before the
//! raise (blocking it) or is refused after.
//!
//! The raise is one [`compare_and_swap`](boatramp_core::kv::KvStore::compare_and_swap) — an op
//! every protocol decodes. Lowering is an operator action only ([`ProtocolGate::pin`], for a
//! downgrade): it sets a ceiling the leader won't raise past.
//!
//! Which nodes must advertise: the mesh trust set (every node that can authenticate, including
//! one admitted but not yet added as a learner), or — when no trust set is tracked (in-process
//! clusters) — the latest Raft membership, joint configs and learners included.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use boatramp_core::kv::{KvError, KvStore, WriteOp as KvWriteOp};
use openraft::Raft;
use serde::Serialize;

use crate::raft::{
    self, NodeId, PROTOCOL_ACTIVE_KEY, PROTOCOL_CEILING_KEY, ProtocolAdvert, RaftKv, TypeConfig,
    is_leader, parse_protocol, protocol_node_key,
};

/// How often the gate task re-checks this node's advertisement and (on the leader) the raise.
pub const GATE_INTERVAL: Duration = Duration::from_secs(5);

/// The protocol gate for one node: advertises this binary's protocol, raises the active protocol
/// when this node leads, and serializes that raise with join admission.
#[derive(Clone)]
pub struct ProtocolGate {
    node_id: NodeId,
    raft: Raft<TypeConfig>,
    kv: Arc<RaftKv>,
    /// Serializes the raise with admission on the leader.
    lock: Arc<tokio::sync::Mutex<()>>,
    /// The protocol this node advertises — [`raft::PROTOCOL`] in production; `0` simulates a
    /// pre-protocol binary (which advertises nothing) in mixed-version tests.
    supported: u32,
    version: String,
    boot_ts_ms: u64,
}

/// One node's row in [`ProtocolStatus`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NodeProtocol {
    /// The node id.
    pub node: NodeId,
    /// Its advertisement, if any (`None` = a pre-0.79 binary, or not yet advertised).
    pub advert: Option<ProtocolAdvert>,
}

/// The cluster protocol as this node sees it (`GET /api/cluster/protocol`).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ProtocolStatus {
    /// The active protocol (replicated).
    pub active: u32,
    /// The operator ceiling, if pinned.
    pub ceiling: Option<u32>,
    /// The protocol this node's binary supports.
    pub supported: u32,
    /// The protocol the leader would raise to now (the lowest advertisement, capped by the
    /// ceiling and by this binary).
    pub target: u32,
    /// Every node that must advertise before a raise, with its advertisement.
    pub nodes: Vec<NodeProtocol>,
    /// The nodes holding the protocol below this binary's (advertising less, or nothing).
    pub blocking: Vec<NodeId>,
}

impl ProtocolGate {
    /// A gate for `node_id` over its Raft handle and control-plane facade.
    pub fn new(node_id: NodeId, raft: Raft<TypeConfig>, kv: Arc<RaftKv>) -> Self {
        let boot_ts_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self {
            node_id,
            raft,
            kv,
            lock: Arc::new(tokio::sync::Mutex::new(())),
            supported: raft::PROTOCOL,
            version: env!("CARGO_PKG_VERSION").to_string(),
            boot_ts_ms,
        }
    }

    /// Simulate a binary supporting only `protocol` (`0` = a pre-protocol binary that advertises
    /// nothing). For mixed-version tests.
    #[doc(hidden)]
    #[must_use]
    pub fn with_supported(mut self, protocol: u32) -> Self {
        self.supported = protocol;
        self
    }

    /// The protocol this gate's binary supports.
    pub fn supported(&self) -> u32 {
        self.supported
    }

    /// Take the admission lock (held across a join's protocol check and its admission, so a raise
    /// can't slip between them).
    pub async fn admission_lock(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.lock.clone().lock_owned().await
    }

    fn advert(&self) -> ProtocolAdvert {
        ProtocolAdvert {
            protocol: self.supported,
            version: self.version.clone(),
            boot_ts_ms: self.boot_ts_ms,
        }
    }

    /// Write this node's advertisement if it is missing or differs. A pre-protocol simulation
    /// (`supported == 0`) writes nothing, like a v0.78 binary.
    pub async fn ensure_advertised(&self) -> Result<(), KvError> {
        if self.supported == 0 {
            return Ok(());
        }
        let key = protocol_node_key(self.node_id);
        let want = self.advert();
        let current = self
            .kv
            .get(&key)
            .await?
            .and_then(|raw| serde_json::from_slice::<ProtocolAdvert>(&raw).ok());
        if current.as_ref() != Some(&want) {
            let raw = serde_json::to_vec(&want).map_err(|e| KvError::backend(e.to_string()))?;
            self.kv.put(&key, raw).await?;
        }
        Ok(())
    }

    /// The nodes that must advertise before a raise: the mesh trust set, or the latest membership
    /// (joint configs and learners included) when no trust set is tracked.
    async fn required_nodes(&self) -> Result<BTreeSet<NodeId>, KvError> {
        let trusted: BTreeSet<NodeId> = self
            .kv
            .list_prefix(crate::raft::TRUST_PREFIX)
            .await?
            .iter()
            .filter_map(|key| {
                let rest = key.strip_prefix(crate::raft::TRUST_PREFIX)?;
                rest.split('/').next()?.parse().ok()
            })
            .collect();
        if !trusted.is_empty() {
            return Ok(trusted);
        }
        let metrics = self.raft.metrics();
        let m = metrics.borrow();
        Ok(m.membership_config
            .membership()
            .nodes()
            .map(|(id, _)| *id)
            .collect())
    }

    async fn adverts(
        &self,
        nodes: &BTreeSet<NodeId>,
    ) -> Result<BTreeMap<NodeId, Option<ProtocolAdvert>>, KvError> {
        let mut out = BTreeMap::new();
        for &node in nodes {
            let advert = self
                .kv
                .get(&protocol_node_key(node))
                .await?
                .and_then(|raw| serde_json::from_slice::<ProtocolAdvert>(&raw).ok());
            out.insert(node, advert);
        }
        Ok(out)
    }

    async fn ceiling(&self) -> Result<Option<u32>, KvError> {
        Ok(self
            .kv
            .get(PROTOCOL_CEILING_KEY)
            .await?
            .map(|raw| parse_protocol(Some(&raw))))
    }

    fn target(
        &self,
        adverts: &BTreeMap<NodeId, Option<ProtocolAdvert>>,
        ceiling: Option<u32>,
    ) -> u32 {
        let lowest = adverts
            .values()
            .map(|a| a.as_ref().map_or(0, |a| a.protocol))
            .min()
            .unwrap_or(0);
        lowest.min(ceiling.unwrap_or(u32::MAX)).min(self.supported)
    }

    /// On the leader, raise the active protocol to the lowest advertisement (capped by the ceiling
    /// and this binary) when that is higher than the current one. Never lowers it. Returns the
    /// active protocol afterwards; a no-op off the leader.
    pub async fn ratchet(&self) -> Result<u32, KvError> {
        if !is_leader(&self.raft, self.node_id) {
            return Ok(self.kv.active_protocol().await);
        }
        let _guard = self.lock.lock().await;
        let nodes = self.required_nodes().await?;
        let adverts = self.adverts(&nodes).await?;
        let target = self.target(&adverts, self.ceiling().await?);
        let current_raw = self.kv.get(PROTOCOL_ACTIVE_KEY).await?;
        let current = parse_protocol(current_raw.as_deref());
        if target > current {
            let raised = self
                .kv
                .compare_and_swap(
                    PROTOCOL_ACTIVE_KEY,
                    current_raw.as_deref(),
                    target.to_string().into_bytes(),
                )
                .await?;
            if raised {
                tracing::info!(from = current, to = target, "cluster protocol raised");
            }
        }
        Ok(self.kv.active_protocol().await)
    }

    /// Set (`Some`) or clear (`None`) the operator ceiling. Setting it below the active protocol
    /// lowers the active protocol to it at once (writers stop proposing newer ops; see the
    /// downgrade procedure in the cluster docs). Returns the status afterwards.
    pub async fn pin(&self, ceiling: Option<u32>) -> Result<ProtocolStatus, KvError> {
        let _guard = self.lock.lock().await;
        match ceiling {
            Some(ceiling) => {
                let active = self.kv.active_protocol().await;
                let mut batch = vec![KvWriteOp::Put(
                    PROTOCOL_CEILING_KEY.to_string(),
                    ceiling.to_string().into_bytes(),
                )];
                if active > ceiling {
                    batch.push(KvWriteOp::Put(
                        PROTOCOL_ACTIVE_KEY.to_string(),
                        ceiling.to_string().into_bytes(),
                    ));
                }
                self.kv.write_batch(batch).await?;
            }
            None => self.kv.delete(PROTOCOL_CEILING_KEY).await?,
        }
        drop(_guard);
        self.status().await
    }

    /// The cluster protocol as this node sees it.
    pub async fn status(&self) -> Result<ProtocolStatus, KvError> {
        let nodes = self.required_nodes().await?;
        let adverts = self.adverts(&nodes).await?;
        let ceiling = self.ceiling().await?;
        let target = self.target(&adverts, ceiling);
        let blocking = adverts
            .iter()
            .filter(|(_, a)| a.as_ref().map_or(0, |a| a.protocol) < self.supported)
            .map(|(node, _)| *node)
            .collect();
        Ok(ProtocolStatus {
            active: self.kv.active_protocol().await,
            ceiling,
            supported: self.supported,
            target,
            nodes: adverts
                .into_iter()
                .map(|(node, advert)| NodeProtocol { node, advert })
                .collect(),
            blocking,
        })
    }

    /// One pass of the gate task: (re)advertise, then raise on the leader.
    pub async fn tick(&self) {
        if let Err(err) = self.ensure_advertised().await {
            tracing::debug!(%err, "cluster protocol: advertisement not written yet");
        }
        if let Err(err) = self.ratchet().await {
            tracing::debug!(%err, "cluster protocol: raise check failed");
        }
    }

    /// Run [`tick`](Self::tick) every [`GATE_INTERVAL`] until the Raft handle shuts down.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut metrics = self.raft.metrics();
            // Re-check early on a leadership or membership change, not on every metrics update.
            let shape = |m: &openraft::RaftMetrics<NodeId, openraft::BasicNode>| {
                (m.current_leader, *m.membership_config.log_id())
            };
            let mut last = shape(&metrics.borrow());
            loop {
                self.tick().await;
                let deadline = tokio::time::Instant::now() + GATE_INTERVAL;
                loop {
                    tokio::select! {
                        () = tokio::time::sleep_until(deadline) => break,
                        changed = metrics.changed() => {
                            if changed.is_err() {
                                return; // raft shut down
                            }
                            let now = shape(&metrics.borrow_and_update());
                            if now != last {
                                last = now;
                                break;
                            }
                        }
                    }
                }
            }
        })
    }
}
