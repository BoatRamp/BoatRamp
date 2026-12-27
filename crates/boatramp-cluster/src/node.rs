//! Assembling a runnable **cluster node** from config (the serve-path).
//!
//! [`build_node`] wires the pieces a self-hosted cluster node needs into one
//! [`ClusterNode`]: durable Raft stores ([`crate::persist`]) over a node-local
//! `KvStore`, consensus + client-write forwarding + stream fan-out over the HTTP
//! mesh ([`crate::http`]), and the serving-path facades — [`RaftKv`] (the
//! control-plane `KvStore` `DeployStore` runs over) and [`RaftMessaging`] (the
//! `wasi:messaging` coordinator). The caller binds [`ClusterNode::router`] on the
//! node's address and, on first bootstrap of a new cluster, calls
//! [`ClusterNode::bootstrap`] once.
//!
//! This is the assembly `boatramp serve --mode cluster` runs; its live
//! multi-host validation runs against real infrastructure, but every component
//! is gate-tested in-process / over localhost HTTP.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use boatramp_core::Storage;
use boatramp_core::kv::KvStore;
use boatramp_core::messaging::StreamHubs;
use openraft::{BasicNode, Config, Raft};

use crate::http::{
    HttpForwarder, HttpNetworkFactory, HttpStreamBus, Peers, raft_router, stream_router,
};
use crate::mesh::{MeshClients, MeshTls, TrustSet};
use crate::messaging::{RaftMessaging, StreamBus};
use crate::persist::{PersistentLogStore, PersistentStateMachine};
use crate::raft::{
    ApplyObserver, ClientWriteRaftError, Forwarder, MembershipError, NodeId, RaftKv, TypeConfig,
    WriteOp, WriteResponse, add_voter, is_leader, remove_voter,
};

#[cfg(feature = "overlay")]
use crate::overlay::{
    OverlayForwarder, OverlayMesh, OverlayNetworkFactory, OverlayStreamBus, serve_mesh_gated,
};

/// Mirrors committed `mesh/trust/*` writes into this node's live [`TrustSet`], so
/// a join / rotation / revocation replicated from the leader takes effect on the
/// node's TLS verifiers without a restart. Installed on the
/// durable state machine, it runs on every node for both local and replicated
/// applies — the single sync path from durable trust state to the live set.
struct MeshTrustObserver {
    trust: TrustSet,
}

impl ApplyObserver for MeshTrustObserver {
    fn on_apply(&self, muts: &[boatramp_core::kv::WriteOp]) {
        use boatramp_core::kv::WriteOp;
        for m in muts {
            match m {
                WriteOp::Put(key, _) => {
                    if let Some((node, spki)) = crate::mesh::parse_trust_key(key) {
                        self.trust.insert(node, spki);
                    }
                }
                WriteOp::Delete(key) => {
                    if let Some((node, spki)) = crate::mesh::parse_trust_key(key) {
                        self.trust.remove_key(node, &spki);
                    }
                }
            }
        }
    }

    fn on_reset(&self, data: &BTreeMap<String, Vec<u8>>) {
        self.trust.replace_all(crate::mesh::trust_from_keys(
            data.keys().map(String::as_str),
        ));
    }
}

/// Mirrors the replicated **peer-address directory** (`mesh/addr/*`) into this
/// node's live [`Peers`], so a member admitted anywhere becomes dialable on every
/// node — and a restart / snapshot-catch-up rehydrates routing — with no static
/// peer map. Advisory: the mesh TLS still authenticates each dial by key.
struct MeshAddrObserver {
    peers: Peers,
}

impl ApplyObserver for MeshAddrObserver {
    fn on_apply(&self, muts: &[boatramp_core::kv::WriteOp]) {
        use boatramp_core::kv::WriteOp;
        for m in muts {
            match m {
                WriteOp::Put(key, value) => {
                    if let Some(node) = crate::raft::parse_addr_key(key)
                        && let Ok(url) = String::from_utf8(value.clone())
                    {
                        self.peers.insert(node, url);
                    }
                }
                WriteOp::Delete(key) => {
                    if let Some(node) = crate::raft::parse_addr_key(key) {
                        self.peers.remove(node);
                    }
                }
            }
        }
    }

    fn on_reset(&self, data: &BTreeMap<String, Vec<u8>>) {
        for (key, value) in data {
            if let Some(node) = crate::raft::parse_addr_key(key)
                && let Ok(url) = String::from_utf8(value.clone())
            {
                self.peers.insert(node, url);
            }
        }
    }
}

/// A failure assembling ([`build_node`]) or bootstrapping
/// ([`ClusterNode::bootstrap`]) a cluster node.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    /// This node isn't listed in its own peer directory.
    #[error("this node ({0}) is not in its own peer directory")]
    NotInPeerDirectory(NodeId),
    /// The resolved voter set is empty.
    #[error("cluster needs at least one voter")]
    NoVoters,
    /// The openraft config failed validation.
    #[error("invalid raft config: {0}")]
    Config(#[from] openraft::ConfigError),
    /// Building the durable state machine failed.
    #[error("durable state init: {0}")]
    Storage(#[from] openraft::StorageError<NodeId>),
    /// Starting the Raft node failed.
    #[error("raft start: {0}")]
    RaftStart(#[from] openraft::error::Fatal<NodeId>),
    /// Initializing a brand-new cluster failed.
    #[error("cluster initialize: {0}")]
    Initialize(
        #[from]
        openraft::error::RaftError<NodeId, openraft::error::InitializeError<NodeId, BasicNode>>,
    ),
    /// Waiting for this node to win the first election failed/timed out.
    #[error("waiting for leadership: {0}")]
    Wait(#[from] openraft::metrics::WaitError),
    /// Promoting a voter during bootstrap failed.
    #[error("membership change: {0}")]
    Membership(#[from] MembershipError),
    /// Adding a learner during bootstrap failed.
    #[error("add learner: {0}")]
    AddLearner(#[from] ClientWriteRaftError),
    /// The joiner's binary supports a lower cluster protocol than the cluster already runs, so
    /// it could not decode the log — refused before the token is spent.
    #[error(
        "the cluster runs protocol {required} but the joining node supports only {joiner}: \
         upgrade the joining node (protocol {required} needs boatramp >= {min_version})"
    )]
    ProtocolTooOld {
        /// The joiner's protocol.
        joiner: u32,
        /// The cluster's active protocol.
        required: u32,
        /// The first release that supports `required`.
        min_version: &'static str,
    },
    /// A trust-set KV write (genesis seed, or a join admission) failed.
    #[error("trust-set write: {0}")]
    TrustWrite(#[from] boatramp_core::kv::KvError),
    /// Generating or swapping a mesh identity (key rotation) failed.
    #[error("mesh key: {0}")]
    Mesh(#[from] crate::mesh::MeshError),
    /// Standing up the overlay mesh transport (IU-9) failed (e.g. binding the QUIC endpoint).
    #[error("overlay mesh transport: {0}")]
    MeshTransport(String),
}

/// Inputs to assemble one cluster node.
pub struct ClusterParams {
    /// This node's id.
    pub node_id: NodeId,
    /// The static peer directory (`NodeId -> base URL`), including this node.
    pub peers: BTreeMap<NodeId, String>,
    /// The **voting** subset of `peers` (the Raft quorum). Peers not in this set
    /// join as **learners** — they replicate the log and serve local reads but
    /// don't vote, so far-region nodes give local reads without dragging the
    /// quorum across the WAN. Empty ⇒ every
    /// peer votes (a plain cluster).
    pub voters: BTreeSet<NodeId>,
    /// Node-local **durable** store for the Raft log + applied state (e.g. a
    /// SlateDB-backed `KvStore`) — distinct from the replicated control plane.
    pub durable_kv: Arc<dyn KvStore>,
    /// Shared blob store for message payloads (s3/R2), read by every node.
    pub storage: Arc<dyn Storage>,
    /// This node's mesh TLS context (identity + trust set) — authenticates every
    /// peer connection.
    pub mesh: Arc<MeshTls>,
    /// Optional cluster-write capability (a token from the control-plane root)
    /// this node attaches when forwarding a client-write to the leader, so the
    /// leader's `ClientWriteAuthz` admits it. `None` ⇒ none
    /// attached (mesh trust alone; single-binary / tests).
    pub cluster_write_capability: Option<String>,
    /// Extra post-apply observers registered alongside the built-in mesh-trust
    /// one — e.g. a daemon-config observer that reloads a node's live config when
    /// a replicated `daemon/*` write is applied (push convergence, no polling).
    pub extra_observers: Vec<Arc<dyn crate::raft::ApplyObserver>>,
    /// Which transport carries the Raft peer-mesh RPC (HTTP by default; overlay QUIC per IU-9).
    pub transport: MeshTransport,
}

/// Which transport carries the Raft peer-mesh RPC.
#[derive(Default)]
pub enum MeshTransport {
    /// reqwest/axum over RFC-7250 raw-public-key mutual TLS (the default). [`build_node`] returns
    /// the mesh [`ClusterNode::router`]; the caller serves it on the node's mesh listener.
    #[default]
    Http,
    /// Overlay QUIC (IU-9): [`build_node`] builds the QUIC mesh endpoint on `bind`, wires the
    /// overlay transport seams, and **serves the mesh itself**; the returned
    /// [`ClusterNode::router`] is empty and the caller must not serve it.
    #[cfg(feature = "overlay")]
    Overlay {
        /// The UDP address to bind the overlay mesh endpoint (the cluster mesh listen address —
        /// the same `host:port` the HTTP transport would bind over TCP).
        bind: std::net::SocketAddr,
        /// The optional client-write authorizer the overlay server gates forwards against (the
        /// overlay has no HTTP header layer, so it is passed in rather than layered on a router).
        write_authz: crate::http::WriteAuthz,
    },
}

/// A fully-wired cluster node: the Raft handle, the serving-path facades, and
/// the HTTP router to mount on the node's listener.
pub struct ClusterNode {
    /// This node's id.
    pub node_id: NodeId,
    /// The raw consensus handle (membership ops, metrics, shutdown).
    pub raft: Raft<TypeConfig>,
    /// The control-plane `KvStore` facade — back `DeployStore` with this.
    pub kv: Arc<RaftKv>,
    /// The messaging coordinator — back the consumer dispatcher with this.
    pub messaging: Arc<RaftMessaging>,
    /// `/raft/*` + `/stream/*` — bind on the node's address (the peer mesh).
    pub router: axum::Router,
    /// The other voters to promote during [`bootstrap`](Self::bootstrap).
    voters: BTreeSet<NodeId>,
    /// The learners to add during [`bootstrap`](Self::bootstrap).
    learners: Vec<NodeId>,
    /// The genesis trust set (from config), written to replicated KV during
    /// [`bootstrap`](Self::bootstrap) so durable state becomes the authority on
    /// every later restart.
    genesis_trust: BTreeMap<NodeId, Vec<Vec<u8>>>,
    /// This node's mesh TLS context — kept so [`rotate_key`](Self::rotate_key)
    /// can swap the identity it presents.
    mesh: Arc<MeshTls>,
    /// The **live** peer directory (`NodeId -> mesh URL`). Held so `admit` can
    /// record a joiner's advertised address (the leader must know where to dial
    /// it for replication) and so the join response can report member addresses.
    peers: Peers,
    /// The cluster protocol gate (advertise / raise / admission check).
    pub protocol: crate::protocol::ProtocolGate,
    /// A reader over this node's own durable Raft log (for the downgrade drain check).
    log_reader: PersistentLogStore,
}

/// The result of [`ClusterNode::compact_for_downgrade`] on one node.
#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct CompactReport {
    /// The cluster's active protocol (must be `0` — pinned — before a downgrade).
    pub active: u32,
    /// The log index this node's snapshot now covers.
    pub snapshot_index: Option<u64>,
    /// The highest log index purged from this node's log.
    pub purged_index: Option<u64>,
    /// Entries still in this node's log that a v0.78 binary could not decode.
    pub undecodable_entries: usize,
    /// Whether this node can be rolled back to a v0.78 binary now (protocol pinned to 0 and no
    /// undecodable entry left in its log).
    pub ready: bool,
}

impl ClusterNode {
    /// Whether this node is the current Raft leader (the gate for leader-only
    /// jobs — cron single-firing, ACME single-flight, prune).
    pub fn is_leader(&self) -> bool {
        is_leader(&self.raft, self.node_id)
    }

    /// Initialize a **brand-new** cluster from this node (call once, on the
    /// designated bootstrap voter). Uses single-node-grow: this node initializes
    /// as the sole voter (so it is the initial leader), then promotes the other
    /// voters and adds the learners — membership changes must run on the leader,
    /// and starting from one member makes that deterministic (no election race).
    /// On a node already part of a cluster (a restart recovering from durable
    /// state) it's a no-op.
    pub async fn bootstrap(&self) -> Result<(), BootstrapError> {
        let mut sole = BTreeMap::new();
        sole.insert(self.node_id, BasicNode::default());
        match self.raft.initialize(sole).await {
            Ok(()) => {}
            // Already initialized (e.g. a restart): membership is persisted.
            Err(openraft::error::RaftError::APIError(
                openraft::error::InitializeError::NotAllowed(_),
            )) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        // We initialized as the sole voter, so we win the first election.
        self.raft
            .wait(Some(Duration::from_secs(10)))
            .metrics(
                |m| m.current_leader == Some(self.node_id),
                "bootstrap node becomes leader",
            )
            .await?;
        // Promote the remaining voters (learner-catch-up then join the quorum),
        // then add the learners (replicate-only).
        for &v in &self.voters {
            if v != self.node_id {
                add_voter(&self.raft, v).await?;
            }
        }
        for &l in &self.learners {
            self.raft
                .add_learner(l, BasicNode::default(), false)
                .await?;
        }
        // Persist the genesis trust set: from here on the durable, replicated
        // trust state (not config) is authoritative — so revocations survive a
        // restart and a fresh node learns the whole set from the log/snapshot.
        let mut seed = Vec::new();
        for (node, keys) in &self.genesis_trust {
            for key in keys {
                seed.push(boatramp_core::kv::WriteOp::Put(
                    crate::mesh::trust_key(*node, key),
                    Vec::new(),
                ));
            }
        }
        if !seed.is_empty() {
            self.kv.write_batch(seed).await?;
        }
        Ok(())
    }

    /// Admit a joining node from a **verified** join token.
    /// Proposes a single-use [`WriteOp::MeshAdmit`], which atomically trusts
    /// `(node, pubkey_hex)` cluster-wide and spends the token's `jti` — unless the
    /// key is revoked (a tombstone bars it, F6) or the token was already spent.
    /// On admission, on the leader, adds the node as a learner so it starts
    /// replicating. Returns the [`AdmitOutcome`].
    ///
    /// The caller MUST first verify the join token — signature, TTL, and that the
    /// joiner actually holds `pubkey_hex` (possession proof) — via
    /// [`boatramp_core::cose::verify_join`]; the state machine enforces single-use
    /// and re-admit-proof. The mesh-admit KV write forwards from a follower, but
    /// the `add_learner` membership step needs the leader, so a join is directed
    /// there (the control-plane route forwards it).
    ///
    /// `joiner_protocol` is the cluster protocol the joiner's binary supports (`0` for a binary
    /// that predates the protocol gate): a joiner below the active protocol could not decode the
    /// log, so it is refused ([`BootstrapError::ProtocolTooOld`]) BEFORE the token is spent. The
    /// check, the admission and the joiner's protocol record run under the gate's admission lock,
    /// so a concurrent protocol raise can't slip between them.
    pub async fn admit(
        &self,
        pubkey_hex: &str,
        jti: &str,
        advertise_addr: Option<&str>,
        joiner_protocol: u32,
    ) -> Result<crate::raft::AdmitOutcome, BootstrapError> {
        use crate::raft::AdmitOutcome;
        // The joining node is identified by its own key: its Raft id is derived from
        // the mesh public key (dynamic-join self-identity), not assigned by config.
        let Ok(spki) = crate::mesh::parse_public_key(pubkey_hex) else {
            return Ok(AdmitOutcome::Revoked); // a malformed key admits nothing
        };
        let node = crate::raft::derive_node_id(&spki);
        let _admission = self.protocol.admission_lock().await;
        let required = self.kv.active_protocol().await;
        if joiner_protocol < required {
            return Err(BootstrapError::ProtocolTooOld {
                joiner: joiner_protocol,
                required,
                min_version: crate::raft::protocol_min_version(required),
            });
        }
        let resp = self
            .kv
            .propose_with_response(WriteOp::MeshAdmit {
                jti: jti.to_string(),
                node,
                pubkey_hex: pubkey_hex.to_string(),
                // Replicated + persisted so every node (and a restart) learns where
                // to dial the joiner; the `MeshAddrObserver` mirrors it live.
                addr: advertise_addr.map(str::to_string),
                // Re-checked at apply time against the active protocol, and recorded as the
                // joiner's advertisement in the same entry.
                protocol: joiner_protocol,
            })
            .await?;
        let outcome = match resp {
            // Refused at apply time (a protocol raise landed first): same answer as the pre-check.
            WriteResponse::Admitted(crate::raft::AdmitOutcome::ProtocolTooOld) => {
                let required = self.kv.active_protocol().await.max(joiner_protocol + 1);
                return Err(BootstrapError::ProtocolTooOld {
                    joiner: joiner_protocol,
                    required,
                    min_version: crate::raft::protocol_min_version(required),
                });
            }
            WriteResponse::Admitted(o) => o,
            // A MeshAdmit only ever yields Admitted(_); treat anything else as a
            // refusal rather than silently trusting.
            _ => AdmitOutcome::Spent,
        };
        if outcome == AdmitOutcome::Admitted {
            // Immediately record where to dial the joiner on this node too, so the
            // leader can replicate to it without waiting on the observer (which
            // covers followers + restart). Advisory — mesh TLS re-auths by key.
            if let Some(addr) = advertise_addr {
                self.peers.insert(node, addr.to_string());
            }
            if self.is_leader() && !self.is_member(node) {
                self.raft
                    .add_learner(node, BasicNode::default(), false)
                    .await?;
            }
        }
        Ok(outcome)
    }

    /// The live peer directory as `NodeId -> mesh URL` — the advisory routing map
    /// the join response reports so a joiner can dial every member (each dial is
    /// still key-authenticated by the mesh TLS). Excludes entries with no known
    /// address.
    pub fn peer_addrs(&self) -> BTreeMap<NodeId, String> {
        self.peers.snapshot()
    }

    /// Publish **this node's own** reachable mesh URL into the replicated
    /// peer-address directory (and the live one), so every node — and any future
    /// restart/snapshot — can dial it. A founder calls this at bring-up (it is
    /// never admitted, so nothing else records its address); a joiner's address is
    /// already recorded by the seed's `admit`. Idempotent. Forwards to the leader.
    pub async fn advertise_addr(&self, url: &str) -> Result<(), BootstrapError> {
        use boatramp_core::kv::KvStore;
        self.peers.insert(self.node_id, url.to_string());
        self.kv
            .put(
                &crate::raft::addr_key(self.node_id),
                url.as_bytes().to_vec(),
            )
            .await?;
        Ok(())
    }

    /// The current mesh trust set as `(node_id, pubkey_hex)` pairs — every key this
    /// cluster trusts. The join handler mints a **root-signed member assertion** per
    /// entry so a joiner adopts each only after verifying it against the root anchor
    /// (PLAN-cluster-join F3). Reads the replicated `mesh/trust/*` durable keys.
    pub async fn trusted_member_keys(&self) -> Vec<(NodeId, String)> {
        use boatramp_core::kv::KvStore;
        let keys = self
            .kv
            .list_prefix(crate::mesh::TRUST_PREFIX)
            .await
            .unwrap_or_default();
        keys.into_iter()
            .filter_map(|k| {
                let (node, _spki) = crate::mesh::parse_trust_key(&k)?;
                // The pubkey hex is the last path segment of the trust key.
                let hex = k.rsplit('/').next()?.to_string();
                Some((node, hex))
            })
            .collect()
    }

    /// Rotate **this node's** mesh identity, make-before-break:
    ///
    /// 1. generate `K_new`;
    /// 2. trust `K_new` cluster-wide (a plain trust `Put`, which rides the
    ///    `K_old`-authenticated mesh — i.e. "signed by `K_old`"; the apply
    ///    observer mirrors it into every node's live set);
    /// 3. wait `propagation` so peers trust `K_new` before we present it (a
    ///    transient dialer rejection would self-heal via the live verifier +
    ///    retry, so this only *minimises* the window);
    /// 4. swap the presented identity to `K_new` — new handshakes present it,
    ///    established connections keep their session;
    /// 5. retire `K_old` (a trust `Delete`).
    ///
    /// Fail-safe: a stall between (2) and (4) leaves the node reachable on `K_old`
    /// (both keys are trusted in the window). Returns the new public key (SPKI).
    pub async fn rotate_key(&self, propagation: Duration) -> Result<Vec<u8>, BootstrapError> {
        use boatramp_core::kv::KvStore;

        // (1) K_new, still presenting K_old.
        let new = Arc::new(crate::mesh::MeshIdentity::generate()?);
        let new_pub = new.public_key().to_vec();

        // (2) Trust K_new cluster-wide (both keys now valid for this node).
        self.kv
            .put(&crate::mesh::trust_key(self.node_id, &new_pub), Vec::new())
            .await?;

        // (3) Let the add propagate to peers before we present K_new.
        tokio::time::sleep(propagation).await;

        // (4) Present K_new on new handshakes (persists K_new if a key file is
        // configured); K_old connections stay up.
        let old = self.mesh.set_identity(new)?;
        let old_pub = old.public_key().to_vec();

        // (5) Retire K_old — from here only K_new is trusted for this node.
        self.kv
            .delete(&crate::mesh::trust_key(self.node_id, &old_pub))
            .await?;
        Ok(new_pub)
    }

    /// Revoke a node from the mesh: delete **every** trust key
    /// for `node` — so it can no longer authenticate on the mesh (the live
    /// verifier rejects it on its next handshake, cluster-wide, once the delete
    /// replicates) — and, on the leader, drop it from the voter quorum so a
    /// revoked node no longer counts toward consensus. The trust deletion is the
    /// security guarantee; a revoked node can't connect, so any stale membership
    /// entry is inert.
    pub async fn revoke(&self, node: NodeId) -> Result<(), BootstrapError> {
        use boatramp_core::kv::{KvStore, WriteOp as KvWriteOp};

        // Delete all of `node`'s accepted keys (`mesh/trust/{node}/*`) AND drop a
        // durable revocation tombstone per key (`mesh/revoked/{pubkey}`, keyed on
        // the full pubkey — F4/F6) so a fresh token can never silently re-admit a
        // just-revoked key without an explicit un-revoke. Both ride one atomic
        // batch, so revoke is all-or-nothing.
        let prefix = format!("{}{node}/", crate::mesh::TRUST_PREFIX);
        let keys = self.kv.list_prefix(&prefix).await?;
        let mut batch: Vec<KvWriteOp> = Vec::with_capacity(keys.len() * 2 + 1);
        for key in keys {
            // The trusted pubkey is the last path segment of the trust key.
            if let Some(pubkey_hex) = key.rsplit('/').next() {
                batch.push(KvWriteOp::Put(
                    crate::raft::revoked_key(pubkey_hex),
                    Vec::new(),
                ));
            }
            batch.push(KvWriteOp::Delete(key));
        }
        // Also drop the node's advisory address (the `MeshAddrObserver` removes it
        // from every node's live directory as the delete replicates).
        batch.push(KvWriteOp::Delete(crate::raft::addr_key(node)));
        // And its protocol advertisement (a removed node no longer gates the protocol; the gate
        // ignores untrusted nodes anyway — this keeps status tidy).
        batch.push(KvWriteOp::Delete(crate::raft::protocol_node_key(node)));
        // And its messaging linearize-barrier keys (`mqlinearize/<node>/…`): per-node coordination
        // state only that node's barriers ever clean up, so a removed node's would otherwise linger.
        let barrier_prefix = format!("{}{node}/", boatramp_core::messaging::LINEARIZE_KEY_PREFIX);
        for key in self.kv.list_prefix(&barrier_prefix).await? {
            batch.push(KvWriteOp::Delete(key));
        }
        if !batch.is_empty() {
            self.kv.write_batch(batch).await?;
        }

        // Drop a revoked voter from the quorum (leader-only; ignore "last voter").
        if self.is_leader() && self.is_voter(node) {
            match remove_voter(&self.raft, node).await {
                Ok(()) | Err(MembershipError::LastVoter) => {}
                Err(err) => return Err(err.into()),
            }
        }
        // And a revoked learner from the membership: it can't connect any more, and a member the
        // protocol gate can't reach would hold the cluster protocol down forever.
        if self.is_leader() && self.is_member(node) && !self.is_voter(node) {
            self.raft
                .change_membership(
                    openraft::ChangeMembers::RemoveNodes([node].into_iter().collect()),
                    false,
                )
                .await?;
        }
        Ok(())
    }

    /// Whether `node` is currently a voter (part of the quorum).
    fn is_voter(&self, node: NodeId) -> bool {
        self.raft
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .voter_ids()
            .any(|id| id == node)
    }

    /// Whether `node` is already a known voter or learner (so admit doesn't
    /// re-add it).
    fn is_member(&self, node: NodeId) -> bool {
        self.raft
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .nodes()
            .any(|(id, _)| *id == node)
    }

    /// The current Raft membership as this node sees it — every voter + learner,
    /// each with whether it is caught up (a learner ready to promote) and whether
    /// it is the leader. Used by the Kubernetes operator's membership reconciler
    /// (`GET /api/cluster/members`) to plan quorum-safe transitions.
    ///
    /// `caught_up` is meaningful only on the **leader** (which tracks each node's
    /// replicated log index); on a follower every learner reports `false`, so the
    /// operator promotes only against a leader's view.
    pub fn members(&self) -> Vec<MemberInfo> {
        let metrics = self.raft.metrics();
        let m = metrics.borrow();
        let membership = m.membership_config.membership();
        let voters: BTreeSet<NodeId> = membership.voter_ids().collect();
        let leader = m.current_leader;
        let last_log = m.last_log_index.unwrap_or(0);
        // On the leader, `replication` maps each node to its matched log id.
        let replication = m.replication.clone();
        membership
            .nodes()
            .map(|(id, _)| {
                let node = *id;
                let voter = voters.contains(&node);
                // Voters are, by definition, caught up enough to vote. A learner is
                // caught up when the leader has replicated (nearly) all its log to it.
                let caught_up = voter
                    || replication
                        .as_ref()
                        .and_then(|r| r.get(&node).copied().flatten())
                        .is_some_and(|matched| matched.index + CAUGHT_UP_SLACK >= last_log);
                MemberInfo {
                    node,
                    voter,
                    caught_up,
                    leader: Some(node) == leader,
                }
            })
            .collect()
    }

    /// **Downgrade drain** for THIS node: snapshot its applied state, purge its log up to the
    /// snapshot, and report whether any entry a pre-protocol-1 binary can't decode remains in its
    /// log. Run it on every node after `boatramp cluster protocol pin 0` and before rolling any node
    /// back; repeat until each reports `ready`.
    pub async fn compact_for_downgrade(&self) -> Result<CompactReport, BootstrapError> {
        use openraft::RaftLogReader;
        let applied = self.raft.metrics().borrow().last_applied.map(|id| id.index);
        self.raft.trigger().snapshot().await?;
        let wait = Duration::from_secs(30);
        if let Some(applied) = applied {
            self.raft
                .wait(Some(wait))
                .metrics(
                    |m| m.snapshot.is_some_and(|s| s.index >= applied),
                    "snapshot covers the applied log",
                )
                .await?;
        }
        let snapshot_index = self.raft.metrics().borrow().snapshot.map(|s| s.index);
        if let Some(upto) = snapshot_index {
            self.raft.trigger().purge_log(upto).await?;
            // The purge can be delayed while a replication task still streams those entries;
            // report whatever it reached (the operator re-runs until `ready`).
            let _ = self
                .raft
                .wait(Some(wait))
                .metrics(
                    |m| m.purged.is_some_and(|p| p.index >= upto),
                    "log purged up to the snapshot",
                )
                .await;
        }
        let purged_index = self.raft.metrics().borrow().purged.map(|p| p.index);
        let mut reader = self.log_reader.clone();
        let undecodable_entries = reader
            .try_get_log_entries(..)
            .await?
            .iter()
            .filter(|e| {
                matches!(
                    &e.payload,
                    openraft::EntryPayload::Normal(op) if op.min_protocol() > 0
                )
            })
            .count();
        let active = self.kv.active_protocol().await;
        Ok(CompactReport {
            active,
            snapshot_index,
            purged_index,
            undecodable_entries,
            ready: active == 0 && undecodable_entries == 0,
        })
    }

    /// Promote a caught-up learner `node` to a voter (leader-only; a no-op on a
    /// follower, which cannot change membership). Idempotent: promoting an existing
    /// voter is a no-op.
    pub async fn promote(&self, node: NodeId) -> Result<(), BootstrapError> {
        if self.is_leader() && !self.is_voter(node) {
            add_voter(&self.raft, node).await?;
        }
        Ok(())
    }
}

/// How far a learner's replicated log may trail the leader's last log and still
/// count as caught up (replication is a moving target; an exact match is racy).
const CAUGHT_UP_SLACK: u64 = 10;

/// One node's Raft membership, as reported by [`ClusterNode::members`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberInfo {
    /// The node id.
    pub node: NodeId,
    /// Whether it is a voter (counts toward quorum); `false` ⇒ a learner.
    pub voter: bool,
    /// Whether it has replicated (nearly) the whole log — a learner ready to
    /// promote. Meaningful only on the leader.
    pub caught_up: bool,
    /// Whether it is the current leader.
    pub leader: bool,
}

/// What the transport-specific half of [`build_node`] wires: the Raft handle, the leader
/// forwarder, the stream bus, the mesh router to serve (empty for the overlay), and the live
/// protocol prober.
type TransportParts = (
    Raft<TypeConfig>,
    Arc<dyn Forwarder>,
    Arc<dyn StreamBus>,
    axum::Router,
    Arc<dyn crate::protocol::ProtocolProber>,
);

/// Assemble a cluster node from `params`: durable stores, consensus + HTTP mesh,
/// and the [`RaftKv`] / [`RaftMessaging`] serving facades.
pub async fn build_node(params: ClusterParams) -> Result<ClusterNode, BootstrapError> {
    let ClusterParams {
        node_id,
        peers,
        voters,
        durable_kv,
        storage,
        mesh,
        cluster_write_capability,
        extra_observers,
        transport,
    } = params;
    // The live trust set (shared with the TLS verifiers) — mutated by the apply
    // observer as trust changes replicate; hydrated from durable state below.
    let trust = mesh.trust().clone();
    // Per-peer pinned mutual-TLS clients, shared by every dialer.
    // The node keeps `mesh` too, so `rotate_key` can swap the presented identity.
    let mesh_clients = Arc::new(MeshClients::new(mesh.clone()));

    // Genesis vs dynamic-join is inferred from the peer directory: a node that is
    // itself listed has a static genesis map (the classic path); a node that is
    // NOT listed is a **dynamic joiner** — its membership arrives from the seed's
    // `add_learner` + log replication, so it starts with empty local voters/
    // learners and never bootstraps. (Every static node lists itself, so the
    // classic behavior is unchanged.)
    let genesis = peers.contains_key(&node_id);
    let (voters, learners): (BTreeSet<NodeId>, Vec<NodeId>) = if genesis {
        // Empty `voters` ⇒ every peer votes. Otherwise the voting set is `voters`
        // (intersected with peers), and the rest are learners.
        let voters: BTreeSet<NodeId> = if voters.is_empty() {
            peers.keys().copied().collect()
        } else {
            voters
                .into_iter()
                .filter(|v| peers.contains_key(v))
                .collect()
        };
        if voters.is_empty() {
            return Err(BootstrapError::NoVoters);
        }
        let learners: Vec<NodeId> = peers
            .keys()
            .copied()
            .filter(|id| !voters.contains(id))
            .collect();
        (voters, learners)
    } else {
        // Dynamic joiner: no self-membership to seed; the seed admits + promotes.
        (BTreeSet::new(), Vec::new())
    };

    let config = Arc::new(
        Config {
            heartbeat_interval: 250,
            election_timeout_min: 500,
            election_timeout_max: 1000,
            ..Default::default()
        }
        .validate()?,
    );
    let peers: Peers = Peers::new(peers);

    // Durable Raft log + state machine over the node-local store. The state
    // machine mirrors committed `mesh/trust/*` writes into the live trust set.
    let log = PersistentLogStore::new(durable_kv.clone());
    let log_reader = log.clone();
    let mut sm = PersistentStateMachine::new(durable_kv)
        .await?
        .with_observer(Arc::new(MeshTrustObserver {
            trust: trust.clone(),
        }))
        // Mirror the replicated peer-address directory into the live `Peers` so a
        // member admitted anywhere is dialable on every node (and after a restart).
        .with_observer(Arc::new(MeshAddrObserver {
            peers: peers.clone(),
        }));
    // The leader-side protocol gate's view of the active protocol, kept current by its observer
    // and seeded from durable state (a restart).
    let protocol_view = crate::raft::ProtocolView::default();
    sm = sm.with_observer(Arc::new(crate::raft::ProtocolObserver(
        protocol_view.clone(),
    )));
    // Caller-supplied observers (e.g. daemon-config reload on `daemon/*`) fire on
    // every apply/snapshot alongside the mesh-trust one.
    for observer in extra_observers {
        sm = sm.with_observer(observer);
    }
    // Durable state is authoritative on restart: if a trust set was persisted,
    // hydrate the live set from it (config was only the genesis seed).
    protocol_view.set(crate::raft::parse_protocol(
        sm.get(crate::raft::PROTOCOL_ACTIVE_KEY).await.as_deref(),
    ));
    let durable_keys = sm.list_prefix(crate::mesh::TRUST_PREFIX).await;
    let durable_trust = crate::mesh::trust_from_keys(durable_keys.iter().map(String::as_str));
    if !durable_trust.is_empty() {
        trust.replace_all(durable_trust);
    } else if !genesis {
        // A dynamic joiner adopts its trust into the live set at join but — unlike
        // the founder's `bootstrap` — never persists it, so an early restart before
        // the leader's replication has been flushed would resume with an empty
        // durable trust and fail closed. Persist the adopted set now (durable +
        // flushed) so it survives a restart; replication reconciles it afterward.
        let writes: Vec<(String, Vec<u8>)> = trust
            .snapshot()
            .into_iter()
            .flat_map(|(node, keys)| {
                keys.into_iter()
                    .map(move |key| (crate::mesh::trust_key(node, &key), Vec::new()))
            })
            .collect();
        sm.seed_local(writes).await?;
    }
    // Likewise rehydrate the peer-address directory from durable `mesh/addr/*`, so
    // a dynamically-joined node keeps its routing across restarts with no peer map.
    for key in sm.list_prefix(crate::raft::ADDR_PREFIX).await {
        if let (Some(node), Some(url)) = (
            crate::raft::parse_addr_key(&key),
            sm.get(&key).await.and_then(|v| String::from_utf8(v).ok()),
        ) {
            peers.insert(node, url);
        }
    }
    // The seed to persist at bootstrap (post-hydration ⇒ the config seed on a
    // fresh node; unused on a restart, where bootstrap is a no-op).
    let genesis_trust = trust.snapshot();
    let hubs = Arc::new(StreamHubs::new());

    // Wire the consensus network factory, the leader-forwarder, the stream-fan-out bus, and the
    // node's mesh serving for the selected transport. raft/messaging are transport-agnostic (they
    // take trait objects), so only this block differs between HTTP and overlay QUIC (IU-9). The
    // HTTP transport returns a router the caller serves; the overlay transport builds its QUIC
    // endpoint, serves the mesh itself, and returns an empty router.
    let (raft, forward, bus, router, prober): TransportParts = match transport {
        MeshTransport::Http => {
            let raft = Raft::new(
                node_id,
                config,
                HttpNetworkFactory::new(peers.clone(), mesh_clients.clone()),
                log,
                sm.clone(),
            )
            .await?;
            // Leader forwarding over the mesh, with this node's cluster-write capability so the
            // leader admits its forwards.
            let forward: Arc<dyn Forwarder> = Arc::new(
                HttpForwarder::new(raft.clone(), peers.clone(), mesh_clients.clone())
                    .with_capability(cluster_write_capability)
                    .with_protocol_view(protocol_view.clone()),
            );
            let bus: Arc<dyn StreamBus> = Arc::new(
                HttpStreamBus::new(node_id, hubs.clone(), peers.clone(), mesh_clients.clone())
                    .with_protocol_view(protocol_view.clone()),
            );
            // The node's mesh router: consensus RPCs + client-write + stream relay.
            let router = raft_router(raft.clone())
                .layer(axum::Extension(protocol_view.clone()))
                .merge(stream_router(hubs.clone()));
            let prober: Arc<dyn crate::protocol::ProtocolProber> = Arc::new(
                crate::http::HttpProtocolProber::new(peers.clone(), mesh_clients.clone()),
            );
            (raft, forward, bus, router, prober)
        }
        #[cfg(feature = "overlay")]
        MeshTransport::Overlay { bind, write_authz } => {
            // One QUIC endpoint (its socket both accepts and dials), built from this node's mesh
            // identity + live trust set — the same RFC-7250 raw-public-key mutual auth as HTTP.
            let endpoint = boatramp_overlay::mesh_endpoint(&mesh, bind)
                .map_err(|e| BootstrapError::MeshTransport(e.to_string()))?;
            let overlay_mesh = Arc::new(OverlayMesh::new(
                endpoint.clone(),
                mesh.clone(),
                peers.clone(),
            ));
            let raft = Raft::new(
                node_id,
                config,
                OverlayNetworkFactory::new(overlay_mesh.clone()),
                log,
                sm.clone(),
            )
            .await?;
            let forward: Arc<dyn Forwarder> = Arc::new(
                OverlayForwarder::new(raft.clone(), overlay_mesh.clone(), peers.clone())
                    .with_capability(cluster_write_capability)
                    .with_protocol_view(protocol_view.clone()),
            );
            let prober: Arc<dyn crate::protocol::ProtocolProber> = Arc::new(
                crate::overlay::OverlayProtocolProber::new(overlay_mesh.clone()),
            );
            let bus: Arc<dyn StreamBus> = Arc::new(
                OverlayStreamBus::new(node_id, hubs.clone(), peers.clone(), overlay_mesh)
                    .with_protocol_view(protocol_view.clone()),
            );
            // Serve the mesh ourselves over the QUIC endpoint; the caller must not serve the
            // (empty) router — the overlay has no axum surface.
            serve_mesh_gated(
                endpoint,
                raft.clone(),
                hubs.clone(),
                write_authz,
                Some(protocol_view.clone()),
            );
            (raft, forward, bus, axum::Router::new(), prober)
        }
    };

    // Control-plane KvStore facade (writes→leader, reads→local durable state).
    let kv = Arc::new(RaftKv::new(forward.clone(), Arc::new(sm.clone())));
    // The cluster protocol gate: advertise this binary's protocol and, on the leader, raise the
    // active one once every node supports it. Runs until the Raft handle shuts down.
    let protocol =
        crate::protocol::ProtocolGate::new(node_id, raft.clone(), kv.clone()).with_prober(prober);
    protocol.clone().spawn();

    // Messaging coordinator over the shared fan-out bus + hubs.
    let messaging = Arc::new(RaftMessaging::new(
        storage,
        forward,
        Arc::new(sm),
        node_id,
        hubs.clone(),
        bus,
    ));

    Ok(ClusterNode {
        node_id,
        raft,
        kv,
        messaging,
        router,
        voters,
        learners,
        genesis_trust,
        mesh,
        peers,
        protocol,
        log_reader,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::{MeshIdentity, MeshTls, TrustSet};
    use boatramp_core::kv::MemoryKv;
    use boatramp_core::messaging::Messaging;
    use boatramp_core::{ByteStream, GetObject, ObjectMeta, PutMeta, StorageError};
    use futures::StreamExt;
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    /// `n` mutually-trusting mesh identities → per-node `MeshTls`, keyed by id.
    fn mesh_cluster(n: u64) -> BTreeMap<NodeId, Arc<MeshTls>> {
        let ids: BTreeMap<NodeId, Arc<MeshIdentity>> = (1..=n)
            .map(|i| (i, Arc::new(MeshIdentity::generate().unwrap())))
            .collect();
        let trust = TrustSet::from_map(
            ids.iter()
                .map(|(k, v)| (*k, v.public_key().to_vec()))
                .collect(),
        );
        ids.into_iter()
            .map(|(id, identity)| (id, Arc::new(MeshTls::new(identity, trust.clone()))))
            .collect()
    }

    /// Bind an ephemeral localhost listener; return it + its `https://` peer URL.
    fn mesh_listener() -> (std::net::TcpListener, String) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        (listener, url)
    }

    /// Serve `router` on a pre-bound listener over the node's mutual-TLS config.
    fn serve_over_tls(listener: std::net::TcpListener, router: axum::Router, mesh: &Arc<MeshTls>) {
        let config =
            axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(mesh.server().unwrap()));
        tokio::spawn(async move {
            let server = axum_server::from_tcp_rustls(listener, config).expect("mesh listener");
            let _ = server.serve(router.into_make_service()).await;
        });
    }

    /// Minimal shared in-memory blob store for message payloads.
    #[derive(Default)]
    struct MemStorage {
        objects: StdMutex<HashMap<String, Vec<u8>>>,
    }

    #[async_trait::async_trait]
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
            self.objects.lock().unwrap().insert(key.to_string(), buf);
            Ok(ObjectMeta {
                key: key.to_string(),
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

    /// The whole assembled stack over a real localhost HTTP mesh: build N nodes,
    /// serve their routers, bootstrap, and exercise the serving facades end to
    /// end — a control-plane write via a follower's `RaftKv` (forwarded over the
    /// mesh, read back everywhere) and a published message consumed via
    /// `RaftMessaging`, plus a stream event fanned across nodes.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn assembled_cluster_serves_kv_messaging_and_streams() {
        // Three mutually-trusting mesh identities; bind TLS listeners + directory.
        let tls = mesh_cluster(3);
        let mut listeners = Vec::new();
        let mut peers = BTreeMap::new();
        for id in 1..=3u64 {
            let (listener, url) = mesh_listener();
            peers.insert(id, url);
            listeners.push((id, listener));
        }
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());

        // Assemble + serve each node over mutual TLS.
        let mut nodes = BTreeMap::new();
        for (id, listener) in listeners {
            let node = build_node(ClusterParams {
                node_id: id,
                peers: peers.clone(),
                voters: BTreeSet::new(), // empty ⇒ all peers vote
                durable_kv: Arc::new(MemoryKv::new()),
                storage: storage.clone(),
                mesh: tls[&id].clone(),
                cluster_write_capability: None,
                extra_observers: Vec::new(),
                transport: MeshTransport::Http,
            })
            .await
            .unwrap();
            serve_over_tls(listener, node.router.clone(), &tls[&id]);
            nodes.insert(id, node);
        }

        // Bootstrap once and wait for a leader.
        nodes[&1].bootstrap().await.unwrap();
        nodes[&1]
            .raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(|m| m.current_leader.is_some(), "leader elected")
            .await
            .unwrap();
        let leader = nodes[&1].raft.metrics().borrow().current_leader.unwrap();
        let follower = (1..=3u64).find(|id| *id != leader).unwrap();

        // Control-plane write via a follower's KvStore — forwarded over the mesh.
        nodes[&follower]
            .kv
            .put("current/blog", b"deployed".to_vec())
            .await
            .unwrap();
        // Readable from the leader's local applied state (converges quickly).
        nodes[&leader]
            .raft
            .wait(Some(Duration::from_secs(15)))
            .applied_index_at_least(Some(2), "kv write applied")
            .await
            .unwrap();
        assert_eq!(
            nodes[&leader]
                .kv
                .get("current/blog")
                .await
                .unwrap()
                .as_deref(),
            Some(b"deployed".as_slice())
        );

        // Messaging: subscribe on one node, publish on another (stream fan-out
        // crosses the mesh); and a durable publish/claim round-trip.
        let mut sub = nodes[&2].messaging.subscribe("events", None);
        nodes[&follower]
            .messaging
            .publish("events", b"hello")
            .await
            .unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(20), sub.next())
            .await
            .expect("stream event should arrive over the mesh")
            .expect("stream live");
        assert_eq!(&ev.payload[..], b"hello");

        // An ephemeral publish crosses the real mesh too, once the cluster has raised its wire
        // protocol to 2 (the relay keeps ephemeral events local below it): relayed under the empty
        // id (so the receiving node keeps it out of its resume ring) with the compact payload. The
        // publishing node has no subscriber of its own here, so its count is 0. Retried until the
        // raise lands — generous, so a contended run only waits longer.
        let mut ev = None;
        for _ in 0..600 {
            assert_eq!(
                nodes[&3]
                    .messaging
                    .publish_ephemeral("events", b"typing")
                    .await
                    .unwrap(),
                0
            );
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(100), sub.next()).await
            {
                ev = Some(got);
                break;
            }
        }
        let ev = ev.expect("an ephemeral event should arrive over the mesh at protocol 2");
        assert_eq!(&ev.payload[..], b"typing");
        assert!(ev.is_ephemeral());
        // Drain any retries' copies still in flight before the durable checks below.
        while tokio::time::timeout(Duration::from_millis(200), sub.next())
            .await
            .is_ok()
        {}

        // Durable consumer path: publish, then claim from any node (the claim is
        // a leader proposal forwarded over the mesh).
        nodes[&follower]
            .messaging
            .publish("orders", b"order-1")
            .await
            .unwrap();
        let mut delivered = None;
        // Widened 0..20 (1s) → 0..600 (30s): a durable publish/claim round-trip is a forwarded
        // leader proposal and lags under contention on the shared lean lane.
        for _ in 0..600 {
            let batch = nodes[&2]
                .messaging
                .claim("orders", Duration::from_secs(30), 10, 5)
                .await
                .unwrap();
            if let Some(m) = batch.into_iter().next() {
                delivered = Some(m);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let m = delivered.expect("message claimed");
        assert_eq!(m.payload, b"order-1");
        nodes[&2].messaging.ack(&m).await.unwrap();

        for (_, node) in nodes {
            node.raft.shutdown().await.unwrap();
        }
    }

    /// Multi-region prerequisite: a **learner** node replicates the log and
    /// serves local reads but does **not** vote. Voters {1,2,3} + learner {4}
    /// over a real localhost mesh: a write replicates to the learner (local
    /// `RaftKv` read), the learner is not in the voter set, and killing a voter
    /// still re-elects among the voters (the learner can't be leader).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn learner_replicates_reads_but_does_not_vote() {
        let tls = mesh_cluster(4);
        let mut listeners = Vec::new();
        let mut peers = BTreeMap::new();
        for id in 1..=4u64 {
            let (listener, url) = mesh_listener();
            peers.insert(id, url);
            listeners.push((id, listener));
        }
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let voters: BTreeSet<NodeId> = [1, 2, 3].into_iter().collect();

        let mut nodes = BTreeMap::new();
        for (id, listener) in listeners {
            let node = build_node(ClusterParams {
                node_id: id,
                peers: peers.clone(),
                voters: voters.clone(),
                durable_kv: Arc::new(MemoryKv::new()),
                storage: storage.clone(),
                mesh: tls[&id].clone(),
                cluster_write_capability: None,
                extra_observers: Vec::new(),
                transport: MeshTransport::Http,
            })
            .await
            .unwrap();
            serve_over_tls(listener, node.router.clone(), &tls[&id]);
            nodes.insert(id, node);
        }

        nodes[&1].bootstrap().await.unwrap();
        nodes[&1]
            .raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(|m| m.current_leader.is_some(), "leader elected")
            .await
            .unwrap();

        // The voter set is exactly {1,2,3}; the learner (4) is not a voter.
        let voter_ids: BTreeSet<NodeId> = nodes[&1]
            .raft
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .voter_ids()
            .collect();
        assert_eq!(voter_ids, voters, "learner must not be a voter");

        // A control-plane write replicates to the learner's local applied state.
        let leader = nodes[&1].raft.metrics().borrow().current_leader.unwrap();
        nodes[&leader]
            .kv
            .put("current/blog", b"replicated".to_vec())
            .await
            .unwrap();
        // Wait the learner up to the leader's last index (membership-change
        // entries from bootstrap shift the write past a fixed index).
        let target = nodes[&leader].raft.metrics().borrow().last_log_index;
        nodes[&4]
            .raft
            .wait(Some(Duration::from_secs(15)))
            .applied_index_at_least(target, "learner caught up")
            .await
            .unwrap();
        assert_eq!(
            nodes[&4].kv.get("current/blog").await.unwrap().as_deref(),
            Some(b"replicated".as_slice()),
            "learner serves the replicated read locally"
        );
        assert!(!nodes[&4].is_leader(), "a learner is never the leader");

        for (_, node) in nodes {
            node.raft.shutdown().await.unwrap();
        }
    }

    /// The trust set is durable and hydrates on restart: bootstrap persists the
    /// genesis seed to replicated KV; a runtime trust
    /// write (as a join/rotation would make) is mirrored into the live set by the
    /// apply observer; and a cold restart — a fresh node over the same durable
    /// store, seeded from a config that trusts only node 1 — rehydrates the whole
    /// set from durable state, so the runtime-added node survives with no config
    /// edit and durable state (not config) is the authority.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn trust_set_persists_and_rehydrates_across_restart() {
        let id1 = Arc::new(MeshIdentity::generate().unwrap());
        let key2 = MeshIdentity::generate().unwrap().public_key().to_vec();
        let durable: Arc<dyn KvStore> = Arc::new(MemoryKv::new());
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());

        // Boot node 1 (sole voter) with a genesis seed trusting only itself.
        let (listener, url) = mesh_listener();
        let trust1 = TrustSet::from_map(BTreeMap::from([(1u64, id1.public_key().to_vec())]));
        let mesh1 = Arc::new(MeshTls::new(id1.clone(), trust1.clone()));
        let node = build_node(ClusterParams {
            node_id: 1,
            peers: BTreeMap::from([(1u64, url)]),
            voters: BTreeSet::new(),
            durable_kv: durable.clone(),
            storage: storage.clone(),
            mesh: mesh1.clone(),
            cluster_write_capability: None,
            extra_observers: Vec::new(),
            transport: MeshTransport::Http,
        })
        .await
        .unwrap();
        serve_over_tls(listener, node.router.clone(), &mesh1);
        node.bootstrap().await.unwrap();
        node.raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(|m| m.current_leader == Some(1), "leader elected")
            .await
            .unwrap();

        // A runtime trust write, committed through the replicated KV. The apply
        // observer mirrors it into the live set the TLS verifiers read.
        node.kv
            .put(&crate::mesh::trust_key(2, &key2), Vec::new())
            .await
            .unwrap();
        assert!(
            trust1.contains(2, &key2),
            "the apply observer must mirror a committed trust write into the live set"
        );
        node.raft.shutdown().await.unwrap();
        drop(node);

        // "Restart": a fresh node over the SAME durable store, seeded from a
        // config that trusts only node 1. Durable state must win.
        let (listener2, url2) = mesh_listener();
        let trust1b = TrustSet::from_map(BTreeMap::from([(1u64, id1.public_key().to_vec())]));
        let mesh1b = Arc::new(MeshTls::new(id1.clone(), trust1b.clone()));
        let node2 = build_node(ClusterParams {
            node_id: 1,
            peers: BTreeMap::from([(1u64, url2)]),
            voters: BTreeSet::new(),
            durable_kv: durable.clone(),
            storage,
            mesh: mesh1b.clone(),
            cluster_write_capability: None,
            extra_observers: Vec::new(),
            transport: MeshTransport::Http,
        })
        .await
        .unwrap();
        let _ = listener2; // built but unused: we only assert the hydrated set.
        assert!(
            trust1b.contains(1, id1.public_key()),
            "the genesis key must survive the restart"
        );
        assert!(
            trust1b.contains(2, &key2),
            "the runtime-added key must rehydrate from durable state, not config"
        );
        node2.raft.shutdown().await.unwrap();
    }

    /// A verified join admits a node cluster-wide and is single-use: the leader's
    /// `admit` proposes a `MeshAdmit` that trusts the joiner's
    /// key on **every** node (each has its own trust set, updated by its own apply
    /// observer as the entry replicates) and adds it as a learner; replaying the
    /// same token admits nothing.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn join_admission_trusts_the_node_mesh_wide_and_is_single_use() {
        // Three running nodes with *separate* trust sets, all seeded to trust
        // each other; a fourth identity is the joiner (not yet trusted anywhere).
        let ids: BTreeMap<NodeId, Arc<MeshIdentity>> = (1..=3)
            .map(|i| (i, Arc::new(MeshIdentity::generate().unwrap())))
            .collect();
        let genesis: BTreeMap<NodeId, Vec<u8>> = ids
            .iter()
            .map(|(k, v)| (*k, v.public_key().to_vec()))
            .collect();
        let trusts: BTreeMap<NodeId, TrustSet> = ids
            .keys()
            .map(|k| (*k, TrustSet::from_map(genesis.clone())))
            .collect();
        let joiner = MeshIdentity::generate().unwrap();
        let joiner_hex = joiner.public_key_hex();
        // The joiner's Raft id is derived from its mesh key (self-identity), not
        // assigned — every trust/membership check keys on that derived id.
        let joiner_id = crate::raft::derive_node_id(joiner.public_key());

        let mut listeners = Vec::new();
        let mut peers = BTreeMap::new();
        for id in 1..=3u64 {
            let (listener, url) = mesh_listener();
            peers.insert(id, url);
            listeners.push((id, listener));
        }
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());

        let mut nodes = BTreeMap::new();
        for (id, listener) in listeners {
            let mesh = Arc::new(MeshTls::new(ids[&id].clone(), trusts[&id].clone()));
            let node = build_node(ClusterParams {
                node_id: id,
                peers: peers.clone(),
                voters: BTreeSet::new(), // 1,2,3 all vote
                durable_kv: Arc::new(MemoryKv::new()),
                storage: storage.clone(),
                mesh: mesh.clone(),
                cluster_write_capability: None,
                extra_observers: Vec::new(),
                transport: MeshTransport::Http,
            })
            .await
            .unwrap();
            serve_over_tls(listener, node.router.clone(), &mesh);
            nodes.insert(id, node);
        }

        nodes[&1].bootstrap().await.unwrap();
        nodes[&1]
            .raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(|m| m.current_leader.is_some(), "leader elected")
            .await
            .unwrap();
        let leader = nodes[&1].raft.metrics().borrow().current_leader.unwrap();

        // No node trusts the joiner yet.
        for id in 1..=3u64 {
            assert!(!trusts[&id].contains(joiner_id, joiner.public_key()));
        }

        // The nodes' own gate tasks raise the cluster protocol once all three advertise it.
        let mut active = 0;
        for _ in 0..600 {
            active = nodes[&leader].kv.active_protocol().await;
            if active == crate::raft::PROTOCOL {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            active,
            crate::raft::PROTOCOL,
            "the gate raises the protocol"
        );

        // A joiner whose binary predates the protocol is refused — and the refusal does NOT
        // spend the token (the same token admits the upgraded joiner below).
        let refused = nodes[&leader]
            .admit(&joiner_hex, "jti-join-1", None, 0)
            .await;
        assert!(
            matches!(
                refused,
                Err(BootstrapError::ProtocolTooOld {
                    joiner: 0,
                    required: crate::raft::PROTOCOL,
                    ..
                })
            ),
            "an old joiner is refused after the flip: {refused:?}"
        );

        // The leader admits the joiner from a (pretend-verified) token handle.
        let admitted = nodes[&leader]
            .admit(&joiner_hex, "jti-join-1", None, crate::raft::PROTOCOL)
            .await
            .unwrap();
        // Its protocol is on record before it receives entries.
        {
            use boatramp_core::kv::KvStore;
            assert!(
                nodes[&leader]
                    .kv
                    .get(&crate::raft::protocol_node_key(joiner_id))
                    .await
                    .unwrap()
                    .is_some()
            );
        }
        assert_eq!(
            admitted,
            crate::raft::AdmitOutcome::Admitted,
            "a fresh token must admit the node"
        );

        // The trust replicates to every node's own live set (their observers
        // mirror the committed MeshAdmit).
        for id in 1..=3u64 {
            let trust = &trusts[&id];
            let mut ok = false;
            // Widened 0..100 (5s) → 0..600 (30s) for the shared lean lane.
            for _ in 0..600 {
                if trust.contains(joiner_id, joiner.public_key()) {
                    ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                ok,
                "node {id} must trust the joiner mesh-wide after admission"
            );
        }

        // The joiner is now a known member (learner) on the leader.
        assert!(
            nodes[&leader].is_member(joiner_id),
            "the admitted node must be added to membership"
        );

        // Single-use: replaying the same token admits nothing.
        let replay = nodes[&leader]
            .admit(&joiner_hex, "jti-join-1", None, crate::raft::PROTOCOL)
            .await
            .unwrap();
        assert_eq!(
            replay,
            crate::raft::AdmitOutcome::Spent,
            "a replayed join token must be refused"
        );

        for (_, node) in nodes {
            node.raft.shutdown().await.unwrap();
        }
    }

    /// GATE — the downgrade drain. On a real 3-node cluster whose gate raised the protocol, a
    /// conditional write goes as a `Txn`; after the operator pins protocol 0, `compact` on every
    /// node snapshots + purges its log until nothing a v0.78 binary can't decode is left — and
    /// writers no longer emit `Txn` (the next conditional write takes the fallback path).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn downgrade_drain_leaves_no_undecodable_entry_in_any_log() {
        use boatramp_core::kv::{Guard, KvStore, WriteOp as KvWriteOp};
        let meshes = mesh_cluster(3);
        let mut listeners = Vec::new();
        let mut peers = BTreeMap::new();
        for id in 1..=3u64 {
            let (listener, url) = mesh_listener();
            peers.insert(id, url);
            listeners.push((id, listener));
        }
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let mut nodes = BTreeMap::new();
        for (id, listener) in listeners {
            let node = build_node(ClusterParams {
                node_id: id,
                peers: peers.clone(),
                voters: BTreeSet::new(),
                durable_kv: Arc::new(MemoryKv::new()),
                storage: storage.clone(),
                mesh: meshes[&id].clone(),
                cluster_write_capability: None,
                extra_observers: Vec::new(),
                transport: MeshTransport::Http,
            })
            .await
            .unwrap();
            serve_over_tls(listener, node.router.clone(), &meshes[&id]);
            nodes.insert(id, node);
        }
        nodes[&1].bootstrap().await.unwrap();
        let mut leader = None;
        for _ in 0..600 {
            leader = nodes[&1].raft.metrics().borrow().current_leader;
            if let Some(l) = leader
                && nodes[&l].kv.active_protocol().await == crate::raft::PROTOCOL
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let leader = leader.unwrap();
        assert_eq!(
            nodes[&leader].kv.active_protocol().await,
            crate::raft::PROTOCOL
        );

        let kv = nodes[&leader].kv.clone();
        kv.put("rev", b"1".to_vec()).await.unwrap();
        assert!(
            kv.write_batch_if(
                &[Guard::new("rev", Some(b"1".to_vec()))],
                vec![KvWriteOp::Put("rev".into(), b"2".to_vec())],
            )
            .await
            .unwrap()
        );

        // Before the pin, compact refuses to call any node ready.
        let early = nodes[&leader].compact_for_downgrade().await.unwrap();
        assert!(
            !early.ready && early.active == crate::raft::PROTOCOL,
            "{early:?}"
        );

        let pinned = nodes[&leader].protocol.pin(Some(0)).await.unwrap();
        assert_eq!(pinned.active, 0);
        for id in 1..=3u64 {
            let mut report = None;
            for _ in 0..20 {
                let r = nodes[&id].compact_for_downgrade().await.unwrap();
                let ready = r.ready;
                report = Some(r);
                if ready {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let report = report.unwrap();
            assert!(report.ready, "node {id}: {report:?}");
            assert_eq!(report.undecodable_entries, 0);
        }

        // Leader-side gate: a proposer that skips its own check (here: a raw `Txn` proposal, from a
        // follower and from the leader itself) is refused before anything is appended — the write
        // doesn't apply and every log stays decodable.
        let follower = (1..=3u64).find(|id| *id != leader).unwrap();
        for id in [follower, leader] {
            let resp = nodes[&id]
                .kv
                .propose_with_response(crate::raft::WriteOp::Txn {
                    guards: Vec::new(),
                    ops: vec![crate::raft::TxnOp::Put {
                        key: format!("bypass/{id}"),
                        value: b"1".to_vec(),
                    }],
                })
                .await
                .unwrap();
            assert_eq!(
                resp,
                crate::raft::WriteResponse::ProtocolRefused {
                    required: 1,
                    active: 0
                },
                "node {id}: a Txn after the pin is refused before it is appended"
            );
            assert_eq!(
                kv.get_fresh(&format!("bypass/{id}")).await.unwrap(),
                None,
                "node {id}: the refused Txn never applied"
            );
        }
        for id in 1..=3u64 {
            let report = nodes[&id].compact_for_downgrade().await.unwrap();
            assert!(report.ready, "node {id} after refused raw Txns: {report:?}");
        }

        // Writers stopped emitting Txn: a conditional write now leaves every log decodable.
        assert!(
            kv.write_batch_if(
                &[Guard::new("rev", Some(b"2".to_vec()))],
                vec![KvWriteOp::Put("rev".into(), b"3".to_vec())],
            )
            .await
            .unwrap()
        );
        for id in 1..=3u64 {
            let report = nodes[&id].compact_for_downgrade().await.unwrap();
            assert!(report.ready, "node {id} after a pinned write: {report:?}");
        }

        for (_, node) in nodes {
            node.raft.shutdown().await.unwrap();
        }
    }

    /// A 3-node real mesh cluster whose gate has raised the protocol (so conditional batches go as
    /// one `Txn`), with a `DeployStore` per node over its own `RaftKv` — three control planes, three
    /// claim locks, one replicated store.
    async fn site_cluster() -> (
        BTreeMap<NodeId, ClusterNode>,
        BTreeMap<NodeId, boatramp_core::deploy::DeployStore>,
    ) {
        let meshes = mesh_cluster(3);
        let mut listeners = Vec::new();
        let mut peers = BTreeMap::new();
        for id in 1..=3u64 {
            let (listener, url) = mesh_listener();
            peers.insert(id, url);
            listeners.push((id, listener));
        }
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());
        let mut nodes = BTreeMap::new();
        for (id, listener) in listeners {
            let node = build_node(ClusterParams {
                node_id: id,
                peers: peers.clone(),
                voters: BTreeSet::new(),
                durable_kv: Arc::new(MemoryKv::new()),
                storage: storage.clone(),
                mesh: meshes[&id].clone(),
                cluster_write_capability: None,
                extra_observers: Vec::new(),
                transport: MeshTransport::Http,
            })
            .await
            .unwrap();
            serve_over_tls(listener, node.router.clone(), &meshes[&id]);
            nodes.insert(id, node);
        }
        nodes[&1].bootstrap().await.unwrap();
        for id in 1..=3u64 {
            let mut active = 0;
            for _ in 0..600 {
                active = nodes[&id].kv.active_protocol().await;
                if active == crate::raft::PROTOCOL {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(
                active,
                crate::raft::PROTOCOL,
                "node {id} sees the raised protocol"
            );
        }
        let stores = nodes
            .iter()
            .map(|(id, node)| {
                let kv: Arc<dyn boatramp_core::kv::KvStore> = node.kv.clone();
                (
                    *id,
                    boatramp_core::deploy::DeployStore::new(storage.clone(), kv),
                )
            })
            .collect();
        (nodes, stores)
    }

    /// GATE — on a real 3-node raft cluster, concurrent read-modify-write site-config edits from
    /// every node (each its own control plane) are never lost: each edit is one guarded `Txn`, and a
    /// lost guard recomputes from the newer config. And three nodes holding the same `If-Match` tag
    /// race: exactly one commits.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn site_config_edits_from_every_node_are_never_lost() {
        use boatramp_core::DeployError;
        use boatramp_core::config::SiteConfig;
        use boatramp_core::deploy::site_config_etag;
        use boatramp_core::project::ProjectRef;
        let (nodes, stores) = site_cluster().await;
        let project = ProjectRef::DEFAULT;
        stores[&1]
            .set_site_config(project, "web", &SiteConfig::default())
            .await
            .unwrap();
        let edits = (1..=3u64).map(|id| {
            let store = stores[&id].clone();
            async move {
                for k in 0..4 {
                    store
                        .update_handlers_egress_overlay(
                            project,
                            "web",
                            &format!("n{id}-{k}"),
                            vec![format!("h{id}-{k}.example")],
                        )
                        .await
                        .unwrap();
                }
            }
        });
        futures::future::join_all(edits).await;
        for id in 1..=3u64 {
            let mut count = 0;
            for _ in 0..200 {
                let cfg = stores[&id]
                    .get_site_config(project, "web")
                    .await
                    .unwrap()
                    .unwrap_or_default();
                count = cfg.handlers.map_or(0, |h| h.egress_allow.len());
                if count == 12 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert_eq!(count, 12, "node {id}: every edit from every node survives");
        }

        // The same tag, three nodes, one winner.
        let (current, revision) = stores[&1]
            .site_config_and_revision(project, "web")
            .await
            .unwrap();
        let tag = site_config_etag(&current.clone().unwrap_or_default(), &revision);
        for id in 2..=3u64 {
            for _ in 0..200 {
                let (_, r) = stores[&id]
                    .site_config_and_revision(project, "web")
                    .await
                    .unwrap();
                if r == revision {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        let puts = (1..=3u64).map(|id| {
            let store = stores[&id].clone();
            let tag = tag.clone();
            let mut config = current.clone().unwrap_or_default();
            config.access.trusted_proxies = vec![format!("10.{id}.0.0/16")];
            async move {
                let egress = config
                    .handlers
                    .as_ref()
                    .map(|h| h.egress_allow.clone())
                    .unwrap_or_default();
                store
                    .set_site_config_cooperative_if_match(project, "web", &config, &egress, &tag)
                    .await
            }
        });
        let results = futures::future::join_all(puts).await;
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "exactly one If-Match writer commits: {results:?}"
        );
        assert!(
            results
                .iter()
                .all(|r| r.is_ok() || matches!(r, Err(DeployError::PreconditionFailed(_)))),
            "the losers get 412: {results:?}"
        );

        for (_, node) in nodes {
            node.raft.shutdown().await.unwrap();
        }
    }

    /// **Dynamic join, end-to-end, with no peer map.** A founder comes up alone
    /// (`cluster init`), then a *fresh* node — built in joiner mode (its own id is
    /// NOT in its peer directory) — is admitted by the founder and replicates the
    /// founder's writes. This is the CJ-3 conformance: two nodes form a cluster
    /// with no static genesis, the joiner learning its membership from the leader.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dynamic_join_forms_a_cluster_with_no_peer_map() {
        // The founder: a single genesis node (id 1, self-listed) that bootstraps.
        let id1 = Arc::new(MeshIdentity::generate().unwrap());
        let trust1 = TrustSet::from_map(BTreeMap::from([(1u64, id1.public_key().to_vec())]));
        let mesh1 = Arc::new(MeshTls::new(id1.clone(), trust1.clone()));
        let (listener1, url1) = mesh_listener();
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());

        let node1 = build_node(ClusterParams {
            node_id: 1,
            peers: BTreeMap::from([(1u64, url1.clone())]),
            voters: BTreeSet::new(),
            durable_kv: Arc::new(MemoryKv::new()),
            storage: storage.clone(),
            mesh: mesh1.clone(),
            cluster_write_capability: None,
            extra_observers: Vec::new(),
            transport: MeshTransport::Http,
        })
        .await
        .unwrap();
        serve_over_tls(listener1, node1.router.clone(), &mesh1);
        node1.bootstrap().await.unwrap();
        node1
            .raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(|m| m.current_leader == Some(1), "founder leads")
            .await
            .unwrap();

        // The joiner: a fresh identity whose id is DERIVED from its key. It knows
        // only the founder (seed) — its own id is not in its peer directory, so it
        // comes up in joiner mode (empty membership, no bootstrap). It trusts the
        // founder (the adopted member) so it can accept the leader's replication.
        let id2 = Arc::new(MeshIdentity::generate().unwrap());
        let node2_id = crate::raft::derive_node_id(id2.public_key());
        let trust2 = TrustSet::from_map(BTreeMap::from([(1u64, id1.public_key().to_vec())]));
        let mesh2 = Arc::new(MeshTls::new(id2.clone(), trust2));
        let (listener2, url2) = mesh_listener();
        let node2 = build_node(ClusterParams {
            node_id: node2_id,
            peers: BTreeMap::from([(1u64, url1.clone())]), // seed only — NOT self
            voters: BTreeSet::new(),
            durable_kv: Arc::new(MemoryKv::new()),
            storage: storage.clone(),
            mesh: mesh2.clone(),
            cluster_write_capability: None,
            extra_observers: Vec::new(),
            transport: MeshTransport::Http,
        })
        .await
        .unwrap();
        serve_over_tls(listener2, node2.router.clone(), &mesh2);

        // The founder admits the joiner (verified elsewhere): it trusts the key
        // mesh-wide, records the joiner's address so it can replicate to it, and
        // adds it as a learner.
        let admitted = node1
            .admit(
                &id2.public_key_hex(),
                "jti-dyn-join",
                Some(&url2),
                crate::raft::PROTOCOL,
            )
            .await
            .unwrap();
        assert_eq!(admitted, crate::raft::AdmitOutcome::Admitted);

        // The joiner becomes a known member on the leader.
        let mut is_member = false;
        // Widened 0..100 (5s) → 0..600 (30s) for the shared lean lane.
        for _ in 0..600 {
            if node1.is_member(node2_id) {
                is_member = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            is_member,
            "the joiner must be added to the leader's membership"
        );

        // A write on the leader replicates to the joiner (its local read sees it)
        // — proof the joiner caught up with no static peer map.
        node1
            .kv
            .put("dyn/join/key", b"replicated".to_vec())
            .await
            .unwrap();
        let mut saw = false;
        // Widened 0..100 (5s) → 0..600 (30s) for the shared lean lane.
        for _ in 0..600 {
            if node2.kv.get("dyn/join/key").await.unwrap().as_deref()
                == Some(b"replicated".as_slice())
            {
                saw = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            saw,
            "the write must replicate to the dynamically-joined node"
        );

        // The joiner learned to trust its own key + the founder from the log.
        // Widened 0..100 (5s) → 0..600 (30s) for the shared lean lane.
        for _ in 0..600 {
            if node2.mesh.trust().contains(node2_id, id2.public_key()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            node2.mesh.trust().contains(node2_id, id2.public_key()),
            "the joiner adopts its own admitted trust from replication"
        );

        // The leader recorded the joiner's advertised address immediately.
        assert_eq!(
            node1.peer_addrs().get(&node2_id).map(String::as_str),
            Some(url2.as_str())
        );
        // …and the joiner learns the founder's address from the replicated
        // directory (`mesh/addr/*`), not just the join response — so routing is
        // durable, not a one-shot seed.
        node1.advertise_addr(&url1).await.unwrap();
        let mut learned = false;
        // Widened 0..100 (5s) → 0..600 (30s) for the shared lean lane.
        for _ in 0..600 {
            if node2.peer_addrs().get(&1).map(String::as_str) == Some(url1.as_str()) {
                learned = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            learned,
            "the joiner learns member addresses from replication"
        );

        node1.raft.shutdown().await.unwrap();
        node2.raft.shutdown().await.unwrap();
    }

    /// `ClusterNode::rotate_key` is make-before-break: after node
    /// 1 rotates, it presents `K_new`, every node trusts `K_new` and no longer
    /// trusts `K_old` (retired), and the cluster still replicates through the
    /// rotated node. The `K_old`→`K_new` overlap (both keys accepted, no
    /// rejection window) is proven at the transport layer by the mesh
    /// `rotation_window_accepts_both_keys_then_retires_the_old` test.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rotate_key_makes_before_breaking() {
        let ids: BTreeMap<NodeId, Arc<MeshIdentity>> = (1..=2)
            .map(|i| (i, Arc::new(MeshIdentity::generate().unwrap())))
            .collect();
        let genesis: BTreeMap<NodeId, Vec<u8>> = ids
            .iter()
            .map(|(k, v)| (*k, v.public_key().to_vec()))
            .collect();
        let trusts: BTreeMap<NodeId, TrustSet> = ids
            .keys()
            .map(|k| (*k, TrustSet::from_map(genesis.clone())))
            .collect();

        let mut listeners = Vec::new();
        let mut peers = BTreeMap::new();
        for id in 1..=2u64 {
            let (listener, url) = mesh_listener();
            peers.insert(id, url);
            listeners.push((id, listener));
        }
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());

        let mut nodes = BTreeMap::new();
        let mut mesh_handles = BTreeMap::new();
        for (id, listener) in listeners {
            let mesh = Arc::new(MeshTls::new(ids[&id].clone(), trusts[&id].clone()));
            mesh_handles.insert(id, mesh.clone());
            let node = build_node(ClusterParams {
                node_id: id,
                peers: peers.clone(),
                voters: BTreeSet::new(),
                durable_kv: Arc::new(MemoryKv::new()),
                storage: storage.clone(),
                mesh: mesh.clone(),
                cluster_write_capability: None,
                extra_observers: Vec::new(),
                transport: MeshTransport::Http,
            })
            .await
            .unwrap();
            serve_over_tls(listener, node.router.clone(), &mesh);
            nodes.insert(id, node);
        }

        nodes[&1].bootstrap().await.unwrap();
        nodes[&1]
            .raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(|m| m.current_leader.is_some(), "leader elected")
            .await
            .unwrap();

        let k_old = ids[&1].public_key().to_vec();
        // Rotate node 1's key (short propagation wait for the test).
        let k_new = nodes[&1]
            .rotate_key(Duration::from_millis(300))
            .await
            .unwrap();
        assert_ne!(k_new, k_old, "rotation must mint a fresh key");
        assert_eq!(
            mesh_handles[&1].public_key(),
            k_new,
            "node 1 must now present K_new"
        );

        // Make-before-break completed cluster-wide: every node trusts K_new and
        // has retired K_old.
        for id in 1..=2u64 {
            let trust = &trusts[&id];
            let mut ok = false;
            // Widened 0..100 (5s) → 0..600 (30s) for the shared lean lane.
            for _ in 0..600 {
                if trust.contains(1, &k_new) && !trust.contains(1, &k_old) {
                    ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                ok,
                "node {id} must trust K_new and have retired K_old after rotation"
            );
        }

        // The cluster still works through the rotated node.
        nodes[&2]
            .kv
            .put("current/blog", b"after-rotation".to_vec())
            .await
            .unwrap();
        nodes[&1]
            .raft
            .wait(Some(Duration::from_secs(15)))
            .applied_index_at_least(Some(3), "write applied after rotation")
            .await
            .unwrap();
        assert_eq!(
            nodes[&1].kv.get("current/blog").await.unwrap().as_deref(),
            Some(b"after-rotation".as_slice())
        );

        for (_, node) in nodes {
            node.raft.shutdown().await.unwrap();
        }
    }

    /// `ClusterNode::revoke` deletes a node's trust cluster-wide and drops it from
    /// the quorum: after revoking node 3, no node trusts its key
    /// (so it is rejected on its next handshake — the live verifier) and it is no
    /// longer a voter.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn revoke_removes_trust_cluster_wide_and_drops_the_voter() {
        let ids: BTreeMap<NodeId, Arc<MeshIdentity>> = (1..=3)
            .map(|i| (i, Arc::new(MeshIdentity::generate().unwrap())))
            .collect();
        let genesis: BTreeMap<NodeId, Vec<u8>> = ids
            .iter()
            .map(|(k, v)| (*k, v.public_key().to_vec()))
            .collect();
        let trusts: BTreeMap<NodeId, TrustSet> = ids
            .keys()
            .map(|k| (*k, TrustSet::from_map(genesis.clone())))
            .collect();

        let mut listeners = Vec::new();
        let mut peers = BTreeMap::new();
        for id in 1..=3u64 {
            let (listener, url) = mesh_listener();
            peers.insert(id, url);
            listeners.push((id, listener));
        }
        let storage: Arc<dyn Storage> = Arc::new(MemStorage::default());

        let mut nodes = BTreeMap::new();
        for (id, listener) in listeners {
            let mesh = Arc::new(MeshTls::new(ids[&id].clone(), trusts[&id].clone()));
            let node = build_node(ClusterParams {
                node_id: id,
                peers: peers.clone(),
                voters: BTreeSet::new(), // 1,2,3 all vote
                durable_kv: Arc::new(MemoryKv::new()),
                storage: storage.clone(),
                mesh: mesh.clone(),
                cluster_write_capability: None,
                extra_observers: Vec::new(),
                transport: MeshTransport::Http,
            })
            .await
            .unwrap();
            serve_over_tls(listener, node.router.clone(), &mesh);
            nodes.insert(id, node);
        }

        nodes[&1].bootstrap().await.unwrap();
        nodes[&1]
            .raft
            .wait(Some(Duration::from_secs(15)))
            .metrics(|m| m.current_leader.is_some(), "leader elected")
            .await
            .unwrap();
        let leader = nodes[&1].raft.metrics().borrow().current_leader.unwrap();
        // Revoke from the leader (a follower would forward the trust delete but
        // couldn't drop the voter).
        let target = if leader == 3 { 1 } else { 3 };
        let target_key = ids[&target].public_key().to_vec();
        // The target has left linearize-barrier keys behind (and a survivor has its own).
        use boatramp_core::kv::KvStore as _;
        let target_barrier = format!("mqlinearize/{target}/1734/00000000000000000003");
        let survivor_barrier = format!("mqlinearize/{leader}/1734/00000000000000000009");
        for key in [&target_barrier, &survivor_barrier] {
            nodes[&leader].kv.put(key, Vec::new()).await.unwrap();
        }

        nodes[&leader].revoke(target).await.unwrap();

        // The revoked key is gone from every SURVIVOR's live trust set. Poll each to convergence:
        // the trust delete is a replicated write whose apply to the followers lags its commit.
        // The revoked node itself is not checked: once the survivors drop its key they refuse its
        // mesh connections, so whether the delete reaches it first is a race — and its own view
        // is irrelevant (it can no longer speak to anyone). Asserting it was the nightly flake.
        for id in (1..=3u64).filter(|id| *id != target) {
            let trust = &trusts[&id];
            let mut ok = false;
            // Widened 0..200 (10s) → 0..600 (30s): the shared lean lane is more contended than the
            // lane where even 5s "occasionally fell short" and was doubled to 10s.
            for _ in 0..600 {
                if !trust.contains(target, &target_key) {
                    ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(ok, "node {id} must no longer trust the revoked node");
        }

        // The revoked node is no longer a voter. The membership change rides the same raft propose
        // as the revoke, and openraft's `propose` returns on COMMIT while the metrics reflect the
        // membership only after APPLY — so poll to convergence rather than reading immediately (the
        // v0.76.0 raft-test lesson: never an immediate post-propose read).
        let mut dropped = false;
        // Widened 0..200 (10s) → 0..600 (30s) for the shared lean lane (see the trust-loop note).
        for _ in 0..600 {
            let voters: BTreeSet<NodeId> = nodes[&leader]
                .raft
                .metrics()
                .borrow()
                .membership_config
                .membership()
                .voter_ids()
                .collect();
            if !voters.contains(&target) {
                dropped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(dropped, "the revoked node must be dropped from the quorum");

        // The revoked node's barrier keys are swept with it; a survivor's are untouched.
        let mut swept = false;
        for _ in 0..600 {
            if nodes[&leader]
                .kv
                .get(&target_barrier)
                .await
                .unwrap()
                .is_none()
            {
                swept = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            swept,
            "the revoked node's linearize-barrier keys must be swept"
        );
        assert!(
            nodes[&leader]
                .kv
                .get(&survivor_barrier)
                .await
                .unwrap()
                .is_some(),
            "a surviving node's barrier key is kept"
        );

        for (_, node) in nodes {
            node.raft.shutdown().await.unwrap();
        }
    }
}
