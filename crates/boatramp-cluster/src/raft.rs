//! Embedded-Raft metadata coordination.
//!
//! Cluster mode fronts boatramp's control-plane `KvStore` with a Raft state
//! machine: control-plane writes (activate, alias, config, token, cert) become
//! Raft proposals, and the commit is the cluster-wide linearization point.
//! Reads are served from each node's locally-applied state (content addressing
//! makes a slightly-stale-but-consistent manifest benign).
//!
//! This module is the consensus core: the [openraft](https://docs.rs/openraft)
//! type config, an in-memory log store, a `KvStore`-shaped state machine
//! (applied state is a byte map, snapshot = its serialization), and an
//! in-process registry network used by the multi-node test. A real HTTP
//! transport + a `KvStore` facade over the applied state are follow-up slices.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::io::Cursor;
use std::ops::RangeBounds;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use boatramp_core::messaging;
use openraft::error::{
    ClientWriteError, InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::{
    LogFlushed, LogState, RaftLogStorage, RaftSnapshotBuilder, RaftStateMachine,
};
use openraft::{
    BasicNode, Entry, EntryPayload, LogId, RaftLogReader, Snapshot, SnapshotMeta, StorageError,
    StorageIOError, StoredMembership, Vote,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

/// Cluster node id.
pub type NodeId = u64;

/// Derive a node's stable Raft id from its **mesh public key** — the dynamic-join
/// model's self-identification: a node's identity *is* its keypair, and its id is
/// just a label for it, so no id is ever assigned by config or an operator.
///
/// The id is the first 8 bytes (big-endian) of `SHA-256(mesh_pubkey)`, forced
/// non-zero (0 is reserved as "unset" in some tooling). Two distinct keys collide
/// only with ~2⁻⁶⁴ probability; and since the *key* — not the id — is the authority
/// on the mesh, a collision cannot let one node impersonate another (it would only
/// confuse membership bookkeeping, and is astronomically unlikely regardless).
pub fn derive_node_id(mesh_pubkey: &[u8]) -> NodeId {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(mesh_pubkey);
    let id = u64::from_be_bytes(digest[..8].try_into().expect("sha256 is 32 bytes"));
    id | 1 // never 0 (reserved), at the cost of the lowest bit of spread
}

#[cfg(test)]
mod node_id_tests {
    use super::derive_node_id;

    #[test]
    fn derivation_is_deterministic_key_specific_and_nonzero() {
        let key_a = b"mesh-public-key-a-spki-bytes";
        let key_b = b"mesh-public-key-b-spki-bytes";
        // Deterministic: same key → same id.
        assert_eq!(derive_node_id(key_a), derive_node_id(key_a));
        // Key-specific: different keys → different ids.
        assert_ne!(derive_node_id(key_a), derive_node_id(key_b));
        // Never zero (reserved).
        assert_ne!(derive_node_id(key_a), 0);
        assert_ne!(derive_node_id(b""), 0);
    }

    #[test]
    fn ids_spread_across_many_keys() {
        // A sanity spread check: 1000 distinct keys yield 1000 distinct ids.
        let ids: std::collections::HashSet<u64> = (0..1000u32)
            .map(|i| derive_node_id(format!("key-{i}").as_bytes()))
            .collect();
        assert_eq!(ids.len(), 1000);
    }
}

openraft::declare_raft_types!(
    /// The boatramp Raft type configuration: control-plane KV writes as the
    /// request, `u64` node ids, `BasicNode` addressing.
    pub TypeConfig:
        D = WriteOp,
        R = WriteResponse,
);

/// A replicated mutation. `Batch` applies its members atomically (one Raft
/// entry), so a multi-key control-plane write (e.g. set-config + rebuild the
/// host index) commits all-or-nothing.
///
/// The `Mq*` variants make the **messaging coordinator** the Raft leader:
/// the only operation that needs atomicity — `claim` —
/// is a single Raft proposal applied deterministically in the state machine, so
/// a message is never leased to two consumers cluster-wide. Payloads never enter
/// the log (they live in shared `Storage`); only the tiny index record is
/// replicated, keeping consensus volume small.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum WriteOp {
    Put {
        key: String,
        value: Vec<u8>,
    },
    Delete {
        key: String,
    },
    Batch(Vec<Self>),
    /// **Compare-and-set** `key` (B10 — the async-lane shard claim's cross-node CAS): write `value`
    /// IFF the current applied value equals `expected` (`None` = expect the key absent). Applied as
    /// ONE leader-serialized apply, so it is linearizable cluster-wide — two nodes in a function's
    /// double-owner window that both read the same `Queued` invocation and both propose a CAS onto
    /// those bytes will apply in SOME serial order, and only the first observes the match; the second
    /// sees the already-swapped bytes and is a no-op. The apply returns [`WriteResponse::Cas`] with
    /// whether the swap happened, which the loser reads as "re-scan, don't double-execute." Determinism:
    /// the decision is a pure byte comparison of replicated applied state — identical on every replica.
    CompareAndSwap {
        key: String,
        /// The exact prior bytes the claimer observed; the swap fires only if the applied value still
        /// equals this. `#[serde(default)]` (base64 in JSON) so a rolling-upgrade replica decodes it;
        /// `None` = expect-absent (create-if-missing).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected: Option<Vec<u8>>,
        value: Vec<u8>,
    },
    /// Append a message's index record (`attempts=0`, claimable now). The
    /// payload was already written to shared `Storage` by the publisher. When
    /// `retain` (the publisher observed a registered consumer group on the topic),
    /// also append the fan-out log entry and advance the per-topic `logmax` gate —
    /// the publisher wrote the retained fan-out payload to `Storage` first, so the
    /// replicated log entry never references a missing payload.
    MqPublish {
        topic: String,
        id: String,
        #[serde(default)]
        retain: bool,
        /// The host-minted durable signed-context envelope (R1) to stamp onto this message's index
        /// record, from the producer's own-tenant. `#[serde(default)]` so an older node's replicated
        /// `MqPublish` (no field) applies as an unscoped publish.
        #[serde(default)]
        signed_context: Option<String>,
        /// **Inlined payload** (A3): for a small work-queue message the body rides in the replicated
        /// index record instead of shared object storage — so no object-store round-trip, at the cost
        /// of bounded (`INLINE_MAX`) Raft-log/snapshot bytes. `#[serde(default)]` (base64 in JSON) so
        /// an older node's `MqPublish` applies with the payload in object storage as before.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inline: Option<Vec<u8>>,
        /// **Delivery-mode delay** (P2): the absolute unix-ms not-before time; the applied record's
        /// lease is set to this, so the message isn't claimable until then. `0`/absent = claimable now.
        /// The issuing node stamps the absolute time (deterministic across replicas). `#[serde(default)]`
        /// so an older node's `MqPublish` applies as an immediately-claimable publish.
        #[serde(default)]
        not_before_ms: u64,
        /// **Delivery-mode TTL** (P2): the absolute unix-ms after which an un-delivered message is
        /// dead-lettered (`ttl-expired`) instead of leased. `0`/absent = no expiry. Stamped by the
        /// issuing node (deterministic). `#[serde(default)]` so an older node's `MqPublish` never expires.
        #[serde(default)]
        expires_at_ms: u64,
        /// **Delivery priority** (P2): higher leases first (ties FIFO by id). `0`/absent = normal.
        /// `#[serde(default)]` so an older node's `MqPublish` applies at normal priority.
        #[serde(default)]
        priority: u8,
    },
    /// Atomically claim up to `max_batch` deliverable messages on `topic`,
    /// leasing each until `now_ms + lease_ms` and dead-lettering exhausted ones.
    /// `now_ms` is stamped by the issuing node so every replica applies the same
    /// transition (determinism — the state machine never reads a clock).
    MqClaim {
        topic: String,
        now_ms: u64,
        lease_ms: u64,
        max_batch: u32,
        max_attempts: u32,
    },
    /// Remove a message's index record (ack — processed for good).
    MqAck {
        topic: String,
        id: String,
    },
    /// Reset a message's lease so it is claimable again (nack). `until_ms` is the redelivery
    /// visibility deadline (per-consumer backoff): `0` = claimable now (plain nack); else the leader
    /// stamps `now + delay` and the apply holds the message leased until then, spacing out retries.
    /// `#[serde(default)]` for rolling-upgrade safety (an old replica reads `0` ⇒ immediate).
    MqNack {
        topic: String,
        id: String,
        #[serde(default)]
        until_ms: u64,
    },
    /// Record a sanitized HOST failure reason on a message's live record (P1 selective DLQ / SEC6),
    /// so it survives into the dead-letter for `dlq ls/show` + `--match`. `reason` is already
    /// sanitized+bounded by the caller (deterministic bytes → identical on every replica); the apply
    /// is a read-modify-write of the meta record, a no-op if the message was acked in the meantime.
    MqSetLastError {
        topic: String,
        id: String,
        reason: String,
    },
    /// Atomically claim up to `max_batch` messages for a **consumer group** (the
    /// durable fan-out path). The leader applies the shared offset-log decision
    /// ([`messaging::plan_claim_grouped`]) over the group's compact state — the
    /// same one the single-node coordinator runs — so a group's delivery is
    /// identical across modes. `now_ms` is stamped by the issuing node (the state
    /// machine reads no clock). Registers the group + turns on retention on first
    /// claim, per `start`.
    MqClaimGrouped {
        topic: String,
        group: String,
        start: messaging::StartPosition,
        now_ms: u64,
        lease_ms: u64,
        max_batch: u32,
        max_attempts: u32,
    },
    /// Ack a grouped delivery: drop the id from the group's in-flight set (the
    /// retained payload stays for the other groups until the sweep reclaims it).
    MqAckGrouped {
        topic: String,
        group: String,
        id: String,
    },
    /// Nack a grouped delivery: reset its in-flight lease so it redelivers. `until_ms` = the backoff
    /// visibility deadline (0 = now; else leader-stamped `now + delay`), serde-default for
    /// rolling-upgrade safety.
    MqNackGrouped {
        topic: String,
        group: String,
        id: String,
        #[serde(default)]
        until_ms: u64,
    },
    /// **Redrive** a grouped dead-letter: re-arm the id in its group's in-flight (fresh attempts,
    /// claimable now) and drop the dead-letter record — the operator DLQ redrive for a fan-out
    /// group. The retained payload/log is still present (a dead-letter pins it against the sweep).
    /// Deterministic: creates the group at the current log head if it was deregistered, so only the
    /// redriven id is in-flight (no backlog replay); no clock needed (lease 0 = claimable now).
    MqRedriveGroupedDead {
        topic: String,
        group: String,
        id: String,
    },
    /// **Reset** a consumer group's cursor (P2 group lifecycle): move its high-water per `start`
    /// (`Earliest` ⇒ `""` re-consume backlog; `Latest` ⇒ the current logmax, read deterministically
    /// from applied state at apply time) and drop its in-flight set. A no-op if the group is gone.
    MqResetGroup {
        topic: String,
        group: String,
        start: messaging::StartPosition,
    },
    /// **Delete** a consumer group (P2 group lifecycle): remove its state + its dead-letter records.
    /// The shared retained log/payloads it pinned are reclaimed by the sweep once no group needs them.
    MqDeleteGroup {
        topic: String,
        group: String,
    },
    /// **Pause / resume** a topic (P2 flow control): set/clear the pause marker in replicated state.
    /// While set, claims deliver nothing (publish + in-flight ack/nack unaffected).
    MqSetPaused {
        topic: String,
        paused: bool,
    },
    /// **Retention sweep** for a grouped topic: reclaim the replicated log entries
    /// that no group still needs (with an id-age TTL backstop), returning the
    /// reclaimed ids so the caller can delete their `Storage` payloads (which the
    /// state machine cannot touch). `now_ms` is stamped by the issuing node.
    MqSweepGrouped {
        topic: String,
        now_ms: u64,
    },
    /// Admit a joining node from a verified single-use join token. Applied
    /// deterministically: a **no-op if `jti` was already spent**
    /// (replay/anti-double-admit), else it atomically records the spent handle
    /// and trusts `(node, pubkey_hex)` in one entry. The caller verifies the
    /// token + pubkey ownership *before* proposing this; the state machine
    /// guarantees single-use. Membership (`add_learner`) follows on the leader.
    MeshAdmit {
        /// The join token's single-use handle (its authority revocation id).
        jti: String,
        /// The node id being admitted.
        node: NodeId,
        /// The admitted node's mesh public key (SPKI hex).
        pubkey_hex: String,
        /// The joiner's advertised mesh URL, replicated so **every** node (and a
        /// restart) learns where to dial it — advisory routing (the mesh TLS
        /// re-authenticates by key). `None` ⇒ address unknown.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        addr: Option<String>,
        /// The cluster protocol the joiner's binary supports (`0`/absent = predates the gate).
        /// Applied as: refused ([`AdmitOutcome::ProtocolTooOld`]) when below the active protocol,
        /// else recorded as the joiner's advertisement. A v0.78 replica ignores the field — safe,
        /// because the refusal can only trigger once the active protocol is ≥ 1, when no v0.78
        /// replica can be a member, and the advertisement is gate-only state it never reads.
        #[serde(default, skip_serializing_if = "is_zero")]
        protocol: u32,
    },
    /// **Conditional transaction** (cluster protocol 1, v0.79): apply `ops` all-or-nothing IFF
    /// every guard holds against the applied state — one entry, one apply, so it is linearizable
    /// cluster-wide. Responds [`WriteResponse::Cas`] with whether it applied. Determinism: a pure
    /// byte comparison of replicated state.
    ///
    /// **Protocol-gated**: a replica older than protocol 1 cannot decode this variant (it stops
    /// with a log-decode error rather than diverging), so it is proposed ONLY once the cluster's
    /// active protocol is ≥ [`TXN_MIN_PROTOCOL`] (see [`PROTOCOL`]).
    Txn {
        /// Every precondition; all must hold.
        guards: Vec<TxnGuard>,
        /// The writes, applied in order when every guard holds. Puts and deletes only — no
        /// nested ops, so the response is unambiguous.
        ops: Vec<TxnOp>,
    },
}

impl WriteOp {
    /// The lowest cluster protocol whose binaries decode this op (see [`PROTOCOL`]).
    pub fn min_protocol(&self) -> u32 {
        match self {
            Self::Txn { .. } => TXN_MIN_PROTOCOL,
            Self::Batch(ops) => ops.iter().map(Self::min_protocol).max().unwrap_or(0),
            _ => 0,
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if takes a reference
fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// One precondition of a [`WriteOp::Txn`]: `key`'s applied value must equal `expected`
/// (`None` = absent).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxnGuard {
    /// The guarded key.
    pub key: String,
    /// Its required applied value (`None` = absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<Vec<u8>>,
}

/// One write of a [`WriteOp::Txn`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TxnOp {
    /// Set `key` to `value`.
    Put {
        /// The key.
        key: String,
        /// The value.
        value: Vec<u8>,
    },
    /// Delete `key`.
    Delete {
        /// The key.
        key: String,
    },
}

/// This binary's **cluster wire protocol** — the highest replicated-op set it can decode and
/// apply. Each node advertises it ([`protocol_node_key`]); the leader raises the cluster's ACTIVE
/// protocol ([`PROTOCOL_ACTIVE_KEY`]) to the lowest protocol any member advertises, never
/// downward on its own; an op that an older replica can't decode is proposed only once the active
/// protocol reaches the op's minimum. History:
///
/// - `0` — every op through v0.78 (the implicit baseline; a v0.78 node advertises nothing).
/// - `1` — [`WriteOp::Txn`] (v0.79).
/// - `2` — the live-stream relay carries **ephemeral** events and encodes payloads compactly
///   (v0.81, [`crate::stream_relay`]). A mesh wire change, not a replicated op: a 0.80 peer would
///   ring an ephemeral event under its empty id and reset a browser's `Last-Event-ID`, and cannot
///   decode the compact payload, so both wait until every member supports 2.
///
/// **Rule for future changes:** a new op, OR a new field that changes what apply does for an
/// existing op (an old replica would silently ignore a `serde(default)` field and diverge), bumps
/// this and is gated on it.
pub const PROTOCOL: u32 = 2;

/// The minimum active protocol for proposing a [`WriteOp::Txn`].
pub const TXN_MIN_PROTOCOL: u32 = 1;

/// The replicated key holding the cluster's **active protocol** (decimal). Absent = `0`. Raised by
/// the leader; lowered only by an operator pin (`boatramp cluster protocol pin`).
pub const PROTOCOL_ACTIVE_KEY: &str = "cluster/protocol/active";

/// The replicated key holding an operator **protocol ceiling** (decimal): the leader never raises
/// the active protocol above it. Set for a downgrade; absent = no ceiling.
pub const PROTOCOL_CEILING_KEY: &str = "cluster/protocol/ceiling";

/// The replicated key a leader writes a [`RaiseRequest`] to; its apply (on protocol-aware replicas)
/// re-checks the request against replicated state and raises [`PROTOCOL_ACTIVE_KEY`] only if it
/// still holds. A plain `Put`, so every binary decodes it.
pub const PROTOCOL_RAISE_KEY: &str = "cluster/protocol/raise";

/// A leader's request to raise the active protocol (see [`PROTOCOL_RAISE_KEY`]).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RaiseRequest {
    /// The protocol to raise to.
    pub target: u32,
    /// The Raft members (voters and learners, every half of a joint config) when the leader
    /// decided; each must have an advertisement of at least `target` at apply time.
    pub members: Vec<NodeId>,
    /// What each node answered the leader's LIVE check with (see
    /// [`crate::protocol::ProtocolProber`]). The apply requires an entry of at least `target` for
    /// EVERY node it requires — a node missing here (admitted after the leader probed) blocks the
    /// raise. Carried in the entry, so the check stays deterministic on every replica.
    #[serde(default)]
    pub probed: BTreeMap<NodeId, u32>,
}

/// The replicated-KV prefix of each node's protocol advertisement ([`ProtocolAdvert`] JSON).
pub const PROTOCOL_NODE_PREFIX: &str = "cluster/protocol/node/";

/// The key of `node`'s protocol advertisement.
pub fn protocol_node_key(node: NodeId) -> String {
    format!("{PROTOCOL_NODE_PREFIX}{node}")
}

/// A node's protocol advertisement, stored at [`protocol_node_key`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtocolAdvert {
    /// The highest protocol the node's binary supports ([`PROTOCOL`]).
    pub protocol: u32,
    /// The node's binary version (display only).
    #[serde(default)]
    pub version: String,
    /// When the advertising process started (unix ms; display only — a stale value after a
    /// rollback is the tell that a downgraded binary left its old advertisement behind).
    #[serde(default)]
    pub boot_ts_ms: u64,
}

/// The active cluster protocol as this node's applied state has it, kept current by
/// [`ProtocolObserver`] — the synchronous view the **leader-side** gate
/// ([`gated_client_write`]) checks before appending an entry.
#[derive(Clone, Default, Debug)]
pub struct ProtocolView(Arc<std::sync::atomic::AtomicU32>);

impl ProtocolView {
    /// The active protocol (`0` until one is applied).
    pub fn active(&self) -> u32 {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn set(&self, protocol: u32) {
        self.0.store(protocol, std::sync::atomic::Ordering::Release);
    }

    /// Whether an entry for `op` may be appended under the active protocol.
    pub fn admits(&self, op: &WriteOp) -> bool {
        op.min_protocol() <= self.active()
    }
}

/// Mirrors applied writes of [`PROTOCOL_ACTIVE_KEY`] (and snapshot installs) into a
/// [`ProtocolView`].
pub struct ProtocolObserver(pub ProtocolView);

impl ApplyObserver for ProtocolObserver {
    fn on_apply(&self, muts: &[boatramp_core::kv::WriteOp]) {
        for m in muts {
            match m {
                boatramp_core::kv::WriteOp::Put(key, value) if key == PROTOCOL_ACTIVE_KEY => {
                    self.0.set(parse_protocol(Some(value)));
                }
                boatramp_core::kv::WriteOp::Delete(key) if key == PROTOCOL_ACTIVE_KEY => {
                    self.0.set(0);
                }
                _ => {}
            }
        }
    }

    fn on_reset(&self, data: &BTreeMap<String, Vec<u8>>) {
        self.0.set(parse_protocol(
            data.get(PROTOCOL_ACTIVE_KEY).map(Vec::as_slice),
        ));
    }
}

/// Submit `op` to THIS node's Raft (committing if it leads), unless the active protocol is below
/// the op's minimum: then it is refused **before it is appended** and answered
/// [`WriteResponse::ProtocolRefused`], so the proposer falls back to the older path. Defence in depth behind the proposer-side check: after
/// an operator pins a lower protocol, a proposer whose applied state still shows the old one can't
/// slip a newer entry into the log (which would block a downgrade).
pub async fn gated_client_write(
    raft: &openraft::Raft<TypeConfig>,
    view: Option<&ProtocolView>,
    op: WriteOp,
) -> Result<WriteResponse, ClientWriteRaftError> {
    if view.is_some() && op.min_protocol() > 0 {
        // A newly elected leader may hold a committed-but-unapplied pin: catch this node's apply
        // up to the read index first, so the check below sees every committed protocol change.
        // Off the leader this answers "forward" (or "no quorum": retry) — returned as the same
        // ForwardToLeader the forwarders already handle.
        if let Err(err) = raft.ensure_linearizable().await {
            return Err(match err {
                RaftError::APIError(api) => {
                    let forward = match api {
                        openraft::error::CheckIsLeaderError::ForwardToLeader(f) => f,
                        // No quorum to confirm leadership: "no known leader" — the forwarders back
                        // off and retry.
                        openraft::error::CheckIsLeaderError::QuorumNotEnough(_) => {
                            openraft::error::ForwardToLeader::empty()
                        }
                    };
                    RaftError::APIError(ClientWriteError::ForwardToLeader(forward))
                }
                RaftError::Fatal(fatal) => RaftError::Fatal(fatal),
            });
        }
    }
    if let Some(view) = view
        && !view.admits(&op)
    {
        let (required, active) = (op.min_protocol(), view.active());
        tracing::warn!(
            required,
            active,
            "refusing a replicated write newer than the cluster's active protocol"
        );
        return Ok(WriteResponse::ProtocolRefused { required, active });
    }
    raft.client_write(op).await.map(|r| r.data)
}

/// The first boatramp release supporting cluster `protocol` (for operator messages).
pub fn protocol_min_version(protocol: u32) -> &'static str {
    match protocol {
        0 => "0.1.0",
        1 => "0.79.0",
        2 => "0.81.0",
        _ => "a newer release",
    }
}

/// Parse a decimal protocol value (absent or malformed = `0`).
pub fn parse_protocol(raw: Option<&[u8]>) -> u32 {
    raw.and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0)
}

/// The replicated-KV prefix for the mesh trust set: one entry per accepted key,
/// `mesh/trust/{node_id}/{pubkey_hex}` with an empty value. Defined here — the
/// apply layer that *writes* it (via [`WriteOp::MeshAdmit`] and plain trust
/// `Put`s) — and read back by the mesh transport (`mesh::parse_trust_key`).
pub const TRUST_PREFIX: &str = "mesh/trust/";

/// The trust-set key trusting `pubkey_hex` (SPKI hex) for `node`.
pub fn trust_key_hex(node: NodeId, pubkey_hex: &str) -> String {
    format!("{TRUST_PREFIX}{node}/{pubkey_hex}")
}

/// The replicated-KV prefix recording spent join-token handles (`jti`), which
/// makes [`WriteOp::MeshAdmit`] single-use across the cluster.
const JOIN_USED_PREFIX: &str = "mesh/join/used/";

/// The replicated-KV prefix of **revocation tombstones**, keyed on the revoked
/// node's **full mesh pubkey** (F4: authority keys on the key, never the id).
/// A tombstone makes `revoke` durable + re-admit-proof (F6): once set, no fresh
/// join token can silently re-admit that key — an explicit un-revoke (tombstone
/// delete) is required. A `revoke` racing an `admit` therefore always ends
/// *revoked*, in either apply order.
pub const REVOKED_PREFIX: &str = "mesh/revoked/";

/// The revocation-tombstone key for `pubkey_hex` (SPKI hex).
pub fn revoked_key(pubkey_hex: &str) -> String {
    format!("{REVOKED_PREFIX}{pubkey_hex}")
}

/// The replicated-KV prefix of the **advisory peer address directory**:
/// `mesh/addr/{node_id}` → mesh URL. Written at admission and mirrored into every
/// node's live [`crate::http::Peers`] (and rehydrated on restart), so a
/// dynamically-joined node keeps its routing across reboots with no static peer
/// map. Advisory only — the mesh TLS authenticates each dial by key.
pub const ADDR_PREFIX: &str = "mesh/addr/";

/// The peer-address key for `node`.
pub fn addr_key(node: NodeId) -> String {
    format!("{ADDR_PREFIX}{node}")
}

/// Parse a `mesh/addr/{node}` key back to its node id (`None` if malformed).
pub fn parse_addr_key(key: &str) -> Option<NodeId> {
    key.strip_prefix(ADDR_PREFIX)?.parse().ok()
}

/// The applied-state byte map plus the **durable mutations** each apply makes,
/// recorded with *raw* keys. The in-memory state machine discards `muts`; the
/// persistent one ([`crate::persist`]) write-throughs them to its `KvStore`, so
/// the apply logic stays one source of truth across both.
pub(crate) struct ApplyTarget<'a> {
    pub(crate) data: &'a mut BTreeMap<String, Vec<u8>>,
    pub(crate) muts: Vec<boatramp_core::kv::WriteOp>,
}

impl<'a> ApplyTarget<'a> {
    /// A target over `data` that records no-op mutations (in-memory path) or
    /// real ones (persistent path) — start empty either way.
    pub(crate) fn new(data: &'a mut BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            data,
            muts: Vec::new(),
        }
    }

    fn put(&mut self, key: String, value: Vec<u8>) {
        self.muts
            .push(boatramp_core::kv::WriteOp::Put(key.clone(), value.clone()));
        self.data.insert(key, value);
    }
    fn remove(&mut self, key: String) {
        self.muts
            .push(boatramp_core::kv::WriteOp::Delete(key.clone()));
        self.data.remove(&key);
    }
}

/// Apply one [`WriteOp`] to the applied state (recursing for batches), returning
/// the operation's response (claim results carry data; the rest are `Kv`) and
/// recording the durable mutations into `target`.
pub(crate) fn apply_op(target: &mut ApplyTarget, op: WriteOp) -> WriteResponse {
    match op {
        WriteOp::Put { key, value } => {
            let raise = (key == PROTOCOL_RAISE_KEY).then(|| value.clone());
            target.put(key, value);
            if let Some(request) = raise {
                apply_protocol_raise(target, &request);
            }
            WriteResponse::Kv
        }
        WriteOp::Delete { key } => {
            target.remove(key);
            WriteResponse::Kv
        }
        WriteOp::Batch(ops) => {
            for op in ops {
                apply_op(target, op);
            }
            WriteResponse::Kv
        }
        WriteOp::CompareAndSwap {
            key,
            expected,
            value,
        } => {
            // B10 cross-node CAS: swap only if the applied value still equals `expected`. A pure
            // comparison of replicated bytes inside this one leader-serialized apply, so two racing
            // proposals apply in a serial order and only the first matches — the linearizable claim.
            let current = target.data.get(&key).map(Vec::as_slice);
            let swapped = current == expected.as_deref();
            if swapped {
                target.put(key, value);
            }
            WriteResponse::Cas(swapped)
        }
        WriteOp::Txn { guards, ops } => {
            // All-or-nothing, decided purely on replicated bytes inside this one apply.
            let holds = guards
                .iter()
                .all(|g| target.data.get(&g.key).map(Vec::as_slice) == g.expected.as_deref());
            if holds {
                for op in ops {
                    match op {
                        TxnOp::Put { key, value } => target.put(key, value),
                        TxnOp::Delete { key } => target.remove(key),
                    }
                }
            }
            WriteResponse::Cas(holds)
        }
        WriteOp::MqPublish {
            topic,
            id,
            retain,
            signed_context,
            inline,
            not_before_ms,
            expires_at_ms,
            priority,
        } => {
            // Idempotent append: a distinct key per message, never overwriting
            // an existing (possibly already-claimed) record.
            let key = messaging::meta_key(&topic, &id);
            if !target.data.contains_key(&key) {
                let mut record = messaging::Record::fresh(signed_context);
                // A3: a small work-queue payload rides IN the replicated record (no object store).
                record.inline = inline;
                // Delivery-mode delay (P2): defer first delivery via the lease field (attempts stay 0).
                record.lease_until_ms = not_before_ms;
                // Delivery-mode TTL (P2): claim dead-letters it once past this (0 = no expiry).
                record.expires_at_ms = expires_at_ms;
                // Delivery-mode priority (P2): higher leases first (0 = normal).
                record.priority = priority;
                let fresh = serde_json::to_vec(&record).expect("record serializes");
                target.put(key, fresh);
            }
            // Event-driven delivery (B1): flag the topic ready IN THIS SAME apply — the ready marker
            // rides the identical replicated entry as the index record it describes, so it can never
            // diverge and needs no extra proposal/round-trip. Cluster atomicity is by construction:
            // one apply's recorded `muts` persist together in the state machine.
            target.put(messaging::ready_key(&topic), Vec::new());
            if retain {
                // Fan-out log entry (existence marker) + the per-topic gate marker,
                // advanced to the max id seen so out-of-order applies (ids carry a
                // node segment) never move it backward.
                let glog = messaging::glog_key(&topic, &id);
                if !target.data.contains_key(&glog) {
                    target.put(glog, Vec::new());
                }
                let logmax = messaging::logmax_key(&topic);
                let cur = target
                    .data
                    .get(&logmax)
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default();
                if id.as_str() > cur.as_str() {
                    target.put(logmax, id.into_bytes());
                }
            }
            WriteResponse::Kv
        }
        WriteOp::MqClaim {
            topic,
            now_ms,
            lease_ms,
            max_batch,
            max_attempts,
        } => WriteResponse::Claimed(apply_mq_claim(
            target,
            &topic,
            now_ms,
            lease_ms,
            max_batch as usize,
            max_attempts,
        )),
        WriteOp::MqAck { topic, id } => {
            target.remove(messaging::meta_key(&topic, &id));
            WriteResponse::Kv
        }
        WriteOp::MqNack {
            topic,
            id,
            until_ms,
        } => {
            let key = messaging::meta_key(&topic, &id);
            if let Some(raw) = target.data.get(&key)
                && let Ok(mut record) = serde_json::from_slice::<messaging::Record>(raw)
            {
                record.lease_until_ms = until_ms; // 0 = claimable now; else held until the backoff deadline
                if let Ok(json) = serde_json::to_vec(&record) {
                    target.put(key, json);
                }
                // Event-driven delivery (B1): a nacked message is claimable again (now, or at
                // `until_ms`), so re-arm the topic's ready marker in this same apply — a prior
                // claim-drain may have pruned it. The due-heap covers a future `until_ms`.
                target.put(messaging::ready_key(&topic), Vec::new());
            }
            WriteResponse::Kv
        }
        WriteOp::MqSetLastError { topic, id, reason } => {
            // Read-modify-write the live record's last_error (already sanitized by the caller). A
            // no-op if the message was acked/gone since the failed delivery.
            let key = messaging::meta_key(&topic, &id);
            if let Some(raw) = target.data.get(&key)
                && let Ok(mut record) = serde_json::from_slice::<messaging::Record>(raw)
            {
                record.last_error = Some(reason);
                if let Ok(json) = serde_json::to_vec(&record) {
                    target.put(key, json);
                }
            }
            WriteResponse::Kv
        }
        WriteOp::MqClaimGrouped {
            topic,
            group,
            start,
            now_ms,
            lease_ms,
            max_batch,
            max_attempts,
        } => WriteResponse::Claimed(apply_mq_claim_grouped(
            target,
            &topic,
            &group,
            start,
            now_ms,
            lease_ms,
            max_batch as usize,
            max_attempts,
        )),
        WriteOp::MqAckGrouped { topic, group, id } => {
            if let Some(mut state) = load_group_state(target, &topic, &group) {
                let before = state.in_flight.len();
                state.in_flight.retain(|f| f.id != id);
                if state.in_flight.len() != before {
                    put_group_state(target, &topic, &group, &state);
                }
            }
            WriteResponse::Kv
        }
        WriteOp::MqNackGrouped {
            topic,
            group,
            id,
            until_ms,
        } => {
            if let Some(mut state) = load_group_state(target, &topic, &group) {
                let mut changed = false;
                for entry in &mut state.in_flight {
                    if entry.id == id {
                        entry.lease_until_ms = until_ms; // 0 = now; else held until the backoff deadline
                        changed = true;
                        break;
                    }
                }
                if changed {
                    put_group_state(target, &topic, &group, &state);
                    // Event-driven delivery (B1): the nacked grouped message is claimable again — re-arm
                    // the topic's shared per-topic ready marker (B5) in this same apply.
                    target.put(messaging::ready_key(&topic), Vec::new());
                }
            }
            WriteResponse::Kv
        }
        WriteOp::MqRedriveGroupedDead { topic, group, id } => {
            // Re-arm the id in the group's in-flight (fresh attempts, claimable now) and drop the
            // dead-letter record. Create the group at the current head if it was deregistered, so
            // only the redriven id is in-flight (no backlog replay). The retained payload/log is
            // still present — a dead-letter pins it against the sweep (see apply_mq_sweep_grouped).
            let mut state = load_group_state(target, &topic, &group).unwrap_or_else(|| {
                let hwm = target
                    .data
                    .get(&messaging::logmax_key(&topic))
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default();
                messaging::GroupState::new(hwm)
            });
            if !state.in_flight.iter().any(|f| f.id == id) {
                state.in_flight.push(messaging::InFlight {
                    id: id.clone(),
                    attempts: 0,
                    lease_until_ms: 0,
                });
            }
            put_group_state(target, &topic, &group, &state);
            target.remove(messaging::gdead_key(&topic, &group, &id));
            // Event-driven delivery (B1): a redriven dead-letter is claimable again for its group —
            // re-arm the topic's shared ready marker in this same apply.
            target.put(messaging::ready_key(&topic), Vec::new());
            WriteResponse::Kv
        }
        WriteOp::MqResetGroup {
            topic,
            group,
            start,
        } => {
            // Reset only an existing group (no-op if gone — deterministic). hwm from `start`, read
            // from applied state so every replica computes the identical value. Drops in-flight.
            if load_group_state(target, &topic, &group).is_some() {
                let hwm = match start {
                    messaging::StartPosition::Earliest => String::new(),
                    messaging::StartPosition::Latest => target
                        .data
                        .get(&messaging::logmax_key(&topic))
                        .map(|v| String::from_utf8_lossy(v).into_owned())
                        .unwrap_or_default(),
                };
                put_group_state(target, &topic, &group, &messaging::GroupState::new(hwm));
            }
            WriteResponse::Kv
        }
        WriteOp::MqDeleteGroup { topic, group } => {
            // Remove the group's dead-letter records, then its state. Collect keys first (can't mutate
            // `target.data` while ranging it). Retained log/payloads reclaim via the sweep.
            let dprefix = format!("mqgd/{topic}/{group}/");
            let dead: Vec<String> = target
                .data
                .range(dprefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&dprefix))
                .map(|(k, _)| k.clone())
                .collect();
            for key in dead {
                target.remove(key);
            }
            target.remove(messaging::gstate_key(&topic, &group));
            WriteResponse::Kv
        }
        WriteOp::MqSetPaused { topic, paused } => {
            let key = messaging::pause_key(&topic);
            if paused {
                target.put(key, Vec::new());
            } else {
                target.remove(key);
            }
            WriteResponse::Kv
        }
        WriteOp::MqSweepGrouped { topic, now_ms } => {
            WriteResponse::Reclaimed(apply_mq_sweep_grouped(target, &topic, now_ms))
        }
        WriteOp::MeshAdmit {
            jti,
            node,
            pubkey_hex,
            addr,
            protocol,
        } => {
            // Re-admit-proof (F6): a revoked key is refused until an explicit
            // un-revoke removes its tombstone — checked first, and the token is
            // NOT spent, so it stays redeemable once the key is un-revoked. A
            // `revoke` racing this `admit` ends *revoked* in either order (the
            // tombstone here, or `revoke`'s later trust-delete + tombstone).
            let active = parse_protocol(target.data.get(PROTOCOL_ACTIVE_KEY).map(Vec::as_slice));
            if target.data.contains_key(&revoked_key(&pubkey_hex)) {
                WriteResponse::Admitted(AdmitOutcome::Revoked)
            } else if protocol < active {
                // A joiner that can't decode the log: refused, token kept (upgrade, then rejoin).
                WriteResponse::Admitted(AdmitOutcome::ProtocolTooOld)
            } else if target
                .data
                .contains_key(&format!("{JOIN_USED_PREFIX}{jti}"))
            {
                // Single-use: spending a `jti` is check-and-set inside one apply,
                // so a replayed token (even racing on the leader) never double-admits.
                WriteResponse::Admitted(AdmitOutcome::Spent)
            } else {
                target.put(format!("{JOIN_USED_PREFIX}{jti}"), Vec::new());
                target.put(trust_key_hex(node, &pubkey_hex), Vec::new());
                // Replicate the joiner's advisory address so every node + a restart
                // learns where to dial it (mirrored into the live peer directory).
                if let Some(addr) = addr {
                    target.put(addr_key(node), addr.into_bytes());
                }
                // The joiner's protocol is on record from the entry that trusts it, so a protocol
                // raise applied later sees it (the joiner rewrites it with its version once it runs).
                if protocol > 0
                    && let Ok(advert) = serde_json::to_vec(&ProtocolAdvert {
                        protocol,
                        version: String::new(),
                        boot_ts_ms: 0,
                    })
                {
                    target.put(protocol_node_key(node), advert);
                }
                WriteResponse::Admitted(AdmitOutcome::Admitted)
            }
        }
    }
}

/// The deterministic half of a protocol raise: the leader proposed a [`RaiseRequest`] at
/// [`PROTOCOL_RAISE_KEY`] (after checking every node live); here, at its place in the log, the
/// raise lands only if every node that must decode newer entries — the members the leader named,
/// plus every node the applied trust set holds (so an admission applied before the raise counts) —
/// has an applied advertisement of at least the target, the target is above the active protocol,
/// and no operator ceiling forbids it. Pure function of replicated state, so every replica agrees.
/// (A v0.78 replica only stores the request; it never reads the active protocol.)
fn apply_protocol_raise(target: &mut ApplyTarget, request: &[u8]) {
    let Ok(request) = serde_json::from_slice::<RaiseRequest>(request) else {
        return;
    };
    let active = parse_protocol(target.data.get(PROTOCOL_ACTIVE_KEY).map(Vec::as_slice));
    let ceiling = target
        .data
        .get(PROTOCOL_CEILING_KEY)
        .map(|raw| parse_protocol(Some(raw)));
    if request.target <= active || ceiling.is_some_and(|c| request.target > c) {
        return;
    }
    let mut required: std::collections::BTreeSet<NodeId> =
        request.members.iter().copied().collect();
    required.extend(
        target
            .data
            .range(TRUST_PREFIX.to_string()..)
            .take_while(|(k, _)| k.starts_with(TRUST_PREFIX))
            .filter_map(|(k, _)| {
                k[TRUST_PREFIX.len()..]
                    .split('/')
                    .next()?
                    .parse::<NodeId>()
                    .ok()
            }),
    );
    let ready = !required.is_empty()
        && required.iter().all(|node| {
            let live = request
                .probed
                .get(node)
                .is_some_and(|p| *p >= request.target);
            let recorded = target
                .data
                .get(&protocol_node_key(*node))
                .and_then(|raw| serde_json::from_slice::<ProtocolAdvert>(raw).ok())
                .is_some_and(|a| a.protocol >= request.target);
            live && recorded
        });
    if ready {
        target.put(
            PROTOCOL_ACTIVE_KEY.to_string(),
            request.target.to_string().into_bytes(),
        );
    }
}

/// Run the shared, deterministic claim decision over a topic's index records in
/// the applied state, applying the resulting transitions (lease / dead-letter)
/// in place and returning the leased records for the caller to fetch payloads.
fn apply_mq_claim(
    target: &mut ApplyTarget,
    topic: &str,
    now_ms: u64,
    lease_ms: u64,
    max_batch: usize,
    max_attempts: u32,
) -> Vec<ClaimedRecord> {
    let prefix = messaging::meta_prefix(topic);
    // Gather the topic's direct-child index records.
    let mut records = Vec::new();
    for (key, raw) in target.data.range(prefix.clone()..) {
        if !key.starts_with(&prefix) {
            break;
        }
        if !messaging::is_direct_child(key, &prefix) {
            continue;
        }
        if let Ok(record) = serde_json::from_slice::<messaging::Record>(raw) {
            records.push((key[prefix.len()..].to_string(), record));
        }
    }
    let actions = messaging::plan_claim(records, now_ms, lease_ms, max_batch, max_attempts);

    let mut claimed = Vec::new();
    for action in actions {
        match action {
            messaging::ClaimAction::Lease { id, record } => {
                let json = serde_json::to_vec(&record).expect("record serializes");
                target.put(messaging::meta_key(topic, &id), json);
                claimed.push(ClaimedRecord {
                    id,
                    attempts: record.attempts,
                    signed_context: record.signed_context,
                    // A3: carry an inlined payload back to the claiming node (it's in the replicated
                    // record, not object storage, so the node can't fetch it separately).
                    inline: record.inline,
                });
            }
            messaging::ClaimAction::DeadLetter { id, record } => {
                let json = serde_json::to_vec(&record).expect("record serializes");
                target.put(messaging::dead_key(topic, &id), json);
                target.remove(messaging::meta_key(topic, &id));
            }
        }
    }
    // B4/B5 — conditional ready-set prune, computed from the POST-plan applied state (the leases +
    // dead-letter removals above already mutated `target.data`), inside this ONE leader-serialized
    // apply — so there is NO prune-vs-publish race (a concurrent MqPublish is a separate apply,
    // ordered strictly before or after this one). Prune ONLY when the work-queue is now COMPLETELY
    // empty (no `mq/{topic}/…` record remains) AND the topic has no consumer groups (the per-topic
    // marker covers every lane, so a grouped topic keeps its marker and the periodic rebuild prunes
    // it once ALL lanes drain — B5). A leased-but-unacked record is still pending work (redelivery on
    // lease expiry), so it KEEPS the marker — matching the single-node prune's "empty only" rule.
    let wq_empty = {
        let prefix = messaging::meta_prefix(topic);
        !target
            .data
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .any(|(k, _)| messaging::is_direct_child(k, &prefix))
    };
    if wq_empty && !topic_has_groups_applied(target, topic) {
        target.remove(messaging::ready_key(topic));
    }
    claimed
}

/// Whether `topic` has ≥1 registered consumer group in the applied state (any `mqgstate/{topic}/…`
/// key) — the per-topic ready-marker prune (B5) fires only for a group-less topic, so a grouped
/// topic's shared marker is never dropped by a work-queue claim while a group lane may still have
/// work. A bounded range scan over the group-state prefix (one entry per group, not per message).
fn topic_has_groups_applied(target: &ApplyTarget, topic: &str) -> bool {
    let gprefix = messaging::gstate_prefix(topic);
    target
        .data
        .range(gprefix.clone()..)
        .take_while(|(k, _)| k.starts_with(&gprefix))
        .any(|(k, _)| messaging::is_direct_child(k, &gprefix))
}

/// Load a consumer group's compact state from the applied map (`None` if the
/// group is not yet registered).
fn load_group_state(
    target: &ApplyTarget,
    topic: &str,
    group: &str,
) -> Option<messaging::GroupState> {
    let raw = target.data.get(&messaging::gstate_key(topic, group))?;
    serde_json::from_slice(raw).ok()
}

/// Persist a consumer group's compact state into the applied map (recording the
/// durable mutation for the persistent state machine).
fn put_group_state(
    target: &mut ApplyTarget,
    topic: &str,
    group: &str,
    state: &messaging::GroupState,
) {
    let json = serde_json::to_vec(state).expect("group state serializes");
    target.put(messaging::gstate_key(topic, group), json);
}

/// The cluster analogue of `LogMessaging::claim_grouped`: run the **shared**
/// offset-log decision ([`messaging::plan_claim_grouped`]) over the group's
/// compact state in the applied map, applying the lease/dead-letter transitions
/// in place and returning the leased records for the caller to fetch payloads.
/// Registers the group (initial high-water per `start`) on first claim.
#[allow(clippy::too_many_arguments)]
fn apply_mq_claim_grouped(
    target: &mut ApplyTarget,
    topic: &str,
    group: &str,
    start: messaging::StartPosition,
    now_ms: u64,
    lease_ms: u64,
    max_batch: usize,
    max_attempts: u32,
) -> Vec<ClaimedRecord> {
    // Load or register the group. `latest` starts at the current gate (skip the
    // backlog); `earliest` at "" (replay everything retained).
    let (mut state, existed) = match load_group_state(target, topic, group) {
        Some(state) => (state, true),
        None => {
            let hwm = match start {
                messaging::StartPosition::Latest => target
                    .data
                    .get(&messaging::logmax_key(topic))
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default(),
                messaging::StartPosition::Earliest => String::new(),
            };
            (messaging::GroupState::new(hwm), false)
        }
    };

    // New-message candidates: the fan-out log ids strictly after the high-water,
    // in order, capped at the batch — a direct BTreeMap range scan.
    let mut new_ids = Vec::new();
    if state.hwm.as_str()
        < target
            .data
            .get(&messaging::logmax_key(topic))
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .unwrap_or_default()
            .as_str()
    {
        let log_prefix = messaging::glog_prefix(topic);
        let from = format!("{log_prefix}{}", state.hwm);
        for (key, _) in target.data.range(from..) {
            if !key.starts_with(&log_prefix) {
                break;
            }
            if !messaging::is_direct_child(key, &log_prefix) {
                continue;
            }
            let id = &key[log_prefix.len()..];
            if id > state.hwm.as_str() {
                new_ids.push(id.to_string());
                if new_ids.len() >= max_batch {
                    break;
                }
            }
        }
    }

    let plan = messaging::plan_claim_grouped(
        &mut state,
        now_ms,
        lease_ms,
        max_batch,
        max_attempts,
        &new_ids,
    );

    // Dead-letter the exhausted ids under the group's DLQ, capturing the producer's signed-context
    // from the shared index record (deterministic applied state) so a redriven grouped dead-letter
    // still resolves its tenant. The retained payload is pinned against the sweep by this record.
    for (id, attempts) in &plan.dead {
        let signed_context = target
            .data
            .get(&messaging::meta_key(topic, id))
            .and_then(|raw| serde_json::from_slice::<messaging::Record>(raw).ok())
            .and_then(|r| r.signed_context);
        let record = messaging::Record {
            version: boatramp_core::SCHEMA_VERSION,
            attempts: *attempts,
            lease_until_ms: 0,
            signed_context,
            // Grouped payloads are object-store retained (pinned by this dead-letter), never inlined.
            inline: None,
            // Grouped last_error capture is a follow-up (needs a per-in-flight reason).
            last_error: None,
            // A dead-letter is terminal — no further expiry.
            expires_at_ms: 0,
            // Grouped is append-log-ordered; priority is a work-queue concept.
            priority: 0,
        };
        let json = serde_json::to_vec(&record).expect("record serializes");
        target.put(messaging::gdead_key(topic, group, id), json);
    }

    // Persist the advanced state (register on first claim, or when it changed).
    if !existed || !plan.leased.is_empty() || !plan.dead.is_empty() {
        put_group_state(target, topic, group, &state);
    }

    // The grouped fan-out log carries only ids; re-read the shared index record (deterministic
    // applied state) to recover each message's durable signed-context, so a grouped consumer
    // resolves the producer's tenant identically to the work-queue path. Absent ⇒ None (fail closed).
    plan.leased
        .into_iter()
        .map(|(id, attempts)| {
            let signed_context = target
                .data
                .get(&messaging::meta_key(topic, &id))
                .and_then(|raw| serde_json::from_slice::<messaging::Record>(raw).ok())
                .and_then(|r| r.signed_context);
            ClaimedRecord {
                id,
                attempts,
                signed_context,
                // Grouped payloads are always object-store retained, never inlined.
                inline: None,
            }
        })
        .collect()
}

/// The cluster analogue of `LogMessaging::gc_grouped`: reclaim the replicated
/// fan-out log entries no group still needs ([`messaging::grouped_message_needed`]),
/// with the id-age TTL as a backstop, and return the reclaimed ids so the caller
/// deletes their `Storage` payloads (the state machine cannot touch `Storage`).
fn apply_mq_sweep_grouped(target: &mut ApplyTarget, topic: &str, now_ms: u64) -> Vec<String> {
    // Snapshot every registered group's state.
    let state_prefix = messaging::gstate_prefix(topic);
    let mut states = Vec::new();
    for (key, raw) in target.data.range(state_prefix.clone()..) {
        if !key.starts_with(&state_prefix) {
            break;
        }
        if !messaging::is_direct_child(key, &state_prefix) {
            continue;
        }
        if let Ok(state) = serde_json::from_slice::<messaging::GroupState>(raw) {
            states.push(state);
        }
    }

    // Collect the log ids first (can't mutate `target.data` while ranging it).
    let log_prefix = messaging::glog_prefix(topic);
    let mut ids = Vec::new();
    for (key, _) in target.data.range(log_prefix.clone()..) {
        if !key.starts_with(&log_prefix) {
            break;
        }
        if messaging::is_direct_child(key, &log_prefix) {
            ids.push(key[log_prefix.len()..].to_string());
        }
    }

    // A dead-lettered message (any group) PINS its retained log+payload against reclaim until the
    // dead-letter is redriven or purged — so a redrive always has the payload. Gather the dead ids.
    let gdead_prefix = messaging::gdead_topic_prefix(topic);
    let mut dead_ids = std::collections::HashSet::new();
    for (key, _) in target.data.range(gdead_prefix.clone()..) {
        if !key.starts_with(&gdead_prefix) {
            break;
        }
        if let Some((_, id)) = messaging::split_group_id(&key[gdead_prefix.len()..]) {
            dead_ids.insert(id.to_string());
        }
    }

    let mut reclaimed = Vec::new();
    for id in ids {
        let pinned = dead_ids.contains(&id);
        let needed = messaging::grouped_message_needed(&states, &id);
        let expired = messaging::id_millis(&id) + messaging::GROUP_RETENTION_MS < now_ms;
        if !pinned && (!needed || expired) {
            target.remove(messaging::glog_key(topic, &id));
            reclaimed.push(id);
        }
    }
    reclaimed
}

/// A message leased by an [`WriteOp::MqClaim`] proposal: the durable id and the
/// attempt charged. The claiming node fetches the payload from shared `Storage`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClaimedRecord {
    /// The durable message id.
    pub id: String,
    /// Delivery attempts so far, including this one (starts at 1).
    pub attempts: u32,
    /// The message's host-minted durable signed-context envelope (R1), if any — carried back to
    /// the claiming node so it resolves the producer's own-tenant. `#[serde(default)]` for a
    /// rolling upgrade (an older leader's claim response omits it ⇒ no context ⇒ fail closed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_context: Option<String>,
    /// The message's **inlined payload** (A3), if the body rode in the replicated record instead of
    /// object storage — carried back so the claiming node delivers it without a `Storage` fetch.
    /// `None` ⇒ fetch from `Storage` at [`messaging::payload_key`]. `#[serde(default)]` for a
    /// rolling upgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline: Option<Vec<u8>>,
}

/// The result of applying a [`WriteOp`]: empty for KV/ack/nack/publish, or the
/// leased records for a claim.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum WriteResponse {
    /// A KV-style write (Put/Delete/Batch/publish/ack/nack) — no data.
    #[default]
    Kv,
    /// A claim's leased records (id + attempt count).
    Claimed(Vec<ClaimedRecord>),
    /// A [`WriteOp::CompareAndSwap`] outcome (B10): whether the swap happened (the observed value
    /// still matched `expected`). The loser of an async-lane claim race reads `false` and re-scans.
    Cas(bool),
    /// A grouped retention sweep's reclaimed message ids (the caller deletes their
    /// `Storage` payloads).
    Reclaimed(Vec<String>),
    /// A [`WriteOp::MeshAdmit`] outcome (see [`AdmitOutcome`]).
    Admitted(AdmitOutcome),
    /// The leader refused to append the op: it needs cluster protocol `required` but the active
    /// protocol is `active` (see [`gated_client_write`]). Nothing was appended; the proposer falls
    /// back to the older path. Only ever answers an op an older binary can't send, so an older
    /// node never has to decode it.
    ProtocolRefused {
        /// The op's minimum protocol.
        required: u32,
        /// The leader's applied active protocol.
        active: u32,
    },
}

/// The outcome of applying a [`WriteOp::MeshAdmit`]: the joiner was admitted, the
/// token was already spent (replay), or the key is revoked (a tombstone bars it
/// until an explicit un-revoke — F6). Deterministic at the apply layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdmitOutcome {
    /// The joiner was trusted mesh-wide and the token spent.
    Admitted,
    /// The join token was already spent (single-use replay refused) → `409`.
    Spent,
    /// The key is revoked; a fresh token cannot re-admit it → an explicit
    /// un-revoke is required (F6).
    Revoked,
    /// The joiner's binary supports a lower protocol than the cluster's active one (decided at
    /// apply time, so a join racing a protocol raise can't slip in). The token is NOT spent.
    /// Only produced once the active protocol is ≥ 1, when every replica decodes it.
    ProtocolTooOld,
}

// ---- log store (in-memory) -------------------------------------------------

#[derive(Default)]
struct LogStoreInner {
    vote: Option<Vote<NodeId>>,
    log: BTreeMap<u64, Entry<TypeConfig>>,
    committed: Option<LogId<NodeId>>,
    last_purged: Option<LogId<NodeId>>,
}

/// An in-memory Raft log store (the persistent SlateDB-backed store is a
/// follow-up).
#[derive(Clone, Default)]
pub struct LogStore {
    inner: Arc<Mutex<LogStoreInner>>,
}

impl RaftLogReader<TypeConfig> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, StorageError<NodeId>> {
        let inner = self.inner.lock().await;
        Ok(inner
            .log
            .range(range)
            .map(|(_, entry)| entry.clone())
            .collect())
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, StorageError<NodeId>> {
        let inner = self.inner.lock().await;
        let last = inner
            .log
            .values()
            .next_back()
            .map(|e| e.log_id)
            .or(inner.last_purged);
        Ok(LogState {
            last_purged_log_id: inner.last_purged,
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        self.inner.lock().await.vote = Some(*vote);
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().await.vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<NodeId>>,
    ) -> Result<(), StorageError<NodeId>> {
        self.inner.lock().await.committed = committed;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().await.committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<TypeConfig>,
    ) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + Send,
    {
        {
            let mut inner = self.inner.lock().await;
            for entry in entries {
                inner.log.insert(entry.log_id.index, entry);
            }
        }
        // In-memory append is durable the moment it returns.
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().await;
        inner.log.split_off(&log_id.index);
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut inner = self.inner.lock().await;
        inner.last_purged = Some(log_id);
        let keep = inner.log.split_off(&(log_id.index + 1));
        inner.log = keep;
        Ok(())
    }
}

// ---- state machine (KV byte map) -------------------------------------------

#[derive(Clone)]
struct StoredSnapshot {
    meta: SnapshotMeta<NodeId, BasicNode>,
    data: Vec<u8>,
}

#[derive(Default)]
struct StateMachineInner {
    last_applied: Option<LogId<NodeId>>,
    last_membership: StoredMembership<NodeId, BasicNode>,
    /// The applied control-plane state: the replicated `KvStore` contents.
    data: BTreeMap<String, Vec<u8>>,
    current_snapshot: Option<StoredSnapshot>,
}

/// The Raft state machine: applies committed [`WriteOp`]s into an in-memory byte
/// map (the cluster-replicated `KvStore` contents) and snapshots it.
#[derive(Clone, Default)]
pub struct StateMachineStore {
    inner: Arc<Mutex<StateMachineInner>>,
    snapshot_idx: Arc<AtomicU64>,
    /// Test-only apply-lag injection (ms slept before each `apply` batch), so a test can hold one
    /// replica's applied view behind the committed log DETERMINISTICALLY (replication + votes keep
    /// flowing; only the state machine lags).
    #[cfg(test)]
    apply_delay_ms: Arc<AtomicU64>,
    /// Test-only apply observer (the durable state machine's production hook), so an in-process
    /// test can drive a [`ProtocolView`] from real applies.
    #[cfg(test)]
    observer: Arc<std::sync::Mutex<Option<Arc<dyn ApplyObserver>>>>,
}

/// The cluster's locally-applied control-plane state, read by the serving path
/// ([`RaftKv`] reads, [`crate::messaging::RaftMessaging`] introspection). Both
/// the in-memory [`StateMachineStore`] and the durable
/// [`PersistentStateMachine`](crate::persist::PersistentStateMachine) implement
/// it, so a node can be assembled with either without changing the facades.
#[async_trait::async_trait]
pub trait AppliedState: Send + Sync {
    /// Read an applied key from local state.
    async fn get(&self, key: &str) -> Option<Vec<u8>>;
    /// Keys with `prefix` in local applied state.
    async fn list_prefix(&self, prefix: &str) -> Vec<String>;
    /// Up to `limit` keys under `prefix` strictly after `{prefix}{after}`, in key order — the
    /// seek behind [`KvStore::list_from`](boatramp_core::kv::KvStore::list_from). The default
    /// filters a full [`list_prefix`](Self::list_prefix); the in-memory applied maps seek natively.
    async fn list_from(&self, prefix: &str, after: &str, limit: usize) -> Vec<String> {
        let start = format!("{prefix}{after}");
        let mut keys: Vec<String> = self
            .list_prefix(prefix)
            .await
            .into_iter()
            .filter(|k| k.as_str() > start.as_str())
            .collect();
        keys.sort();
        keys.truncate(limit);
        keys
    }
    /// The **applied, replicated** voter set — the node ids in the last APPLIED membership
    /// (`StoredMembership::voter_ids`), NOT the live `raft.metrics()` voter view (B8, Phase D
    /// topic sharding). Derived from applied state so every node converges to the identical set (any
    /// divergence bounded by apply lag), which is what makes a deterministic consistent-hash topic→
    /// node assignment agree fleet-wide with no coordinator chatter. Sorted ascending. The default is
    /// empty — a backend/mode with no membership concept (single-node) owns everything, so an empty
    /// set means "unsharded" (the caller treats it as "this node owns all topics").
    async fn applied_voters(&self) -> Vec<NodeId> {
        Vec::new()
    }
}

/// Notified after each committed batch is applied by the durable state machine,
/// with the raw-key mutations it produced (before durable-key translation). Lets
/// a subsystem mirror specific applied keys into its own in-memory view: the mesh
/// trust set tracks `mesh/trust/*` this way, so a join / rotation / revocation
/// committed on the leader propagates to every node's live trust set through
/// ordinary log replication — no side channel.
pub trait ApplyObserver: Send + Sync {
    /// The raw `WriteOp`s (original keys) applied by one `apply` call.
    fn on_apply(&self, muts: &[boatramp_core::kv::WriteOp]);
    /// Reconcile against the **full applied state** after a snapshot install
    /// wholesale-replaces local state (a lagging/joining node catching up via
    /// snapshot rather than the log). `data` is every applied key→value pair, so
    /// an observer can rebuild a view keyed on either (e.g. the trust set from
    /// keys, or the peer-address directory from values).
    fn on_reset(&self, data: &BTreeMap<String, Vec<u8>>);
}

impl StateMachineStore {
    /// Test-only: sleep `ms` before applying each committed batch on THIS replica (0 = no lag).
    #[cfg(test)]
    pub(crate) fn set_apply_delay_ms(&self, ms: u64) {
        self.apply_delay_ms.store(ms, Ordering::SeqCst);
    }

    /// Test-only: notify `observer` of every applied batch's mutations.
    #[cfg(test)]
    pub(crate) fn set_observer(&self, observer: Arc<dyn ApplyObserver>) {
        *self.observer.lock().unwrap() = Some(observer);
    }

    /// Read an applied key from the local state (the serving-path read).
    pub async fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.inner.lock().await.data.get(key).cloned()
    }

    /// Keys with `prefix` in the local applied state (the serving-path scan).
    pub async fn list_prefix(&self, prefix: &str) -> Vec<String> {
        self.inner
            .lock()
            .await
            .data
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .map(|(k, _)| k.clone())
            .collect()
    }
}

#[async_trait::async_trait]
impl AppliedState for StateMachineStore {
    async fn get(&self, key: &str) -> Option<Vec<u8>> {
        Self::get(self, key).await
    }
    async fn list_prefix(&self, prefix: &str) -> Vec<String> {
        Self::list_prefix(self, prefix).await
    }
    async fn list_from(&self, prefix: &str, after: &str, limit: usize) -> Vec<String> {
        let start = format!("{prefix}{after}");
        self.inner
            .lock()
            .await
            .data
            .range((
                std::ops::Bound::Excluded(start),
                std::ops::Bound::<String>::Unbounded,
            ))
            .take_while(|(k, _)| k.starts_with(prefix))
            .take(limit)
            .map(|(k, _)| k.clone())
            .collect()
    }
    async fn applied_voters(&self) -> Vec<NodeId> {
        // The last APPLIED membership's voter ids (B8) — replicated state, so identical across nodes.
        let mut ids: Vec<NodeId> = self
            .inner
            .lock()
            .await
            .last_membership
            .voter_ids()
            .collect();
        ids.sort_unstable();
        ids
    }
}

#[derive(Serialize, Deserialize)]
struct SnapshotPayload {
    last_applied: Option<LogId<NodeId>>,
    last_membership: StoredMembership<NodeId, BasicNode>,
    data: BTreeMap<String, Vec<u8>>,
}

impl RaftSnapshotBuilder<TypeConfig> for StateMachineStore {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>, StorageError<NodeId>> {
        let (payload, meta);
        {
            let inner = self.inner.lock().await;
            let last_log_id = inner.last_applied;
            let snapshot_id = format!(
                "{}-{}",
                last_log_id.map(|l| l.index).unwrap_or(0),
                self.snapshot_idx.fetch_add(1, Ordering::Relaxed)
            );
            payload = SnapshotPayload {
                last_applied: inner.last_applied,
                last_membership: inner.last_membership.clone(),
                data: inner.data.clone(),
            };
            meta = SnapshotMeta {
                last_log_id,
                last_membership: inner.last_membership.clone(),
                snapshot_id,
            };
        }
        let data = serde_json::to_vec(&payload).map_err(|e| {
            StorageError::from(StorageIOError::write_snapshot(Some(meta.signature()), &e))
        })?;
        self.inner.lock().await.current_snapshot = Some(StoredSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        });
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

impl RaftStateMachine<TypeConfig> for StateMachineStore {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<NodeId>>, StoredMembership<NodeId, BasicNode>), StorageError<NodeId>>
    {
        let inner = self.inner.lock().await;
        Ok((inner.last_applied, inner.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<WriteResponse>, StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + Send,
    {
        #[cfg(test)]
        {
            let lag = self.apply_delay_ms.load(Ordering::SeqCst);
            if lag > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(lag)).await;
            }
        }
        let mut inner = self.inner.lock().await;
        let mut responses = Vec::new();
        for entry in entries {
            inner.last_applied = Some(entry.log_id);
            let response = match entry.payload {
                EntryPayload::Blank => WriteResponse::Kv,
                EntryPayload::Normal(op) => {
                    // In-memory: apply to the map, discard the recorded mutations (tests may
                    // observe them).
                    let mut target = ApplyTarget::new(&mut inner.data);
                    let response = apply_op(&mut target, op);
                    #[cfg(test)]
                    if let Some(observer) = self.observer.lock().unwrap().as_ref() {
                        observer.on_apply(&target.muts);
                    }
                    response
                }
                EntryPayload::Membership(membership) => {
                    inner.last_membership = StoredMembership::new(Some(entry.log_id), membership);
                    WriteResponse::Kv
                }
            };
            responses.push(response);
        }
        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<NodeId>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<NodeId, BasicNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<NodeId>> {
        let bytes = snapshot.into_inner();
        let payload: SnapshotPayload = serde_json::from_slice(&bytes).map_err(|e| {
            StorageError::from(StorageIOError::read_snapshot(Some(meta.signature()), &e))
        })?;
        let mut inner = self.inner.lock().await;
        inner.last_applied = payload.last_applied;
        inner.last_membership = payload.last_membership;
        inner.data = payload.data;
        inner.current_snapshot = Some(StoredSnapshot {
            meta: meta.clone(),
            data: bytes,
        });
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<TypeConfig>>, StorageError<NodeId>> {
        Ok(self
            .inner
            .lock()
            .await
            .current_snapshot
            .as_ref()
            .map(|s| Snapshot {
                meta: s.meta.clone(),
                snapshot: Box::new(Cursor::new(s.data.clone())),
            }))
    }
}

// ---- in-process network (registry of node handles) -------------------------

/// A shared registry of the cluster's Raft handles. The in-process transport
/// (used by the multi-node test and single-binary clusters); a real HTTP mesh
/// is a follow-up slice.
#[derive(Clone, Default)]
pub struct Registry {
    nodes: Arc<StdMutex<BTreeMap<NodeId, openraft::Raft<TypeConfig>>>>,
}

impl Registry {
    pub fn register(&self, id: NodeId, raft: openraft::Raft<TypeConfig>) {
        self.nodes.lock().unwrap().insert(id, raft);
    }

    fn get(&self, id: NodeId) -> Option<openraft::Raft<TypeConfig>> {
        self.nodes.lock().unwrap().get(&id).cloned()
    }

    /// Drop a node from the registry (e.g. a crashed/removed peer), so writes no
    /// longer forward to it.
    pub fn remove(&self, id: NodeId) {
        self.nodes.lock().unwrap().remove(&id);
    }
}

/// A [`RaftNetworkFactory`] over the in-process [`Registry`].
#[derive(Clone, Default)]
pub struct NetworkFactory {
    registry: Registry,
}

impl NetworkFactory {
    pub fn new(registry: Registry) -> Self {
        Self { registry }
    }
}

impl RaftNetworkFactory<TypeConfig> for NetworkFactory {
    type Network = Network;

    async fn new_client(&mut self, target: NodeId, _node: &BasicNode) -> Self::Network {
        Network {
            registry: self.registry.clone(),
            target,
        }
    }
}

/// A network client to one target node, dispatching RPCs in-process.
pub struct Network {
    registry: Registry,
    target: NodeId,
}

impl Network {
    fn unreachable<E: std::error::Error + 'static>(&self) -> RPCError<NodeId, BasicNode, E> {
        RPCError::Network(NetworkError::new(&std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            format!("node {} not in registry", self.target),
        )))
    }
}

impl RaftNetwork<TypeConfig> for Network {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let raft = self
            .registry
            .get(self.target)
            .ok_or_else(|| self.unreachable())?;
        raft.append_entries(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let raft = self
            .registry
            .get(self.target)
            .ok_or_else(|| self.unreachable())?;
        raft.vote(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        let raft = self
            .registry
            .get(self.target)
            .ok_or_else(|| self.unreachable())?;
        raft.install_snapshot(rpc)
            .await
            .map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }
}

// ---- KvStore facade over the Raft cluster ----------------------------------

/// A [`KvStore`](boatramp_core::kv::KvStore) backed by the Raft cluster: writes
/// become Raft proposals (forwarded to the leader), reads come from this node's
/// **locally-applied** state. Content addressing makes the slight read lag
/// benign (a node always serves a fully-consistent old-or-new manifest), so
/// `DeployStore` runs unchanged over a cluster.
#[derive(Clone)]
pub struct RaftKv {
    /// Commits writes on the leader (in-process or over the HTTP mesh).
    forward: Arc<dyn Forwarder>,
    /// This node's applied state machine (the local read path) — in-memory or
    /// durable, behind [`AppliedState`].
    state: Arc<dyn AppliedState>,
    /// The last active cluster protocol this facade read ([`PROTOCOL_ACTIVE_KEY`]) — the
    /// synchronous answer for [`atomic_batch_if`](boatramp_core::kv::KvStore::atomic_batch_if).
    /// Every conditional batch re-reads the authoritative applied value.
    active_protocol: Arc<std::sync::atomic::AtomicU32>,
}

impl RaftKv {
    /// Build over a leader [`Forwarder`] (writes) and the local applied
    /// [`AppliedState`] (reads).
    pub fn new(forward: Arc<dyn Forwarder>, state: Arc<dyn AppliedState>) -> Self {
        Self {
            forward,
            state,
            active_protocol: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        }
    }

    /// The cluster's active protocol per this node's applied state ([`PROTOCOL_ACTIVE_KEY`];
    /// absent = `0`).
    pub async fn active_protocol(&self) -> u32 {
        let active = parse_protocol(self.state.get(PROTOCOL_ACTIVE_KEY).await.as_deref());
        self.active_protocol
            .store(active, std::sync::atomic::Ordering::Relaxed);
        active
    }

    /// Convenience: build with in-process leader forwarding via the [`Registry`]
    /// (single-binary clusters and tests).
    pub fn in_process(
        raft: openraft::Raft<TypeConfig>,
        registry: Registry,
        state: Arc<dyn AppliedState>,
    ) -> Self {
        Self::new(Arc::new(InProcessForwarder::new(raft, registry)), state)
    }

    /// Propose a write to the cluster, committing on the leader, discarding the
    /// (empty) response.
    async fn propose(&self, op: WriteOp) -> Result<(), boatramp_core::kv::KvError> {
        self.forward
            .commit(op)
            .await
            .map(|_| ())
            .map_err(|e| boatramp_core::kv::KvError::backend(e.to_string()))
    }

    /// Propose a write and return the leader's applied [`WriteResponse`] — the
    /// forwarding path for control-plane ops that need the result (mesh admit
    /// reads `Admitted(bool)`). Commits on the leader like any write.
    pub async fn propose_with_response(
        &self,
        op: WriteOp,
    ) -> Result<WriteResponse, boatramp_core::kv::KvError> {
        self.forward
            .commit(op)
            .await
            .map_err(|e| boatramp_core::kv::KvError::backend(e.to_string()))
    }
}

/// Submit `op` to the cluster, committing on the **leader**, and return the
/// leader's applied [`WriteResponse`]. If `raft` is a follower, forward to the
/// current leader (in-process via the [`Registry`]; the HTTP mesh forwards over
/// the wire in a real deployment), retrying briefly while leadership is in flux.
///
/// This is the single forwarding path shared by the [`RaftKv`] control-plane
/// facade and the [`crate::messaging`] coordinator — the only difference between
/// them is how they map the response and error.
/// The openraft client-write error (a write rejected at the Raft layer, or a
/// forward-to-leader signal). Shared by the in-process and mesh forwarders.
pub type ClientWriteRaftError = RaftError<NodeId, ClientWriteError<NodeId, BasicNode>>;

/// A failure committing a write to the cluster leader — the [`Forwarder`] error.
// `ClientWrite` wraps openraft's large `RaftError`; consistent with the crate's
// existing `result_large_err` allow for openraft errors (persist.rs).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, thiserror::Error)]
pub enum ForwardError {
    /// No leader is currently available to accept the write (election in flux).
    #[error("no leader available to commit the write")]
    NoLeader,
    /// The metrics name a leader that isn't in the peer directory (mesh).
    #[error("leader {0} not in the peer directory")]
    LeaderNotInDirectory(NodeId),
    /// The Raft layer rejected the client write.
    #[error("raft client-write failed: {0}")]
    ClientWrite(#[from] ClientWriteRaftError),
    /// The local applied view could not be made linearizable w.r.t. the leader —
    /// leadership changed during the read-index, or the local apply did not catch
    /// up within the barrier timeout. Transient; the caller may retry.
    #[error("could not establish a linearizable view: {0}")]
    NotLinearizable(String),
}

/// A failure changing cluster membership (`add_voter` / `remove_voter`).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, thiserror::Error)]
pub enum MembershipError {
    /// Refused: a cluster must keep at least one voter.
    #[error("refusing to remove the last voter from the cluster")]
    LastVoter,
    /// The Raft layer rejected the membership change.
    #[error("raft membership change failed: {0}")]
    Raft(#[from] ClientWriteRaftError),
}

pub async fn propose_to_leader(
    raft: &openraft::Raft<TypeConfig>,
    registry: &Registry,
    op: WriteOp,
) -> Result<WriteResponse, ForwardError> {
    let mut target = raft.clone();
    for _ in 0..10 {
        match target.client_write(op.clone()).await {
            Ok(resp) => return Ok(resp.data),
            Err(err) => match err.forward_to_leader() {
                Some(fwd) => match fwd.leader_id.and_then(|id| registry.get(id)) {
                    Some(leader) => target = leader,
                    // No known leader yet — wait for an election and retry.
                    None => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                },
                None => return Err(ForwardError::ClientWrite(err)),
            },
        }
    }
    Err(ForwardError::NoLeader)
}

/// Commits a [`WriteOp`] on the cluster **leader** from this node, hiding *how*
/// a write reaching a follower is forwarded: in-process via the [`Registry`]
/// ([`InProcessForwarder`], single-binary / tests) or over the peer mesh
/// ([`crate::http::HttpForwarder`], real multi-host clusters). The [`RaftKv`]
/// and [`crate::messaging::RaftMessaging`] facades take one of these, so the
/// same coordinator code runs in either deployment.
#[async_trait::async_trait]
pub trait Forwarder: Send + Sync {
    /// Commit `op` on the leader and return its applied response.
    async fn commit(&self, op: WriteOp) -> Result<WriteResponse, ForwardError>;

    /// Try to make THIS node's applied state reflect everything committed as of the call, so a
    /// subsequent LOCAL read (a purge / retention delete set, the publisher's "does this topic have
    /// consumer groups" retain decision) is correct even on a follower that is mid-replication.
    ///
    /// Returns [`LocalView::Linearized`] once that holds, or [`LocalView::NeedsBarrier`] when this
    /// forwarder cannot establish it locally (a follower behind a NETWORKED forwarder has no read-index
    /// RPC to the leader) — the caller then commits a replicated barrier write through
    /// [`commit`](Self::commit) and waits for it to apply locally, which is equally linearizable and
    /// needs nothing a peer of any version lacks. The default is `Linearized` — correct for a
    /// single-node forwarder and for one whose local view is already leader-authoritative.
    async fn ensure_linearizable(&self) -> Result<LocalView, ForwardError> {
        Ok(LocalView::Linearized)
    }

    /// A watch on THIS node's Raft metrics (it changes whenever the local apply advances), so a
    /// caller waiting for a replicated write to apply locally is woken event-driven instead of
    /// polling. `None` (the default) ⇒ the caller polls.
    fn local_metrics(&self) -> Option<crate::raft::LocalMetricsRx> {
        None
    }
}

/// A watch on a node's Raft metrics (see [`Forwarder::local_metrics`]).
pub type LocalMetricsRx = tokio::sync::watch::Receiver<openraft::RaftMetrics<NodeId, BasicNode>>;

/// The outcome of [`Forwarder::ensure_linearizable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalView {
    /// This node's applied state now reflects everything committed before the call.
    Linearized,
    /// Not established locally: commit a replicated barrier and wait for it to apply here.
    NeedsBarrier,
}

/// [`Forwarder::ensure_linearizable`] for a forwarder that reaches the leader over the network
/// (HTTP / overlay mesh): on the LEADER, a local read-index (`Raft::ensure_linearizable` — a quorum
/// heartbeat round confirming leadership) plus a wait for the local apply to reach it; on a
/// follower (or a leader that just lost leadership), [`LocalView::NeedsBarrier`]. Only the mesh
/// transports (the `http` feature, which `overlay` builds on) and the tests call it.
#[cfg(any(feature = "http", test))]
pub(crate) async fn networked_ensure_linearizable(
    raft: &openraft::Raft<TypeConfig>,
) -> Result<LocalView, ForwardError> {
    let (me, leader) = {
        let m = raft.metrics();
        let m = m.borrow();
        (m.id, m.current_leader)
    };
    if leader != Some(me) {
        return Ok(LocalView::NeedsBarrier);
    }
    match raft.ensure_linearizable().await {
        Ok(read_log_id) => {
            raft.wait(Some(std::time::Duration::from_secs(10)))
                .applied_index_at_least(read_log_id.map(|l| l.index), "leader read-index catch-up")
                .await
                .map_err(|e| ForwardError::NotLinearizable(e.to_string()))?;
            Ok(LocalView::Linearized)
        }
        // Leadership moved between the metrics read and the read-index: use the barrier.
        Err(e) if e.forward_to_leader().is_some() => Ok(LocalView::NeedsBarrier),
        Err(e) => Err(ForwardError::NotLinearizable(e.to_string())),
    }
}

/// A [`Forwarder`] that forwards to the leader **in-process** via the shared
/// [`Registry`] of Raft handles (single-binary clusters and tests).
pub struct InProcessForwarder {
    raft: openraft::Raft<TypeConfig>,
    registry: Registry,
}

impl InProcessForwarder {
    pub fn new(raft: openraft::Raft<TypeConfig>, registry: Registry) -> Self {
        Self { raft, registry }
    }
}

#[async_trait::async_trait]
impl Forwarder for InProcessForwarder {
    async fn commit(&self, op: WriteOp) -> Result<WriteResponse, ForwardError> {
        propose_to_leader(&self.raft, &self.registry, op).await
    }

    fn local_metrics(&self) -> Option<crate::raft::LocalMetricsRx> {
        Some(self.raft.metrics())
    }

    async fn ensure_linearizable(&self) -> Result<LocalView, ForwardError> {
        // Anchor to the leader's quorum-confirmed read log-id, then block until THIS
        // node's state machine has applied up to it. On the leader this is a local
        // read-index; on a follower it waits out replication+apply instead of racing it,
        // so a read-then-propose op (purge / retention sweep) never enumerates an
        // incomplete delete set. The *propose* always forwarded to the leader; the *read*
        // did not — this closes that gap.
        // A node that does not know the leader YET (just booted / mid-election) waits for one, as
        // the commit path does — an unknown leader is transient, never a reason to fail the read.
        let known = self.raft.metrics().borrow().current_leader;
        let leader_id = match known {
            Some(id) => id,
            None => self
                .raft
                .wait(Some(std::time::Duration::from_secs(10)))
                .metrics(|m| m.current_leader.is_some(), "a known leader")
                .await
                .ok()
                .and_then(|m| m.current_leader)
                .ok_or(ForwardError::NoLeader)?,
        };
        let leader = self
            .registry
            .get(leader_id)
            .ok_or(ForwardError::LeaderNotInDirectory(leader_id))?;
        let read_log_id = leader
            .ensure_linearizable()
            .await
            .map_err(|e| ForwardError::NotLinearizable(e.to_string()))?;
        self.raft
            .wait(Some(std::time::Duration::from_secs(10)))
            .applied_index_at_least(read_log_id.map(|l| l.index), "ensure_linearizable catch-up")
            .await
            .map_err(|e| ForwardError::NotLinearizable(e.to_string()))?;
        Ok(LocalView::Linearized)
    }
}

/// Whether `me` is the cluster's **current Raft leader**.
///
/// This is the gate for **leader-only jobs**: cron
/// single-firing, ACME issuance single-flight, and prune all run only on the
/// leader, so the cluster fires each exactly once with no separate lock service.
/// A follower (or a node mid-election) returns `false`, so during a leadership
/// gap no node fires — missed ticks are skipped, never caught up (matching the
/// single-node scheduler's no-catch-up rule).
pub fn is_leader(raft: &openraft::Raft<TypeConfig>, me: NodeId) -> bool {
    raft.metrics().borrow().current_leader == Some(me)
}

/// The current voter set as seen by `raft`.
fn voter_ids(raft: &openraft::Raft<TypeConfig>) -> std::collections::BTreeSet<NodeId> {
    raft.metrics()
        .borrow()
        .membership_config
        .membership()
        .voter_ids()
        .collect()
}

/// **Add a node to the cluster** as a voter (dynamic
/// membership — beyond the static bootstrap list). The new node must already be
/// running and reachable (registered in the in-process [`Registry`], or serving
/// its `/raft/*` over the HTTP mesh). First it joins as a **learner** and
/// catches up (replication only, blocking until caught up), then it is promoted
/// into the voter set via Raft joint consensus. Call on the **leader**.
pub async fn add_voter(
    leader: &openraft::Raft<TypeConfig>,
    id: NodeId,
) -> Result<(), MembershipError> {
    leader.add_learner(id, BasicNode::default(), true).await?;
    let mut voters = voter_ids(leader);
    voters.insert(id);
    leader.change_membership(voters, false).await?;
    Ok(())
}

/// **Remove a node from the cluster's voter set** (dynamic membership). The
/// remaining voters re-form the membership via joint consensus; the removed node
/// can then be shut down. Call on the **leader**. Refuses to remove the last
/// voter (a cluster needs at least one).
pub async fn remove_voter(
    leader: &openraft::Raft<TypeConfig>,
    id: NodeId,
) -> Result<(), MembershipError> {
    let mut voters = voter_ids(leader);
    if voters.len() <= 1 {
        return Err(MembershipError::LastVoter);
    }
    voters.remove(&id);
    leader.change_membership(voters, false).await?;
    Ok(())
}

/// How long a fresh read waits for its replicated barrier to apply on this node.
const FRESH_BARRIER_WAIT: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_secs(1)
} else {
    std::time::Duration::from_secs(10)
};

#[async_trait::async_trait]
impl boatramp_core::kv::KvStore for RaftKv {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, boatramp_core::kv::KvError> {
        Ok(self.state.get(key).await)
    }

    async fn get_fresh(&self, key: &str) -> Result<Option<Vec<u8>>, boatramp_core::kv::KvError> {
        // Linearizable: catch this node's applied state up to the leader's read index first, so
        // a follower never answers from behind a committed write. Where that cannot be
        // established locally, commit a replicated barrier and wait for it to apply HERE — every
        // write committed before the call precedes it in the log.
        let view = self
            .forward
            .ensure_linearizable()
            .await
            .map_err(|e| boatramp_core::kv::KvError::Backend(e.to_string()))?;
        if view == LocalView::NeedsBarrier {
            // A unique key per barrier (randomly-seeded std hashers + a process counter; no
            // crypto needed — it only has to differ from every other node's barrier).
            use std::hash::{BuildHasher, Hasher};
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            h.write_u32(std::process::id());
            let mut h2 = std::collections::hash_map::RandomState::new().build_hasher();
            h2.write_u64(h.finish());
            let barrier = format!("_cp/kvfresh/{:016x}{:016x}", h.finish(), h2.finish());
            self.propose(WriteOp::Put {
                key: barrier.clone(),
                value: Vec::new(),
            })
            .await?;
            let deadline = std::time::Instant::now() + FRESH_BARRIER_WAIT;
            let mut metrics = self.forward.local_metrics();
            loop {
                if let Some(rx) = metrics.as_mut() {
                    rx.borrow_and_update();
                }
                if self.state.get(&barrier).await.is_some() {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    // The barrier key is cleaned up on this path too (best-effort, like below).
                    let _ = self.propose(WriteOp::Delete { key: barrier }).await;
                    return Err(boatramp_core::kv::KvError::Backend(
                        "fresh read: the replicated barrier did not apply on this node in time"
                            .to_string(),
                    ));
                }
                match metrics.as_mut() {
                    Some(rx) => {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_millis(200),
                            rx.changed(),
                        )
                        .await;
                    }
                    None => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
                }
            }
            let value = self.state.get(key).await;
            // Best-effort cleanup; a leftover barrier key is inert (reserved `_cp/` keyspace).
            let _ = self.propose(WriteOp::Delete { key: barrier }).await;
            return Ok(value);
        }
        Ok(self.state.get(key).await)
    }

    async fn put(&self, key: &str, value: Vec<u8>) -> Result<(), boatramp_core::kv::KvError> {
        self.propose(WriteOp::Put {
            key: key.to_string(),
            value,
        })
        .await
    }

    async fn delete(&self, key: &str) -> Result<(), boatramp_core::kv::KvError> {
        self.propose(WriteOp::Delete {
            key: key.to_string(),
        })
        .await
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, boatramp_core::kv::KvError> {
        Ok(self.state.list_prefix(prefix).await)
    }

    async fn list_from(
        &self,
        prefix: &str,
        after: &str,
        limit: usize,
    ) -> Result<Vec<String>, boatramp_core::kv::KvError> {
        // The applied state's seek (O(limit) on the in-memory maps), not the trait default's full
        // prefix scan per call.
        Ok(self.state.list_from(prefix, after, limit).await)
    }

    fn seeks_natively(&self) -> bool {
        // Both applied-state stores seek their ordered maps (the `AppliedState` default would not,
        // but every production state machine overrides it).
        true
    }

    async fn write_batch(
        &self,
        ops: Vec<boatramp_core::kv::WriteOp>,
    ) -> Result<(), boatramp_core::kv::KvError> {
        // One atomic Raft entry for the whole batch.
        let batch = ops
            .into_iter()
            .map(|op| match op {
                boatramp_core::kv::WriteOp::Put(key, value) => WriteOp::Put { key, value },
                boatramp_core::kv::WriteOp::Delete(key) => WriteOp::Delete { key },
            })
            .collect();
        self.propose(WriteOp::Batch(batch)).await
    }

    fn supports_cas(&self) -> bool {
        // The CAS is a single leader-serialized apply (`WriteOp::CompareAndSwap`), so it is
        // linearizable cluster-wide — the async-lane shard claim (B10) is safe over RaftKv.
        true
    }

    fn atomic_batch_if(&self) -> bool {
        self.active_protocol
            .load(std::sync::atomic::Ordering::Relaxed)
            >= TXN_MIN_PROTOCOL
    }

    async fn write_batch_if(
        &self,
        guards: &[boatramp_core::kv::Guard],
        ops: Vec<boatramp_core::kv::WriteOp>,
    ) -> Result<bool, boatramp_core::kv::KvError> {
        if self.active_protocol().await >= TXN_MIN_PROTOCOL {
            let ops_for_fallback = ops.clone();
            // Every member decodes `Txn`: one entry, one apply — atomic cluster-wide.
            let resp = self
                .propose_with_response(WriteOp::Txn {
                    guards: guards
                        .iter()
                        .map(|g| TxnGuard {
                            key: g.key.clone(),
                            expected: g.expected.clone(),
                        })
                        .collect(),
                    ops: ops
                        .into_iter()
                        .map(|op| match op {
                            boatramp_core::kv::WriteOp::Put(key, value) => {
                                TxnOp::Put { key, value }
                            }
                            boatramp_core::kv::WriteOp::Delete(key) => TxnOp::Delete { key },
                        })
                        .collect(),
                })
                .await?;
            match resp {
                WriteResponse::Cas(applied) => return Ok(applied),
                // The leader's applied protocol is below ours (e.g. an operator pin we haven't
                // applied yet): nothing was appended — take the older path.
                WriteResponse::ProtocolRefused { .. } => {}
                _ => return Ok(false),
            }
            return fallback_batch_if(self, guards, ops_for_fallback).await;
        }
        fallback_batch_if(self, guards, ops).await
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        value: Vec<u8>,
    ) -> Result<bool, boatramp_core::kv::KvError> {
        // Propose the CAS to the leader; the apply compares the replicated bytes and swaps at most
        // once cluster-wide. Read back whether THIS proposal won (the loser re-scans, never re-runs).
        let resp = self
            .propose_with_response(WriteOp::CompareAndSwap {
                key: key.to_string(),
                expected: expected.map(<[u8]>::to_vec),
                value,
            })
            .await?;
        match resp {
            WriteResponse::Cas(swapped) => Ok(swapped),
            // A non-CAS response can only mean a programming error (wrong op); fail closed (no swap)
            // rather than claim a win we didn't get.
            _ => Ok(false),
        }
    }
}

/// The **pre-protocol-1 path** for a conditional batch (a member still runs a binary that can't
/// decode [`WriteOp::Txn`]): best-effort, built only from ops every replica decodes. It checks the
/// guards with a linearizable read, then claims the first guard the batch writes with a
/// [`WriteOp::CompareAndSwap`] (so two writers that read the same guard value can't both proceed)
/// and commits the rest as one [`WriteOp::Batch`]. Not atomic: another write can land between the
/// claim and the batch. Logged once per process; `boatramp cluster status` shows the active
/// protocol.
async fn fallback_batch_if(
    kv: &RaftKv,
    guards: &[boatramp_core::kv::Guard],
    mut ops: Vec<boatramp_core::kv::WriteOp>,
) -> Result<bool, boatramp_core::kv::KvError> {
    use boatramp_core::kv::{KvStore, WriteOp as KvWriteOp};
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!(
            required = TXN_MIN_PROTOCOL,
            "cluster protocol below {TXN_MIN_PROTOCOL}: conditional writes use the best-effort \
             (non-atomic) path until every member runs a binary that supports it \
             (see `boatramp cluster status`)"
        );
    }
    for guard in guards {
        if !guard.holds(kv.get_fresh(&guard.key).await?.as_deref()) {
            return Ok(false);
        }
    }
    let claim = guards.iter().find_map(|g| {
        ops.iter().rev().find_map(|op| match op {
            KvWriteOp::Put(key, value) if *key == g.key => Some((g, value.clone())),
            _ => None,
        })
    });
    if let Some((guard, value)) = claim {
        if !kv
            .compare_and_swap(&guard.key, guard.expected.as_deref(), value)
            .await?
        {
            return Ok(false);
        }
        let key = guard.key.clone();
        ops.retain(|op| !matches!(op, KvWriteOp::Put(k, _) if *k == key));
    }
    if !ops.is_empty() {
        kv.write_batch(ops).await?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use boatramp_core::kv::KvStore;
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    use openraft::{Config, Raft};

    /// `MeshAdmit` is deterministic and single-use at the apply layer: the first
    /// apply of a `jti` admits the node (records the spent handle +
    /// trusts its key in one entry); a replay of that `jti` is a no-op that admits
    /// nothing — so a stolen/replayed join token can never double-admit, even if
    /// two applies race on the leader.
    #[test]
    fn mesh_admit_is_deterministic_and_single_use() {
        let mut data = BTreeMap::new();

        let mut t = ApplyTarget::new(&mut data);
        let first = apply_op(
            &mut t,
            WriteOp::MeshAdmit {
                jti: "jti-1".into(),
                node: 5,
                pubkey_hex: "aa01".into(),
                addr: None,
                protocol: 0,
            },
        );
        assert_eq!(first, WriteResponse::Admitted(AdmitOutcome::Admitted));
        assert!(data.contains_key(&trust_key_hex(5, "aa01")), "node trusted");
        assert!(data.contains_key("mesh/join/used/jti-1"), "handle spent");

        // Replaying the same jti — even for a different key — admits nothing.
        let mut t2 = ApplyTarget::new(&mut data);
        let replay = apply_op(
            &mut t2,
            WriteOp::MeshAdmit {
                jti: "jti-1".into(),
                node: 5,
                pubkey_hex: "bb02".into(),
                addr: None,
                protocol: 0,
            },
        );
        assert_eq!(replay, WriteResponse::Admitted(AdmitOutcome::Spent));
        assert!(
            !data.contains_key(&trust_key_hex(5, "bb02")),
            "a replayed jti must not admit a different key"
        );

        // A fresh jti admits normally (independent tokens are unaffected).
        let mut t3 = ApplyTarget::new(&mut data);
        let second = apply_op(
            &mut t3,
            WriteOp::MeshAdmit {
                jti: "jti-2".into(),
                node: 6,
                pubkey_hex: "cc03".into(),
                addr: None,
                protocol: 0,
            },
        );
        assert_eq!(second, WriteResponse::Admitted(AdmitOutcome::Admitted));
        assert!(data.contains_key(&trust_key_hex(6, "cc03")));
    }

    /// B10 cross-node CAS: [`WriteOp::CompareAndSwap`] applies deterministically and swaps at most
    /// once for a given observed value. Two racing claimers of the same `Queued` invocation both
    /// propose a CAS onto the SAME observed bytes; when the applies serialize, only the FIRST sees
    /// the match — the second sees the already-swapped bytes and is a no-op. This is the exact
    /// serialization the async-lane shard claim relies on for "at most one node runs an invocation."
    #[test]
    fn compare_and_swap_swaps_at_most_once_per_observed_value() {
        let mut data = BTreeMap::new();
        data.insert("inv/1".to_string(), b"queued".to_vec());

        // Node A's claim: observed "queued" → wants "running-A". Applies first → wins.
        let mut t = ApplyTarget::new(&mut data);
        let a = apply_op(
            &mut t,
            WriteOp::CompareAndSwap {
                key: "inv/1".into(),
                expected: Some(b"queued".to_vec()),
                value: b"running-A".to_vec(),
            },
        );
        assert_eq!(a, WriteResponse::Cas(true), "first claimer wins");
        assert_eq!(
            data.get("inv/1").map(Vec::as_slice),
            Some(&b"running-A"[..])
        );

        // Node B's claim in the double-owner window: it ALSO observed "queued" and proposes onto it,
        // but its apply serializes AFTER A's → the value is now "running-A" ≠ "queued" → no swap.
        let mut t2 = ApplyTarget::new(&mut data);
        let b = apply_op(
            &mut t2,
            WriteOp::CompareAndSwap {
                key: "inv/1".into(),
                expected: Some(b"queued".to_vec()),
                value: b"running-B".to_vec(),
            },
        );
        assert_eq!(
            b,
            WriteResponse::Cas(false),
            "the loser's stale-expected CAS is a no-op"
        );
        assert_eq!(
            data.get("inv/1").map(Vec::as_slice),
            Some(&b"running-A"[..]),
            "the record is NOT overwritten by the loser"
        );

        // Expect-absent (create-if-missing) semantics: swaps only when the key is absent.
        let mut t3 = ApplyTarget::new(&mut data);
        let miss = apply_op(
            &mut t3,
            WriteOp::CompareAndSwap {
                key: "inv/2".into(),
                expected: None,
                value: b"created".to_vec(),
            },
        );
        assert_eq!(miss, WriteResponse::Cas(true));
        assert_eq!(data.get("inv/2").map(Vec::as_slice), Some(&b"created"[..]));
    }

    /// End-to-end over a live single-node Raft: [`RaftKv::compare_and_swap`] forwards through the
    /// leader apply, so two concurrent claimers of the same value yield exactly one winner cluster-
    /// wide. This is the CAS-claim race gate at the RaftKv seam (the KV the cluster deploy store uses).
    #[tokio::test]
    async fn raftkv_compare_and_swap_has_exactly_one_winner() {
        use boatramp_core::kv::KvStore;

        let registry = Registry::default();
        let config = Arc::new(Config::default().validate().unwrap());
        let (log, sm) = (LogStore::default(), StateMachineStore::default());
        let network = NetworkFactory::new(registry.clone());
        let raft = Raft::new(1, config, network, log, sm.clone())
            .await
            .unwrap();
        registry.register(1, raft.clone());
        raft.initialize(std::collections::BTreeSet::from([1]))
            .await
            .unwrap();
        // Wait for this node to become leader before proposing.
        for _ in 0..50 {
            if is_leader(&raft, 1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let kv: Arc<dyn KvStore> =
            Arc::new(RaftKv::in_process(raft, registry, Arc::new(sm.clone())));
        kv.put("inv/x", b"queued".to_vec()).await.unwrap();

        // 16 racers all try queued→<id>; the leader-serialized apply admits exactly one.
        let mut set = tokio::task::JoinSet::new();
        for i in 0..16u32 {
            let kv = kv.clone();
            set.spawn(async move {
                kv.compare_and_swap("inv/x", Some(b"queued"), i.to_le_bytes().to_vec())
                    .await
                    .unwrap()
            });
        }
        let mut wins = 0;
        while let Some(res) = set.join_next().await {
            if res.unwrap() {
                wins += 1;
            }
        }
        assert_eq!(
            wins, 1,
            "exactly one racing CAS wins through the Raft apply"
        );
    }

    /// A revocation tombstone bars re-admission (F6): once `mesh/revoked/{key}`
    /// is set, a **fresh** join token for that key is refused (`Revoked`) and the
    /// token is **not** spent — so it becomes redeemable again only after an
    /// explicit un-revoke (tombstone delete). This is the durable, re-admit-proof
    /// property that makes a `revoke` racing an `admit` always end revoked.
    #[test]
    fn revocation_tombstone_bars_readmission_until_unrevoked() {
        let mut data = BTreeMap::new();
        // The key was revoked (tombstone present), trust already gone.
        data.insert(revoked_key("dd04"), Vec::new());

        // A fresh token for the revoked key is refused, trust NOT restored,
        // and — critically — the token handle is NOT consumed.
        let mut t = ApplyTarget::new(&mut data);
        let barred = apply_op(
            &mut t,
            WriteOp::MeshAdmit {
                jti: "jti-revoked".into(),
                node: 7,
                pubkey_hex: "dd04".into(),
                addr: None,
                protocol: 0,
            },
        );
        assert_eq!(barred, WriteResponse::Admitted(AdmitOutcome::Revoked));
        assert!(!data.contains_key(&trust_key_hex(7, "dd04")), "no re-trust");
        assert!(
            !data.contains_key("mesh/join/used/jti-revoked"),
            "a barred admit must not spend the token"
        );

        // Un-revoke (delete the tombstone) → the same token now admits.
        data.remove(&revoked_key("dd04"));
        let mut t2 = ApplyTarget::new(&mut data);
        let now_ok = apply_op(
            &mut t2,
            WriteOp::MeshAdmit {
                jti: "jti-revoked".into(),
                node: 7,
                pubkey_hex: "dd04".into(),
                addr: None,
                protocol: 0,
            },
        );
        assert_eq!(now_ok, WriteResponse::Admitted(AdmitOutcome::Admitted));
        assert!(data.contains_key(&trust_key_hex(7, "dd04")), "re-admitted");
    }

    /// LOW-3 (round 4): a FRESH read on a follower whose applied state LAGS a committed write never
    /// answers from behind it — it commits a replicated barrier and waits for it to apply locally
    /// (here, the lagged write applies together with the barrier) — while a plain read returns the
    /// lagging value. An ownership decision is never made on a stale view.
    #[tokio::test]
    async fn get_fresh_on_a_lagging_follower_waits_for_a_barrier() {
        use std::sync::Mutex as StdMutex;
        /// A follower's applied state: `pending` holds a write committed on the leader but not yet
        /// applied here; it applies with the next committed entry (the barrier).
        #[derive(Default)]
        struct Lagging {
            applied: StdMutex<BTreeMap<String, Vec<u8>>>,
            pending: StdMutex<Vec<(String, Vec<u8>)>>,
        }
        #[async_trait::async_trait]
        impl AppliedState for Lagging {
            async fn get(&self, key: &str) -> Option<Vec<u8>> {
                self.applied.lock().unwrap().get(key).cloned()
            }
            async fn list_prefix(&self, prefix: &str) -> Vec<String> {
                self.applied
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|k| k.starts_with(prefix))
                    .cloned()
                    .collect()
            }
        }
        struct FollowerForwarder(Arc<Lagging>);
        #[async_trait::async_trait]
        impl Forwarder for FollowerForwarder {
            async fn commit(&self, op: WriteOp) -> Result<WriteResponse, ForwardError> {
                let state = &self.0;
                let mut applied = state.applied.lock().unwrap();
                for (k, v) in state.pending.lock().unwrap().drain(..) {
                    applied.insert(k, v);
                }
                match op {
                    WriteOp::Put { key, value } => {
                        applied.insert(key, value);
                    }
                    WriteOp::Delete { key } => {
                        applied.remove(&key);
                    }
                    _ => {}
                }
                Ok(WriteResponse::Kv)
            }
            async fn ensure_linearizable(&self) -> Result<LocalView, ForwardError> {
                Ok(LocalView::NeedsBarrier)
            }
        }
        let state = Arc::new(Lagging::default());
        state
            .applied
            .lock()
            .unwrap()
            .insert("projectinc/x".into(), b"old".to_vec());
        state
            .pending
            .lock()
            .unwrap()
            .push(("projectinc/x".into(), b"new".to_vec()));
        let kv = RaftKv::new(Arc::new(FollowerForwarder(state.clone())), state.clone());
        use boatramp_core::kv::KvStore as _;
        assert_eq!(
            kv.get("projectinc/x").await.unwrap().as_deref(),
            Some(&b"old"[..])
        );
        assert_eq!(
            kv.get_fresh("projectinc/x").await.unwrap().as_deref(),
            Some(&b"new"[..]),
            "a fresh read reflects every write committed before it"
        );
        assert!(
            state.list_prefix("_cp/kvfresh/").await.is_empty(),
            "the barrier key is cleaned up"
        );
    }

    /// LOW (round 5): a fresh read whose barrier never applies here times out with an error — and
    /// still removes its barrier key (never left behind in `_cp/kvfresh/`).
    #[tokio::test]
    async fn get_fresh_cleans_up_its_barrier_on_timeout() {
        use std::sync::Mutex as StdMutex;
        #[derive(Default)]
        struct Never {
            deleted: StdMutex<Vec<String>>,
        }
        #[async_trait::async_trait]
        impl AppliedState for Never {
            async fn get(&self, _: &str) -> Option<Vec<u8>> {
                None
            }
            async fn list_prefix(&self, _: &str) -> Vec<String> {
                Vec::new()
            }
        }
        struct Stuck(Arc<Never>);
        #[async_trait::async_trait]
        impl Forwarder for Stuck {
            async fn commit(&self, op: WriteOp) -> Result<WriteResponse, ForwardError> {
                // Committed, but never applied on this node.
                if let WriteOp::Delete { key } = op {
                    self.0.deleted.lock().unwrap().push(key);
                }
                Ok(WriteResponse::Kv)
            }
            async fn ensure_linearizable(&self) -> Result<LocalView, ForwardError> {
                Ok(LocalView::NeedsBarrier)
            }
        }
        let state = Arc::new(Never::default());
        let kv = RaftKv::new(Arc::new(Stuck(state.clone())), state.clone());
        use boatramp_core::kv::KvStore as _;
        assert!(kv.get_fresh("projectinc/x").await.is_err());
        let deleted = state.deleted.lock().unwrap().clone();
        assert!(
            deleted.len() == 1 && deleted[0].starts_with("_cp/kvfresh/"),
            "the barrier is deleted on the timeout path: {deleted:?}"
        );
    }

    /// Spin up an in-process 3-node cluster, elect a leader, replicate a write,
    /// and confirm every node's applied state converges (activate on any node,
    /// visible on all).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn three_node_cluster_elects_and_replicates() {
        let registry = Registry::default();
        let config = Arc::new(
            Config {
                heartbeat_interval: 150,
                election_timeout_min: 300,
                election_timeout_max: 600,
                ..Default::default()
            }
            .validate()
            .unwrap(),
        );

        let mut rafts = BTreeMap::new();
        let mut sms: BTreeMap<NodeId, StateMachineStore> = BTreeMap::new();
        for id in 1..=3u64 {
            let sm = StateMachineStore::default();
            let raft = Raft::new(
                id,
                config.clone(),
                NetworkFactory::new(registry.clone()),
                LogStore::default(),
                sm.clone(),
            )
            .await
            .unwrap();
            registry.register(id, raft.clone());
            rafts.insert(id, raft);
            sms.insert(id, sm);
        }

        // Initialize the cluster with all three voters on node 1.
        let members: BTreeMap<NodeId, BasicNode> =
            (1..=3u64).map(|id| (id, BasicNode::default())).collect();
        rafts[&1].initialize(members).await.unwrap();

        // Wait for a leader to emerge.
        rafts[&1]
            .wait(Some(Duration::from_secs(30)))
            .metrics(|m| m.current_leader.is_some(), "a leader is elected")
            .await
            .unwrap();
        let leader = rafts[&1].metrics().borrow().current_leader.unwrap();

        // Write a control-plane key through the leader.
        rafts[&leader]
            .client_write(WriteOp::Put {
                key: "current/blog".to_string(),
                value: b"deploy-abc".to_vec(),
            })
            .await
            .unwrap();

        // Every node converges on the committed write in its applied state.
        for id in 1..=3u64 {
            rafts[&id]
                .wait(Some(Duration::from_secs(30)))
                .applied_index_at_least(Some(2), "the write applied")
                .await
                .unwrap();
            assert_eq!(
                sms[&id].get("current/blog").await.as_deref(),
                Some(b"deploy-abc".as_slice()),
                "node {id} did not converge on the replicated write"
            );
        }

        let voters: BTreeSet<NodeId> = rafts[&1]
            .metrics()
            .borrow()
            .membership_config
            .membership()
            .voter_ids()
            .collect();
        assert_eq!(voters, BTreeSet::from([1, 2, 3]));

        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// C1 gate's hardest clause: **leader loss → re-election → serving
    /// uninterrupted**. Kill the leader, the survivors elect a new one, and a
    /// write through a surviving node's `KvStore` still commits and is readable
    /// (alongside the pre-failure write).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn leader_loss_reelects_and_keeps_serving() {
        let (registry, mut rafts, sms) = cluster(3).await;
        let old_leader = rafts[&1].metrics().borrow().current_leader.unwrap();

        let kvs: BTreeMap<NodeId, RaftKv> = (1..=3u64)
            .map(|id| {
                (
                    id,
                    RaftKv::in_process(
                        rafts[&id].clone(),
                        registry.clone(),
                        Arc::new(sms[&id].clone()),
                    ),
                )
            })
            .collect();

        // A write before the failure.
        kvs[&old_leader]
            .put("current/blog", b"deploy-1".to_vec())
            .await
            .unwrap();

        // Kill the leader.
        let survivors: Vec<NodeId> = (1..=3u64).filter(|id| *id != old_leader).collect();
        registry.remove(old_leader);
        rafts.remove(&old_leader).unwrap().shutdown().await.unwrap();

        // The survivors elect a new leader.
        rafts[&survivors[0]]
            .wait(Some(Duration::from_secs(30)))
            .metrics(
                |m| matches!(m.current_leader, Some(l) if l != old_leader),
                "a new leader (not the dead one) is elected",
            )
            .await
            .unwrap();

        // A write through a surviving node still commits (forwarded to the new
        // leader) and both keys are readable on the survivors.
        kvs[&survivors[0]]
            .put("current/shop", b"deploy-2".to_vec())
            .await
            .unwrap();
        // Wait each survivor to apply up to the leader's last log index, rather
        // than a hard-coded one: a newly-elected leader appends a no-op entry,
        // which shifts the write's index, so the target must be read live.
        let new_leader = rafts[&survivors[0]]
            .metrics()
            .borrow()
            .current_leader
            .unwrap();
        let target = rafts[&new_leader].metrics().borrow().last_log_index;
        for id in &survivors {
            rafts[id]
                .wait(Some(Duration::from_secs(30)))
                .applied_index_at_least(target, "post-failover write applied")
                .await
                .unwrap();
            assert_eq!(
                kvs[id].get("current/blog").await.unwrap().as_deref(),
                Some(b"deploy-1".as_slice())
            );
            assert_eq!(
                kvs[id].get("current/shop").await.unwrap().as_deref(),
                Some(b"deploy-2".as_slice())
            );
        }

        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// **Cron single-firing**: leader-only jobs key off
    /// [`is_leader`], so across the cluster **exactly one** node fires a tick —
    /// and after the leader dies, exactly one (different) node takes over. No
    /// separate lock service.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cron_fires_only_on_leader() {
        let (registry, mut rafts, _sms) = cluster(3).await;

        let firing: Vec<NodeId> = (1..=3u64).filter(|id| is_leader(&rafts[id], *id)).collect();
        assert_eq!(firing.len(), 1, "exactly one node fires the cron tick");
        let old_leader = firing[0];

        // Kill the leader; the survivors elect exactly one new firing node.
        let survivors: Vec<NodeId> = (1..=3u64).filter(|id| *id != old_leader).collect();
        registry.remove(old_leader);
        rafts.remove(&old_leader).unwrap().shutdown().await.unwrap();
        rafts[&survivors[0]]
            .wait(Some(Duration::from_secs(30)))
            .metrics(
                |m| matches!(m.current_leader, Some(l) if l != old_leader),
                "a new leader takes over cron firing",
            )
            .await
            .unwrap();

        let firing: Vec<NodeId> = survivors
            .iter()
            .copied()
            .filter(|id| is_leader(&rafts[id], *id))
            .collect();
        assert_eq!(
            firing.len(),
            1,
            "still exactly one firing node after failover"
        );
        assert_ne!(firing[0], old_leader);

        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// Build an initialized `n`-node in-process cluster and wait for a leader.
    async fn cluster(
        n: u64,
    ) -> (
        Registry,
        BTreeMap<NodeId, Raft<TypeConfig>>,
        BTreeMap<NodeId, StateMachineStore>,
    ) {
        let (registry, rafts, sms, _logs) = cluster_with_logs(n).await;
        (registry, rafts, sms)
    }

    /// [`cluster`], also returning each node's log store (to inspect what was replicated).
    async fn cluster_with_logs(
        n: u64,
    ) -> (
        Registry,
        BTreeMap<NodeId, Raft<TypeConfig>>,
        BTreeMap<NodeId, StateMachineStore>,
        BTreeMap<NodeId, LogStore>,
    ) {
        let registry = Registry::default();
        let config = Arc::new(
            Config {
                heartbeat_interval: 150,
                election_timeout_min: 300,
                election_timeout_max: 600,
                ..Default::default()
            }
            .validate()
            .unwrap(),
        );
        let mut rafts = BTreeMap::new();
        let mut sms = BTreeMap::new();
        let mut logs = BTreeMap::new();
        for id in 1..=n {
            let sm = StateMachineStore::default();
            let log = LogStore::default();
            let raft = Raft::new(
                id,
                config.clone(),
                NetworkFactory::new(registry.clone()),
                log.clone(),
                sm.clone(),
            )
            .await
            .unwrap();
            registry.register(id, raft.clone());
            rafts.insert(id, raft);
            sms.insert(id, sm);
            logs.insert(id, log);
        }
        let members: BTreeMap<NodeId, BasicNode> =
            (1..=n).map(|id| (id, BasicNode::default())).collect();
        rafts[&1].initialize(members).await.unwrap();
        rafts[&1]
            .wait(Some(Duration::from_secs(30)))
            .metrics(|m| m.current_leader.is_some(), "leader elected")
            .await
            .unwrap();
        (registry, rafts, sms, logs)
    }

    // ---- conditional transactions + the cluster protocol gate ----

    /// The variant tags a v0.78 replica's `WriteOp` decodes (frozen: the enum as shipped in
    /// v0.78.1). Anything else is an "unknown variant" decode error on that replica — which stops
    /// it — so no such tag may reach the log until every member supports it.
    const V078_WRITE_OPS: &[&str] = &[
        "Put",
        "Delete",
        "Batch",
        "CompareAndSwap",
        "MqPublish",
        "MqClaim",
        "MqAck",
        "MqNack",
        "MqSetLastError",
        "MqClaimGrouped",
        "MqAckGrouped",
        "MqNackGrouped",
        "MqRedriveGroupedDead",
        "MqResetGroup",
        "MqDeleteGroup",
        "MqSetPaused",
        "MqSweepGrouped",
        "MeshAdmit",
    ];

    /// Whether a v0.78 replica could decode `op`, judged on its serialized (log/wire) form.
    fn v078_decodes(op: &WriteOp) -> bool {
        fn check(v: &serde_json::Value) -> bool {
            let Some((tag, body)) = v.as_object().and_then(|o| o.iter().next()) else {
                return false;
            };
            V078_WRITE_OPS.contains(&tag.as_str())
                && (tag != "Batch" || body.as_array().is_some_and(|ops| ops.iter().all(check)))
        }
        check(&serde_json::to_value(op).unwrap())
    }

    /// Every normal entry in `log`.
    async fn logged_ops(log: &LogStore) -> Vec<WriteOp> {
        let mut log = log.clone();
        log.try_get_log_entries(..)
            .await
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.payload {
                openraft::EntryPayload::Normal(op) => Some(op),
                _ => None,
            })
            .collect()
    }

    fn txn_count(ops: &[WriteOp]) -> usize {
        ops.iter()
            .filter(|op| matches!(op, WriteOp::Txn { .. }))
            .count()
    }

    fn kv_of(
        rafts: &BTreeMap<NodeId, Raft<TypeConfig>>,
        sms: &BTreeMap<NodeId, StateMachineStore>,
        registry: &Registry,
        id: NodeId,
    ) -> Arc<RaftKv> {
        Arc::new(RaftKv::in_process(
            rafts[&id].clone(),
            registry.clone(),
            Arc::new(sms[&id].clone()),
        ))
    }

    fn advert(protocol: u32) -> Vec<u8> {
        serde_json::to_vec(&ProtocolAdvert {
            protocol,
            version: String::new(),
            boot_ts_ms: 0,
        })
        .unwrap()
    }

    fn raise(target: u32, members: &[NodeId]) -> WriteOp {
        raise_probed(
            target,
            members,
            members.iter().map(|m| (*m, target)).collect(),
        )
    }

    fn raise_probed(target: u32, members: &[NodeId], probed: BTreeMap<NodeId, u32>) -> WriteOp {
        WriteOp::Put {
            key: PROTOCOL_RAISE_KEY.into(),
            value: serde_json::to_vec(&RaiseRequest {
                target,
                members: members.to_vec(),
                probed,
            })
            .unwrap(),
        }
    }

    fn admit(jti: &str, node: NodeId, protocol: u32) -> WriteOp {
        WriteOp::MeshAdmit {
            jti: jti.into(),
            node,
            pubkey_hex: format!("aa{node:02x}"),
            addr: None,
            protocol,
        }
    }

    /// GATE (M2b) — the raise is decided by its APPLY, at its place in the log: every named member
    /// AND every node the applied trust set holds must have an applied advertisement of at least
    /// the target; a ceiling caps it; it never lowers.
    #[test]
    fn a_raise_applies_only_when_every_node_supports_it() {
        let mut data = BTreeMap::new();
        data.insert(protocol_node_key(1), advert(1));
        data.insert(protocol_node_key(2), advert(1));
        // An old joiner admitted (applied) BEFORE the raise: trusted, no advertisement.
        apply_op(&mut ApplyTarget::new(&mut data), admit("j-old", 9, 0));
        apply_op(&mut ApplyTarget::new(&mut data), raise(1, &[1, 2]));
        assert_eq!(
            data.get(PROTOCOL_ACTIVE_KEY),
            None,
            "a trusted node without support blocks the raise"
        );
        // A named member without support blocks it too.
        let mut data = BTreeMap::new();
        data.insert(protocol_node_key(1), advert(1));
        apply_op(&mut ApplyTarget::new(&mut data), raise(1, &[1, 2]));
        assert_eq!(data.get(PROTOCOL_ACTIVE_KEY), None);
        // A ceiling caps it.
        data.insert(protocol_node_key(2), advert(1));
        data.insert(PROTOCOL_CEILING_KEY.into(), b"0".to_vec());
        apply_op(&mut ApplyTarget::new(&mut data), raise(1, &[1, 2]));
        assert_eq!(data.get(PROTOCOL_ACTIVE_KEY), None, "the ceiling holds");
        data.remove(PROTOCOL_CEILING_KEY);
        apply_op(&mut ApplyTarget::new(&mut data), raise(1, &[1, 2]));
        assert_eq!(
            data.get(PROTOCOL_ACTIVE_KEY).map(Vec::as_slice),
            Some(&b"1"[..]),
            "raised once every node supports it"
        );
        // Never lowered by a raise request.
        apply_op(&mut ApplyTarget::new(&mut data), raise(0, &[1, 2]));
        assert_eq!(
            data.get(PROTOCOL_ACTIVE_KEY).map(Vec::as_slice),
            Some(&b"1"[..])
        );

        // R1 — the live answers ride in the request: a node whose RECORD says 1 but whose live
        // answer was 0 (rolled back), or that the leader never probed (admitted after it
        // decided), blocks the raise on every replica.
        let mut data = BTreeMap::new();
        data.insert(protocol_node_key(1), advert(1));
        data.insert(protocol_node_key(2), advert(1));
        apply_op(
            &mut ApplyTarget::new(&mut data),
            raise_probed(1, &[1, 2], [(1, 1), (2, 0)].into_iter().collect()),
        );
        assert_eq!(data.get(PROTOCOL_ACTIVE_KEY), None, "a live 0 blocks it");
        apply_op(
            &mut ApplyTarget::new(&mut data),
            raise_probed(1, &[1, 2], [(1, 1)].into_iter().collect()),
        );
        assert_eq!(
            data.get(PROTOCOL_ACTIVE_KEY),
            None,
            "an unprobed node blocks it"
        );
        apply_op(&mut ApplyTarget::new(&mut data), raise(1, &[1, 2]));
        assert_eq!(
            data.get(PROTOCOL_ACTIVE_KEY).map(Vec::as_slice),
            Some(&b"1"[..])
        );
    }

    /// GATE (M2c) — a join applied AFTER a raise is refused by the `MeshAdmit` apply when the
    /// joiner's protocol is below the active one: not trusted, token not spent. A current joiner
    /// is admitted and its protocol recorded in the same entry.
    #[test]
    fn mesh_admit_refuses_a_joiner_below_the_active_protocol() {
        let mut data = BTreeMap::new();
        data.insert(PROTOCOL_ACTIVE_KEY.into(), b"1".to_vec());
        let old = apply_op(&mut ApplyTarget::new(&mut data), admit("j-1", 9, 0));
        assert_eq!(old, WriteResponse::Admitted(AdmitOutcome::ProtocolTooOld));
        assert!(!data.contains_key(&trust_key_hex(9, "aa09")), "not trusted");
        assert!(!data.contains_key("mesh/join/used/j-1"), "token not spent");
        let new = apply_op(&mut ApplyTarget::new(&mut data), admit("j-1", 9, 1));
        assert_eq!(new, WriteResponse::Admitted(AdmitOutcome::Admitted));
        assert_eq!(
            data.get(&protocol_node_key(9))
                .map(|raw| serde_json::from_slice::<ProtocolAdvert>(raw)
                    .unwrap()
                    .protocol),
            Some(1),
            "the joiner's protocol is recorded by the admitting entry"
        );
    }

    /// A probe answer per node (`None` = no answer: unreachable, or a binary that predates it).
    #[derive(Default)]
    struct MapProber(std::sync::Mutex<BTreeMap<NodeId, Option<u32>>>);

    #[async_trait::async_trait]
    impl crate::protocol::ProtocolProber for MapProber {
        async fn probe(&self, node: NodeId) -> Option<u32> {
            self.0.lock().unwrap().get(&node).copied().flatten()
        }
    }

    /// GATE (M1) — advertisements are not trusted on their own: node A upgrades (advertises 1),
    /// is rolled back to an old binary (its recorded advertisement stays 1, but it no longer
    /// answers the live check), then B and C upgrade. The leader's live check counts A as 0, so
    /// the protocol stays 0.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_rolled_back_node_holds_the_protocol_down_despite_its_advert() {
        use crate::protocol::ProtocolGate;
        let (registry, rafts, sms, logs) = cluster_with_logs(3).await;
        let kvs: BTreeMap<NodeId, Arc<RaftKv>> = (1..=3u64)
            .map(|id| (id, kv_of(&rafts, &sms, &registry, id)))
            .collect();
        let leader = rafts[&1].metrics().borrow().current_leader.unwrap();
        let a = (1..=3u64).find(|id| *id != leader).unwrap();
        let prober = Arc::new(MapProber::default());
        let gate = |id: NodeId, supported: u32| {
            ProtocolGate::new(id, rafts[&id].clone(), kvs[&id].clone())
                .with_supported(supported)
                .with_prober(prober.clone())
        };
        let set_live = |id: NodeId, answer: Option<u32>| {
            prober.0.lock().unwrap().insert(id, answer);
        };
        // A upgrades and advertises; the others are still old.
        for id in 1..=3u64 {
            set_live(id, (id == a).then_some(PROTOCOL));
        }
        gate(a, PROTOCOL).tick().await;
        // A is rolled back: it no longer answers, but its advertisement stays on record.
        set_live(a, None);
        assert!(
            kvs[&leader]
                .get(&protocol_node_key(a))
                .await
                .unwrap()
                .is_some()
        );
        // B and C upgrade.
        let gates: Vec<ProtocolGate> = (1..=3u64)
            .filter(|id| *id != a)
            .map(|id| gate(id, PROTOCOL))
            .collect();
        for id in (1..=3u64).filter(|id| *id != a) {
            set_live(id, Some(PROTOCOL));
        }
        for _ in 0..2 {
            for g in &gates {
                g.tick().await;
            }
        }
        for kv in kvs.values() {
            assert_eq!(
                kv.active_protocol().await,
                0,
                "a node that doesn't answer the live check holds it at 0"
            );
        }
        assert_eq!(
            kvs[&leader].get_fresh(&protocol_node_key(a)).await.unwrap(),
            None,
            "R1: the leader dropped A's stale advertisement"
        );
        assert_eq!(txn_count(&logged_ops(&logs[&leader]).await), 0);
        // Once A runs the new binary again (answers, and re-advertises), the leader raises.
        set_live(a, Some(PROTOCOL));
        gate(a, PROTOCOL).ensure_advertised().await.unwrap();
        let leader_gate = gate(leader, PROTOCOL);
        let mut active = 0;
        for _ in 0..50 {
            active = leader_gate.ratchet().await.unwrap();
            if active == PROTOCOL {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(active, PROTOCOL);
        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// GATE — the leader probes every node CONCURRENTLY (the raise holds the gate lock admission
    /// also takes, so unreachable nodes must cost one probe timeout, not one each): a prober that
    /// only answers once all probes are in flight at the same time sees every one of them at once.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_leader_probes_every_node_concurrently() {
        use crate::protocol::{ProtocolGate, ProtocolProber};
        struct Rendezvous {
            barrier: tokio::sync::Barrier,
            inflight: std::sync::atomic::AtomicUsize,
            peak: std::sync::atomic::AtomicUsize,
        }
        #[async_trait::async_trait]
        impl ProtocolProber for Rendezvous {
            async fn probe(&self, _node: NodeId) -> Option<u32> {
                use std::sync::atomic::Ordering::SeqCst;
                // Counted out on drop too: a timed-out probe is dropped mid-wait.
                struct InFlight<'a>(&'a std::sync::atomic::AtomicUsize);
                impl Drop for InFlight<'_> {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, SeqCst);
                    }
                }
                let now = self.inflight.fetch_add(1, SeqCst) + 1;
                let _in_flight = InFlight(&self.inflight);
                self.peak.fetch_max(now, SeqCst);
                self.barrier.wait().await;
                Some(PROTOCOL)
            }
        }
        let (registry, rafts, sms, _logs) = cluster_with_logs(3).await;
        let leader = rafts[&1].metrics().borrow().current_leader.unwrap();
        let kv = kv_of(&rafts, &sms, &registry, leader);
        // Five more trusted nodes (e.g. unreachable ones), on top of the two other members.
        for node in 10..15u64 {
            kv.put(&trust_key_hex(node, "aa"), Vec::new())
                .await
                .unwrap();
        }
        let probed = 2 + 5;
        let prober = Arc::new(Rendezvous {
            barrier: tokio::sync::Barrier::new(probed),
            inflight: std::sync::atomic::AtomicUsize::new(0),
            peak: std::sync::atomic::AtomicUsize::new(0),
        });
        ProtocolGate::new(leader, rafts[&leader].clone(), kv.clone())
            .with_prober(prober.clone())
            .ratchet()
            .await
            .unwrap();
        assert_eq!(
            prober.peak.load(std::sync::atomic::Ordering::SeqCst),
            probed,
            "every probe is in flight at once"
        );
        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// GATE (R2) — a newly elected leader whose state machine has NOT yet applied a committed pin
    /// must not let a `Txn` through: the leader-side gate first catches its apply up to the read
    /// index, so it sees the pin and refuses.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_new_leader_with_an_unapplied_pin_refuses_a_txn() {
        let (registry, mut rafts, sms, _logs) = cluster_with_logs(3).await;
        let views: BTreeMap<NodeId, ProtocolView> = (1..=3u64)
            .map(|id| {
                let view = ProtocolView::default();
                sms[&id].set_observer(Arc::new(ProtocolObserver(view.clone())));
                (id, view)
            })
            .collect();
        let old = rafts[&1].metrics().borrow().current_leader.unwrap();
        rafts[&old]
            .client_write(WriteOp::Put {
                key: PROTOCOL_ACTIVE_KEY.into(),
                value: b"1".to_vec(),
            })
            .await
            .unwrap();
        for id in 1..=3u64 {
            for _ in 0..200 {
                if views[&id].active() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(views[&id].active(), 1, "node {id} applied protocol 1");
        }
        // The followers keep replicating (and voting) but apply late.
        let followers: Vec<NodeId> = (1..=3u64).filter(|id| *id != old).collect();
        for id in &followers {
            sms[id].set_apply_delay_ms(4000);
        }
        // The pin commits on the old leader (a quorum has it in its log), then the leader dies.
        rafts[&old]
            .client_write(WriteOp::Put {
                key: PROTOCOL_ACTIVE_KEY.into(),
                value: b"0".to_vec(),
            })
            .await
            .unwrap();
        registry.remove(old);
        rafts.remove(&old).unwrap().shutdown().await.unwrap();
        let mut new = None;
        for _ in 0..600 {
            new = followers
                .iter()
                .copied()
                .find(|id| is_leader(&rafts[id], *id));
            if new.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let new = new.expect("a new leader is elected");
        assert_eq!(
            views[&new].active(),
            1,
            "the pin is committed but not applied yet"
        );
        let resp = gated_client_write(
            &rafts[&new],
            Some(&views[&new]),
            WriteOp::Txn {
                guards: Vec::new(),
                ops: vec![TxnOp::Put {
                    key: "slipped".into(),
                    value: b"1".to_vec(),
                }],
            },
        )
        .await
        .unwrap();
        assert_eq!(
            resp,
            WriteResponse::ProtocolRefused {
                required: 1,
                active: 0
            },
            "the new leader sees the committed pin before deciding"
        );
        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// GATE (M2 race) — an old joiner admitted through a FOLLOWER (its `MeshAdmit` applied before
    /// the leader's raise request) holds the raise back at apply time, so no `Txn` is ever
    /// proposed or logged: conditional writes keep to the older path.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_old_joiner_racing_a_raise_never_receives_a_txn() {
        use crate::protocol::ProtocolGate;
        let (registry, rafts, sms, logs) = cluster_with_logs(3).await;
        let kvs: BTreeMap<NodeId, Arc<RaftKv>> = (1..=3u64)
            .map(|id| (id, kv_of(&rafts, &sms, &registry, id)))
            .collect();
        let leader = rafts[&1].metrics().borrow().current_leader.unwrap();
        let follower = (1..=3u64).find(|id| *id != leader).unwrap();
        // Every member advertises the new protocol...
        for id in 1..=3u64 {
            ProtocolGate::new(id, rafts[&id].clone(), kvs[&id].clone())
                .ensure_advertised()
                .await
                .unwrap();
        }
        // ...and an old joiner is admitted through a follower before the raise lands.
        let resp = kvs[&follower]
            .propose_with_response(admit("j-race", 42, 0))
            .await
            .unwrap();
        assert_eq!(resp, WriteResponse::Admitted(AdmitOutcome::Admitted));
        // A leader whose decision predates that admission (it named only the three members)
        // proposes the raise; its APPLY sees the trusted old joiner and refuses it.
        let WriteOp::Put { key, value } = raise(1, &[1, 2, 3]) else {
            unreachable!()
        };
        kvs[&leader].put(&key, value).await.unwrap();
        for kv in kvs.values() {
            assert_eq!(
                kv.active_protocol().await,
                0,
                "the raise is refused at apply"
            );
        }
        // The leader's own gate agrees (its check includes the trust set).
        let leader_gate = ProtocolGate::new(leader, rafts[&leader].clone(), kvs[&leader].clone());
        assert_eq!(leader_gate.ratchet().await.unwrap(), 0);
        kvs[&leader].put("rev", b"1".to_vec()).await.unwrap();
        assert!(
            kvs[&follower]
                .write_batch_if(
                    &[boatramp_core::kv::Guard::new("rev", Some(b"1".to_vec()))],
                    vec![boatramp_core::kv::WriteOp::Put("rev".into(), b"2".to_vec())],
                )
                .await
                .unwrap()
        );
        for id in 1..=3u64 {
            let ops = logged_ops(&logs[&id]).await;
            assert_eq!(txn_count(&ops), 0, "node {id}: no Txn ever logged");
            assert!(ops.iter().all(v078_decodes), "node {id}");
        }
        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// `Txn` applies all-or-nothing on replicated bytes and reports whether it applied.
    #[test]
    fn txn_applies_all_or_nothing() {
        let mut data = BTreeMap::new();
        data.insert("rev".to_string(), b"1".to_vec());
        data.insert("old".to_string(), b"x".to_vec());
        let txn = |expected: &[u8]| WriteOp::Txn {
            guards: vec![
                TxnGuard {
                    key: "rev".into(),
                    expected: Some(expected.to_vec()),
                },
                TxnGuard {
                    key: "claim".into(),
                    expected: None,
                },
            ],
            ops: vec![
                TxnOp::Put {
                    key: "rev".into(),
                    value: b"2".to_vec(),
                },
                TxnOp::Put {
                    key: "cfg".into(),
                    value: b"new".to_vec(),
                },
                TxnOp::Delete { key: "old".into() },
            ],
        };
        let stale = apply_op(&mut ApplyTarget::new(&mut data), txn(b"0"));
        assert_eq!(stale, WriteResponse::Cas(false));
        assert_eq!(data.get("cfg"), None, "a failed guard writes nothing");
        assert_eq!(data.get("old").map(Vec::as_slice), Some(&b"x"[..]));

        let won = apply_op(&mut ApplyTarget::new(&mut data), txn(b"1"));
        assert_eq!(won, WriteResponse::Cas(true));
        assert_eq!(data.get("rev").map(Vec::as_slice), Some(&b"2"[..]));
        assert_eq!(data.get("cfg").map(Vec::as_slice), Some(&b"new"[..]));
        assert_eq!(data.get("old"), None);

        // The same proposal again (a retried forward) now fails its guard: no double apply.
        let again = apply_op(&mut ApplyTarget::new(&mut data), txn(b"1"));
        assert_eq!(again, WriteResponse::Cas(false));
    }

    /// The `Txn` wire tag is one a v0.78 replica can't decode — the reason it is gated.
    #[test]
    fn a_v078_replica_cannot_decode_txn() {
        let txn = WriteOp::Txn {
            guards: vec![],
            ops: vec![],
        };
        assert!(!v078_decodes(&txn));
        assert!(v078_decodes(&WriteOp::Batch(vec![
            WriteOp::CompareAndSwap {
                key: "k".into(),
                expected: None,
                value: vec![],
            }
        ])));
    }

    /// GATE — on a real 3-node raft cluster with the protocol active, two writers on DIFFERENT
    /// nodes that read the same guard value race conditional batches: exactly one commits, every
    /// replica converges on the winner's whole batch, and the loser's keys never land.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_conditional_batches_on_a_cluster_commit_exactly_one() {
        let (registry, rafts, sms, logs) = cluster_with_logs(3).await;
        let kvs: BTreeMap<NodeId, Arc<RaftKv>> = (1..=3u64)
            .map(|id| (id, kv_of(&rafts, &sms, &registry, id)))
            .collect();
        kvs[&1]
            .write_batch(vec![
                boatramp_core::kv::WriteOp::Put(PROTOCOL_ACTIVE_KEY.into(), b"1".to_vec()),
                boatramp_core::kv::WriteOp::Put("rev".into(), b"7".to_vec()),
            ])
            .await
            .unwrap();
        for kv in kvs.values() {
            // Every node must see the raise before proposing.
            for _ in 0..200 {
                if kv.active_protocol().await >= TXN_MIN_PROTOCOL {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(kv.atomic_batch_if());
        }
        let guard = [boatramp_core::kv::Guard::new("rev", Some(b"7".to_vec()))];
        let attempt = |id: NodeId| {
            let kv = kvs[&id].clone();
            let guard = guard.clone();
            async move {
                kv.write_batch_if(
                    &guard,
                    vec![
                        boatramp_core::kv::WriteOp::Put(
                            "rev".into(),
                            format!("8-{id}").into_bytes(),
                        ),
                        boatramp_core::kv::WriteOp::Put(format!("by/{id}"), b"1".to_vec()),
                    ],
                )
                .await
                .unwrap()
            }
        };
        let (a, b, c) = tokio::join!(attempt(1), attempt(2), attempt(3));
        assert_eq!(
            [a, b, c].iter().filter(|w| **w).count(),
            1,
            "exactly one racing conditional batch commits"
        );
        let winner = [(1, a), (2, b), (3, c)]
            .into_iter()
            .find(|(_, w)| *w)
            .unwrap()
            .0;
        for id in 1..=3u64 {
            let fresh = kvs[&id].get_fresh("rev").await.unwrap();
            assert_eq!(fresh, Some(format!("8-{winner}").into_bytes()), "node {id}");
            for other in (1..=3u64).filter(|o| *o != winner) {
                assert_eq!(sms[&id].get(&format!("by/{other}")).await, None);
            }
            assert!(sms[&id].get(&format!("by/{winner}")).await.is_some());
        }
        assert_eq!(
            txn_count(&logged_ops(&logs[&1]).await),
            3,
            "all three went as Txn"
        );
        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// GATE — the mixed-version cluster and the rolling upgrade. Two of three nodes run a binary
    /// that predates the gate (they advertise nothing): the active protocol stays 0, conditional
    /// batches take the fallback path, and EVERY replicated entry is one a v0.78 replica decodes.
    /// Upgrading those two nodes (they advertise protocol 1) lets the leader raise the protocol;
    /// conditional batches then go as one `Txn`. A node whose advertisement later disappears
    /// never lowers it (sticky), and an operator pin does.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn mixed_version_falls_back_then_flips_after_the_rolling_upgrade() {
        use crate::protocol::ProtocolGate;
        let (registry, rafts, sms, logs) = cluster_with_logs(3).await;
        let kvs: BTreeMap<NodeId, Arc<RaftKv>> = (1..=3u64)
            .map(|id| (id, kv_of(&rafts, &sms, &registry, id)))
            .collect();
        let gate = |id: NodeId, supported: u32| {
            ProtocolGate::new(id, rafts[&id].clone(), kvs[&id].clone()).with_supported(supported)
        };
        let tick_all = |gates: &[ProtocolGate]| {
            let gates = gates.to_vec();
            async move {
                for g in &gates {
                    g.tick().await;
                }
                // A second pass so the leader sees adverts written by followers in pass one.
                for g in &gates {
                    g.tick().await;
                }
            }
        };

        // Phase 1: nodes 2 and 3 run the old binary.
        let old = [gate(1, PROTOCOL), gate(2, 0), gate(3, 0)];
        tick_all(&old).await;
        for kv in kvs.values() {
            assert_eq!(
                kv.active_protocol().await,
                0,
                "a pre-gate member holds it at 0"
            );
            assert!(!kv.atomic_batch_if());
        }
        let status = old[0].status().await.unwrap();
        assert_eq!(status.blocking, vec![2, 3]);

        kvs[&2].put("rev", b"1".to_vec()).await.unwrap();
        let bump = |to: &str, tag: &str| {
            vec![
                boatramp_core::kv::WriteOp::Put("rev".into(), to.as_bytes().to_vec()),
                boatramp_core::kv::WriteOp::Put(format!("cfg/{tag}"), b"v".to_vec()),
            ]
        };
        let g1 = [boatramp_core::kv::Guard::new("rev", Some(b"1".to_vec()))];
        assert!(kvs[&2].write_batch_if(&g1, bump("2", "a")).await.unwrap());
        assert!(
            !kvs[&3].write_batch_if(&g1, bump("2", "b")).await.unwrap(),
            "the fallback still refuses a stale guard"
        );
        for id in 1..=3u64 {
            let ops = logged_ops(&logs[&id]).await;
            assert_eq!(txn_count(&ops), 0, "node {id}: no Txn before the flip");
            assert!(
                ops.iter().all(v078_decodes),
                "node {id}: every entry decodes on a v0.78 replica"
            );
        }

        // Phase 2: roll nodes 2 and 3 onto the new binary; the leader raises the protocol.
        let new = [gate(1, PROTOCOL), gate(2, PROTOCOL), gate(3, PROTOCOL)];
        tick_all(&new).await;
        for kv in kvs.values() {
            let mut active = 0;
            for _ in 0..200 {
                active = kv.active_protocol().await;
                if active >= PROTOCOL {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(active, PROTOCOL, "raised once every member advertises");
        }
        let g2 = [boatramp_core::kv::Guard::new("rev", Some(b"2".to_vec()))];
        assert!(kvs[&3].write_batch_if(&g2, bump("3", "c")).await.unwrap());
        assert_eq!(txn_count(&logged_ops(&logs[&1]).await), 1, "now one Txn");

        // Sticky: a vanished advertisement doesn't lower it.
        kvs[&1].delete(&protocol_node_key(3)).await.unwrap();
        new[0].tick().await;
        new[1].tick().await;
        let leader = rafts[&1].metrics().borrow().current_leader.unwrap();
        let leader_gate = &new[usize::try_from(leader - 1).unwrap()];
        assert_eq!(
            leader_gate.ratchet().await.unwrap(),
            PROTOCOL,
            "never lowered on its own"
        );

        // The operator pin lowers it (downgrade step 1) and holds it there.
        let pinned = leader_gate.pin(Some(0)).await.unwrap();
        assert_eq!((pinned.active, pinned.ceiling), (0, Some(0)));
        tick_all(&new).await;
        assert_eq!(
            leader_gate.ratchet().await.unwrap(),
            0,
            "the ceiling holds it"
        );
        let unpinned = leader_gate.pin(None).await.unwrap();
        assert_eq!(unpinned.ceiling, None);
        tick_all(&new).await;
        assert_eq!(
            leader_gate.ratchet().await.unwrap(),
            PROTOCOL,
            "raised again once unpinned"
        );

        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// The networked forwarders' local linearize step: on the LEADER a read-index that also waits
    /// for the local apply to reach it (`Linearized` — a write committed before the call is
    /// visible locally afterwards); on a follower `NeedsBarrier` (no read-index RPC to the
    /// leader — the caller commits a replicated barrier instead).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn networked_linearize_reads_index_on_the_leader_and_asks_followers_for_a_barrier() {
        let (_registry, rafts, sms) = cluster(3).await;
        let leader = rafts[&1].metrics().borrow().current_leader.unwrap();
        for raft in rafts.values() {
            raft.wait(Some(Duration::from_secs(30)))
                .metrics(|m| m.current_leader == Some(leader), "leader known")
                .await
                .unwrap();
        }
        rafts[&leader]
            .client_write(WriteOp::Put {
                key: "k".into(),
                value: b"v".to_vec(),
            })
            .await
            .unwrap();
        assert_eq!(
            networked_ensure_linearizable(&rafts[&leader])
                .await
                .unwrap(),
            LocalView::Linearized
        );
        assert_eq!(sms[&leader].get("k").await.as_deref(), Some(&b"v"[..]));
        for id in (1..=3u64).filter(|id| *id != leader) {
            assert_eq!(
                networked_ensure_linearizable(&rafts[&id]).await.unwrap(),
                LocalView::NeedsBarrier,
                "follower {id}"
            );
        }
        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// **Dynamic membership** (beyond the static
    /// bootstrap list): a brand-new node joins a running cluster as a voter,
    /// catches up, and serves the replicated state; then a node is removed and
    /// the survivors keep committing.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn membership_grows_and_shrinks() {
        let (registry, mut rafts, mut sms) = cluster(3).await;
        let leader = rafts[&1].metrics().borrow().current_leader.unwrap();

        // A write before the new node joins.
        rafts[&leader]
            .client_write(WriteOp::Put {
                key: "current/blog".into(),
                value: b"v1".to_vec(),
            })
            .await
            .unwrap();

        // Bring up a 4th node and register it on the mesh.
        let config = Arc::new(
            Config {
                heartbeat_interval: 150,
                election_timeout_min: 300,
                election_timeout_max: 600,
                ..Default::default()
            }
            .validate()
            .unwrap(),
        );
        let sm4 = StateMachineStore::default();
        let raft4 = Raft::new(
            4,
            config,
            NetworkFactory::new(registry.clone()),
            LogStore::default(),
            sm4.clone(),
        )
        .await
        .unwrap();
        registry.register(4, raft4.clone());
        rafts.insert(4, raft4);
        sms.insert(4, sm4);

        // Add it as a voter (learner catch-up + promotion) and confirm it both
        // joined the voter set and replicated the pre-join write.
        add_voter(&rafts[&leader], 4).await.unwrap();
        rafts[&4]
            .wait(Some(Duration::from_secs(30)))
            .applied_index_at_least(Some(2), "new voter caught up")
            .await
            .unwrap();
        assert!(voter_ids(&rafts[&leader]).contains(&4));
        assert_eq!(
            sms[&4].get("current/blog").await.as_deref(),
            Some(b"v1".as_slice())
        );

        // A write after the grow is visible on the new node. Wait up to the
        // leader's last index (membership changes added entries, so the write's
        // index isn't a fixed number).
        rafts[&leader]
            .client_write(WriteOp::Put {
                key: "current/shop".into(),
                value: b"v2".to_vec(),
            })
            .await
            .unwrap();
        let target = rafts[&leader].metrics().borrow().last_log_index;
        rafts[&4]
            .wait(Some(Duration::from_secs(30)))
            .applied_index_at_least(target, "post-grow write applied")
            .await
            .unwrap();
        assert_eq!(
            sms[&4].get("current/shop").await.as_deref(),
            Some(b"v2".as_slice())
        );

        // Shrink: remove node 4 from the voter set; the cluster keeps committing.
        remove_voter(&rafts[&leader], 4).await.unwrap();
        assert!(!voter_ids(&rafts[&leader]).contains(&4));
        registry.remove(4);
        rafts.remove(&4).unwrap().shutdown().await.unwrap();

        rafts[&leader]
            .client_write(WriteOp::Put {
                key: "current/docs".into(),
                value: b"v3".to_vec(),
            })
            .await
            .unwrap();

        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// The `KvStore` facade: a write submitted to a **follower** forwards to the
    /// leader, commits, and is then readable from every node's local applied
    /// state — `DeployStore` semantics over a cluster (C1 KvStore facade).
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn raftkv_write_on_follower_forwards_and_replicates() {
        let (registry, rafts, sms) = cluster(3).await;
        let leader = rafts[&1].metrics().borrow().current_leader.unwrap();
        let follower = (1..=3u64).find(|id| *id != leader).unwrap();

        let kvs: BTreeMap<NodeId, RaftKv> = (1..=3u64)
            .map(|id| {
                (
                    id,
                    RaftKv::in_process(
                        rafts[&id].clone(),
                        registry.clone(),
                        Arc::new(sms[&id].clone()),
                    ),
                )
            })
            .collect();

        // Write via the follower's KvStore — propose forwards to the leader.
        kvs[&follower]
            .put("current/blog", b"deploy-1".to_vec())
            .await
            .unwrap();
        // An atomic batch via the follower too.
        kvs[&follower]
            .write_batch(vec![
                boatramp_core::kv::WriteOp::Put("alias/blog/staging".into(), b"deploy-1".to_vec()),
                boatramp_core::kv::WriteOp::Put("domain/blog.example.com".into(), b"blog".into()),
            ])
            .await
            .unwrap();

        // Every node converges; reads come from each node's local applied state.
        for id in 1..=3u64 {
            rafts[&id]
                .wait(Some(Duration::from_secs(30)))
                .applied_index_at_least(Some(3), "writes applied")
                .await
                .unwrap();
            assert_eq!(
                kvs[&id].get("current/blog").await.unwrap().as_deref(),
                Some(b"deploy-1".as_slice()),
                "node {id}"
            );
            let aliases = kvs[&id].list_prefix("alias/blog/").await.unwrap();
            assert_eq!(aliases, vec!["alias/blog/staging".to_string()], "node {id}");
        }

        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }

    /// **C9 gate — cluster-managed certs.** Over the replicated control plane
    /// (a `KvCertStore` on each node's `RaftKv`): only the **leader** issues
    /// (single-flight), the cert **replicates to every node**, and followers
    /// serve it from local state **without ever calling the CA**.
    #[serial_test::serial]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cluster_managed_certs_issue_once_serve_everywhere() {
        use boatramp_core::cert::{CertStore, KvCertStore, StoredCert, ensure_cert};
        use boatramp_core::kv::KvStore;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let (registry, rafts, sms) = cluster(3).await;
        let leader = rafts[&1].metrics().borrow().current_leader.unwrap();

        // A KvCertStore on each node's control-plane KvStore facade.
        let stores: BTreeMap<NodeId, KvCertStore> = (1..=3u64)
            .map(|id| {
                let kv: Arc<dyn KvStore> = Arc::new(RaftKv::in_process(
                    rafts[&id].clone(),
                    registry.clone(),
                    Arc::new(sms[&id].clone()),
                ));
                (id, KvCertStore::new(kv))
            })
            .collect();

        let issues = AtomicUsize::new(0);
        let issue = || {
            issues.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok::<_, String>(StoredCert::new(
                "CHAIN",
                "KEY",
                4_000_000_000,
            )))
        };

        // The leader issues once and writes the cert to the replicated store.
        let issued = ensure_cert(&stores[&leader], "blog.example.com", true, 1000, 100, issue)
            .await
            .unwrap();
        assert!(issued.is_some());
        assert_eq!(issues.load(Ordering::SeqCst), 1);

        // Wait every node to apply the cert write (a Raft proposal).
        let target = rafts[&leader].metrics().borrow().last_log_index;
        for id in 1..=3u64 {
            rafts[&id]
                .wait(Some(Duration::from_secs(30)))
                .applied_index_at_least(target, "cert replicated")
                .await
                .unwrap();
        }

        // Every node serves the replicated cert; followers never issue.
        for id in 1..=3u64 {
            let got = stores[&id].get("blog.example.com").await.unwrap();
            assert_eq!(got.unwrap().chain_pem, "CHAIN", "node {id} has the cert");
            if id != leader {
                let follower_issue = || {
                    issues.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Ok::<_, String>(StoredCert::new("X", "X", 4_000_000_000)))
                };
                ensure_cert(
                    &stores[&id],
                    "blog.example.com",
                    false,
                    2000,
                    100,
                    follower_issue,
                )
                .await
                .unwrap();
            }
        }
        // Still exactly one issuance, cluster-wide.
        assert_eq!(issues.load(Ordering::SeqCst), 1, "only the leader issued");

        for raft in rafts.into_values() {
            raft.shutdown().await.unwrap();
        }
    }
}
