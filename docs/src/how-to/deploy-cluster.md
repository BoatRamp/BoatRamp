# Deploy a self-hosted cluster

**For: operators**

A cluster replicates the control plane with Raft. Writes go to the leader and
commit to a replicated log; every node serves reads from its local applied
state. It is the same binary and the same commands as a single node — clustering
is a `cluster:` section in `boatramp.cfg`, not a separate mode.

Use a cluster when you need highly available control-plane writes, or
low-latency reads in more than one region. For the topology and its trade-offs,
see [Deployment topologies](../explanation/topologies.md).

A cluster **is defined by one root of trust** — the control-plane root key. Every
node knows only that anchor; there is **no peer map**. A new node generates its
own mesh keypair on first boot, derives its own id from it, and **joins** by
redeeming a single-use ticket — the seed admits it, and it learns the current
members (each individually root-signed) from the join response. Growing the
cluster is two commands and one paste.

## Before you start

- The **control-plane root key** — a cluster is its root key. It signs join
  tokens, member assertions, and each node's TLS attestation. Custody is your
  choice (a local key or an external KMS/HSM/Vault signer), at **any** posture,
  with no hard gate — see
  [Mesh identity & the single root anchor](../explanation/SECURITY-mesh-identity.md).
- A shared blob backend (S3 / R2) so every node serves the same content, and — if
  you use the `sql` handler binding — a shared `sqld`. Each node keeps its **own**
  Raft store on local disk.

> **Warning:** never point two nodes at the same Raft `store_dir`. Each node must
> have its own durable store; sharing one corrupts the log.

## 1. Found the first node (one command)

Found a brand-new cluster from one node. Founding is **explicit and one-time** —
you pass `--cluster-init`. A node never self-founds by accident (no state + no
seeds fails closed, never a silent second genesis).

```ron
(
    serve: (
        addr: "0.0.0.0:8080",
        blobs: s3,                            // SlateDB (the default `--kv`) keeps the control plane
        auth_root_private_key: "es256:…",     // the cluster's root of trust
    ),
    cluster: (
        listen: "0.0.0.0:7000",               // the Raft peer mesh, distinct from serve.addr
        store_dir: "/var/lib/boatramp/raft",
    ),
)
```

```sh
boatramp serve --config boatramp.cfg --cluster-init
```

The node generates its mesh identity, derives its id, and bootstraps a 1-node
cluster. No `node_id`, no `voters`, no `bootstrap` flag, no `peers` map.

> **Mesh transport.** By default the peer mesh runs over HTTP (mutual TLS). To
> carry it over boatramp's own **overlay-QUIC fabric** instead — same RFC 7250
> raw-public-key mutual auth, reusing the mesh identity + live trust set
> verbatim — set `mesh: ( transport: "overlay" )` under `cluster`. Every node in
> the cluster must agree on the transport; both bind the same `cluster.listen`
> (HTTP over TCP, overlay over UDP/QUIC).

## 2. Grow the cluster (two commands, one paste)

On the running node, mint a **join ticket**. It bundles a single-use token, the
seed address the joiner should reach, and the root anchor the joiner verifies
everything against:

```sh
# The root anchor is the public key of your serve.auth_root_private_key:
root_pub=$(boatramp auth pubkey --private-key "$BOATRAMP_AUTH_ROOT_PRIVATE_KEY")
boatramp cluster add --server https://10.0.0.1:8080 --root-pubkey "$root_pub"
```

```text
brjoin1.eyJzZWVkcyI6WyJodHRwczovLzEwLjAuMC4xOjgwODAiXSwi…
single-use join ticket — hand it to exactly one new node, e.g.:
  boatramp serve --cluster-join brjoin1.eyJz…
```

On the **new** node, paste the ticket. It has only its own config (bind address,
store dir) — no peer map, no id:

```sh
boatramp serve --config boatramp.cfg --cluster-join brjoin1.eyJz…
```

The joiner:

1. fetches the seed's attestation and **verifies it against the root anchor**
   (the same `auth pin` flow), pinning the seed;
2. proves possession of its own mesh key (a signature the seed checks — a stolen
   token alone admits nothing);
3. is admitted, added as a learner, and **adopts each returned member only after
   verifying its root-signed assertion** — a malicious or stale seed cannot inject
   a fabricated member.

Repeat `cluster add` → `--cluster-join` for each node. In Kubernetes the operator
does this for you (the ordinal-0 pod founds; the rest join).

## 3. Check membership

`cluster status` is **address-primary** — the address is the handle you use for
`remove`:

```sh
boatramp cluster status --server https://10.0.0.1:8080
```

```text
ADDRESS                       ROLE      NODE              STATE
https://10.0.0.1:7000         leader    9f86d081          ready
https://10.0.0.2:7000         voter     3a7bd3e2          ready
https://10.0.0.3:7000         learner   1b4f0e98          lagging
```

Add `--full` for whole node ids.

Below the table, `status` shows the cluster's **wire protocol** (from 0.79):

```text
protocol: active 1 (this node supports 1)
```

While a rolling upgrade is in progress it also lists the nodes still holding the protocol back;
see [The cluster wire protocol](#the-cluster-wire-protocol).

## 4. Publish and verify replication

Publish to any node — writes forward to the leader — and read from another:

```sh
boatramp sync ./dist --site my-site --server https://10.0.0.1:8080
curl https://10.0.0.3:8080/_sites/my-site/    # by name from node-3's applied state
```

## 5. Remove a node

`cluster remove` takes the **address** shown by `status` (or a raw node id). It
deletes the node's trust cluster-wide, drops it from the quorum, and leaves a
durable revocation tombstone — a **fresh token cannot silently re-admit a
just-removed key** without an explicit un-revoke.

```sh
boatramp cluster remove https://10.0.0.3:7000 --server https://10.0.0.1:8080
```

## Restart & resume

A node that already has durable Raft state **resumes** from it on restart — it
never re-founds and never re-joins. A former member whose volume was wiped must
**rejoin** via a seed (it refuses to re-found), which closes the split-brain
footgun.

## The cluster wire protocol

Some replicated operations can only be read by newer binaries. A node running an older binary
can't decode them, and stops with a log-decode error instead of applying them. The **wire
protocol** makes sure no such operation reaches the log until every node can read it:

- Each node records the highest protocol its binary supports.
- Before raising the cluster's **active protocol**, the leader asks every member and every trusted
  node **live** which protocol it runs now. A node that doesn't answer counts as `0`: it may be
  down, or running an older binary. So a node rolled back to 0.78 holds the protocol down even
  though its old record still says `1`.
- The raise itself is replicated. Each node re-checks it against the replicated records where it
  sits in the log, so a node admitted just before it still blocks it.
- The active protocol never goes down on its own.
- Writers check the active protocol before each write. Until it is high enough, they use the
  older path every node can read. The leader also refuses to append a newer operation while the
  protocol is lower, and the writer then falls back.
- A joining node whose binary supports less than the active protocol is refused (`409`), and its
  join token is not spent. Upgrade the node, then join again with the same ticket (while it is
  still within its TTL). The check is repeated when the admission is applied, so a join racing a
  raise can't slip in.

| Protocol | Release | Adds |
| --- | --- | --- |
| 0 | ≤ 0.78 | (baseline; a 0.78 node advertises nothing) |
| 1 | 0.79 | conditional transactions: a guarded batch of writes applies as one atomic step cluster-wide (every site-config write, including `apply`, `boatramp gateway` and domain attach) |
| 2 | 0.81 | the live-stream relay between nodes carries [ephemeral publishes](./handler-binding-messaging.md#ephemeral-publish-fan-out-live-store-nothing), and sends payloads as base64 instead of a JSON number array (a mesh wire change; no new log entries) |

```sh
boatramp cluster protocol show --server https://10.0.0.1:8080
```

During a rolling upgrade from 0.78, the protocol stays at `0` until the last node runs 0.79.
Until then, conditional writes use the best-effort path, which is not atomic. Each node logs one
`WARN` about it. Two consequences while versions are mixed:

- Concurrent edits of one site's config from different nodes can still overwrite each other.
- Two nodes racing to attach the **same host to different sites** can both succeed. The domain
  index then keeps whichever write landed last.

Both are closed once the protocol is `1`. The leader raises it within a few seconds of the last
node running 0.79.

During the same window, a few replicated entries mean slightly different things to 0.78 and 0.79
nodes. A 0.79 node checks a joiner's protocol inside its admission entry, and re-checks a protocol
raise against the replicated records. A 0.78 node ignores both and only stores the entry. This
can't make the nodes disagree on anything a 0.78 node reads: those checks only matter once the
protocol is `1`, and by then no 0.78 node can be a member.

### Downgrading after the protocol was raised

Once the protocol is `1`, the Raft logs hold entries a 0.78 binary can't read. Drain them before
you roll any node back:

1. Pin the protocol to `0`. Writers stop emitting protocol-1 entries at once. The leader also
   refuses any such entry before it reaches the log, even from a node that hasn't seen the pin yet,
   and won't raise the protocol again while the pin holds:

   ```sh
   boatramp cluster protocol pin 0 --server <leader-api>
   ```

2. Drain **every** node's log. This snapshots the node's state and purges its log, then reports
   whether anything a 0.78 binary can't read is left:

   ```sh
   boatramp cluster protocol compact --server <each-node-api>
   ```

   Repeat for each node until it reports `ready`. Right after the pin, a node may report a few
   remaining entries while its log purge catches up; run it again.
3. Roll nodes back to 0.78 one at a time, as in a rolling upgrade.

A node that was rolled back without the drain stops at startup with a log-decode error. Upgrade it
again, drain it, then downgrade it.

A 0.78 binary can't remove the protocol record a 0.79 binary left behind, so
`cluster protocol show` may still list a rolled-back node at protocol 1. The version and boot time
in that row belong to the earlier 0.79 process. The record raises nothing: the leader's live check
counts that node as `0`.

To return to protocol 1 after the downgrade, upgrade every node, then run
`boatramp cluster protocol unpin`.

### Protocol 2 (0.81): ephemeral publishes across nodes

During a rolling upgrade from 0.80, the protocol stays at `1` until the last node runs 0.81. Until
then an ephemeral publish reaches only the subscribers on the node that published it (counted in
`boatramp_ephemeral_relay_local_only_total`), and durable publishes' live copies are relayed
exactly as 0.80 relays them (one request per event, unbatched, never queued or dropped). A 0.80 node would treat an ephemeral event as a durable one with an empty id and
reset its browsers' `Last-Event-ID`, which is why it is held back.

To roll a 0.81 cluster back to 0.80, pin the protocol to `1` first (`boatramp cluster protocol pin
1`); a node at 0.80 cannot read the protocol-2 relay payloads. Protocol 2 adds no log entries, so no
`compact` is needed for it.

## Certificates in a cluster

The leader issues each certificate once and stores it in the replicated control
plane; every node serves the replicated cert and hot-swaps it on renewal. See
[Manage certificates in a cluster](./cluster-certs.md).

## Migrating the root key

Because a cluster is its root key, moving custody (local ⇄ KMS/HSM/Vault) is a
first-class operation — see [Rotate the root key](./rotate-root-key.md).

## Reference

- Full `cluster:` schema: [boatramp.cfg schema](../reference/boatramp-cfg.md).
- Mesh identity & blast radius: [SECURITY-mesh-identity](../explanation/SECURITY-mesh-identity.md).
- Per-node Raft keys: [KV keyspace](../reference/keyspace.md).
