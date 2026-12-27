# KV Keyspace

The authoritative map of every key boatramp writes, across its two backends.
Prefixes are distinct and slash-delimited so a `list_prefix` scan enumerates one
kind without matching another.

- **Storage** (fs / S3 / R2) — blob content.
- **KV** (SlateDB / memory / Cloudflare KV; or `RaftKv` in cluster mode) — all
  control-plane metadata.

## Storage (blob content)

| Key | Value |
| --- | --- |
| `<2>/<sha256>` | raw file bytes, sharded by the first 2 hex chars of the hash (e.g. `ab/abcdef…`) |

Blobs are content-addressed and immutable: the key *is* the SHA-256. `boatramp
scrub` re-hashes each to detect drift.

## KV (control plane)

Since 0.2.0 the keyspace splits three ways under the [project](../how-to/projects.md)
re-keying (a migration — see [Upgrade a store to project scoping](../how-to/upgrade-store-to-projects.md)):

- **Project-scoped** — every mutable per-name record lives under
  `project/<proj>/…`. Pre-project resources migrate to the reserved `default`
  project, so they land under `project/default/…`. The owning project is always
  part of the key.
- **Global content-addressed** — dedup-shared immutable bodies keyed by their own
  hash. A content hash is a self-authenticating capability, so these bodies dedup
  across *all* projects (GC unions reachability over every project before it
  collects one).
- **Global-uniqueness index** — the domain-routing index. The **key** stays global
  (a host is globally unique), but its **value** now carries the owning
  `(project, site)`.

### Global — content-addressed bodies & singletons

| Key | Value |
| --- | --- |
| `manifests/<id>` | a deployment `Manifest` (file→hash map + `DeployConfig`); `<id>` is its content hash |
| `meta/<id>` | `DeployMeta` (created-at, sizes, source/branch/author/message) |
| `siteconfig/<hash>` | **immutable** content-addressed `SiteConfig` body (dedups across sites & projects) |
| `daemonconfig/<hash>` | **immutable** content-addressed dynamic-daemon-config body |
| `projectver/<hash>` | **immutable** content-addressed project spec body |
| `projectmeta/<proj>` | **mutable pointer** → the hash of the project's current spec |
| `projectinc/<proj>` | the project's **incarnation** (`{v: 2, id, name, created_at}`): a random id minted at creation, never reused, deleted with the project, and BOUND to the project record's name and `created_at` (an update keeps it; a record re-created by a node that does not track incarnations makes it read **stale**). A pre-0.78 project derives `legacy-<created_at>`. Managed-database ownership and every project-bound credential (role grants via the token's `br_pinc` claim, S3-ingress sessions, target capabilities, compute-shim tokens) are bound to it; `GET /api/projects/<proj>` reports it in the `x-boatramp-project-incarnation` header |
| `managed-sql-cred/<proj>/<key>` | a sealed managed-database credential (never exported or imported) |
| `managed-sql-owned/<proj>/<key>` | the **ownership marker** of the credential beside it: an HMAC (under a dedicated key derived from `managed-sql-mac/master`) over its key, the incarnation that minted it, the hash of the sealed credential and the provisioning-complete bit. A credential without a verifying marker is never used |
| `managed-sql-mac/master` | the sealed master secret the ownership-marker MAC key is derived from (created once, put-if-absent; never re-minted while markers exist — a lost master is re-created only by the operator's re-mark, `boatramp db leftovers reap managed-sql-mac/master`) |
| `managed-sql-orphan/<proj>/<incarnation>/<id>` | a **leftover record**: a soft-deleted database, a failed teardown, or the live credentials and markers of a stale incarnation moved aside when it was resolved (`detached`), bound to the incarnation that left it, holding the credentials (still sealed). A project cannot be created under a name that has one (`boatramp db leftovers`) |
| `cluster-secrets/env-digest-key` | the cluster key the env-change relaunch keys its per-replica env digests with (created once; sealed with the `[secrets]` envelope when one is configured). `cluster-secrets/` is a global family no store migration touches and no project export carries |
| `node-secrets/<node-id>/shim-token-key` | this node's compute binding-shim token key (sealed with the `[secrets]` envelope), so running replicas' shim tokens survive a node restart. Global, never migrated or exported |
| `db-relay-port/<server>` | the database relay port a `tenant: shared` server was given from `compute.db_relay_ports` (compare-and-swap, never reassigned: running consumers carry it in their DSN) |
| `tenant-tombstone/<proj>/<db>` | a soft-delete record written by 0.77 or earlier; migrated into `managed-sql-orphan/` |
| `project-delete-lease/<proj>` | the single-flight lease of a running `project rm --force` cascade (`{holder, expires}`): renewed as the cascade runs, released however it ends, and expiring 15 minutes after its last renewal. While it is held, a second force-delete and a create / import / clone / sync into the name answer `409` |
| `ack-undecodable/<record key>` | an operator acknowledgement of an undecodable record (prune / reaper / force-delete stop holding it) |
| `owner/<kind>/<name>` | reverse index: a resource `(kind, name)` → its owning project (single-membership guard) |
| `authz/policy` | the RBAC policy (roles → rights); absent ⇒ the built-in default |
| `overlay/flow-policy` | the operator-authored overlay **flow policy** (Cedar text, the `Overlay` namespace) gating the dial/publish-cap mint; absent *or empty* ⇒ the gate is off (allow); corrupt or unreadable ⇒ fail-closed deny. Separate from `authz/policy` |
| `authz/tokens/<id>` | issued-token metadata (label, roles); the token is never stored |
| `authz/revoked/<id>` | a revocation marker (presence ⇒ revoked) |
| `auth/root/<alg:hex>` | an extra trusted **root anchor** (`auth rotate-root`, make-before-break) |
| `cert/<domain>` | a stored cert (chain + key + expiry) — cluster-managed |
| `ondemand-cert/<domain>` | the on-demand TLS engine's ownership marker for `cert/<domain>`: `issued:<sha256 of the leaf>` for a cert it issued, `adopted` for one it found stored. The renewal sweep and the startup pre-warm walk only these, never the static control-plane certs |
| `ondemand-served/<domain>` | when the edge last served an on-demand name (unix seconds, refreshed at most daily); a name unserved for `unserved_expiry_secs` is no longer renewed |
| `ondemand-zone/<zone>/<name>` | one key per distinct name the on-demand engine issued a cert for under a DNS-verified zone, counted against `max_names_per_zone` |
| `ondemand-zoneof/<name>` | reverse index: an on-demand name → its zone |
| `ondemand-config/max_names_per_zone` | the per-zone cap a node with on-demand TLS publishes (decimal; `0` = no cap), read by `GET /api/sites/:site/domain-ondemand` |
| `certreq/<domain>` | a follower's cross-node on-demand issuance request, drained and issued by the leader |
| `acme-account/<sha256 of directory URL>` | the on-demand engine's persisted ACME account credentials (per directory) |

### Global — domain-routing index (key global, value carries the owner)

| Key | Value |
| --- | --- |
| `domain/<host>` | exact host → `DomainOwner { project, site }` (a bare-string value is read as the `default` project, back-compat) |
| `wildcard/<suffix>` | wildcard suffix → `DomainOwner { project, site }` |
| `httpchallenge/<host>/<token>` | O(1) index for the self-serve HTTP-01 edge route → the owning `(project, site)` |

### Project-scoped (`project/<proj>/…`, mutable per-name)

| Key | Value |
| --- | --- |
| `project/<proj>/current/<site>` | the live deployment id for a site |
| `project/<proj>/history/<site>` | the site's activation log |
| `project/<proj>/alias/<site>/<name>` | a named alias → deployment id |
| `project/<proj>/site/<site>` | **mutable pointer** → the hash of the site's current `SiteConfig` |
| `project/<proj>/sitecontexts/<site>` | the site's per-host tenant context map (written with the pointer) |
| `project/<proj>/siterev/<site>` | the site's write revision, `<epoch>:<n>:<nonce>` (the `ETag` source; every site-config write advances it in the same atomic batch; node-local: not exported) |
| `project/<proj>/domainverify/<site>/<host>` | a pending domain-ownership challenge |
| `project/<proj>/dnsmanaged/<site>/…` | managed-DNS reconciliation state |
| `project/<proj>/functions/<name>` | a function's metadata (current version pointer) |
| `project/<proj>/functions/<name>/versions/<id>` | an immutable function version |
| `project/<proj>/functions/<name>/alias/<label>` | a function alias → version |
| `project/<proj>/functions/<name>/triggers/<id>` | an event trigger (webhook/queue/cron/blob) |
| `project/<proj>/functions/<name>/invocations/<id>` | an async invocation record |
| `project/<proj>/functions/<name>/idem/<key>` | an idempotency marker |
| `project/<proj>/metering/<name>` | a function's usage/quota counters |
| `project/<proj>/blobnotify/<function>/…` | blob-change watch state |
| `project/<proj>/compute/<name>` | a compute workload spec pointer |
| `project/<proj>/compute_state/<workload>/<replica>` | a replica's lifecycle/snapshot state |
| `project/<proj>/compute_env/<workload>/<replica>` | a replica's launched-env record: an HMAC digest of its binding-rendered env and the variable names (never the values), read by the env-change relaunch. Node-runtime state: never exported or imported |
| `project/<proj>/workflows/<name>` | a declarative workflow definition |
| `project/<proj>/workflows/<name>/runs/<id>` | a workflow run |
| `project/<proj>/secret/<name>` | a sealed internal secret value (`boatramp:<name>`; sealed at rest by the `[secrets]` key envelope, 0.3.10) |
| `project/<proj>/email/<name>` | a sealed SMTP email profile (relay config + sealed password, 0.3.18) |

### Mesh membership (cluster mode, replicated)

The dynamic-join trust + routing state, replicated through the control plane so
every node (and a restart) converges. See
[Deploy a self-hosted cluster](../how-to/deploy-cluster.md).

| Key prefix | Value |
| --- | --- |
| `mesh/trust/<node>/<pubkey>` | an accepted mesh public key (the sole authority on who may speak on the mesh) |
| `mesh/addr/<node>` | a member's advisory mesh URL (routing; the TLS re-authenticates by key) |
| `mesh/revoked/<pubkey>` | a durable **revocation tombstone** — a fresh token can't re-admit this key until un-revoked (F6) |
| `mesh/join/used/<jti>` | a spent single-use join-token handle (makes admission single-use) |
| `cluster/protocol/node/<node>` | a node's advertised wire protocol `{protocol, version, boot_ts_ms}` |
| `cluster/protocol/active` | the cluster's active wire protocol (raised by the leader; see [The cluster wire protocol](../how-to/deploy-cluster.md#the-cluster-wire-protocol)) |
| `cluster/protocol/ceiling` | an operator protocol ceiling (`cluster protocol pin`), for a downgrade |
| `cluster/protocol/raise` | the leader's latest raise request (target, members, each node's live answer); a node raises `cluster/protocol/active` only if the request still holds when it applies the entry |

### Messaging (handler `wasi:messaging`)

| Key prefix | Value |
| --- | --- |
| `mq/<topic>/<id>` | a queued record |
| `mqp/<topic>/<id>` | in-flight (claimed) marker |
| `mqdead/<topic>/<id>` | a dead-lettered record |

The `<topic>` is project-qualified for a non-`default` project (`<proj>/<topic>`),
so two projects' same-named topics stay isolated; the `default` project's topics are
unprefixed (byte-identical to pre-0.2.0).

### Sessions (handler `boatramp:handlers/session`)

| Key prefix | Value |
| --- | --- |
| `session/<project>/<id>` | a duplex guest-session record (host-stamped principal, project, route + ordering/resume state, 0.4.2) |

The `<project>` and `<id>` are host-stamped (never guest-forgeable), so a session is
isolated to the project that opened it; the session reaper scans `session/<project>/`
to expire records.

### Cluster Raft store (cluster mode only)

Each node's **durable local** KV, distinct from the replicated control plane it
serves:

| Key | Value |
| --- | --- |
| `raft/vote` | the node's current vote |
| `raft/committed`, `raft/purged` | log progress markers |
| `raft/log/<index:020>` | a Raft log entry |
| `raft/sm/last_applied`, `raft/sm/membership` | applied-state metadata |
| `raft/sm/d/<key>` | applied state-machine data (mirrors the control-plane keys) |
| `raft/snapshot` | the latest snapshot |

## Immutable vs mutable

Content-addressed keys (`manifests/<id>`, `siteconfig/<hash>`, `projectver/<hash>`,
blobs) are immutable — cached forever, never in the
[cache-coherence](../explanation/cache-coherence.md) feed. Only mutable
pointers/config (`project/<proj>/current/`, `project/<proj>/site/`, `domain/`,
`projectmeta/`, `authz/tokens/`, `cert/`) need invalidation. Coordination state
(`ratelimit/`, `mqp/`) is never cached.
