# Changelog

All notable changes to boatramp are documented here. The format loosely follows
[Keep a Changelog](https://keepachangelog.com); the project is pre-1.0, so the API
(HTTP, CLI, config, and the published library crates) may change between minor
versions.

## [Unreleased]

## [0.81.1] — 2026-12-28

The first published 0.81 release (0.81.0 was tagged but not released: its release run stopped at the
registry ownership check before publishing anything). The next minor release after 0.80.0. It adds **ephemeral publish**: fan-out-only messages (presence,
live typing) that reach the stream subscribers attached right now and store nothing, from guests
(WIT `boatramp:handlers@0.18.0`, the Rust and TypeScript SDKs), compute workers and browsers over a
WebSocket stream, bounded by default per payload, topic, project and node. The cross-node
live-stream relay is rewritten (bounded per-peer queues, batching, pause/backoff) behind cluster
wire protocol `2`. It also stops the containers deleted workloads left running in every earlier
release, makes `project rm --force` single-flight and resilient to a client disconnect, and makes
every publishable crate clippy-clean in its default and no-default builds. No store migration is
needed. Read the upgrade notes, **Breaking changes (operators)**, and the
[0.80.x → 0.81.x upgrade notes](docs/src/how-to/upgrade-boatramp.md#upgrading-080x--081x) before
you roll; coming from 0.79.x, read the 0.80.0 notes too.

### Upgrade notes

- **Compute containers left running by `compute rm` / `project rm`** (every earlier release left
  them): the first pass after the upgrade stops the replicas of deleted workloads whose records
  remain. A container whose records are gone (a deleted project) is stopped if this node can prove
  it is its own; a docker container launched by 0.79 or 0.80 is only reported (the
  `unclaimed_instances` alert, naming each) — remove it by hand, or set
  `compute.reap_unclaimed_legacy = true` for one cleanup pass to let the sweep remove it (check the
  alert's list first: it matches by name and labels alone). A docker project network left behind
  is removed with its last container.
- **Several installations on one docker daemon:** each node now labels its containers with its own
  random owner id (`<data_dir>/compute/docker-owner-id`) and never removes another's; the others'
  containers are listed for information only (`foreign_instances`).
- **Clusters: the wire protocol goes to `2`.** The leader raises it once every node runs 0.81.
  Until then (a rolling upgrade from 0.80), an ephemeral publish reaches only the publishing node's
  subscribers, and durable live copies are relayed exactly as 0.80 relays them. To roll back to
  0.80, run `boatramp cluster protocol pin 1` first; protocol 2 adds no log entries, so no
  `compact` is needed. See
  [Protocol 2](docs/src/how-to/deploy-cluster.md#protocol-2-081-ephemeral-publishes-across-nodes).
- **Guests:** the published WIT is `boatramp:handlers@0.18.0`, which adds one interface,
  `messaging-ephemeral`. It is additive: already-deployed guests are unaffected, and a producer
  that does not use ephemeral publish keeps working on older hosts, rebuilt with the 0.81 SDKs or
  not (it imports exactly what it did before). Only a guest that imports `messaging-ephemeral` needs
  a 0.81+ host; it requires the `messaging-ephemeral` feature, so an older host refuses that deploy
  cleanly.
- **Ephemeral publishes are limited by default** (64 KiB payload; 100/s per topic without a topic
  policy, 1000/s per project, 5000/s per node); tune the four `handlers.messaging_ephemeral_*`
  keys. Durable publishes are unchanged.
- **Compute workers:** a messaging-shim publish over the topic's rate limit now answers `429` with
  `Retry-After` instead of `502` (see **Changed**).
- **`project rm --force`** keeps running on the server after the client gives up and is
  single-flight: a second force-delete, or a create / import / clone / sync into the name while it
  runs, answers `409`. Retry a re-create on `409`.
- **Library users:** `messaging::StreamEvent::payload` is now `bytes::Bytes`;
  `messaging::MessagingError` is `#[non_exhaustive]` with a new `PayloadTooLarge` variant; and
  `config::ComputeConfig` / `config::HandlersConfig` gain fields. See **Breaking changes (public
  library crates)**.

### Breaking changes (public library crates)

- **`boatramp-core`:**
  - `messaging::StreamEvent::payload` is `bytes::Bytes` (was `Vec<u8>`), so the fan-out shares one
    buffer among all subscribers instead of copying it per subscriber; compare with
    `&event.payload[..]`, or call `.to_vec()` where a `Vec` is needed.
  - `messaging::MessagingError` is now `#[non_exhaustive]` (match it with a `_` arm) and gains
    `PayloadTooLarge { topic, len, max }`.
  - Defaulted trait methods (existing implementors keep compiling): `Messaging::publish_ephemeral`
    (default `Ok(0)`, for a backend with no live channel), `Messaging::set_ephemeral_limits`
    (default no-op), and `compute::ComputeBackend::host_instances` (default `None`: the backend
    cannot list its host's instances, so the backstop sweep skips it).
  - Additive: `messaging::EphemeralLimits` (`#[non_exhaustive]`, with builders),
    `EphemeralGovernor`, `DEFAULT_EPHEMERAL_{MAX_PAYLOAD_BYTES,TOPIC_RATE,PROJECT_RATE,NODE_RATE}`,
    `EPHEMERAL_EVENT_ID` with `StreamEvent::is_ephemeral`, `StreamHubs::broadcast_ephemeral`,
    `LogMessaging::with_ephemeral_limits`, the `ephemeral_metrics` module;
    `compute::InstanceIdentity` and `compute::HostInstance` (both `#[non_exhaustive]`),
    `UNCLAIMED_INSTANCE_GRACE_SECS`, `GONE_NODE_GRACE_SECS`, `set_membership_source`,
    `UNCLAIMED_INSTANCES_SOURCE`, `sweep_unclaimed_instances_at`, and
    `health_alert::signal::UNCLAIMED_INSTANCES`.
- **`boatramp-node`:** `config::ComputeConfig` gains `reap_unclaimed_legacy`, and
  `config::HandlersConfig` gains `messaging_ephemeral_max_payload_bytes`,
  `messaging_ephemeral_topic_rate_per_sec`, `messaging_ephemeral_project_rate_per_sec` and
  `messaging_ephemeral_node_rate_per_sec` (a struct literal needs them, or `..Default::default()`).
- **`boatramp-cluster`:** `raft::PROTOCOL` is `2` (a wire change, not an API break;
  `protocol_min_version(2)` is `"0.81.0"`). Additive: the defaulted `messaging::StreamBus::broadcast_ephemeral`
  (every bus in the crate overrides it), `RaftMessaging::with_ephemeral_limits`, `with_protocol_view`
  on `HttpStreamBus` and `OverlayStreamBus` (without it they keep ephemeral events local and use the
  legacy payload encoding), and the new `stream_relay` module (`Relay`, `RelayQueues`,
  `RelayConfig`, `RelayMessage`, `RelayKind`, `RelayItem`, `RelaySend`, `StreamBroadcast`,
  `STREAM_RELAY_MIN_PROTOCOL`, `RELAY_MAX_REQUEST_BYTES`). Its base dependencies are now optional
  behind `raft` (no public item moves).
- **`boatramp-types`** (additive): `config::StreamConfig` gains `publish_ephemeral` (with a builder
  setter; `StreamConfig` is `#[non_exhaustive]`); `compute::isolation_metrics::set_foreign_instances`
  / `foreign_instances`.
- **`boatramp-docker`** (additive): `DockerBackend::with_reap_unclaimed_legacy`; every container
  gains a `boatramp.owner` label. `boatramp-docker`, `boatramp-container` and
  `boatramp-firecracker` implement `host_instances`.
- **`boatramp-sdk`** (additive): `messaging::publish_ephemeral` / `publish_ephemeral_json`; the
  acknowledged host WIT is `0.18.0`. **`@boatramp/sdk`**: `messaging.publishEphemeral` /
  `publishEphemeralJson`.
- **Guest WIT:** `boatramp:handlers` `0.18.0` adds the `messaging-ephemeral` interface
  (`publish-ephemeral`), imported by the `messaging-host` world. Append-only: already-deployed
  guests keep working, and a guest that imports it requires a 0.18-capable host.

### Breaking changes (operators)

- **Deleted workloads' replicas are stopped, and unclaimed instances swept.** Containers and
  microVMs that `compute rm` / `project rm` left running are stopped on the first pass after the
  upgrade; instances no record claims are stopped after 5 minutes when provably this node's own,
  else reported (`unclaimed_instances`). Anything you relied on staying up after deleting its
  workload stops.
- **Cluster wire protocol `2`.** Once every node runs 0.81, a 0.80 node cannot read the relay
  payloads: pin the protocol to `1` (`boatramp cluster protocol pin 1`) before rolling back.
- **The messaging shim answers a rate-limited publish with `429` + `Retry-After`** (was `502`), and
  an oversized ephemeral body with `413`.
- **`project rm --force` is single-flight**: a concurrent force-delete, or a create / import /
  clone / sync into a name being force-deleted, answers `409`.
- **`streams[].publish_ephemeral` is validated:** a stream that sets it without `websocket: true`
  and a `publish_topic` is refused.
- **A node now accepts a stream-relay request up to 8 MiB over the HTTP mesh** (was 2 MiB) and 4 MiB
  over the overlay mesh.

### Added

- **Ephemeral (fan-out only) publish** for presence, live typing and other data that is worthless
  once stale. The new `messaging-ephemeral` interface's `publish-ephemeral(topic, data) ->
  result<u32, error>` (WIT `0.18.0`, the same `wasi:messaging` grant, advertised as the
  `messaging-ephemeral` feature) hands a message to the stream subscribers attached right now (SSE,
  WebSocket, Connect, GraphQL subscriptions) and stores nothing: no queue record, payload object,
  ready marker, TTL, dead-letter or scheduler work, so a topic nobody watches no longer piles up a
  backlog or shows up as orphaned. With nobody listening the message is dropped. It returns how many
  live subscribers on this node it reached; in a cluster it is also relayed to the other nodes'
  subscribers over the existing best-effort stream bus, and those are not counted. It has the same
  namespacing (`bus:` and component-private topics) and topic rate limit as `publish` (the depth cap
  does not apply). Its events carry no SSE `id:` and never enter the `Last-Event-ID` resume ring, so
  a reconnecting client is never replayed one and still resumes durable events from where it left
  off. SDKs: `messaging::publish_ephemeral` / `publish_ephemeral_json` (Rust) and
  `messaging.publishEphemeral` / `publishEphemeralJson` (TypeScript, in its own module, so a bundle
  that never calls it does not import the interface). A native compute worker gets
  `POST /publish-ephemeral/{topic}` on the messaging shim (`{"delivered": n}`). See
  [the messaging binding](docs/src/how-to/handler-binding-messaging.md#ephemeral-publish-fan-out-live-store-nothing).
- **Ephemeral publishes are bounded by default.** Nothing paces them the way a durable commit paces
  a publish, so each node limits them, on every surface (guest, compute shim, WebSocket inbound):
  - a payload cap, `handlers.messaging_ephemeral_max_payload_bytes` (default 64 KiB); the guest
    gets `other`, the shim `413`, and a WebSocket closes with `1009`;
  - a default per-topic rate, `handlers.messaging_ephemeral_topic_rate_per_sec` (default 100 per
    second) for a topic whose operator policy sets no `max_rate_per_sec` (a set one applies
    instead);
  - a per-project rate across one project's topics,
    `handlers.messaging_ephemeral_project_rate_per_sec` (default 1000 per second), so one tenant
    cannot take the whole node budget;
  - a node-wide rate across all topics, `handlers.messaging_ephemeral_node_rate_per_sec` (default
    5000 per second).
  Refusals are counted in `boatramp_ephemeral_refused_total{reason}`. Each is settable by env
  (`BOATRAMP_HANDLERS_MESSAGING_EPHEMERAL_MAX_PAYLOAD_BYTES`, `…_TOPIC_RATE_PER_SEC`,
  `…_PROJECT_RATE_PER_SEC`, `…_NODE_RATE_PER_SEC`) and range-checked at load: the payload cap is
  1 B–1 MiB (`0`, which would refuse every publish, is refused — an uncapped fan-out is not
  offered); each rate is 0–1,000,000 per second, `0` meaning no limit at that level. A node built
  without the handler runtime applies them to the cluster coordinator's relayed events too.
- **Bounded, batched cross-node live-stream relay.** Each node relays live events to each peer
  through two bounded queues — one for durable publishes' live copies, one for ephemeral
  publishes — drained (durable first) by one task per peer, instead of one task per event per
  peer. An ephemeral flood fills only its own queue, so it never displaces a durable live copy.
  From cluster protocol 2 the task sends up to 256 events (1 MiB) in one request and the payload is
  base64 instead of a JSON number array (about a third the size). Each request times out after 2 s,
  so a stuck peer cannot stall its queue, and after 3 timeouts in a row the peer is paused (1 s,
  doubling to 30 s while it keeps failing) until it answers again: its ephemeral events are shed,
  while durable live copies stay queued and are delivered when it recovers. A node accepts a relay
  request up to 8 MiB over the HTTP mesh (it was 2 MiB, so a large durable live copy was refused
  and lost to that peer's subscribers) and 4 MiB over the overlay mesh; a larger one is not sent
  and is counted in `boatramp_stream_relay_oversize_total`. `boatramp_stream_relay_queue_depth{peer,kind}` shows each
  queue's backlog. Below protocol 2 (a rolling upgrade from 0.80), durable
  live copies are relayed exactly as 0.80 relays them — one task per event per peer, unbounded — so
  a mixed cluster drops none that 0.80 would have delivered. Drops are
  counted in `boatramp_stream_relay_dropped_total{kind}`, timeouts in
  `boatramp_stream_relay_timeouts_total`, peer pauses in `boatramp_stream_relay_peer_paused_total`. Ephemeral publishes kept on the
  publishing node because the protocol is below 2 are counted in
  `boatramp_ephemeral_relay_local_only_total`.
- **`streams[].publish_ephemeral`** (default `false`): a WebSocket stream's client→server frames are
  published ephemerally to its `publish_topic`, so browsers can send their own presence and typing
  indicators without anything being queued. The same authorization, rate limit and frame-size limit
  as the durable inbound publish; it needs `websocket: true` and a `publish_topic`, and a config that
  sets it elsewhere is refused. See
  [Push events to browsers over SSE](docs/src/how-to/background-work.md#push-events-to-browsers-over-sse-streams).

### Changed

- **The compute messaging shim answers a rate-limited publish with `429`.** A `POST /publish` or
  `POST /publish-ephemeral` over the topic's `max_rate_per_sec` now gets `429 Too Many Requests`
  with a `Retry-After` from the limiter (a one-per-second-or-faster rate retries after `1`s), so a
  worker can back off. It was a `502 messaging backend unavailable`, as if the backend had failed.
  An ephemeral body over the payload cap gets `413`. Genuine backend faults are still `502`.

### Security

- **Ephemeral publish cannot be used to flood a node.** Nothing paces it the way a durable commit
  does, so every surface (guest, compute shim, WebSocket inbound) goes through one admission gate:
  a payload cap, the topic's rate (its policy's or a default), a per-project rate and a node-wide
  rate, with idle per-topic state pruned so a flood of distinct topic names creates none.
- **The cross-node relay is bounded.** Per-peer queues replace one task per event per peer, a stuck
  peer is timed out and paused, and the request size is capped on both meshes, so a peer or a
  publisher can no longer make a node hold unbounded relay work.
- **A force-delete never touches a project re-created under the same name.** The cascade re-checks
  the project's incarnation before every destructive step and stops with `409` if it changed; the
  name is reserved while the cascade runs.
- **Installations sharing a docker daemon never remove each other's containers or one-shots.**
  Ownership is a random per-node id bound to the host's machine id, not a digest of the
  data-directory path, which two installations can share.

### Fixed

- **The release's npm ownership check accepts the owner's npm publishing account.** The registry
  guard requires every npm maintainer of `@boatramp/*` to be an approved release identity; the list
  now includes `boatramp`, the account that publishes `@boatramp/sdk` (it published 0.80.0). This
  stopped the 0.81.0 release before it published.
- **A guest that never yields can no longer stop handler timeouts.** Every handler timeout is an
  epoch deadline, and the epoch was advanced by a task on the same async runtime the guests run on.
  Wasm runs inside a task's poll, so a looping guest holds its worker until its deadline fires. When
  the ticker task couldn't get a worker (every worker held by spinning guests, or the ticker stuck
  in the busy worker's unstealable LIFO slot), the epoch stopped and the guest ran forever, along
  with every other deadline on the node. The epoch now advances on a dedicated OS thread, whatever
  the runtime is doing. (Seen as a CI hang in `async_lane_uses_its_own_ceiling_not_the_sync_one`.)
  Guests on every lane also yield to the runtime every epoch tick (10 ms), so as many looping guests
  as worker threads no longer stall unrelated requests until their ceilings (minutes, on the async
  lane). The ceiling stays absolute: it is measured from the invocation's start, so yielding never
  extends it.
- **A deleted workload's replicas are stopped.** Since the reconcile began converging only
  against declared workloads, `compute rm` and `project rm --force` removed a workload's record but
  never stopped its replicas: the containers / microVMs kept running, unrouted, holding CPU,
  memory, an IP and (docker) their project network, until removed by hand. The reconcile now
  retires every replica whose workload is no longer declared on its next pass — the same path as
  a scale-down: the instance stopped, its shim tokens released, its dynamic database credential
  revoked, its parked snapshot removed, its record forgotten. `project rm --force` waits (up to a
  minute) for that before purging the project's records, and the cascade now runs to completion
  even when the client gives up (a timeout or dropped connection no longer stops it half-way; a
  re-run is idempotent). Force-deletes of one project are single-flight (a second one while the
  first runs answers `409`; a cluster-wide lease, renewed as the cascade runs and released however
  it ends, expires 15 minutes after its last renewal so a crashed node never wedges the name;
  while it is held, creating, importing, cloning or syncing into that name answers `409`), and a
  cascade re-checks the project's incarnation before every destructive
  step, so one that outlives its project never touches a project re-created under the same name.
  A deleted workload's replica recorded on another node has its tokens and dynamic credential
  revoked at once; its record is forgotten once that node has been out of the cluster for 10
  minutes (an operator-removed or lost node). Their tokens,
  credentials and relay access were already cut off with the project's incarnation and tenancy.
- **A backstop sweep stops instances nothing claims.** Each pass, the leader asks each backend
  for the replica instances on its host (docker containers, native containers, embedded microVMs)
  and stops any that no replica record and no declared workload claims, logging each. The
  5-minute grace counts on both the instance's creation time and the node's own first sight of
  it (a skewed clock cannot shorten it; an instance with no known creation time is reported, never
  removed). It removes only what is provably this node's own: a native container with this
  node's owner marker, a microVM this process runs, a docker container labelled with this node's
  owner (`boatramp.owner`, new on every container from this release: a random id created once per
  node in `<data_dir>/compute/docker-owner-id`, so installations sharing a docker daemon — even
  with the same data-directory path — never remove each other's; the file records the host's
  machine id, so a data directory copied to another host takes a fresh id — a hostname, when that
  is all there is, only warns — and a corrupt file is set aside and replaced; without randomness
  the node runs with no owner id and only reports; another installation's containers it sees are
  listed for information — node health's `foreign_instances` at `info` (per backend a count for
  any System·Read caller; the instance names only for System·Admin), the new
  `boatramp_compute_foreign_instances{backend}` gauge — never a warning and never removed). A
  docker container from an
  older release — 0.79 and earlier launched them with no labels at all (identified only by an exact
  parse of boatramp's naming on its project's network), 0.80 without an owner — is reported (the
  new `unclaimed_instances` alert) and left alone, unless `compute.reap_unclaimed_legacy = true`
  (which matches by name and labels alone, so it can also remove a container you named like a
  boatramp replica on a boatramp network; the node warns at start while it is on).
- **Export/import one-shots of another installation on a shared docker daemon are left alone.**
  0.80 owned one-shots by a digest of the data-directory path, which two installations can share,
  and removed any stopped one-shot, including one another node had created and not yet started.
  One-shots now carry the node's random owner id; a node removes only its own, and one 0.80
  labelled is logged and left (removed only with `compute.reap_unclaimed_legacy`).
- **Shared-database consumers launched by 0.79 on docker are recognised by the relay.** 0.80
  identified a docker guest by its labels only, so a 0.79-launched (unlabelled) replica was no
  guest until relaunched; it is now recognised by its exact container name while its replica
  record says it runs here.
- **`boatramp-node`'s tests build on Windows again:** the control-socket file-mode tests use
  `std::os::unix` and are now Unix-only.
- **Every publishable crate builds and passes `clippy -D warnings` with its default features and
  with `--no-default-features`.** `boatramp-cluster` with only `raft` no longer reaches into the
  `http`-gated mesh module; dead code behind features a build leaves out (in `boatramp-server`,
  `boatramp-handlers`, `boatramp-firecracker`, `boatramp-node` and the `boatramp` CLI) is gated on
  the features that use it; and a lean CLI build takes the blob-migrate engine from
  `boatramp-storage` directly. Dependencies only some features use are now optional on those
  features, so cargo's `unused_dependencies` lint stays quiet on lean builds: `boatramp-db-relay`
  in `boatramp-node` (`sql-postgres` / `sql-mysql`), `tokio-tungstenite` in `boatramp-server`
  (`handlers`), `boatramp-cloudflare` in the CLI (`cluster`), and the base dependencies of
  `boatramp-cluster` (`raft`), `boatramp-handlers` (`engine`), `boatramp-k8s` (`k8s-backend`) and
  `boatramp-storage` (`notify`, `tokio-util`: `fs` / `slatedb`). The CLI asks for `getrandom`'s
  `std` feature itself instead of relying on another dependency to enable it. Linux builds other than x86_64 (aarch64) no longer carry
  embedded-VMM-only code they never use. A nightly job (`scripts/clippy-feature-sweep.sh`, also
  `just clippy-feature-sweep`) now checks every crate in `crate_order` this way on Linux, and
  also fails on an unused-dependency warning.

## [0.81.0] — 2026-12-27

0.81.0 — tagged but not released (the release run stopped at the npm ownership check; its contents
ship in 0.81.1).

## [0.80.0] — 2026-12-26

The next minor release, 0.80.0. It brings the **database relay**: compute containers in every
project now reach a `tenant: shared` managed database, through a host-side relay that checks each
connection's container identity, project tenancy and login, so the shared server never joins a
tenant's network. A running replica whose binding-rendered env changes is now relaunched, a binding
port boatramp does not hold now fails closed, and the TypeScript SDK (`@boatramp/sdk`) debuts on
npm. No store migration is needed. Read the upgrade notes, **Breaking changes (operators)**, and
the [0.79.x → 0.80.x upgrade notes](docs/src/how-to/upgrade-boatramp.md#upgrading-079x--080x)
before you roll.

### Upgrade notes

- **A `tenant: shared` managed database is now reachable from compute containers in every
  project.** Their DSN names `<server>.shared.<internal domain>` and the server's relay port (from
  `compute.db_relay_ports`, default `15432-15531`), not the server itself. The relay is on by
  default (`compute.db_relay`) wherever guests can reach it on this host: the native `container`
  backend, embedded microVMs, or a local docker daemon (not a remote daemon, rootless docker or
  Docker Desktop). A compute-bound database outside `default` no longer has to be `tenant: single`.
  `tenant` still cannot be changed on an existing declaration: to move onto a shared server,
  declare a new `tenant: shared` database, copy the data, and repoint the binding.
- **Allow the relay's port range from the compute bridges** in the host firewall. The NixOS module
  opens it on every compute host: `compute = true`, a local Docker daemon
  (`virtualisation.docker.enable`, a docker-only node included) or shim URLs; on any other node it
  tells the server the relay is off. A DSN you template yourself must use
  `{{sql.port}}` (the relay port, not `5432` / `3306`), and a Postgres client with
  `sslmode=require` cannot connect (the relay answers the TLS request "no", as the plaintext
  managed server does); keep `prefer` or use `disable`.
- **The relay runs as its own uid.** A node running as root starts it as the `boatramp-relay`
  account, so create it when installing (packages and other init systems):
  `useradd --system --no-create-home --shell /usr/sbin/nologin --user-group boatramp-relay`.
  Without it the node allocates a uid once (59200–59999), records it, and checks it at every relay
  start; the critical `db_relay_uid` alert fires (and the relay is not started) if an account has
  since taken it.
- **NixOS: the module creates a `boatramp-relay` user and group and runs the relay as its own
  `boatramp-db-relay` unit.** It gives the server's unit that group (`SupplementaryGroups`), makes
  `<dataDir>/compute/dbsock` the server's, setgid to `boatramp-relay` (`2711`), and moves project
  socket directories into that group (`0775`) as the server next prepares them. The relay sees no
  other part of the data directory. The unit is not restarted on a configuration switch, so open
  sessions survive it: restart `boatramp-db-relay` in a maintenance window to move it to a new
  binary. Nothing to do unless you override `User=` for the units. New options: `dbRelay` (default
  `true`) and `dbRelayPorts` (default `"15432-15531"`).
- **`shared` is now a reserved project name** (refused at project create, import, clone and as a
  `project sync` target): the relay names shared databases `<server>.shared.<domain>`, which would
  take over the internal names `<workload>.shared.<domain>` of a project called `shared`. A node
  that finds such a project (as a project or only as records under that name) raises the
  `reserved_project_name` health alert at start; move it to another name (`boatramp project
  clone`, or export + import) and delete it. A node running compute backends whose relay is off
  only because `BOATRAMP_COMPUTE_DB_RELAY=false` (the NixOS module's choice on a host it does not
  consider a compute host) logs a warning naming the module's rule.
- **Existing consumers of a shared database keep the DSN they were launched with.** A shared
  server started by 0.79 is not restarted for the upgrade; at its next restart it moves to its own
  network, which an old-DSN consumer cannot reach. Restart its consumers once
  (`boatramp compute restart <workload> <replica>`, one replica at a time) before then. Replicas
  started by 0.79 carry no launch-env record, so the new env-change relaunch does not do this for
  you.
- **From 0.80, a replica whose rendered env changes is relaunched.** Expect a rolling restart of a
  workload's replicas (one at a time, once the others are ready) after a credential or secret
  rotation, or a database move. Managed database servers are never relaunched this way.
- **A binding shim whose port another process holds now blocks its workloads** (they wait, with the
  reason in `compute status`, and the critical `port_unavailable` alert names the port) instead of
  launching them without that binding's env. The shim takes the port and starts serving as soon as
  it frees.
- **`@boatramp/sdk` is on npm from 0.80.0.** 0.79.0 was never published there (see **Fixed**): a
  JS project that `boatramp function init --lang js` scaffolded on 0.79 pins `0.79.0`; pin `0.80.0`.
- **Library users:** `compute::ReconcileReport`, `sandbox::VolumeMount` and
  `config::ComputeConfig` gain fields, `config::ConfigError` gains a variant, and
  `dns_server::serve` takes a trailing argument. See **Breaking changes (public library crates)**.

### Breaking changes (public library crates)

- **`boatramp-core`:**
  - `compute::ReconcileReport` gains `env_rotated: Vec<String>` (the replicas relaunched because
    their binding-rendered env changed; a struct literal needs it).
  - `compute::ComputeBindingResolver` gains two defaulted methods: `unavailable(project, workload,
    bindings)` (default `None`: always available; a resolver reports bindings it cannot serve, and
    the reconcile launches no replica whose bindings are unavailable) and `shared_servers`.
    `ChainedBindingResolver` forwards both.
  - `compute::ComputeBackend` gains three defaulted methods: `relay_guests`, `relay_endpoints` and
    `replica_network`.
  - `deploy::DeployStore::delete_replica_state` also removes the replica's launched-env record.
  - Additive: `compute::IsolationView` gains `shared_servers`. New: `compute::EnvRecord` (with
    `EnvRecord::of`), `replica_env_key`, `ENV_DIGEST_KEY`, `env_digest_key`, `env_digest_key_with`,
    `set_env_digest_envelope`, `RelayGuest`, `RelayEndpoints`, `shared_db_host`,
    `db_socket_root`, `wants_db_sockets`, `ensure_db_socket_dir`, the `port_claims` module,
    `DeployStore::replica_env_record` / `set_replica_env_record`, and
    `health_alert::signal::PORT_UNAVAILABLE` / `DB_RELAY_UID` / `RESERVED_PROJECT_NAME` (with
    their `*_SOURCE` constants), `DeployStore::reserved_label_projects`.
    `migrate::GLOBAL_FAMILIES` gains `cluster-secrets/` and `node-secrets/`.

- **`boatramp-container`:** `sandbox::VolumeMount` gains `read_only` (a struct literal needs it),
  and `dns_server::serve` takes a trailing `db_relay: bool`. New: `dns::Resolver::with_db_relay`.

- **`boatramp-node`:** `config::ComputeConfig` gains `db_relay`, `db_relay_ports`,
  `db_relay_max_sessions_per_tenant` and `db_relay_socket` (a struct literal needs them, or
  `..Default::default()`), and `config::ConfigError` gains `InvalidDbRelayPorts` (match it in an
  exhaustive `match`). New: `config::parse_db_relay_ports`, `config::DEFAULT_DB_RELAY_PORTS`,
  `managed_db_dsn::RelayDsn` with `ManagedDbDsnResolver::with_db_relay`, and the `db_relay` module
  (the policy builder and relay supervisor). `RelayDsn`, `db_relay::PolicyBuilder` and
  `db_relay::RelaySettings` are `#[non_exhaustive]`: build them with `RelayDsn::new`,
  `PolicyBuilder::new` and `RelaySettings::new` (+ `with_max_sessions_per_tenant`,
  `with_socket_root`).

- **`boatramp-server`:** `spawn_{sql,kv,blob,messaging}_shim` keep their signatures, but no longer
  return `None` when the shim's port cannot be bound: they return a resolver that renders nothing
  and reports its bindings unavailable until the port frees.

- **`boatramp-types`** (additive): `compute::ComputeBinding` gains `transport:
  Option<SqlTransport>` (the struct is `#[non_exhaustive]`; `with_transport`, `uses_unix_socket`).
  New: `SqlTransport` (`#[non_exhaustive]`), `DB_SOCKET_DIR`, `guest_mac`, `SHARED_DB_LABEL`,
  `DEFAULT_INTERNAL_DNS_DOMAIN`, the `db_relay_metrics` module (its `Row` is `#[non_exhaustive]`:
  build it from `Row::default()`), `project::RESERVED_DNS_LABELS` and
  `project::reserved_project_name`.

- **`boatramp-docker`** (additive): `SERVER_NETWORK_PREFIX`, `server_network_name`,
  `DockerBackend::with_internal_dns_domain` / `with_dns_servers`.
  **`boatramp-firecracker`** (additive): `isolation::IsolationFabric::in_force` / `verify`.

- **New crate `boatramp-db-relay`:** the relay engine (`run`, `run_with`, `RunOptions`, the
  `policy`, `control`, `proto`, `relay`, `report`, `fdpass` and `privdrop` modules). Every public
  struct and enum that may grow is `#[non_exhaustive]` from this first release: the policy types
  (`Policy`, `Server`, `Tenant`, `Listener`, `SocketDir`, `Guest`, `Identity`, `Engine`) build
  through constructors (`Server::new`, `Tenant::new`, `Listener::new`, `SocketDir::new`,
  `Guest::new`) or `Default` plus field assignment (`Policy`), and the protocol and report types
  (`control::Request` / `Response`, `report::TenantStats` / `AuditEvent`, `proto::Opening` /
  `ProtoError`, `relay::Refusal`) are matched with a wildcard arm.

### Breaking changes (operators)

- **Shared managed-database servers move to their own network and publish no host port.** On a
  local docker daemon a `tenant: shared` server runs on `boatramp-srv-<alias>` (native: walled off
  by the per-project isolation tables), reached only through the relay. One an older release
  started stays on the `default` project's network until its next restart (the node warns); its
  existing consumers must be restarted onto the relay DSN before then (**Upgrade notes**).
- **The relay is on by default and listens on `compute.db_relay_ports` (default `15432-15531`) on
  every compute bridge.** Pick another range if the host uses those ports, and allow it from the
  bridges. A node running as root starts the relay as a detached child under a dedicated uid
  (create the `boatramp-relay` account); `compute.db_relay = false` turns it off (shared servers
  are then reachable from `default`-project containers only).
- **`compute.db_relay_ports` is validated at load:** anything but `"<first>-<last>"` with
  `0 < first <= last` stops `serve` from starting.
- **A binding endpoint boatramp does not hold fails closed.** A shim whose port another process
  holds, or a shared server whose relay port the relay does not hold, renders no URL, DSN or token,
  and workloads bound to it are not launched until it does (critical `port_unavailable` alert).
  Before, such a shim was switched off and its workloads launched without its env.
- **Running replicas are relaunched when their binding-rendered env changes** (a rotated
  credential or secret, a moved database, a DSN now through the relay), one replica of a workload
  at a time. A single-replica workload restarts, as on a redeploy.
- **Postgres clients through the relay cannot use `sslmode=require`**, and a hand-composed DSN must
  template `{{sql.port}}`.
- **NixOS:** a new `boatramp-relay` system user and group, a new `boatramp-db-relay` unit (not
  restarted on a switch), `<dataDir>/compute/dbsock` (`2711`, group `boatramp-relay`), and the
  server's unit gains `SupplementaryGroups = [ "boatramp-relay" ]`; the relay range is added to the
  bridge-scoped compute firewall rule.

### Added

- **The database relay: compute containers in every project reach a `tenant: shared` managed
  database.** The shared server runs on its own network; a container reaches it only through a
  host-side relay (`boatramp __db-relay`) at `<server>.shared.<internal domain>` on a stable port
  from `compute.db_relay_ports` (default `15432-15531`), which the node's internal DNS (docker: an
  `ExtraHosts` entry plus an unroutable IPv6 one) resolves to the container's own bridge gateway,
  so the name never leaves the host. Each connection is checked, in order: a fresh policy (pushed
  every 2 s, 20 s lease), a trustworthy source (docker: a container boatramp launched, on its own
  project's network, arriving on that network's bridge; native: the address the node allocated,
  with the anti-spoof tables in force), a server behind the port, the project a tenant of it, a
  per-project session cap, and the login (Postgres `user` and `database`, MySQL `user`) the
  tenant's own — read before any byte reaches the server. Postgres cancel requests are limited to
  20 per project per second. Authentication (SCRAM) stays between client and server. A removed
  tenancy loses its open sessions within a tick. Refusals are counted and audited (tracing target
  `boatramp::db_relay::audit`). Node restarts and upgrades keep open sessions (the relay is a
  separate process; a new version takes over the ports while the old one drains for at most an
  hour). Settings: `compute.db_relay` (default on), `compute.db_relay_ports`,
  `compute.db_relay_max_sessions_per_tenant` (default 256), `compute.db_relay_socket` (an
  externally supervised relay), each with its `BOATRAMP_COMPUTE_DB_RELAY*` env var.
- **`transport: unix` on a `sql` binding** reaches a shared database over the project's own Unix
  socket instead of the network: its socket directory is mounted read-only at `/run/boatramp/db`
  into that project's containers only; the DSNs point at it and `{{sql.socket}}` is the socket
  path. Container backends with a local daemon only (a microVM or a remote docker daemon refuses
  the launch).
- **Running the relay under an init system.** `compute.db_relay_socket` points the node at an
  externally supervised relay (`boatramp __db-relay --control <socket> [--group-access]`), which it
  then only pushes the policy to. The NixOS module does this: `services.boatramp.dbRelay` (default
  `true`) runs the `boatramp-db-relay` unit as its own `boatramp-relay` user with only
  `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE` and a hardened sandbox, and `dbRelayPorts` opens the
  range on the compute bridges.
- **A running replica whose binding-rendered env changes is relaunched.** A rotated credential or
  secret, a moved database, or a DSN that now goes through the relay reaches running replicas
  without a manual restart: the change must be seen on two consecutive reconcile passes, the new
  render must be complete and keep every variable the replica was launched with, and one replica of
  a workload rolls at a time, only once the others are ready. Only an HMAC digest (under a cluster
  key at `cluster-secrets/env-digest-key`, sealed with the `[secrets]` envelope when one is
  configured, and never touched by a store migration or carried by an export) and the variable
  names of the launch render are stored. A replica started before this release adopts its current
  render; managed database servers are never relaunched this way. The reconcile report lists the
  relaunched replicas (`env_rotated`).
- **Metrics and alerts.** `boatramp_db_relay_accepted_total`, `_refused_total{reason}`,
  `_revoked_total`, `_sessions`, `_bytes_up_total`, `_bytes_down_total` and `_uninspected_total`,
  per `(project, server)`. Node-health signals `port_unavailable` (critical: a shim or relay port
  boatramp does not hold) and `db_relay_uid` (critical: the relay's dedicated uid is taken).

### Changed

- **Export/import one-shots of a shared server join that server's own network** for their run, and
  only it (no default-bridge attachment; the network the replica actually runs on, never a name
  built from tenant input). The client container is created from the image ID resolved right after
  the pull, and the docker backend sweeps any one-shot a node left behind (died between create and
  start). The native backend keeps its one-shot target grant.
- **A binding shim that cannot bind its port retries it** every couple of seconds and starts serving
  once it frees, instead of staying off until the node restarts. A shim reports unavailable only
  its own kind's bindings, and a managed database's DSN consumers never wait on the sql-shim.

### Security

- **Cross-project reach to a shared database without joining networks.** No tenant container is
  attached to a shared server's network; the relay authorises each connection by the guest's
  source identity (never a label alone, never a one-shot), its project's verified tenancy, and its
  own login, and fails closed when it is down, its policy lease has run out, the native isolation
  tables are not in force (re-checked live, trusted for three ticks only), or the docker daemon's
  bridges are not visible on this host.
- **A port boatramp must hold for guests is never handed out while another process holds it.** The
  relay holds its whole range from its start (a port with no server refuses), so a local process
  cannot squat a relay port to collect logins; the node also holds the relay's listening sockets,
  so a relay crash, restart or handover never frees a port. The binding shims follow the same rule,
  so a squatter never receives a workload's bearer token.
- **The relay runs with least privilege.** A root node starts it as a dedicated uid (never root,
  never the shared `nobody`) with only `CAP_NET_RAW` and `CAP_NET_BIND_SERVICE`, `no_new_privs` and
  every other inherited descriptor closed; it owns only its control directory and the projects'
  socket directories, reached by the node without following a symlink. The node kills a relay only
  through a pidfd it pinned itself, re-checked against the kernel's peer credentials, never by a pid
  the relay reports. The NixOS unit runs it as `boatramp-relay`, sees no other part of the data
  directory, and may not create namespaces.
- **An emptied anti-spoof table no longer counts as in force.** The native isolation check only
  tested that each `brl2-<port>` table existed, so a table emptied with `nft flush table` passed;
  it now requires every drop rule the installer writes, and a flushed or incomplete table is
  re-applied.
- **Every `mysql` client boatramp feeds input runs with `--local-infile=0` as well as
  `--binary-mode`** (import restore and admin clients too, not only the shadow), and the driver
  refuses to feed input to one without both, also when wrapped in `sh -c` or named `mariadb`: a
  crafted bundle cannot read a file off the client container.

### Fixed

- **A backend dropping a fresh connection before answering is not a `502` for a replayable
  request.** The gateway retried only a stale pooled connection; a fresh one that the upstream
  refused, closed or reset before any response failed the request at once. A body-less idempotent
  request whose fresh connection failed with zero response bytes now gets one retry after 100 ms
  (a partial or malformed head is still a `502`), and passive health counts it once — a hiccup the
  retry absorbs never counts toward ejection. This held up compute readiness
  under CPU contention, where a just-ready replica occasionally dropped one connection and a
  request that had been held until the replica was ready was then answered `502`. Requests with a
  body are never replayed.
- **The TypeScript SDK reaches npm.** The v0.79.0 release published everything except
  `@boatramp/sdk`: its publish step named the tarball `npm-dist/<file>.tgz`, which npm reads as a
  GitHub `owner/repo` shorthand (it ran `git ls-remote` and failed). The step now passes
  `./npm-dist/<file>.tgz`, and the pack job dry-runs that exact spec on every release, so a spec
  npm cannot resolve as a local tarball fails before the credentialed publish. `@boatramp/sdk`
  debuts on npm at 0.80.0 (0.79.0 was never published there; the Rust SDK is on crates.io from
  0.79.0).

## [0.79.0] — 2026-12-25

A minor release. It debuts the first-party handler SDKs (`boatramp-sdk` for Rust,
`@boatramp/sdk` for TypeScript, and the `boatramp-sdk-build` codegen helper), makes on-demand TLS
production-ready (renewal, restarts, first handshakes, fair issuance budgets), adds compute
readiness probes, isolates projects from each other on the native compute bridge and on Docker
hosts, and introduces a cluster wire protocol. No store migration is needed. Read the upgrade notes
below, **Breaking changes (operators)**, and the
[0.78.x → 0.79.x upgrade notes](docs/src/how-to/upgrade-boatramp.md#upgrading-078x--079x) before
you roll. Coming from 0.77.x, read the 0.78.1 notes too: 0.78 refuses unknown config keys, so run
the new binary's `boatramp config check --config <path>` against every node's config first.

### Upgrade notes

- **Compute workloads with `kv`, `sql`, `blob` or `messaging` bindings are relaunched once after
  the 0.78 → 0.79 restart.** A 0.78 node derived its replicas' shim tokens from a key that changed
  at every restart, so a replica launched by 0.78 holds a token no 0.79 node can reproduce. The
  node detects that (the replica carries no key fingerprint) and relaunches each such replica
  once, one per reconcile pass and only while the rest of its workload is ready, with or without
  `[secrets]`. To get it over with sooner, relaunch them yourself (`boatramp compute restart
  <workload> <replica>`). Configure `[secrets]` so later restarts keep running replicas' tokens
  without a relaunch.
  During a rolling upgrade, a pre-0.79 node that rewrites a replica's state drops its key
  fingerprint, so a 0.79 node may relaunch that replica once more. It is bounded (once per
  rewrite) and harmless.
- **Clusters: the wire protocol flips to `1` once every node runs 0.79, and a 0.78 node can then
  no longer join or be rolled back to without a drain.** A rolling upgrade is safe: the cluster
  stays on protocol `0` (conditional writes take the older, non-atomic path, logged once per node)
  until the last node advertises protocol 1. The leader then raises it within seconds, and
  `boatramp cluster status` shows `protocol: active 1`. From then on a 0.78 joiner is refused with
  `409` (its token is not spent), and a node rolled back to 0.78 stops at startup with a log-decode
  error (it applies nothing wrongly). **To downgrade after the raise:**
  1. Run `boatramp cluster protocol pin 0` against the leader.
  2. Run `boatramp cluster protocol compact` against each node until it reports `ready`.
  3. Roll the nodes back one at a time.

  See [The cluster wire protocol](docs/src/how-to/deploy-cluster.md#the-cluster-wire-protocol).
- **Tenancy is stricter under `multi-tenant`.** Native compute guests of different projects can no
  longer reach each other by IP; publish a cross-project service through a gateway route. Docker
  under `multi-tenant` refuses a launch while boatramp's inter-network guard cannot be installed:
  give the node `nft` and `CAP_NET_ADMIN` on a local docker host, or set
  `compute.docker_network_guard = "remote-acknowledged"` for a daemon whose bridges this host
  cannot see. A new workload whose replica ids would collide with another's is refused (`409`).
- **A `tenant: shared` managed database is reachable from compute containers only in the `default`
  project.** Use `tenant: single` for a compute-bound managed database elsewhere; handlers in any
  project are unaffected. Cross-project reach from containers is planned through a node-side relay.
- **`require_auth` is opt-in.** Managed Postgres DSNs handed to compute containers are unchanged
  unless a `sql` binding sets `require_auth: true`, because several drivers reject the
  `require_auth` parameter (the compute guide lists which enforce, ignore or reject it). The managed
  servers already accept only SCRAM on network connections.
- **`apply` resolves a site's `path` / `build.output` against the manifest's directory, with no
  implicit `.`.** A site that relied on `apply` publishing the working directory must set `path`.
  `apply` keeps the `gateway`, `gateway_caps` and `domains` a manifest's `config` leaves unset;
  clear them explicitly (`domains: ()`, `gateway: None`). Its token now needs read as well as
  write on the site config.
- **Rename any operator trigger whose id starts with `decl-`** before upgrading: the prefix is
  reserved for deploy-managed (declared) triggers.
- **Roles are issuer-bound.** Under multi-issuer `issuer_trust`, a bare `role(x)` no longer
  matches; an app must name the issuers it accepts roles from (`role_issuers`).
- **A SQL-writing `wasi:http` handler answers only after its commit**, so a failed commit is now a
  `500` instead of a success the client cannot rely on (see **Fixed**).
- **Library users:** `reconcile::ApplySite` gains `config_keys`; `raft::WriteOp` gains `Txn` and
  `WriteOp::MeshAdmit` gains `protocol`; `reconcile::ControlPlane` gains two required methods;
  `KvStore` gains the defaulted `write_batch_if` (override it for an atomic conditional batch). See
  **Breaking changes (public library crates and the guest WIT)**.
- **Guests:** the published WIT is `boatramp:handlers@0.17.0` (additive) and names
  `wasi:io@0.2.10`; already-deployed guests keep working unchanged.

### Breaking changes (public library crates and the guest WIT)

- **`boatramp-core`:** `compute::ObservedInstance` gains `binding_key_fp: Option<String>` (the
  fingerprint of the binding-shim token key a replica's tokens were minted under; a struct literal
  needs `binding_key_fp: None`). Serialized records without it still decode.

- **`boatramp-firecracker`:** `isolation::IsolationFabric::admit` takes a trailing
  `addr: Option<Ipv4Addr>`, the guest's address, which joins its project's hairpin set at admission
  (pass `None` when it isn't known yet). `boatramp-container` passes it.

- **`boatramp-cluster`:** the replicated `raft::WriteOp` gains `Txn { guards, ops }` (a conditional
  transaction; match it in an exhaustive `match`). `WriteOp::MeshAdmit` gains a `protocol` field
  (the joiner's protocol; `0` for none), `WriteResponse` gains `ProtocolRefused`, and
  `AdmitOutcome` gains `ProtocolTooOld`. `node::ClusterNode::admit` takes a trailing
  `joiner_protocol: u32` (pass `raft::PROTOCOL` for a current joiner), and `BootstrapError` gains
  `ProtocolTooOld`. New: `raft::ProtocolView`, `ProtocolObserver`, `gated_client_write`,
  `RaiseRequest` (with `probed`), `protocol::ProtocolProber` (with `HttpProtocolProber` and
  `OverlayProtocolProber`), `overlay::serve_mesh_gated`, and `with_protocol_view` on the HTTP and
  overlay forwarders.

- **`boatramp-server`:** `MeshControl::admit` takes a trailing `joiner_protocol: u32`, and
  `JoinOutcome` gains `ProtocolTooOld(String)` (the join route answers it with `409`).
  `MeshControl` gains `protocol_status`, `pin_protocol` and `compact_protocol`, each with a default
  that reports "not supported". `ServerMetrics::record_cert_renewal` takes
  `(CertSource, CertOrderKind)` (new, both `#[non_exhaustive]`), and `ServerMetrics::cert_renewals`
  reads one cell.

- **`boatramp-node`:** `project_bundle::MemberMeta` gains `transactions: Option<u64>` (a MySQL
  binlog delta member's recorded transaction count; absent from the serialized meta of every
  other member).

- **`boatramp-node`:** `reconcile::ControlPlane` gains the required `get_site_config` (the stored
  config and its `ETag`) and `put_site_config_if_match` (a conditional write), so `apply` keeps
  what a manifest's `config` doesn't mention without racing a concurrent change.
  `reconcile::ApplySite` gains `config_keys` (the `config` keys a manifest wrote, filled by the
  parser), and `preserve_unset_site_config` takes them. `reconcile::ReconcileError` gains
  `SiteNeedsContent` (a site that declares `routing`, or a `build` without `output`, but no `path`).
  `config::ComputeConfig` gains `docker_network_guard`, and `config::OnDemandTlsConfig` gains
  `handshake_wait_secs`, `renew_check_interval_secs`, `unauthorized_grace_secs`,
  `max_names_per_zone` and `unserved_expiry_secs` (a struct literal needs them, or
  `..Default::default()`).

- **`boatramp-core`:**
  - `compute::reconcile_once` takes a trailing `prober: Option<&dyn ReadinessProber>` (pass `None`
    to keep the old behaviour; a workload that declares a readiness probe is then never marked
    ready by it), and `ReconcileReport` gains `awaiting_readiness`. A `ReadinessProber` answers
    `Option<bool>` (`None`: no verdict yet, keep the stored readiness) and must answer promptly —
    the reconcile pass is serial across tenants.
  - `DeployError` gains `PreconditionFailed` (HTTP 412).
  - `secret_store::SecretError` gains `EmptyValue`, and `pgoutput::ReplayError` gains `NulByte`;
    both are now `#[non_exhaustive]` (match them with a wildcard arm).
  - `KvStore` gains `write_batch_if(guards, ops)` and `atomic_batch_if()`. Both are defaulted, so
    existing implementors keep compiling, but the default is best-effort (single-writer only), like
    the default `compare_and_swap`: a store that can do it atomically should override both.

- **`boatramp-types`:** `function::FunctionConfig` gains `trigger_grants` (a struct literal needs
  it, or `..Default::default()`).

- **Guest WIT:** `boatramp:handlers` `0.17.0` adds `tenancy.current-principal-issuer()`. The change
  is append-only: already-deployed guests keep working, and a guest that imports it requires a
  0.17-capable host.

- **Guest WIT:** the vendored WASI dependency in the published `boatramp:handlers` WIT moves from
  `wasi:io@0.2.3` to `wasi:io@0.2.10`, and the vendored `wasi:blobstore` interfaces that use its
  streams follow. The versions are semver-compatible, so linking is unchanged and existing guests
  are unaffected; a guest built against the new WIT names `@0.2.10`.

### Breaking changes (operators)

- **Clusters: once every node runs 0.79, the cluster switches to wire protocol 1, and from then on
  a 0.78 node can't join or be rolled back to without a drain.** A 0.78 joiner is refused with
  `409` (its token is not spent); a node rolled back to 0.78 stops at startup with a log-decode
  error. The downgrade drain (`cluster protocol pin 0`, then `cluster protocol compact` on each
  node until `ready`, then roll back one node at a time) is in the **Upgrade notes** above and
  [The cluster wire protocol](docs/src/how-to/deploy-cluster.md#the-cluster-wire-protocol).

- **`apply`: a site's `path` / `build.output` resolve against the manifest file's directory, and
  there is no implicit `.`.** Run from the manifest's directory, a site that sets `path` behaves
  as before. A site that relied on the implicit `.` now publishes nothing (only its `config` is
  applied): set `path` explicitly. A site build now runs in the manifest's directory.

- **`apply` keeps the `gateway`, `gateway_caps` and `domains` a manifest's `config` leaves unset**
  instead of wiping them; clearing one now takes an explicit `domains: ()` / `gateway: None`. It
  reads the site config before writing it, so its token needs read as well as write (see
  **Fixed**).

- **Roles are issuer-bound.** With `verify_caller`, the host now sends the verified issuer-trust
  verdict alongside the verified claims, in the reserved header
  `x-boatramp-verified-issuer-trust`.
  - A bare `role(x)` is honoured only under single-issuer trust.
  - With multi-issuer trust, the app must name the issuers it accepts roles from
    (`role_issuers`).
  - Async-lane personas carry their sealed issuer, which guests read with
    `tenancy.current-principal-issuer()`.

- **A function webhook whose secret resolves to an empty value is refused at deploy (`400`)**, and
  an empty project secret can no longer be set (see **Security**).

- **The `decl-` trigger-id prefix is reserved for deploy-managed (declared) triggers.** An
  operator `PUT` or `DELETE` of a trigger whose id starts with `decl-` (`function trigger add` /
  `rm`, or `/api/functions/<name>/triggers/<id>`) is refused (`400`); rename any such trigger
  before upgrading.

- **A site route's component that declares triggers is refused at activation.** A site route's
  triggers are its site config; build the component without `triggers`, or deploy it as a
  top-level function.

- **Native compute: projects can no longer reach each other's containers or microVMs by IP.**
  Every guest on the shared compute bridge now sits behind a per-project nftables table (see
  Security). Traffic between two projects' guests that used to get through by IP is dropped;
  publish a service another project needs through a gateway route.

- **Native compute: a `tenant: shared` managed database server is a `default`-project guest.**
  Containers in other projects no longer reach it by IP (they never resolved it by name). From
  compute containers a shared managed database is reachable only in the `default` project, on both
  backends; handlers in any project reach their own tenant database as before. Use
  `tenant: single` for a compute-bound managed database outside `default`; cross-project reach
  from containers is planned through a node-side relay in the next release.

- **Docker under `multi-tenant` refuses a launch while boatramp's inter-network guard cannot be
  installed** (a local docker host needs `nft` and `CAP_NET_ADMIN`, as the native backend
  already does; NixOS `compute = true` provides both). A daemon whose bridges are not visible on
  this host (a remote daemon, rootless Docker, Docker Desktop) is refused too unless
  `compute.docker_network_guard = "remote-acknowledged"`; `single-tenant` only warns. See
  Security.

- **Native compute: traffic routed into the compute bridge from another host interface** (a docker
  network, the uplink, an overlay) reaches no guest except as replies to a guest's own connection.

- **Long instance ids and interface names are digested with SHA-256** (letter-led) instead of FNV.
  Running containers keep the names an older release gave them until relaunched.

- **Native compute guests reach only the host services meant for them.** From the compute bridge,
  only the internal DNS and ping on the gateway, the configured binding-shim ports and the node's
  public edge ports are reachable on the host's addresses; any other host port is dropped.

- **A compute workload whose replica ids would equal another workload's is refused** (`409`), for
  example project `acme-prod` workload `web` next to project `acme` workload `prod-web`. Workload
  ids starting with `bramp-db-` are reserved for managed-database servers outside the `default`
  project. Existing workloads are not touched.

### Added

- **`boatramp-firecracker`:** `isolation::conntrack_flush_args(ip)` returns the `conntrack -D`
  invocations a released guest address is flushed with: original source and destination, and reply
  source and destination.

- **First-party handler SDKs: `boatramp-sdk` (Rust) and `@boatramp/sdk` (TypeScript).** Both are
  published for the first time (crates.io and npm), version-locked to boatramp.
  - Handlers register themselves through `#[handler(route = "…")]` / `handler(…)`, and one component
    can serve many routes with method dispatch.
  - `caller = required` and `authorize = "role(x)"` checks run before the handler body.
    `authorize` is required on every route (`#[handler]`, `#[http]`, `handler(…)`, `http(…)`,
    like Connect services): a criterion, or `"public"` for an open route — a route is never public
    by omission. Leaving it out is a compile error in Rust and a `function build` error (and a
    registration-time throw) in TypeScript.
  - A typed, injection-safe `orm` builder and a `sql` module cover all three dialects.
  - Server-sent events (SSE) and an off-host test harness are included.
  - `boatramp function build` runs the SDK pipeline. It checks that every handler is registered,
    derives the component's `requires` from what the code actually uses and stamps it into the
    component. The host's `requires` admission (every deploy path, rollback and alias, since 0.78.1)
    then refuses a component that needs a feature the host lacks.
  - The Rust and TypeScript builders produce the same query arena, and the host's real compiler
    turns it into golden SQL for SQLite, Postgres and MySQL. That chain is gated.
  - A MySQL engine refusal is its own error kind (Rust `SqlError::Unsupported`, TypeScript
    `SqlError` kind `"unsupported"`), with a message naming the fix. Two `orm` queries are refused
    on MySQL: `returning(…)`, and a tenant-scoped upsert the host cannot prove single-tenant. The
    host still sends these through the existing WIT `syntax` variant (the WIT is append-only).
  - Examples: `sql-counter`, `sql-named`, `orders` and their `-js` twins. See *Write handlers with the
    SDK*.

- **The SDKs cover every native capability, Connect serving and GraphQL subgraphs.** Both
  SDKs wrap the whole `boatramp:handlers` surface — `migrate`, `kv`, `blob`, `messaging`
  (publish + consumers), `http` / `http.dynamic`, `email`, `invoke`, `graphql`, `run`, `session`,
  `tcp`, `dns`, tenant `secrets`, `sealed_state`, `capability`, `blob_upload`, `admin`, `egress`,
  `tenancy` and `target_context` — with typed errors that keep every host case and secret types
  that never print. A component exposes only the entry points it declares (HTTP, consumer,
  session, TCP).
  - `connect`: serve Connect / gRPC-web RPCs (unary + server-streaming, proto or proto3 JSON).
    Rust: `just codegen` generates a service trait and a `serve_<package>_<service>!` macro per
    `.proto` service; TypeScript: `connect.service(descriptor, impl, { authorize })` over the
    protobuf-es descriptors. `authorize` is required — a service is never public by omission.
  - **`boatramp-sdk-build`** (new published crate): the `build.rs` helper that compiles a
    component's own `.proto` files into those service traits + `serve_*!` macros (and, on request,
    typed `boatramp-connect-client` clients). Pure Rust (`protox`), so no `protoc` to install;
    identical inputs generate identical bytes. Every generated item carries an `#[allow(...)]` for
    all rustc and clippy lint groups, so generated code never fails a user's `clippy -D warnings`
    (or a stricter lint set), whatever lints a newer toolchain adds; `pbjson` is needed only when a
    message has a numeric or `bytes` field. The repo's vendored Connect code is generated by it
    (`just codegen` drives the crate; CI fails on drift), and `examples/handlers/connect-greeter-build`
    serves through it in the Connect unary live gate.
  - `subgraph`: serve a GraphQL federation subgraph (`_service`, `_entities`, field- and type-level
    `authorize` through the Policy, `require_caller`); `#[handler(…, subgraph)]` /
    `subgraph: true` writes the manifest marker, so a deploy auto-registers it. `_service` is
    authorized like any `Query` field; a guarded subgraph still auto-registers because the host's
    own deploy-time SDL fetch carries a host-only marker (`x-boatramp-trigger:
    subgraph-introspection`, sealed like every host-authority header) that alone may read it.
  - Only the request the host delivered carries a verified caller: an identity header on a request
    the app built verifies nothing (`testing::host` / `@boatramp/sdk/testing` simulate the host off
    host; `function build` refuses a component that bundles the JS test harness).

- **`function build` prints the deploy grants a component needs** (`imports:`; `function routes`:
  `imports to grant:`), from the same table `sync` enforces.

- **Handler-declared triggers, deploy-granted.** An SDK handler declares the triggers it receives
  — `#[handler(route = "POST /", authorize = "trigger", triggers = [cron("*/5 * * * *"),
  queue("jobs"), blob("uploads/"), webhook("boatramp:stripe-secret", tolerance_secs = 300)])]` / `handler({ …, triggers:
  [trigger.cron(…)] })` — and the component registers nothing itself: `boatramp function deploy`
  registers each declared trigger only when its config grants it (`--grant-trigger
  <kind>[:<target>]`: a cron grant is an exact schedule, queue/blob targets take `*` wildcards; a
  webhook via `--webhook-secret-env`, its secret a `boatramp:<name>` project secret, admitted by
  the same single check as every function webhook — a host env var only under the single-tenant
  secret-ref posture; a declared `tolerance_secs` / `toleranceSecs` requires the deploy's
  `--webhook-timestamp-tolerance-secs` replay window to be on and no looser) and refuses the
  deploy otherwise, naming the exact grants. The
  function's deploy-managed (`decl-`) triggers always equal the active version's declarations: the
  ones a version drops are unregistered BEFORE it activates (a failure refuses the activation), the
  ones it adds after; the scheduler re-syncs them against the active version + config, so drift
  self-heals (each re-sync write re-checks that the function's active version and config are
  unchanged, so a pass racing a deploy never writes against the new state, and a failing
  registration backs off per trigger, 30 s doubling to 30 min); a rollback re-applies the target
  version's set (refused when the current config does
  not grant it); `function rm` unregisters everything and refuses to finish if it cannot; an
  operator's `function trigger add/rm` cannot touch them. Every trigger delivery (cron, queue,
  blob, webhook) now carries the host-sealed `x-boatramp-trigger: <kind>` provenance, and the new
  `authorize = "trigger"` / `"trigger(<kind>)"` criteria admit exactly those requests (never an
  `invoke` call). A handler that declares `triggers` must use one of them (any other `authorize`
  is a compile error in Rust and a registration-time throw in TypeScript), so a trigger route is
  never also an ordinary route; a `"trigger(<kind>)"` must likewise cover every kind the handler
  declares. A trigger proves the host delivered the event, not who produced
  it: a queue trigger's body is whatever a publisher sent, so validate it. A site route's
  component that declares triggers is refused at activation.
  `function build` lists the declared triggers and grants; `function routes --function <name>`
  compares them with what is registered. Live-gated per kind and for the lifecycle, Rust and JS.

- **On-demand TLS: first handshakes succeed, and three new keys.** The edge now holds the first
  handshake for an authorized name while it loads the name's stored certificate or issues a new one,
  so the handshake completes instead of failing for the client to retry (names the static set or a
  cert source serves are never held, and the edge's whole TLS handshake now has a 75-second deadline).
  `[serve.on_demand_tls] handshake_wait_secs` (default 10; at most 60, and a larger value is refused
  at config load; `0` keeps the old fail-and-retry) bounds the wait; `renew_check_interval_secs` (default 3600) sets how often the new
  renewal sweep runs, and `unauthorized_grace_secs` (default 86400) how long a name must stay
  unauthorized before the sweep deletes its stored certificate (see **Fixed**). All three have
  `BOATRAMP_ON_DEMAND_TLS_*` env parity.

- **Compute readiness probes (`readiness` on a compute spec).** A replica receives gateway traffic
  only once it is ready, and requests that arrive while it starts are **held** instead of answered
  `502`. Declare `readiness: (http: "/healthz")` (a `GET` that must answer `2xx`/`3xx`), or omit
  `http` for a TCP connect probe; `interval_secs`, `timeout_secs` and `success_threshold` tune it.
  The probe runs from the node against the address the gateway proxies to. A freshly launched or
  woken replica is probed every `interval_secs`, so held requests are released as soon as the app
  answers; a replica whose probe fails leaves the pool until it passes again. Probes run concurrently
  on the node, off the reconcile loop (it reads a cached verdict, kept per replica), with a per-project
  share of the probe workers, so one workload's slow endpoint never stalls another's; `timeout_secs` is at most 10. Holding is bounded: at most 256 requests per
  workload, a replica counts as starting for at most 10 minutes, and after a hold for a starting
  workload times out its requests get an immediate `502` for 15 seconds. CLI:
  `compute set`/`compute build --readiness-http PATH | --readiness-tcp`, plus
  `--readiness-interval-secs`, `--readiness-timeout-secs` and `--readiness-success-threshold`. The
  field is additive and absent from the spec's content hash when unset.

- **`boatramp gateway upstream add --compute <workload>`** declares a compute-backed upstream (the
  gateway routes to the workload's live replicas) without hand-editing the site config.
  `gateway ls` shows it as `compute:<workload>`.

- **`require_auth: true` on a compute `sql` binding** (opt-in): every managed Postgres DSN it
  gets (`url_env`, `migration_url_env`, `{{sql.dsn}}`, `{{sql.migration_dsn}}`) ends in
  `?require_auth=scram-sha-256`, so a client that enforces it refuses a server that cannot prove
  it knows the password. Off by default because several drivers reject the parameter; the compute
  guide lists which enforce it (libpq 16+, pgx, postgres.js), ignore it (sqlx, node-postgres,
  pgjdbc) or reject it (tokio-postgres, libpq 15 and older, asyncpg, lib/pq). The managed servers
  already accept only SCRAM on network connections; the node-side relay planned for the next
  release protects every client against impersonation.

- **`compute.docker_network_guard`** (`BOATRAMP_COMPUTE_DOCKER_NETWORK_GUARD`): `auto` (the
  default) installs the Docker inter-network guard and, under `multi-tenant`, refuses launches
  while it cannot be installed; `remote-acknowledged` lets launches proceed on a daemon whose
  bridges this host cannot see (see **Security**). New metrics on `/api/metrics`: the
  `boatramp_docker_network_guard_active{state}` gauge and the `boatramp_isolation_*` family (apply
  failures, grant revocations, re-applies after a wipe, bridge conntrack missing).

- **Cluster wire protocol** (generic gate for replicated operations older binaries can't decode):
  - Each node records the protocol its binary supports. The leader asks every member and every
    trusted node **live**, over the mesh, before raising the active protocol. A node that doesn't
    answer counts as `0`, so a node rolled back to 0.78 can't be raised past by its stale record.
  - The raise is replicated, carrying each node's live answer: its apply requires a live answer
    AND a record of at least the target for every named member and every trusted node, under the
    ceiling and above the current protocol, at its place in the log. A node that answers below its
    record has the stale record dropped.
  - The protocol never goes down on its own.
  - Writers use a newer operation only when the active protocol allows it. Otherwise they fall
    back (logged once).
  - The leader refuses to append an operation newer than its applied protocol (over HTTP, over the
    overlay mesh, and for its own writes), and the writer falls back. Before deciding, it catches
    its own apply up to the read index, so a newly elected leader sees a committed pin.
  - A joiner below the active protocol is refused before its token is spent, and again when its
    `MeshAdmit` is applied (the entry carries the joiner's protocol, and records it).
  - A revoked learner is removed from the membership.
  - Visibility and control: `boatramp cluster status` shows the active protocol and the nodes
    holding it back; `boatramp cluster protocol show|pin|unpin|compact` and
    `GET|POST /api/cluster/protocol` (+ `/compact`) cover the downgrade drain.
  - Protocol 1 adds `Txn`: a guarded batch applied as one Raft entry, so
    `RaftKv::write_batch_if` is atomic cluster-wide once the protocol is raised.
  - Tested on real 3-node clusters:
    - racing writers commit exactly one batch;
    - a mixed-version cluster replicates only entries a 0.78 replica decodes, then flips after
      the rolling upgrade;
    - a rolled-back node holds the protocol down;
    - an old joiner racing a raise never sees a `Txn`;
    - a `Txn` after a pin is refused before it is appended;
    - the drain leaves no undecodable entry in any log.

- **`KvStore::write_batch_if(guards, ops)`** (library, additive): a conditional batch that
  applies `ops` all-or-nothing only if every `Guard` (a key and its expected value, or absent)
  still holds, returning `false` and writing nothing otherwise. `atomic_batch_if()` reports whether
  a backend does it as one atomic step. `MemoryKv` does it under its lock; SlateDB under an
  exclusive lock that every other write in the process now takes shared, so no plain write can
  land on a guarded key between the check and the commit; SQLite, Postgres and MySQL in one
  transaction, with each guard decided by the same value-predicate statement `compare_and_swap`
  uses (Postgres/MySQL lock guards in key order, so overlapping batches can't deadlock).
  `CachedKv`, `CheckpointKv` and the default-scope wrapper forward it. The default
  implementation is best-effort (single-writer only), like the default `compare_and_swap`; the
  method is defaulted, so existing implementors keep compiling.

- **Library additions for isolation and digests.** `boatramp-core`:
  `ComputeBackend::sync_isolation` (default no-op), `IsolationView`, `compute_instance_stem`,
  `EPHEMERAL_TARGET_ENV`, `DeployStore::check_imported_compute_workloads` and `STEM_INDEX_PREFIX`. `boatramp-types` gains `stable_b36_digest` (SHA-256 based),
  `legacy_stable_b36_digest` / `legacy_clamp_identifier` and `compute::isolation_metrics`;
  `ComputeBinding` gains `require_auth` (`with_require_auth`, `requires_auth`), and
  `compute::nft_generation`. `boatramp-docker` gains `with_network_guard_required` and
  `NETWORK_GUARD_TABLE`, `with_network_guard_mode` and `DockerNetworkGuard`.
  `boatramp-firecracker` gains `probe_bridge_conntrack`, `IsolationFabric::with_bridge_conntrack`,
  `stamp_generation` and `generation_of`. `boatramp-types` also gains `clamp_identifier` and
  `gateway::active_health_path_ok`.

- **`boatramp-server`: `SniPrepare` and `ReloadableTls::with_sni_prepare`.** An async hook the TLS
  accept loop runs for a connection's SNI after reading its `ClientHello` and before the certificate
  is chosen (skipped for an `acme-tls/1` validation), so a certificate that needs I/O to become
  servable can be ready for that handshake. The on-demand engine is its first user.

- **`boatramp-core`: `CertStore::delete`**, with a no-op default (so existing implementors still
  compile); `KvCertStore` removes the record. Also `DeployStore::host_issuance_authorization` (the
  issuance check with lookup errors surfaced instead of folded into "not authorized") and
  `DeployStore::update_replica_state_if` (a compare-and-swap update of one replica's record).

### Changed

- **A compute replica whose env template nothing renders is not launched; it waits.** Previously a
  `{{…}}` value no binding resolver could fill (a managed database consumer launched while its
  server was still starting, an unavailable `{{secret.*}}`, a template no binding provides) was
  launched with the literal template and kept it for its whole life. The launch is now deferred
  and retried every reconcile pass; the replica shows the reason (`waiting for env template(s) to
  render: <VARS>`) in `compute status` / `db status`, and a WARN names the variables. A workload
  whose env legitimately contains `{{…}}` text for its own use is now held too: escape it or set
  it outside the spec env.

- **`function init --lang rust|js` scaffolds an SDK project** (`boatramp-sdk` / `@boatramp/sdk`
  at the CLI's version, two routes; the Rust template also has an off-host test) instead of a raw
  `wasi:http` component with a copied WIT tree. `--sdk-path <checkout>` builds against a boatramp
  checkout's SDK. The Python template is unchanged. The round-trip gates now deploy and serve both templates.

- **`boatramp_cert_renewals_total` gains `source` and `kind` labels and counts on-demand
  certificates.** It counted only the static `--acme-domain` set, so certificates the on-demand
  engine issued or renewed never showed. Now every CA-issued certificate counts, labelled
  `source="static"|"on_demand"` and `kind="issue"|"renewal"` (all four series always exported;
  `renewal` means a certificate had been issued for the name before, valid or expired). A
  query on the bare metric name still sums them; a dashboard that expected one unlabelled series
  should aggregate with `sum()`.

- **`serve` warns when `[serve.on_demand_tls] enabled = true` has no effect.** On-demand TLS runs
  only under `--tls acme-dns`; under any other mode the section was silently ignored. The node now
  logs a startup `WARN`, the same treatment as `require_channel_bound_tokens` without `--tls rpk`
  (`config check` cannot tell, because `--tls` is a serve flag, not a config key).

- **NixOS module: `compute = true` loads `nf_conntrack_bridge` at boot** (`boot.kernelModules`),
  which native compute's per-project isolation needs for its reply rules, instead of relying on the
  module autoloading.

- **`boatramp-overlay-client`'s published description says "client library", not "SDK"** ("SDK"
  in boatramp now means the handler SDK). No code change.

### Security

- **Per-project isolation on the native compute bridge.** Native containers and embedded-VMM
  guests share one bridge, so a guest could reach another project's guest by IP, or by routing
  through the gateway; only the internal DNS kept names project-scoped. A bridge-family nftables
  table (`boatramp_iso`) now allows only same-project traffic, guests to boatramp's own services
  on the gateway, and boatramp's export/import clients. It is
  rebuilt from control-plane state every reconcile tick (survives restarts, drops removed
  workloads), a guest joins it before its port joins the bridge, and a launch whose rules cannot be
  installed is refused. It rides the anti-spoof posture: enforced wherever nftables is usable; a
  single-tenant node without nftables runs without it, with a warning. Live-gated in the
  `native-container-live` VM check. An export/import one-shot reaches only the one database it
  runs against.

- **A crafted MySQL import could run a shell in the export/import client.** The `mysql` client
  reading a bundle's SQL on stdin interpreted client commands (`\!`/`system`, `connect`, `tee`), so
  a bundle could run commands inside the one-shot container, on both the native and docker
  backends. Every `mysql` client that reads SQL from stdin now runs with `--binary-mode`, which
  passes statements to the server and fails the run on a client command. Because a binary-mode
  client silently skips a line that starts with a NUL byte, any input carrying a NUL is refused
  before it runs (a dump or binlog member never contains one). A MySQL binlog delta replay is also
  checked positively: the export records the member's transaction count (counted from
  mysqlbinlog's own decode) in the member's meta, and the replay session must execute exactly that
  many, read back through a probe framed by a fresh random nonce the member cannot know. A member
  that applies less than it carried (comment-only, comment-hidden, or one that swallows the probe
  and prints a count of its own) is refused instead of passing on exit 0; a quiet window (no
  writes) records and replays zero. A binlog delta exported before 0.79 records no count and is
  refused with a request to re-export.

- **Two `(project, workload)` pairs could share a container identity.** Replica ids join names with
  `-`, so crafted names collided, sharing the cgroup, interface and hostname (one tenant's stop or
  launch acted on the other's container). The deploy store now refuses a colliding workload —
  also on project import and sync, which write the slice directly — the isolation table puts an
  interface two projects claim in no set, a failed launch never deletes an interface it did not
  create, and `stop` refuses a container whose recorded owner is another workload.

- **A crafted WAL delta could reach psql's backslash commands.** The true-delta replay feeds
  rendered statements to `psql`, whose line reader stops at a NUL byte, so a NUL could end a quoted
  literal early. A decoded name or value carrying a NUL now fails the import before `psql` runs
  (the shadow is dropped; nothing reaches the live database).

- **The native internal DNS never forwards a name under the internal domain.** A name under
  `compute.dns_domain` that is none of its forms is refused locally instead of being sent upstream,
  where a spoofed answer could point a guest elsewhere.

- **Isolation fails closed through outages.** If the table fails to apply three times in a row,
  every export/import grant is dropped and an alert is logged; replies are matched by connection
  tracking (which also reassembles fragments), and a released guest address's conntrack entries
  are flushed.

- **A released guest address keeps no tracked connection, also as the replying side.** The
  conntrack flush on release matched the address only in a connection's original direction. In a
  same-project hairpin (source-NATed to the gateway) the target guest appears only in the reply
  direction, so its entry survived, and a guest of another project given the address soon after
  could have used that connection both ways. The flush now also deletes by reply source and
  destination, and a guest's address joins its project's hairpin set when it is admitted (before
  its port joins the bridge), so a reused address claimed by two projects is in no set at once
  instead of at the next sync. Live-gated: hold a hairpin, release its target, no entry is left.

- **A failing microVM launch no longer leaks its guest address** (pre-existing). The embedded VMM
  allocated the address and then returned early without releasing it on several errors (an
  invalid volume, volume-image creation, the kernel command-line builders, a failed worker
  join). Every reconcile retry of a bad spec held one more address of the bridge subnet that all
  projects share, until launches failed for everyone. The address is now held by a guard that
  releases it on any failure and is handed to the running VM only once it runs; restore does the
  same, and a native-container restore whose CRIU task dies releases its address too.

- **Instance-id collisions are refused atomically and reported.** A compare-and-swap claim index
  closes the race between two concurrent colliding creates; the refusal names nobody; collisions an
  older release allowed are reported every tick, and the native backend keeps the running
  container's isolation instead of cutting both off.

- **A wiped isolation firewall is restored within one reconcile tick.** Tables were applied only
  when their content changed, so a firewall reload or `nft flush ruleset` left them gone until the
  next change. Each table now carries a generation marker of its content, every tick checks that
  it is in force and complete (every rule present, so `nft flush table` counts too) and re-applies
  it (with an alert and the `boatramp_isolation_reapplied_after_wipe_total` counter), and a
  guest's missing anti-spoof filter is re-installed. Live-gated (delete or flush the tables, one
  tick, blocked again).

- **Bridge connection tracking is checked at startup.** The reply rules need `nf_conntrack_bridge`;
  without it the export/import grants are now left out entirely (fail closed),
  an error is logged and the `boatramp_isolation_bridge_conntrack_missing` gauge is `1`. A grant
  revocation is also counted (`boatramp_isolation_grant_revocations_total`).

- **A full firewall flush opened every docker project network to every other** (pre-existing).
  Docker keeps networks apart with its own firewall rules; a firewall reload or `nft flush
  ruleset` removed them until dockerd restarted, so a container could reach another project's
  containers by IP. boatramp now installs its own guard on the docker host (`inet
  boatramp_dkr_guard`: no new connection forwarded between two boatramp networks' bridges, the
  set derived from the networks boatramp owns), checks it every reconcile tick and re-applies it
  (marker + rule count; alert and counter). Same-network traffic, host services and egress are
  untouched. Live-gated (two projects, `nft flush ruleset`, blocked again within one tick) in the
  docker VM check.

- **Gateway active health probes never follow redirects**, and a probe path must be a request path
  (`/…`), so a backend cannot steer the host-side prober at another address.

- **An empty webhook secret no longer makes deliveries forgeable (0.78.1 and earlier).** A function
  webhook whose secret resolved to an empty value (an empty project secret, or an empty host env
  var under the single-tenant posture) was used as an empty HMAC key, so anyone could compute a
  valid signature. An empty resolved secret is now unavailable — the same uniform `401` as an unset
  one — a deploy whose webhook secret already resolves to empty is refused (`400`), and
  `boatramp secrets set` / the project secret store refuse an empty value (`400`).

- **The release no longer skips a registry version it did not publish (dependency confusion).**
  `just publish` skipped any crate version already on crates.io, and the release `npm` job any
  `@boatramp/sdk` version already on npm, without checking who published it — so a squatter who
  pre-published the next version of a not-yet-claimed name (the SDK crates are claimed at their
  first release) would have been silently skipped and linked into `boatramp`. Now
  (`scripts/release-registry-guard.mjs`, unit-tested in the merge gate) an existing version is
  skipped only when it is provably the release's AND its bytes equal the locally packaged artifact
  (crates.io checksum / npm integrity — packaging is reproducible from the tag): on crates.io EVERY
  owner of the crate must be a release identity and the version published by one; on npm every
  maintainer must be one AND the version's SLSA provenance bundle must verify LOCALLY (sigstore-js,
  pinned in `scripts/release-guard`) with its certificate identity pinned to this repository's
  `release.yml` on that version's own `v<version>` tag and the GitHub OIDC issuer, and attest
  exactly those bytes. Anything else fails the release. A new `registry-preflight` job fails before any upload if a
  `crate_order` name or an `@boatramp/*` npm package has a foreign owner (a name that does not
  exist yet is fine: the publish claims it).

### Fixed

- **Running compute replicas no longer lose their shim access when the node restarts.** A replica
  survives a node restart (its container belongs to dockerd, or to its own cgroup and session for
  the native backend), but every binding shim derived tokens from a key generated per process and
  registered them only at launch. After a restart, every running replica got `401` from the `kv`,
  `blob`, `messaging` and `sql` shims until it was relaunched. Now:
  - Each node persists its shim token key, sealed with the `[secrets]` envelope, under
    `node-secrets/<node>/shim-token-key` (a global key no migration or project export touches;
    created once, race-safe). A stored key that does not unseal is logged and left as it is, and
    the shims fall back to a per-process key.
  - The sealed record is bound to its key path, so a record copied to another node's path does not
    unseal there.
  - The reconcile re-registers the token of every running replica it observes, before relying on
    its health (`ComputeBindingResolver::reregister`). It never provisions or mints anything new;
    for a managed database binding only the sql shim's own bindings are re-registered.
  - Each replica records, at launch, a fingerprint of the key its tokens came from. A replica whose
    fingerprint differs from the current key's (the key record was lost or replaced), or that has
    none (launched before 0.79, or under a per-process key), holds tokens no key here reproduces.
    Such a replica, and every shim-bound replica when there is no `[secrets]` envelope, is
    relaunched once to get fresh tokens: one replica per reconcile pass, unhealthy ones first, and
    only while the replicas that are not waiting for a relaunch are up and ready. Each relaunch is
    logged with the reason.
  - A binding's scope is fixed when the replica launches; a changed binding takes effect when the
    replica is relaunched (a spec change relaunches it).
  - `ComputeBindingResolver` gains `reregister` and `token_key_fingerprint` (both defaulted), and
    there is a new `compute::Reregistration`. The `spawn_{kv,sql,blob,messaging}_shim` functions
    take a trailing `token_key`.

- **An idle node no longer burns a core in the scheduler.** Seen live on v0.78.1: an idle node held
  about one core (106 to 120% CPU) for days. Removing the one orphaned topic it was warning about
  did not help. The cost was the maintenance pass itself, which ran every 500 ms:
  - Each pass re-read the whole history. It listed every key of every project twice to find the
    projects. For each function it listed and decoded every invocation record, settled ones
    included, and listed every key under the function to find it. For each workflow it did the
    same with every run. It also re-decoded every active deployment's manifest.
  - On a fixture with 4 projects, 16 sites (3 000-file manifests), 12 functions with 3 000
    settled invocations each and 300 work-queue records, an idle pass read 180 000 keys and
    36 000 records and took 580 ms. It now reads 88 keys and 76 records and takes under 1 ms.
  - Passes ran back to back once one took longer than 500 ms, because the timer fired catch-up
    ticks.
  - The webhook-sink supervisor re-decoded every active manifest every second.
  - An orphaned ready topic (one with no consumer) made it worse. Its ready marker never clears,
    so every publish wake and every 2 s safety-net tick walked every deployment again. Each
    maintenance pass also redid the orphan scan, its retention sweep and the WARN.

  Now:
  - Projects, functions and workflows are found by seeking from one name to the next.
    `DeployStore::discover_projects` and the function and workflow listings no longer scan
    every key under them. `CachedKv` and the cluster's applied state now seek natively in
    `list_from`; `CachedKv` used to fall back to a full prefix scan on every call.
  - The async drain and the workflow executor read a new pending index. It holds one marker per
    queued or running invocation (`project/<p>/fnpending/…`) and per running workflow run
    (`…/wfpending/…`). The full scan of every record runs once a minute per function or workflow,
    each kind on its own clock, and restores any missing marker. That covers records from an
    older version, and a crash between a write and its marker. The index is node-runtime state,
    so `project export` leaves it out and an import rebuilds it.
  - Decoded manifests are cached by deployment id (a manifest never changes under its id), in an
    LRU the scheduler sizes to hold every active deployment and background alias. The scheduler
    also reads site configs through the existing cache.
  - On a backend without a native `list_from` (the new `KvStore::seeks_natively` is false, as
    for `CloudflareKv`), the name enumeration lists once instead of seeking. A seek that fails to
    advance also falls back to the listing.
  - The pending-marker prune re-reads the record with `get_fresh`, so a lagging cluster follower
    cannot drop a marker.
  - A maintenance walk that fails part-way forgets the last coverage, so the drainer stops
    parking topics on stale coverage.
  - The maintenance loop leaves a full tick idle after a slow pass.
  - The orphan scan, its retention sweep, the orphan gauges and the WARN run once a minute.
  - The drainer leaves out a ready topic that no active consumer covers. It re-checks the topic
    after a delay that doubles each time, from the safety-net interval up to a minute.
    Deploying or removing a consumer or stream re-checks parked topics at once.
  - A templated grouped consumer's retention sweep lists the indexed topics once a minute.

  Retention is unchanged: orphaned records still dead-letter after the 7-day default, as before.

- **Site-config writes are atomic, and can be made conditional.**
  - `GET /api/sites/{site}/config` now returns an `ETag`. A `PUT` with `If-Match` lands only if
    the config is unchanged since (`412` otherwise). A `PUT` without it is unconditional, as before.
  - Every site-config write is ONE conditional batch: the config, its pointer, the tenant
    contexts, the domain index and the site's revision. That covers `PUT /config`, `apply`,
    `boatramp gateway`, domain attach and detach, context removal, the runtime egress overlay and
    site delete.
  - The batch is guarded on every key the write read, at the value it read. A concurrent write,
    on any node, either lands first and is built on, or fails the commit; the write then
    recomputes from a fresh read. So no update is lost, and a reader can't see a new revision
    with old content.
  - Domain claims are guarded on the claimed keys themselves, so two nodes can no longer attach
    one host to two sites.
  - An unconditional write that keeps losing to concurrent writes returns `409`: retry it.
  - The revision starts from a random epoch, so a deleted and re-created site never reissues an
    old `ETag`. A per-write nonce lets a write recognize its own commit after an ambiguous
    forwarded retry, instead of reporting a false `412`.
  - Atomic on single-node stores (memory, SlateDB, SQLite/Postgres/MySQL), and on a cluster
    once its wire protocol is `1` (best-effort before that, during a rolling upgrade from 0.78).
  - `apply` and `boatramp gateway` re-read and redo their change on a concurrent edit (up to five
    times) instead of overwriting it.
  - The revision record is node-local state: `project export` doesn't carry it, and an import
    drops it.
  - Releasing a domain removes its index entry only if this site holds it. An entry another site
    holds now (a stale config) is left alone and logged.
  - On Postgres and MySQL, a conditional batch aborted as a deadlock victim or by a serialization
    conflict is retried once inside the store (so an `If-Match` write whose guard still holds
    commits instead of getting a misleading `412`); a second abort counts as a lost guard.

- **`apply` no longer wipes a gateway it doesn't mention.** A site's `config:` in an `apply`
  manifest replaced the stored site config wholesale, so a gateway set with `boatramp gateway
  apply` (and the gateway caps, and the primary domain) vanished on the next `apply` whose
  `config` didn't repeat them. `apply` now keeps the `gateway`, `gateway_caps` and `domains` a
  manifest's `config` leaves unset; what it sets still wins. A field the manifest's `config` writes
  replaces the stored one even when empty (`domains: ()` detaches every domain, `gateway: None`
  removes the gateway, `gateway_caps: ()` lifts the caps), and `apply` warns when it keeps stored
  domains the manifest doesn't write. `apply` now reads the site config first, so its token needs
  read as well as write, and writes it back conditionally (see the `If-Match` entry).
  `boatramp-node` gains `ControlPlane::get_site_config` and
  `reconcile::preserve_unset_site_config`.

- **`apply` no longer publishes the directory it happens to run in.** A site's `path` (and
  `build.output`) resolved against the CLI's working directory, and a site with neither defaulted
  to `.`, so running `apply` from a repository root could publish the whole repository. Both now
  resolve against the manifest file's directory (an absolute path is kept), a site build runs
  there too, and there is no implicit `.`: a site with neither `path` nor `build.output`
  publishes no deployment and `apply` only applies its `config` (a gateway-only site needs
  nothing else). A site that declares `routing`, or a `build` without `output`, but no `path` is
  refused with an error naming the site. `apply` warns when a content path resolves outside the
  manifest's directory (only apply manifests you trust). Sites that set `path` behave as before when `apply`
  runs from the manifest's directory. `boatramp-node` gains `ReconcileError::SiteNeedsContent`.

- **A gateway-only site serves without a deployment.** A site whose gateway routes were set with
  `boatramp gateway` (the site config) but that had no active deployment answered `404` for every
  path: the deployment lookup ran before gateway resolution. Such a site now serves as an empty
  deployment (no files, handlers or project gateway), so its routes forward — `/` included. A site
  with neither a deployment nor gateway routes is still a `404`, and redirects, access rules,
  transport and security headers apply as before.

- **An orphaned topic no longer floods the log.** The scheduler logged a WARN on every maintenance pass
  (about twice a second) while a topic held claimable messages and no consumer covered it, so one
  orphan wrote thousands of lines an hour. Now a topic that no declared consumer or stream matches
  is a WARN when it first becomes orphaned, again at most every 15 minutes while it lasts (with its
  current backlog), and an INFO when it clears. A topic that backs a declared `streams:` endpoint —
  which normally queues while no client is attached — is logged only at DEBUG. New gauges
  `boatramp_orphaned_topics{project,kind}` and `boatramp_orphaned_backlog{project,kind}` (`kind` is
  `unmatched` or `stream`) make it alertable without the log.

- **A denied `run` call now says why.** A guest's `run.*` call answered `access-denied` with no log
  in most cases, while a misleading "untenanted" WARN fired on every invocation of a component that
  merely imported `run` (probes, introspection, consumers that never call it). The reason is now
  logged only when the guest actually calls `run` — once per project, site, route and reason every
  10 minutes, under `boatramp::run`, with the route, lane, request id and a reason code:
  `posture_disabled`, `not_granted`, `wrong_lane`, `no_substrate`, `no_tenant_fact` or
  `tenant_failed_key_screen:<rule>` (the rule, never the tenant). A deploy whose route or consumer
  imports `run` on a node with `[security] allow_guest_run_streaming` off is accepted with a warning
  in the deploy output (a `boatramp-warning` response header on activation). The docs now say that
  the posture gates every run call — create, emit, attach and cancel — not only streaming.
  `boatramp-core` gains `run::run_grant_decision` / `RunGrantRefusal`; `boatramp-handlers` gains
  `RunDenyReason`, `RunCallContext`, `RunBinding::{granted, refused, denial}` and
  `Bindings::with_run_binding`.

- **No more `502`s while a docker workload starts.** The docker backend reported a container
  healthy as soon as its process was running, so the gateway sent it requests during the seconds
  before the app bound its port (a ~50 s window of `502`s at every (re)start was observed). Its
  health now also requires the port to accept, checked at the address the gateway dials (and
  robust to docker's userland proxy, which accepts on a published port even when nothing listens
  behind it), like the other backends; once a container's port has accepted it is re-checked at most
  once a minute, so steady-state health stays cheap. And a request that finds no ready replica while one is
  starting (launched and inside its startup grace) is now held until a replica is ready (up to
  30 s), as a scale-to-zero wake already was; a workload that is genuinely down still `502`s at once.

- **On-demand TLS certificates are renewed.** A certificate the on-demand engine issued was never
  checked again once cached, so it ran out after ~90 days. A renewal sweep now re-checks every
  on-demand certificate: the leader renews one within 30 days of expiry (or a third of its lifetime,
  for a short-lived cert) through the same in-flight limit as first issuance and a separate hourly
  rate limit of the same size (so new domains can't starve renewals); a domain that is no longer
  attached and verified stops being served at once and its certificate is removed once it has stayed
  that way for `unauthorized_grace_secs` (a failed authorization lookup never counts — the cert is
  kept and served); and every node refreshes its in-memory copy from the shared store (a follower
  picks up the leader's renewal). The stored expiry is now the certificate's real `notAfter`, read from the
  certificate, instead of a fixed 60-day guess. The sweep tracks the certificates it owns with
  `ondemand-cert/<domain>` markers, so it never touches the static control-plane certificates; one
  issued before this release gains its marker the next time it is served. The engine's negative
  cache is now bounded, and a follower records a cross-node issuance request at most once per drain
  interval. The engine never issues, loads, renews or deletes a certificate for a name the static
  set or a `[serve.cert_sources]` entry serves, and deletes from the shared store only a certificate
  it issued itself and that is still the stored one (its marker carries the certificate's
  fingerprint); one it found already stored is renewed, and only disowned once unauthorized.

- **A restart no longer fails the first handshake for every on-demand domain.** The in-memory
  certificate cache started empty, so each name's first connection after a restart failed while its
  stored certificate was reloaded. `serve` now loads every stored, still-authorized on-demand
  certificate before the edge accepts connections.

- **On-demand issuance with the default TLS-ALPN-01 challenge works.** The edge advertised the
  `acme-tls/1` protocol only when a control-plane domain used TLS-ALPN-01, so rustls refused the CA's
  validation handshake for every on-demand name and issuance failed. The edge now advertises it
  whenever on-demand uses TLS-ALPN-01, and an `acme-tls/1` handshake is answered only with an
  in-flight challenge certificate — never a serving one (previously a static or explicit-source name
  could have been served on it). A handshake offering `acme-tls/1` alongside other protocols is not
  a validation (RFC 8737) and is refused. A cluster or Anycast node still refuses TLS-ALPN-01 for on-demand
  (the challenge certificate is node-local); use DNS-01 there.

- **`--tls acme-dns` no longer requires a static `--acme-domain` on a pure on-demand node.** It
  refuses to start only when there is nothing to serve: no `--acme-domain`, on-demand disabled, and no
  `[serve.cert_sources]` (a node served by its cert sources alone also starts now).

- **One tenant can no longer exhaust the node's on-demand TLS budget.** A DNS-verified zone covers
  its whole subtree, so a tenant with one verified zone could request certificates for unbounded
  names, spend the node-wide hourly CA budget (which a budget refusal then negative-cached for every
  legitimate name), and starve renewals of everyone's certificates. Now:
  - one project may use at most a quarter of `rate_limit_per_hour`, separately for first issuance
    and renewals, with a tenth reserved per project even when the rest is spent;
  - at most `max_names_per_zone` (new key, default 100) distinct names under one DNS-verified zone
    get certificates, which is logged once per zone, counted on
    `boatramp_ondemand_refusals_total{reason="zone_cap"}` and shown by `boatramp domain ls`
    (via the new `GET /api/sites/{site}/domain-ondemand`);
  - a budget refusal no longer negative-caches the name: it rests for 45 s instead (a waiting first
    handshake returns at once), and the reserved per-project floors share a ceiling of their own, so
    the node issues at most twice `rate_limit_per_hour` first certificates an hour, and separately
    at most as many renewals;
  - the renewal sweep renews the soonest-expiring certificates first;
  - a name not served for `unserved_expiry_secs` (new key, default 30 days) is no longer renewed.

  Both keys have `BOATRAMP_ON_DEMAND_TLS_*` env parity. `boatramp-core` gains
  `DeployStore::host_issuance_authority` / `IssuanceAuthority` and `cert::ondemand_zone_usage`.

- **A `wasi:http` handler that writes SQL answers only after its write is committed.** The handler
  produces its response before it returns, and its transaction commits only after it returns, so a
  client could receive `201 Created` and, on its very next request, miss the row it had just
  written (seen intermittently in CI as an order created and then missing). A handler granted SQL is
  now answered once its commit has run: the host holds the response (buffering a body of up to
  4 MiB) until the guest is done, and sends it only if the transaction committed: a failed commit,
  or a guest that traps after responding (its writes roll back), turns it into a `500`; a guest that
  never finishes is aborted after twice the handler timeout (at least 60 s) and answered `504` — but a
  commit already running is never cut off; its outcome is awaited (up to 30 s more).
  Streaming handlers and bodies over 4 MiB are passed through as before (a failed commit there is
  still logged and counted on `commit_failed`).

- **A transient registry error no longer fails a docker image pull.** A registry 5xx relayed by
  the daemon (for example a `502 Bad Gateway` on the manifest `HEAD`), a gateway timeout or a reset
  connection is retried up to four times with backoff, and an attempt whose progress stream goes
  quiet for 2 minutes is abandoned and retried (a slow but progressing pull is left alone, up to
  an hour; an attempt cut by that cap is not retried); not-found, unauthorized and denied are
  final at once.

- **Smaller isolation fixes:** a veth named by the pre-0.79 digest is reused only while the very
  container that owns it is live; a very recent instance-id claim whose workload is not written yet
  counts as live (a concurrent create is not taken over) and the owner check reads fresh;
  `conntrack -D` failures are logged, and a missing `conntrack` binary once; a container an
  older release started under a pre-0.79 id is addressed by that id only when its owner record
  names the replica (recorded at boot for the one persisted replica that clamps to it, never for
  an ambiguous id); a guest reaching a host-published port that forwards to a guest of its own
  project works (a same-project DNAT hairpin), while one forwarding to another project's guest is
  still dropped. The hairpin is source-NATed to the gateway, so the reply comes back through the
  host and is translated back: without that, on a host without `br_netfilter` (no docker, the
  native default) the reply was bridged straight to the client with the wrong source address and
  the connection never opened. The NixOS module puts `conntrack` on the service's path for
  native compute.

- **A `tenant: shared` database declared in a non-default project's manifest initializes.** Its
  derived server is registered under `default`, where the declaration was not found, so the server
  got an empty init env and never came up.

- **Long project names no longer break microVM ids or collide tap names.** A firecracker VM id
  longer than 64 characters, or carrying `_` from a tenant ident, is now bounded with a digest of
  the full id (a conforming id is unchanged), and a tap name that does not fit 15 characters is
  `tap-` plus a digest instead of a truncation that two VMs could share. The native container
  backend has bounded its ids this way since v0.3.15. (construens: the `tenant: single` hostname
  overrun.)

- **Gateway active health checks cover `compute:` upstreams.** The prober only probed static and
  DNS-discovered pools, so a compute upstream's dead replica was never taken out by active checks;
  it now probes the workload's live replicas.

- **Native export/import works when the data dir is on a `nosuid`/`nodev` filesystem.** A one-shot
  remounting its root read-only dropped the mount's locked flags, which the kernel refuses inside a
  user namespace, so every one-shot died (`remount root ro failed: EPERM`, exit 127) on a tmpfs or
  hardened data dir.

- **Native containers launch on linux/aarch64.** The seccomp allow-list named x86_64-only syscalls
  (`access`, `open`, …), so installing it failed on arm64 and every launch was refused.

- **Docs:** the compute guide no longer says the migration DSN is injected by default (it is
  injected only when the binding sets `migration_url_env`); the gateway guide uses the real flag
  names (`--max-retries`, `--probe-*-threshold`, `--probe-expected-status`,
  `--discover-refresh-secs`, `route add <MATCH> <UPSTREAM>`); new worked example "Expose a
  container's HTTP port on a domain".

- **`boatramp graphql subgraph function` registers a guarded SDK subgraph.** The explicit
  registration (`PUT /api/graphql/subgraphs/{name}/function`) fetched `_service { sdl }` without the
  host's `x-boatramp-trigger: subgraph-introspection` marker that deploy-time auto-registration
  sends, so an SDK subgraph that guards `_service` (`require_caller()` or a `Query` rule) answered
  without the SDL and registration failed with `422`. Both paths now attach the same host marker.

- **`domain ls` no longer shows a stale on-demand zone cap.** The per-zone cap that
  `GET /api/sites/{site}/domain-ondemand` reports was published when the on-demand engine started
  and never removed, so after on-demand was turned off `domain ls` kept showing the old cap. A node
  that starts without the engine now clears it, and a running engine re-publishes its cap every
  five minutes (so on a cluster whose nodes differ, the cap reflects a node that runs on-demand).

- **`apply --build`'s help says what it does:** it builds, with the project's build command, only
  sites that declare no `build` of their own; a site's own `build` always runs.

- **A session listener's first connection after a deploy or restart is no longer closed while
  its component compiles.** The socket-session driver compiled the component inside the connect
  re-entry, so a cold compile slower than the listener's per-re-entry processing deadline (CPU
  contention makes it slower) closed the connection as a "stuck guest". The component is now
  compiled before the connect re-entry, bounded by the connection's `max_conn_duration` instead.
  (The `tcp-connection` lane already compiled before its idle and max-duration clocks start.)
  `boatramp-handlers` gains `HandlerEngine::prepare_session_socket` and
  `HandlerEngine::prepare_tcp_connection`, which warm a listener component behind the same posture
  gate and compile path as a connection.

- **`function rm` no longer leaks a blob trigger's cloud notification pipeline.** Removing a
  function swept its trigger records without retracting the S3→SQS (or other provider) pipeline
  a `blob` trigger had provisioned. Every trigger is now unregistered through the one removal path
  (which retracts the pipeline) before the function is deleted; when a retract fails, the trigger
  `DELETE` and `function rm` fail (`502`) and keep everything for a retry, never orphaning the
  pipeline.

- **A removed function cron can no longer reappear.** The scheduler stamped a fired cron trigger
  with a blind write, which re-created a trigger removed while it fired; the stamp is now a
  compare-and-swap on the stored record's raw bytes (so a record in an older serialized shape is
  still stamped), retried once against the fresh record, and never applied to a trigger removed or
  rewritten into another one.

- **`boatramp function build` for JS works when `$HOME` is read-only.** The wizer pre-initializer
  inside ComponentizeJS aborted when it could not create its wasmtime cache. The cache now falls
  back to `<project>/.boatramp/cache` when the default location is not writable.

## [0.78.1] — 2026-12-23

The first published 0.78 release (0.78.0 was tagged but not released). A minor release: it
closes several cross-project security gaps, tightens what the API and config accept, and changes
some public library-crate APIs. No store migration is needed. Read
**Breaking changes (behaviour)** and the
[0.77.x → 0.78.x upgrade notes](docs/src/how-to/upgrade-boatramp.md#upgrading-077x--078x) before
you roll, and run the 0.78 binary's `boatramp config check --config <path>` against every node's
config first.

**Rolling upgrades and rollback.** 0.78 refuses every unknown config key; 0.77 does not.
- `token_claims.persona_issuer` is refused by a 0.77 node and by the 0.77 `apply`.
- `[serve].control_listen`, `[serve].s3_ingress_containers` and
  `[handlers].serve_compile_concurrency` are silently ignored by a 0.77 `serve`. A 0.77 node with
  `control_listen` set keeps the control surface on its public listener.
- Project create and delete through a 0.77 node are unsupported (see **Breaking changes
  (behaviour)**).

Finish the upgrade on every node before you use the new keys, and keep this in mind when rolling
back.

### Security

- **A deleted project's managed database could be taken over by a project re-created with the
  same name (0.77 and earlier).**
  - **The risk:** a managed database's name and roles derive from the project name. The only
    proof of ownership was that a sealed credential existed under the name, and that proof
    outlived the project in four ways:
    - the default soft delete kept the credential for its 7-day recovery window, so the re-created
      project re-enabled the old roles, which still reach the renamed data;
    - a failed teardown left the database, the roles and the credential;
    - a container `{{sql.dsn}}` minted a credential without provisioning, after which provisioning
      skipped the check;
    - `project import --force` (only `Project·Admin`) could plant a credential.
  - **The fix:** every project now has an **incarnation**, a random id minted at creation and
    never reused.
    - Every managed-database credential carries an ownership marker: an HMAC under a dedicated,
      domain-separated key, binding the credential to its key, to the incarnation that minted it,
      and to the credential itself. A credential is used only when its marker matches.
    - Only provisioning mints; serving and the DSN path read, and provision first through the
      guarded path. A first provision probes for the derived database and roles before any DDL
      and refuses if any exist. A first credential is minted put-if-absent, so two nodes converge
      on one; ownership reads are fresh (linearizable on Raft).
    - Soft-deleted databases and failed teardowns become **leftover records** bound to the
      deleted incarnation, with the credentials moved into them. Only that incarnation can
      recover them, and the reaper retries a failed teardown. A project cannot be created under a
      name with leftovers; clear them with `boatramp db leftovers`.
    - Repair and `db ensure/drop user` refuse a database the project does not own.
    - A Single tenant of a project created on 0.78 names its data volume after the incarnation.
    - Single and Shared, Postgres and MySQL, project- and site-scoped tenants are all covered.
  - **Stale incarnations:** an incarnation is bound to the project record's name and
    `created_at`, so a 0.77 node UPDATING the project keeps it, while a name deleted and re-created
    by a 0.77 node (a rolling upgrade or a rollback) reads **stale**, never the old id. Its managed
    databases and project-bound credentials are refused and an alert fires; the operator resolves
    it with `boatramp db leftovers reap projectinc/<name>`, which moves the name's live credentials
    into a `detached` leftover (`recover` puts them back if it is the same owner; `reap`/`forget`
    drops them). A name with no project record is refused outright.
  - **The marker key:** its master secret (`managed-sql-mac/master`) is never silently re-minted
    once markers exist. A lost master refuses every managed database and raises the
    `undecodable_records` alert until the operator re-marks the live credentials under their
    projects' current incarnations (`boatramp db leftovers reap managed-sql-mac/master`,
    System·Admin, audited).
  - **0.77 tombstones** bind to the current project only with a marker proof, or with a creation
    time clearly before the delete (one-hour margin); never by a close or skewed clock.
  - **Leftover records are authenticated:** each `managed-sql-orphan/…` record (it holds sealed
    credentials and names the databases the reaper drops as the superuser) is MAC'd under its own
    key derived from the marker master. A record without a valid MAC is never reclaimed,
    recovered or reaped automatically: the reaper holds it and raises the
    `managed-sql-leftover-unverified` alert, `boatramp db leftovers ls` marks it unverifiable, and
    an operator can still reap or forget it.
  - **The project's own drops stay its own:** a hard drop takes both derived roles with the
    database and deletes the credentials only once both are gone (a role another of the tenant's
    databases still uses is kept, with its credentials). After a soft drop while the project lives
    (a dropped declaration or site), the next provision of that tenant by the SAME incarnation
    takes its credentials back from its own authenticated leftover record; the dropped data stays
    recoverable aside. Any other project, including one re-created under the name, is refused.
  - **`project sync` onto an occupied name:** a populated database at the derived name is moved
    aside (a recoverable grace tombstone) only when it is provably the project's own — its
    credential's marker names the current incarnation AND the database is owned by the tenant's
    owner role. Any other occupant is refused and left untouched, never replaced or recorded
    against the project.
  - **Operator advisory:** after upgrading, run `boatramp db leftovers ls` (or
    `boatramp project doctor`) and audit your shared servers for orphaned databases. See
    [Managed databases: ownership is bound to the project](docs/src/how-to/upgrade-boatramp.md#managed-databases-ownership-is-bound-to-the-project-not-its-name),
    which also covers what 0.78 cannot detect (a 0.77-era failed teardown under a name re-created
    on 0.77).
- **A deleted project's NAME no longer carries anything to the next owner (0.77 and earlier).**
  - **What a project re-created under a deleted name inherited:** the earlier owner's role tokens
    on it; its handler KV, blob objects and per-site SQL databases; its pending messages, dead
    letters and consumer offsets; its sessions and run streams; its GraphQL registry (after a plain
    delete); and byte-identical compute-shim tokens.
  - **Data:** a project delete, plain or forced, purges everything keyed by the name, including
    the messaging payload objects in the blob store (`mqp/<p>/`, `mqgp/<p>/`). The data is purged
    first and the project record removed last, so a failed purge keeps the project (retry the
    delete). Creating a name is refused while anything of an earlier project remains;
    `project rm --force <name>` purges it.
  - **Credentials:** every project-bound credential is bound to the project's incarnation, so a
    project re-created under the name never honours the earlier one's — no clock involved:
    - role tokens carry the incarnation of every project their scoped grants target (a new
      `br_pinc` claim, so the role encoding is unchanged for older nodes); a grant holds only
      while its project still has that incarnation. This covers PoP/DPoP-bound and delegated
      tokens, OIDC-exchange re-mints and MCP;
    - S3-ingress sessions and target capabilities carry the incarnation they were minted under;
    - a compute shim admits a token only while its project still has the incarnation the token
      was minted under (a replica of the deleted project still running cannot reach the new one);
    - a write is authorized on a fresh (linearizable) read of the incarnation, so a lagging node
      never lets an earlier owner's token mutate a just re-created project; a read may lag by the
      same coherence window as the policy.
  - **Pre-0.78 credentials** (no binding) are honoured only by a project created before 0.78. A
    node cannot tell such a project from one re-created by a 0.77 node, so the new posture knob
    `[security] honour_unbound_tokens` (`BOATRAMP_SECURITY_HONOUR_UNBOUND_TOKENS`, on in 0.78)
    turns that off once every such token has been re-minted — for role tokens, S3-ingress
    sessions and target capabilities alike. `boatramp_unbound_token_uses_total` and a
    `boatramp::audit` line naming each token id show when that is safe. See
    [Retire pre-0.78 tokens](docs/src/how-to/upgrade-boatramp.md#retire-pre-078-tokens-after-the-upgrade).
  - **Residuals:** remote sqld per-site namespaces are dropped by hand. Cloud-native blob-upload
    credentials (AWS/GCS/Azure, enforced by the cloud provider on the `hblob/<p>/…` prefix) run to
    their short, clamped expiry. See
    [Known limits](docs/src/how-to/upgrade-boatramp.md#known-limits).
- **A function webhook's secret could be read from the operator's environment (0.77 and
  earlier).** A webhook's `secret_env` named a host env var and was read with no posture check, so
  a `Project·Deploy` principal could point it at any operator variable (`AWS_SECRET_ACCESS_KEY`,
  …): `503 not configured` versus `401 invalid signature` told which variables exist, and a
  low-entropy value could be guessed through the HMAC. Now:
  - `secret_env` is a secret REFERENCE like a function's `secrets`: `boatramp:NAME` reads the
    project's sealed store (the multi-tenant-safe form); a host env var (bare / `env:VAR`) is
    honoured only when `allow_env_secret_refs` allows it — refused at deploy (`400`) under the
    multi-tenant posture, and at delivery too.
  - An unset, refused or unreadable secret answers the same `401 invalid webhook signature` as a
    bad or missing signature.
  - Opt-in replay protection: `timestamp_tolerance_secs` (CLI `--webhook-timestamp-tolerance-secs`)
    requires an `x-boatramp-timestamp` header (Unix seconds) within the window and a signature
    over `"<timestamp>.<body>"`; the body-only signature keeps working without it.
- **A project named like a default-project site could reach, or purge, the default project's data
  (store not yet re-homed).** Until the default-scope migration is finished (an un-migrated store,
  or migration 2's dual soak), the default project's data plane lives at the bare
  `{family}{site}/…` spelling, which is exactly a project's name-keyed scope. While the re-home is
  unfinished:
  - a project whose name collides is not created, deleted, purged or counted for leftovers
    (`409`, "finish `boatramp migrate` first"). A name collides when it matches a default-project
    site or compute workload, a reserved scope (`fn` — where the default project's functions live
    —, `bus`, `_compute`, any `_…`), or when its KV, messaging, blob or per-site SQL data holds an
    item the project of that name does not own;
  - the `default` project gets no new site or compute workload named like an existing project;
  - a project that may be deleted is purged only within the segments it owns, never the whole
    name prefix.

  Once the re-home is finalized the namespaces are disjoint and both are allowed.
- **`project import` / `project sync` no longer trust the records in a bundle.**
  - **Dropped, never written:** managed-database credentials, ownership markers and leftover
    records, the system-principal marker, domain-ownership proofs (the target re-earns them), and
    observed replica, placement, metering and managed-DNS records. Export no longer carries them.
  - **Validated:** every other record must decode as this version's type (strict tenancy
    included), or the whole bundle is refused with `400` and nothing is written. Before, a bundle
    could plant a record every reader would hold, which wedged the prune or the reaper.
  - A bundle that writes outside the target's scope is now `400` (it was `500`).
- **Host-authority `x-boatramp-*` request headers can no longer be forged (MEDIUM).**
  - **Before:** the `x-boatramp-stream-principal` header a `guest_mediated` stream authorizer
    receives was never stripped from client- or guest-originated requests, so anyone who could
    reach the authorizer function — a site route proxying to it,
    `POST /api/functions/<name>/invoke`, or another guest's in-process `invoke` — could hand it a
    forged principal. The same gap held for the cron `x-boatramp-trigger: cron` marker, and the
    nonce-stamped `x-boatramp-egress-depth` marker leaked its per-process nonce to a self-called
    guest (enough to forge a re-entrant depth and skip serve admission).
  - **Now:** the host is the SOLE writer of every reserved header
    (`boatramp_core::host_headers`). The engine's single guest-boundary choke point strips all of
    them, from headers and trailers, and re-inserts only values the host attached over a typed,
    unforgeable request extension. The nonce-verified egress depth is pinned before the early
    strip, so loopback self-calls keep their admission exemption and recursion cap. The
    absolute-URL proxy, gateway TCP / unix / WebSocket and the splice fast path never forward a
    client-sent reserved header upstream. The guest ABI is unchanged.
  - `x-boatramp-verified-issuer-trust` is reserved too, but this release only strips it and never
    sets it, so a forged copy never reaches a guest or upstream on a 0.78 host.
- **The async-lane persona is issuer-bound (MEDIUM).**
  - **Before:** under multi-issuer `issuer_trust` with `token_persona_claim`, the host sealed the
    persona from any trusted issuer's bearer. Issuer B's `"role": "admin"` then reached every async
    consumer as if issuer A had minted it, including `current-principal()` and a subgraph reading
    `sealed-principal()` through the gateway's sub-fetches.
  - **Now:** `boatramp apply` refuses `token_persona_claim` under multi-issuer trust unless the new
    `token_claims.persona_issuer` names an exact `issuer_trust.allow` member. The host seals a
    persona only for that issuer's bearers, and the envelope records the verified issuer and the
    host's verdict on it. A persona riding a `multi` seal is dropped.
  - **Legacy seals:** a seal minted before this release carries no issuer and stays valid for up
    to 48 hours. Its persona is kept only while every persona-sealing verifier in the project
    trusts a single issuer, including site-level verifiers (cached per project for 30 seconds).
- **Non-canonical paths never reach a handler guest (MEDIUM).** The host matches handler routes on
  the raw path. A guest that re-parses its URL (such as JavaScript's WHATWG `URL`) collapses
  `..` / `%2e%2e` / `\`, so `/partner/../admin/x` could pass a `/partner/**` route and its
  `verify_caller`, then run the guest's admin route. The host now refuses such a path with `400`
  before dispatch on site routes and on the internal invoke funnel (also used by the stream
  authorizer). A cron `route` must be canonical: it is refused at `sync`, and the scheduler never
  fires one.
- **`requires` is admitted on every path that makes a component reachable.** It was only checked
  at a site route's activation. `PUT /api/functions/{name}`, function rollback and alias, and site
  alias now refuse a component needing a feature this host lacks, with `422` and nothing changed.
  The manifest is read by a streaming parser capped at 1 MiB and 32 nesting levels. A site alias's
  refusal names routes only for a deploy that site has run.
- **MySQL tenant comparisons are byte-exact.** Every host-injected tenant/session comparison (the
  ORM's scope predicates, the upsert guard, `promote`, `is_own`, and the raw-SQL AST confinement)
  now renders `tenant = CAST(? AS BINARY)` on MySQL. Before, a MySQL text column compared under its
  collation, so tenants differing only by case, accent or trailing space (`acme`, `ACME`, `acmé`,
  `acme `) could read and write each other's rows. The tenant index is still used. Declared
  public-subset `=` terms (`visibility = 'public'`) are byte-exact too.
- **Tenant-scoped MySQL upserts are admitted only when provably safe.** MySQL runs a table's UPDATE
  triggers on the duplicate-key branch even when the tenant guard makes the update a no-op on
  another tenant's row, and hides triggers from accounts without the TRIGGER privilege. The ORM
  binding now checks, in the same transaction, that either every unique key includes a byte-exact
  tenant column (an omitted `AUTO_INCREMENT` key is fine), or the account holds TRIGGER on the
  table and it has no UPDATE trigger. A global TRIGGER grant counts only while `partial_revokes`
  is OFF. Upserts through a view are refused. Otherwise the upsert is refused with the new
  `OrmError::UnsafeMysqlUpsert`, which names both fixes.
- **Whitespace-edged tenant IDs are refused.** A tenant ID (own or target) with leading or trailing
  whitespace no longer resolves a principal; MySQL `CHAR(n)` columns and PAD SPACE collations would
  otherwise merge it with the unpadded ID. The docs now recommend `VARCHAR`/`VARBINARY` tenant
  columns, and the upsert check warns when it finds a `CHAR` tenant column.
- **The split control surface keeps every host-authority property.** On the new control listener,
  `/api/functions/<name>/invoke` still strips reserved headers and pins the nonce-verified egress
  depth, and the engine seals every guest-bound request whichever listener it arrived on.

### Breaking changes (behaviour)

- **Project create and delete through a 0.77 node are unsupported during a rolling upgrade, and
  after a rollback to 0.77.** Route them through 0.78 nodes (or make none). A name a 0.77 node
  deletes and re-creates reads as a **stale** incarnation, and its managed databases and
  project-bound credentials are refused until an operator resolves it (see **Security**).
- **A project delete purges everything keyed by the project's name**: handler KV, blobs, per-site
  SQL files, messages (index and payload objects) and offsets, sessions, run state and caches, the
  GraphQL registry and safelist. It also deprovisions the project's site-scoped managed databases
  and drops the live managed-database credentials left under the name. Re-creating the name is
  refused while any of it remains, or while leftover managed databases exist (`409`, naming the
  records and `boatramp db leftovers`).
- **Project-scoped credentials are bound to the project's incarnation.**
  - A role token minted by 0.78 grants on a project only while the project still has the
    incarnation the token was minted for: deleting the project (or re-creating its name) voids it.
  - A project-scoped token minted BEFORE 0.78 keeps working only on a project created before 0.78;
    on a project created by 0.78 it grants nothing. Re-mint such tokens after creating a project on
    0.78 (`boatramp token create`).
  - `token create`/`token bootstrap` refuse a role on a project that does not exist (`409`): create
    the project first. An OIDC exchange mints a role on a nonexistent project unbound (it grants
    nothing).
  - `token mint` (offline) needs `--incarnation <project>=<id>` for every project a scoped role
    targets; `boatramp project show <project>` prints the id (the `x-boatramp-project-incarnation`
    response header of `GET /api/projects/<project>`).
- **Until the default-scope migration is finished, project create and delete are refused for a
  colliding name** (`409`, "finish `boatramp migrate` first"), and the `default` project gets no
  new site or compute workload named like an existing project. See **Security**.
- **A managed database is never adopted by a re-created project.** A first provision of a new
  incarnation refuses if the derived database or roles already exist, and a credential this
  incarnation did not mint is refused outright. Existing tenants are adopted on first use, as
  described in the upgrade notes.
- **A project force-delete refuses an incomplete teardown plan.** When a managed-database
  declaration or a compute workload cannot be decoded, the cascade answers `409`, naming the
  records, before touching anything. It used to skip deprovisioning and purge the declarations,
  orphaning every managed database and its data. The plan and the dry-run now list `databases`
  and `undecodable_records`.
- **`project import` drops managed-database credentials, domain proofs and replica/placement
  state**, and refuses a bundle with any record this version cannot decode. See **Security**.
- **A function webhook's host-env secret is refused under the multi-tenant posture** (`400` at
  deploy; refused at delivery). Move it to a project secret: `boatramp secrets set <name> --stdin`,
  then `--webhook-secret-env boatramp:<name>`. A webhook whose secret is unset now answers `401`
  (was `503`).
- **Compute env collisions are refused** (`400`).
  - A spec whose bindings would inject the same env var (two bindings of any kinds, or a binding
    and a literal `env` entry) is refused, naming the bindings and the variable; see **Fixed**.
  - A literal `env` value for a variable a binding injects is refused. Before, the literal
    silently won and the binding's value (say the `BOATRAMP_BLOB_URL_AUTH_TOKEN` token) never
    reached the workload. To keep a variable under your control, TEMPLATE it from the binding —
    `env: {"BOATRAMP_BLOB_URL": "{{blob.url}}"}` (or `{{blob.<container>.token}}`, …) — or give the
    binding its own `url_env`. Only a complete `{{ name }}` placeholder makes a value a template; a
    stray `{{` is a literal.
  - A spec stored before 0.78 keeps running unchanged and raises the `compute_env_collision`
    alert.
- **`boatramp.cfg` refuses unknown and duplicate keys.**
  - A key the schema does not know, in any section and at any depth, fails the load with its
    section and a did-you-mean (for example
    `unknown key "control_lisen" in [serve] (did you mean "control_listen"?)`). Most sections used
    to drop such a key silently. Run `boatramp config check --config <path>` BEFORE upgrading; it
    lists every unknown key at once and exits non-zero. An unknown `BOATRAMP_*` environment
    variable is still ignored.
  - A typo in a repo-scoped `[compute].registry_auth` credential (for example `repo:` for `repos:`)
    is refused instead of silently making the credential host-wide.
  - Duplicate keys are refused at every level, in RON and JSON. They used to be last-wins, so
    `"control_listen"` set and then set to `null` loaded as unset.
- **`token_persona_claim` under multi-issuer `issuer_trust` now requires `persona_issuer`.**
  `boatramp apply` refuses the config until `persona_issuer` names an exact `issuer_trust.allow`
  entry. A config already active from 0.77 keeps serving, but seals no persona until you add it.
  Tokens still seal their tenant.
- **Tenancy config refuses unknown keys.** A handler route's or site's `tenancy` block (including
  every `sources` entry) and the project tenancy schema (`PUT /api/tenancy`: table scopes and
  public-subset terms) now refuse a key they do not know.
  - **Upload:** a deployment, site config or schema with a stale or misspelled tenancy key is
    rejected with `422` naming the key, and nothing is stored. Before, the key was silently
    dropped. Some dropped keys weakened tenancy: a host that dropped `TenantSource::Token`'s
    `namespace` or `extract` keyed tenants on the raw claim, so tenants from different identity
    providers could share keys.
  - **Duplicates and bare words:** a duplicate tenancy key is refused at every depth, including
    inside a token source's `extract` (it used to keep the last one). So is a bare RON identifier
    where a string belongs (`namespace: idpa`), which used to read as "not set". A JSON `null` for
    an optional field (`"namespace": null`) still reads as absent.
  - **Stored values:** a stored site config, deployment or schema this build cannot decode (for
    example, written by a newer version before a rollback) fails closed. The site is not served
    (5xx), the admin reads error, and a handler's schema lookup denies all. The function view
    (`GET /api/functions`) and the persisted-operation subset check also error instead of
    silently skipping an unreadable site config.
- **Stored records this build cannot decode are never silently skipped where that weakens a
  decision.** Such records include ones written by a newer version before a rollback. Before,
  several readers dropped them, which could delete live data or admit a persona:
  - **Prune:** a live or in-grace deployment manifest, retained deployment history or stored
    function record that cannot be decoded is HELD. Before, the prune treated what that record
    referenced as garbage and deleted the blobs and the function's component.
    - **A JSON record:** the prune keeps every string the record holds as a live id or hash, and
      runs. One project's unreadable record no longer stops the prune for everyone.
    - **A record that is not JSON:** the prune is refused and nothing is deleted, until an
      operator acknowledges the record (`boatramp compute ack-undecodable <key>`).
    - A dry run lists held records (`undecodable_records`), and `boatramp prune` prints them.
      `blob verify` errors naming them.
  - **Persona check:** the project-wide check that decides whether a legacy, issuer-less persona
    is kept fails closed on an undecodable function record. Before, it skipped the record, so the
    project could look single-issuer.
  - **Records that now error:** compute workload records, declared managed databases, a project's
    backend policy and a site's per-host tenant-context map now error instead of reading as
    partial, absent or empty. Each of them feeds a reconcile, quota, placement or tenancy
    decision.
  - **Shared-mode cache coherence:** an invalidation entry that cannot be read or decoded is a poll
    error; it used to be skipped, leaving the keys it named cached. An undecodable entry trips the
    authorization fences, flushes the whole cache and reloads the dynamic daemon config. A store
    read error trips the fences but no longer flushes the cache (avoiding a flush every second
    during an outage).
  - **Records that stay readable:** a token whose metadata cannot be decoded can still be revoked.
    The project-delete cascade still removes an undecodable function. The scheduler keeps running
    every decodable function and logs the others by key.
  - **Repair for a corrupt site tenant-context record:**
    `PUT /api/sites/<site>/config?replace_contexts=true` replaces the per-host context map wholesale
    and never decodes the old record. Until such a repair, a corrupt record refuses every other
    write to that site's config. While the record is readable the parameter is refused with `409`
    (use an ordinary write).
- **One undecodable compute workload never halts compute fleet-wide.**
  - **The held workload:** a workload record this build cannot decode (common during a
    mixed-version rolling upgrade) is HELD. Its replicas are left running and its IPs and volumes
    kept. It is never rescheduled or preempted, and it is reported (`ReconcileReport.held`, an
    ERROR log).
  - **Everything else** reconciles normally, including the orphan reaper, the volume reaper and
    the health alert's desired set. The tenant-reachable `compute set --dry-run` preview is
    unaffected by another project's record.
  - **Volumes:** a held workload whose volumes cannot be named holds only its own project's scoped
    volumes and the flat (unattributable) ones, not every volume on the node.
  - **Acknowledging:** `boatramp compute ack-undecodable <key>` (System·Admin, audited) lets the
    blob prune, the volume and orphan-replica reaper, and a project force-delete proceed past a
    record you have dealt with. Every held record raises the node-health `undecodable_records`
    alert while it stays held.
  - **Public errors:** a stored-record decode error now answers a generic public body (keys only
    in the server log), as do KV backend errors.
- **MySQL tenancy is stricter** (see **Security**).
  - Tenant comparisons are byte-exact: a deployment whose stored tenant values relied on collation
    folding (a token's `ACME` reading rows stored as `acme`) stops seeing those rows. Normalize the
    stored values before upgrading.
  - Scoped MySQL upserts need a unique key that includes the tenant column, or an account holding
    `TRIGGER` with no `UPDATE` trigger on the table; otherwise they fail with
    `OrmError::UnsafeMysqlUpsert`. Upserts through a view are always refused.
  - Tenant IDs with leading or trailing whitespace are refused.
- **Handler paths with `.`, `..` (including `%2e`) or a backslash get `400`**, and a cron `route`
  must be canonical (refused at `sync`).
- **`requires` is checked on function `PUT`, rollback and alias, and on site alias** (`422`).
- **Reserved `x-boatramp-*` headers sent by a client, a guest or an `invoke` caller are stripped**
  before any guest or proxied upstream sees them.

### Breaking changes (public library crates)

An exhaustive `match` on an enum that gains a variant, or a struct literal of a struct that gains
a field, needs updating. Structs that derive `Default` but are not `#[non_exhaustive]` keep
compiling with `..Default::default()`.

- **`boatramp-types`:**
  - `project`: `CredentialIncarnation`, `credential_incarnation_holds`, `is_live_incarnation`,
    `is_legacy_incarnation`, `is_legacy_class_incarnation`, `incarnation_admits_managed_db`,
    `incarnation_key`, `mint_incarnation`, `INCARNATION_PREFIX`, `INCARNATION_HEADER`,
    `DEFAULT_INCARNATION`, `IMPLICIT_INCARNATION`, `STALE_INCARNATION`; `legacy_incarnation`
    takes only the creation time.
  - `authz`: `target_project`, `bound_grant_projects`, and
    `retain_current_incarnation_grants(roles, bindings, current, honour_unbound)`.
  - `security::{SecurityPosture, PostureOverrides}` gain `honour_unbound_tokens` (a struct literal
    of `SecurityPosture` needs it).
  - `compute`: `ComputeBinding::{injected_env, label}`, `ComputeSpec::validate_binding_env`,
    `is_env_template`.
  - `function::WebhookConfig` gains `timestamp_tolerance_secs` and `timestamp_header`.
  - `HandlerGraphqlTokenClaims` gains `persona_issuer` (derives `Default`).
  - `tenancy::{Tenancy, TenantSource, TableScope, TenancyClass, PublicTerm, PublicPredicate}`
    refuse unknown fields, including an extra key beside a unit variant's tag. Their
    `Serialize`/`Deserialize` are hand-written impls over the derived code; the wire shape is
    unchanged. A RON entry point must decode through the new `tenancy::{decoding_ron,
    ron_from_str}`, because `de_opt_tenancy` no longer sniffs the deserializer and defaults to
    JSON rules.
- **`boatramp-core`:**
  - `orm::OrmError` gains `DialectUnsupported` and `UnsafeMysqlUpsert`; `orm::Expr` gains
    `ExactValue`.
  - `error::DeployError` (not `#[non_exhaustive]`) gains `UndecodableRecords { what, keys }`.
  - `cose`: `VerifiedContext` gains `issuer: Option<SealedIssuer>`; new `SealedIssuer`,
    `IssuerTrustMode`, `mint_context_from_issuer`. `Claims` gains `project_incarnations` (the
    `br_pinc` claim); `VerifiedToken` and `VerifiedChain` gain
    `project_incarnations: Option<…>`; `S3SessionScope` gains `incarnation`; `mint_capability`
    takes the audience's incarnation, and `verify_capability` the redeeming project's current one
    and `honour_unbound`.
  - New modules `host_headers` (the reserved `x-boatramp-*` names), `path_trust` and
    `managed_sql_state`.
  - `kv::KvStore` gains `get_fresh` (default = `get`).
  - `deploy`: new `IncarnationRecord` (`{v: 2, id, name, created_at}`), `load_project_incarnation`,
    `cached_project_incarnation`, `ProjectDataPurger` (`purge_project_data` takes a `PurgeScope`;
    `first_unowned` defaulted), `PurgeScope`, `COMPUTE_SCOPE_SEGMENT`,
    `project_data_plane_prefixes`, `possible_references`, `ACK_UNDECODABLE_PREFIX`,
    `UndecodableAck`, `ComputeWorkloadsAll`, `HeldWorkload` (with `references` and
    `acknowledged`). `GcReport` gains `undecodable_records`; `ProjectTeardownPlan` gains
    `databases` and `undecodable_records`.
  - `DeployStore`:
    - new `project_incarnation`, `stored_project_incarnation`, `role_incarnation_bindings`,
      `stale_incarnations`, `reset_stale_incarnation` (refuses while live credentials remain under
      the name), `default_scope_rehome_unfinished`, `default_scope_name_collision`,
      `project_purge_scope`, `purge_project_scoped`, `check_project_deletable`,
      `project_data_plane_leftovers`, `project_name_data_leftovers`, `purge_project_data_plane`,
      `set_project_data_purger`, `managed_sql_leftovers`, `purge_managed_sql_live_state`,
      `acknowledge_undecodable`, `unacknowledge_undecodable`, `list_undecodable_acks`,
      `undecodable_acknowledged`, `list_stored_functions_lossy`, `list_compute_workloads_lossy`,
      `set_site_config_replacing_contexts` (refuses a readable contexts record) and
      `get_site_config_without_contexts`;
    - `list_stored_functions` errors on an undecodable record; `list_compute_workloads_all`
      returns `ComputeWorkloadsAll { rows, held }`; `get_compute_workload` reports an undecodable
      record as `UndecodableRecords`; `put_project` refuses to create a project over leftovers
      (`Conflict`).
  - `sql`: `TenantDeprovisioner::deprovision_project` takes the deleted project's incarnation;
    new `ManagedDbLeftovers` and `LeftoverInfo` (`#[non_exhaustive]`); `SqlBackends` gains
    `purge_project(project, only)`, `project_databases` and `first_unowned_scope_item` (all
    defaulted).
  - `compute::ReconcileReport` gains `held`; `cache_coherence::Changelog::poll_checked` returns
    the new `Poll`; `registry_auth::OperatorRegistryAuth` refuses unknown fields in its scoped
    form.
  - `project_export::ProjectExportError` is now `#[non_exhaustive]` and gains `Refused`; new
    `project_export::{vet_imported_kv, import_class, ImportClass, VetReport}`.
  - `health_alert`: new `held_records`, the signal `UNDECODABLE_RECORDS`,
    `signal::COMPUTE_ENV_COLLISION` and `COMPUTE_ENV_COLLISION_SOURCE`.
- **`boatramp-handlers`:**
  - `SealedPrincipal::{Tenant, System}` each gain an `issuer` field, with new `PrincipalIssuer` /
    `PrincipalIssuerTrust` types.
  - `HandlerEngine::serve_admission` is now `async` and returns a `KeyedPermit`.
  - `HandlerError` is now `Clone` (additive).
  - New `host_headers` module: `HostHeader`, `HostAssertions`, `seal`, `strip_reserved`.
- **`boatramp-cluster`:** `Forwarder::ensure_linearizable` returns `LocalView`
  (`Linearized` | `NeedsBarrier`) instead of `()`; new provided method `Forwarder::local_metrics`.
- **`boatramp-node`:**
  - `ServeConfig` gains `control_listen` and `s3_ingress_containers`; `HandlersConfig` gains
    `serve_compile_concurrency`.
  - `config::ConfigError` (not `#[non_exhaustive]`) gains `UnknownKeys`, with the new
    `config::UnknownKey` and `ConfigError::unknown_keys()`. `ServerConfig`, `ServeConfig`,
    `HandlersConfig`, `ClusterConfig`, `BindingsConfig`, `SqlBindingConfig` and `S3IngressCloud`
    `deny_unknown_fields`.
  - `ManagedSqlCredentials::password` is removed. Use `mint(project, key, provisioned)` for
    provisioning, `read` for serving, `superuser_password` for the install's own servers, and
    `state` / `mark_provisioned` / `unit_blobs` / `delete_unit` / `restore_unit`.
  - New `tenant_sql::{deprovision_tenant_bound, reap_due_with, NodeManagedDbLeftovers}` and
    `project_data::NodeProjectDataPurger` (`new` takes the messaging payload store).
  - `spawn_tenant_tombstone_reaper` takes the compute backends.
  - `tenant_tombstone` records are keyed `managed-sql-orphan/<project>/<incarnation>/<id>`: `get`
    takes the incarnation; new fields (`markers`), `LeftoverKind` (with `Detached`), `list_all`,
    `migrate_legacy` (takes the envelope) and `detach_stale_state`.
- **`boatramp-server`:** `ServerOptions` gains `control_listen`, `control_bound` and
  `managed_db_leftovers`. `spawn_sql_shim`, `spawn_blob_shim` and `spawn_messaging_shim` take the
  control-plane store the incarnations are read from, and each shim resolver gains
  `with_incarnations`.

### Added

- **`boatramp db leftovers ls | reap <key> -y | recover <key> | forget <key> -y`**
  (System·Admin): list and act on managed-database leftovers — soft-deleted databases, failed
  teardowns, detached credentials and unreadable records, each bound to the project incarnation
  that left it. Also reported by `boatramp project doctor`, and served at
  `/api/compute/maintenance/db-leftovers`.
- **`boatramp compute ack-undecodable [<key>] [--note …] [--withdraw]`** (System·Admin): list,
  add or withdraw operator acknowledgements of undecodable records
  (`/api/compute/maintenance/undecodable-acks`).
- **Node-health alerts** `undecodable_records` (per source: compute reconcile, volume reaper, blob
  prune, managed-database leftovers), `managed-sql-leftover-unverified` and
  `compute_env_collision`.
- **`boatramp config check`**: checks a `boatramp.cfg` offline against this binary's schema, lists
  every unknown key (with its section and a did-you-mean) plus any other parse or validation
  error, and exits non-zero when the file would be refused.
- **`[security] honour_unbound_tokens`** and the `boatramp_unbound_token_uses_total` metric, to
  retire pre-0.78 credentials (see **Security**).
- **Project incarnation ids:** `boatramp project show` prints a project's incarnation (also the
  `x-boatramp-project-incarnation` header of `GET /api/projects/<project>`); `token mint` takes
  `--incarnation <project>=<id>`.
- **`compute set --bind <kind>:<name>=<ENV>`** gives a binding its own `url_env`.
- **Webhook replay protection:** `timestamp_tolerance_secs` / `timestamp_header` on a function
  webhook (CLI `--webhook-timestamp-tolerance-secs`).
- **`[serve.control_listen]`: the whole control surface on its own listener.**
  - Set it and `/api`, the console and `/mcp` are served only on a dedicated TCP address (for
    example a mesh IP) or a local unix socket. The public listener answers those paths with a
    terminal `404` and never hands them to host routing.
  - The control listener binds fail-closed before any background work starts, and it is
    supervised and drained together with the public listener.
  - Every directory on a unix socket's path is checked for ownership and mode, aware of user
    namespaces and of macOS ACLs.
  - Unset (the default): nothing changes, and the control surface stays merged on `addr`.
- **`[serve.s3_ingress_containers]`: per-container policy for the local S3-ingress face.** Each
  `(project, site, container)` entry sets a CORS allow-list and the `max_object_bytes`,
  `max_concurrent_uploads` and `staging_gc_ttl_secs` caps. Until now cross-origin browser `PUT`s
  to the local face were always blocked. A `*` origin and duplicate entries are refused at load
  time. Empty (the default): nothing changes.
- **`token_claims.persona_issuer`**, which binds the sealed async-lane persona to one issuer (see
  **Security**).
- **`[handlers] serve_compile_concurrency`**, the node-wide cap on serve-path cold compiles (see
  **Fixed**).

### Fixed

- **A compute workload with several bindings of one kind reached only one of them (0.77.3 and
  earlier).**
  - **Cause:** every binding injects its endpoint as its `url_env` (default
    `BOATRAMP_<KIND>_URL`) and its token as `<url_env>_AUTH_TOKEN`. Several named
    `blob:<container>` bindings without their own `url_env` (or a bare `blob` beside a named one)
    all wrote the same pair; the launch kept the first value per name and silently dropped the
    rest, so the container got one container-bound token and every other bound container
    answered `403`.
  - **Fix:** such a spec is refused with `400` (see **Breaking changes (behaviour)**). Give each
    binding its own `url_env` (`compute set --bind blob:assets=ASSETS_URL`), template the binding
    into the variable you need (`{{blob.<container>.token}}`), or bind the kind once without a
    name (namespace-wide). Workloads stored before 0.78 keep running exactly as before (the first
    value wins) and raise `compute_env_collision` until the spec is fixed.
- **ORM upserts and `RETURNING` on MySQL.** The ORM compiler rendered Postgres-only
  `ON CONFLICT … DO UPDATE/NOTHING` and `RETURNING` for MySQL, so every ORM upsert or returning
  write against an external MySQL failed with a syntax error.
  - MySQL now gets `INSERT … ON DUPLICATE KEY UPDATE`; the proposed row `excluded.<col>` renders
    as `VALUES(<col>)` (the MySQL 8.0 + MariaDB portable form, valid for `INSERT … SELECT` too).
  - `DO NOTHING` renders as a no-op self-assignment of the conflict column, never
    `INSERT IGNORE` (which would also swallow NOT NULL / FK / truncation errors).
  - A tenant-scoped upsert, previously refused on MySQL, is bounded in-line
    (`col = IF(<table>.<tenant> = ?, <new>, <table>.col)`), so a conflict on another tenant's row
    is a no-op exactly like the Postgres `DO UPDATE … WHERE` (subject to the admission check in
    **Security**).
  - `RETURNING` on MySQL is refused at compile time with `OrmError::DialectUnsupported` instead of
    emitting invalid SQL. Postgres and SQLite output is unchanged.
- **A consumer group could miss a message published right after it registered on another node
  (cluster).**
  - **Cause:** a publisher decided whether to retain a message for the topic's groups from its own
    applied view, which can lag a registration just committed elsewhere. A stale "no groups" left
    the message out of the group's log permanently.
  - **Fix:** a "no groups" answer is confirmed against a linearizable view before retention is
    skipped: a read-index on the leader or in-process, and on a follower behind the HTTP or
    overlay mesh a replicated barrier write the node waits to see applied. The barrier is an
    ordinary `Put`, so replicas on different versions apply it identically.
  - **Cost:** topics that already have groups pay nothing extra. A plain work-queue publish pays
    one confirm round; concurrent publishes coalesce into at most one running plus one queued
    round, and a `publish_batch` confirms once. Each round has a 45-second deadline and fails
    retryably instead of hanging.
  - **Barrier keys** (`mqlinearize/…`) are excluded from KV export, import and migrate, and a
    revoked node's barrier keys are swept with its trust keys.
- **Purge and retention-sweep delete sets on networked followers** now really wait for a
  linearizable view. Before, the HTTP and overlay forwarders made that step a no-op.
- **Serve-path cold compiles are single-flighted.** A burst of requests to a cold component ran
  one compile per request on the async workers, which could starve running guests into `504`
  timeouts. Now one compile runs per `(lane, component)`, off the async workers, under a node-wide
  cap (`[handlers] serve_compile_concurrency`). Deterministic failures are negative-cached for 5
  seconds; transient ones are never cached. The per-component gate maps are reaped, so they no
  longer grow with every deploy.
- **CI:**
  - The in-VM attic cache is a cache, not a dependency: if it is down, the job builds from source
    instead of failing. Substituter `fallback` is set in the pool VMs' system nix config, never
    appended per job.
  - A failed pool job dumps host health so infrastructure faults can be diagnosed.
  - The cluster raft suite uses per-job cargo directories under `$RUNNER_TEMP`.
  - Every third-party action on the release path is pinned to a full commit SHA.
  - The merge gate now runs the project export/import + managed-database live suite (with the
    construens self-heal and cross-node gates), the managed-database root gates (cross-tenant
    isolation with the adoption / incarnation / stale guards, `rls_session` on Postgres and MySQL,
    Single-mode volume isolation and reconcile), the docker compute backend gates, the sync
    blob-robustness gate and the admin / session capability gates — NixOS VM and crane checks,
    one definition each — instead of only nightly, the release preflight or the disabled
    capability workflow. The multi-binary preflight run no longer stops at the first failing
    binary.

## [0.78.0] — 2026-12-22

0.78.0 — tagged but not released (the release preflight failed; its contents ship in 0.78.1).

## [0.77.3] — 2026-12-03

### Added

- **Opt-in credentialed CORS for host-served streams (`cors_allow_credentials`).** The host-served
  CORS added in 0.77.1 (`cors_allowed_origins` on the `handlers.graphql` and stream-route blocks)
  echoed `Access-Control-Allow-Origin` + `Vary` but never `Access-Control-Allow-Credentials`, so a
  browser SPA fetching with `credentials: include` against a specific allowed origin was blocked
  (browsers require that header). A new `cors_allow_credentials` flag (default **false**) on
  `StreamConfig` and `HandlerGraphqlConfig` makes the host emit `Access-Control-Allow-Credentials:
  true` alongside the specific echoed origin. Default-false is byte-for-byte identical to 0.77.1. The
  header is emitted **only** with a matched specific origin — never with literal `*`, including a guard
  against a crafted `Origin: *` on a `["*"]` allowlist. It does **not** by itself unlock cookie
  cross-origin authentication: the GraphQL cookie-auth path gates on its own separate
  `cookie_auth.allowed_origins` (same-origin default, no wildcard), unchanged here.

## [0.77.2] — 2026-12-03

### Fixed

- **A rejected config apply can no longer take a live domain offline.** Two robustness fixes close the
  apply-outage class. (1) **Validate-before-mutate:** the handler secret-ref admission previously
  enforced only at `activate` now runs at the config PUT, *before* any store — a rejectable
  `handlers.secrets` config (a plain literal where a `boatramp:`/`env:` reference belongs) fails with a
  400 and zero live-state change, instead of being stored-and-served and then refused at activation
  after the site's verified domain had already been dropped from routing. (2) **Verified-domain
  preservation:** a cooperative `apply` that omits an out-of-band-attached verified host (primary,
  alias, or wildcard) no longer strands it — only verified-in-store hosts are re-added (ownership-oracle
  gated); a merely-declared host is still pruned.

- **`boatramp apply --dry-run` now validates the site config server-side** (`?dry_run=true`, zero
  mutation) — so a pre-deploy dry-run catches a rejectable config, including the secret-ref class above,
  before any live change rather than only at activation.

### Changed

- **`boatramp domain rm` is now a single atomic server-side detach** (`DELETE
  /api/sites/{site}/domains/{host}`): it clears the host from routing and drops its ownership-
  verification record under one lock, writing the config non-cooperatively so the verified host being
  removed can't be silently re-preserved by the write. (The previous PUT-then-remove-verification
  sequence could re-persist the host.) Routing is cleared first, so an interrupted `rm` never leaves a
  host routing without a verification record. Site-scoped `Config·Write`, unchanged authorization.

## [0.77.1] — 2026-12-03

### Fixed

- **CORS for the host-served GraphQL subscription stream.** A browser on another origin can now read a
  host-served GraphQL subscription (a `run_subscriptions` run-attach stream, or the topic-fan-out
  graphql-sse path) when the operator lists its origin under `handlers.graphql.cors_allowed_origins` —
  closing a parity gap with the native stream routes, which already take a `cors_allowed_origins`
  allowlist. The host answers the `OPTIONS` preflight itself and echoes `Access-Control-Allow-Origin`
  for a matched origin only (a single `"*"` permits any, still echoed specifically — never literal `*`),
  always with `Vary: Origin`; `Access-Control-Allow-Credentials` is never set (bearer auth, not cookies).
  Empty (the default) ⇒ no CORS headers at all (same-origin only), so an existing deploy is byte-for-byte
  unchanged. Ordinary (non-subscription) GraphQL query/mutation responses are unaffected — the guest
  handler already sets their CORS. The field reuses the control-plane CORS machinery end-to-end and is
  covered by preflight/subscription allowed-and-disallowed conformance tests.

## [0.77.0] — 2026-12-02

### Added

- **Independent per-name TLS certificate sources.** A served name can now be backed by its own
  certificate source, resolved ahead of the node's `--acme-domain` batch and independent of every
  other name and of the node's `--tls` mode: `byocert(cert_file, key_file)` serves a provided static
  certificate (hot-reloaded each pass; the last-good cert is retained across a transient read
  failure), and `dns01` obtains an independent ACME DNS-01 certificate via the configured
  `[serve.dns_providers]` (zone-routed, fail-closed on an unconfigured zone). Declared under
  `[serve.cert_sources]` (a `name → method` map; absent/empty ⇒ behaviour byte-for-byte unchanged).
  One source's failure never drops another's certificate — the per-source isolation is verified
  end-to-end against a live ACME (Pebble) CA. This closes the mesh-only control-plane-name gap in
  which a single failing name could poison a whole batch's renewal.

- **Default-on durable-topic retention / reclaim.** A leader-gated maintenance sweep now reclaims the
  backlog of a *true-orphan* (no-consumer) messaging topic — and an ended run's event log — bounding
  the previously unbounded `mq/` and run-log accumulation. Two independent, configurable axes: a
  **time** window (`retention_ms`, default 7 days) dead-letters aged records (recoverable via the
  dead-letter queue, honouring a shorter per-message TTL), and a **size** cap (`retention_bytes`,
  default 256 MiB per topic) hard-drops the oldest records once a topic's footprint exceeds it. Node
  defaults plus per-topic overrides on `TopicPolicy` (`queue policy --retention-ms` /
  `--retention-bytes`). It never sweeps a topic with a live consumer, skips leased in-flight records,
  and on a cluster reclaims via an explicit replicated-delete proposal (mixed-version safe). The
  per-sweep orphan-ready warning is now throttled to one summary line per topic.

### Fixed

- **Certificate renewal no longer evicts a still-valid certificate on a transient failure.** The edge
  cert-refresh pass is now continue-on-failure with a per-domain cooldown and a bounded per-pass
  obtain budget: a renewal/issuance blip for one domain serves its last-good still-valid certificate
  rather than dropping the domain or aborting the whole pass (single-node and cluster).

### Changed

- **(Library, breaking)** `boatramp-core::messaging::TopicPolicy` is now `#[non_exhaustive]` with a
  builder (`TopicPolicy::new().with_*()`) and gains `retention_ms` / `retention_bytes`
  (`#[serde(default)]`). A partial `queue policy` update now MERGES — an omitted axis preserves its
  stored value — rather than replacing, so an unrelated edit can no longer silently reset a retention
  opt-out. External exhaustive struct-literal constructors of `TopicPolicy` must move to the builder.

## [0.76.1] — 2026-11-30

### Fixed

- **Consumer-drain isolation — a stalled consumer no longer wedges steady-state delivery.** The
  ready-set delivery drainer dispatches each ready topic's consumer batch INLINE on a single loop, and
  a consumer whose per-message step HUNG had no wall-clock bound: the wasmtime epoch deadline and fuel
  budget bound only *wasm execution*, so a guest suspended in a never-returning host call (a wedged
  downstream, a blocking `run::emit`), or a hung per-message `signed_context` binding rebuild, stalled
  the entire node's consumer delivery until the next restart. The per-message step is now
  wall-clock-bounded at both points: the guest invoke at `max(2 × timeout_ms, 60 s)` — rolling back any
  open transaction (itself time-bounded, so a hang that was mid-SQL is abandoned rather than re-wedging
  cleanup) and failing `Timeout` — and the binding rebuild at 10 s. A timed-out message nacks →
  redelivers → dead-letters after `max_attempts`, so a persistently-hung consumer can no longer starve
  the lane. The epoch still fires first for an ordinary wasm overrun, so the backstop only ever catches
  a true host-call / rebuild hang, never a within-budget invocation. The invoke backstop floor is
  tunable per node via `HandlerEngine::with_consumer_invoke_backstop_floor_ms`.

### Documentation

- **`messaging-producer` delivery-mode funcs documented.** The guest-facing `publish-batch` /
  `publish-delayed` / `publish-with-ttl` / `publish-with-priority` functions (shipped on `main`
  since 2026-09-19) were missing from the mdbook docs. "Use the messaging binding" now covers all
  four alongside `publish`.

## [0.76.0] — 2026-11-27

### Added

- **Scoped run streaming — the durable RUN primitive (P1).** A **run** is a correlation-scoped,
  DURABLE, resumable event stream built ON the v0.74 consumer-delivery core (the durable
  claim/lease/ack/retained-log model behind `claim_grouped` — never the lossy `Messaging::subscribe`
  fan-out), so a client can invoke a server-side agent and watch its progress → result stream back
  live, with lossless resume on reconnect. A long-lived bus-consumer agent can now EMIT events to a
  run over time (the gap `invoke-streaming`'s synchronous HTTP re-entry did not cover). Behind the
  OFF-by-default `run-streaming` cargo feature + the OFF-by-default node posture
  `allow_guest_run_streaming`; batteries-included in the released image, runtime-opt-in via the
  posture + a declared `run` import. A new guest-facing WIT interface (`boatramp:handlers/run`,
  advertised Experimental) ⇒ needs a `boatramp-uchron-shim` rev to expose it to guests.
  - **The run scope + envelope (core).** A run is its OWN durable grouped topic under a reserved,
    tenancy-fenced namespace — `{project}/.boatramp-run/{scope}/{run_id}` — **structurally
    unreachable by any guest messaging producer**: the host roots every guest topic under a host-chosen
    prefix (`{project}/bus/` for a `bus:<topic>`, else the component-private `{project}/{site}/`) with
    the guest's string riding only as an opaque suffix, so a guest topic can never reach the sibling
    `{project}/.boatramp-run/…` root (the host-rooting-prefix invariant — the guest publish path runs
    no object-key check). The scope segment is composed by the HOST from the invocation's
    resolved own-tenant (`t_{tenant}`, or `u` untenanted), so a `run_id` from tenant A composes a
    different key under tenant B — cross-tenant reach is structurally impossible (and the `run_id` is
    a 128-bit-random, unguessable token on top). Typed envelope
    `{run_id, seq (monotonic durable cursor), kind: progress|result|error|end|cancelled, timestamp,
    payload (JSON bytes)}`.
  - **Emit / attach / cancel (host API + guest WIT).** `create` / `emit(id, kind, payload)` /
    `attach(id, after-seq)` (a resumable `run-stream` resource) / `cancel(id)` / `status(id)`. Emit
    allocates the monotonic `seq` via an atomic CAS on the per-run state and publishes the envelope to
    the retained log; attach opens a fresh consumer group per attacher (fan-out), replays the retained
    log skipping `seq ≤ after-seq`, then tails — lossless, in `seq` order. **Cancellation, both
    modes:** explicit `cancel`, and DROP-CANCEL (default) when an attacher drops before a terminal
    event; either emits the distinct terminal `cancelled` envelope AND makes the emitting agent's next
    `emit`/`status` observe the stop (so it does not keep burning compute). A run is **single-emitter**
    (one run ⇔ one task): attach delivers in `seq` order and ends on the first terminal, so concurrent
    emitters to one run can interleave/race — fan-in several producers onto a `bus:` topic instead.
  - **Extends, does not duplicate.** The engine (`boatramp-server`) reuses the unchanged
    `claim_grouped` / `ack` / lease / retained-log core and the shared durable claim pump; it adds
    only the per-run correlation scope, the envelope, the `seq` allocator, and cancellation. P2 (the
    external HTTP front door + a run-scoped token) and the sync-handler emit path (P1b) layer on top.
  - **P1 Security-review hardening (fail-closed).** Folded in from the SHIP-WITH-FIXES review:
    (1) **fail-close an untenanted run under a multi-tenant posture** — when a node is multi-tenant but
    no own-tenant resolves (anonymous, a capability funnel, cron/system, empty-tenant), the run grant is
    REFUSED rather than collapsed into the shared per-project `u` scope (a cross-tenant reach); the
    resolved tenant is also screened as a clean key segment (def-in-depth, matching the blob container
    path). (2) **per-run log cap** — a run may emit at most `RUN_MAX_EVENTS` (100 000) non-terminal
    events; a further `progress` emit fails closed while a terminal emit is always admitted, bounding
    the retained log (the per-event 1 MiB cap did not bound a run's total). (3) **ephemeral attach-group
    cleanup** — the fresh consumer group each `attach` opens is deleted on stream end/drop, so repeated
    attach/detach no longer leaks group state. (The terminal+idle-run TTL/sweep remains a tracked P2
    enable-precondition.)
- **Scoped run streaming — the external front door + run-scoped token (P2).** A NON-GUEST client (an
  MCP app, a third-party GraphQL client) can now START a run, ATTACH to its event stream, and CANCEL
  it over authenticated control-plane HTTP — a thin new transport onto P1's transport-agnostic
  `RunEngine` (no new durability or scope primitive; it reuses the SAME SSE/WS/permit machinery the
  project-bus consumer surface rides). Behind the SAME OFF-by-default posture `allow_guest_run_streaming`
  as P1 (+ the `run-streaming` cargo feature); every door returns `403` until an operator opts in.
  - **Routes.** `POST /api/projects/{project}/runs` — START: body `{ target, input }`; authorizes the
    caller `Project·Deploy` (invoke rights on the target, the same grade as `/api/functions/{n}/invoke`)
    + a host-resolved tenant (P1's `run_grant_scope` fence — a run with no resolved tenant under a
    multi-tenant posture is REFUSED, identical to the guest door); creates the run in the caller's
    tenant; dispatches a start-message tagged with the `run_id` to the target's `{project}/bus/<target>`
    topic (the existing publish seam — the target emits to the run via P1's `run.emit`); returns
    `{ run_id, attach_token }`. `GET …/runs/{run_id}/events` — ATTACH: SSE (default) / WebSocket (on
    `Upgrade`) / long-poll (`?wait_ms`), resumable by `?after_seq` or `Last-Event-ID`, streaming the
    typed envelope and ending on the terminal. `POST …/runs/{run_id}/cancel` — explicit CANCEL →
    the terminal `cancelled`.
  - **Run-scoped capability token (attach/cancel auth).** START mints a COSE/CWT token
    (`KIND_RUN_CAP`, reusing boatramp's one capability-token machinery — no new format) scoped to
    EXACTLY `{run_id, tenant-scope, rights ⊆ attach|cancel}`, fleet-signed, audience-bound to the
    project, TTL-bound (1 h). An external client presents it as `Authorization: Bearer <token>`;
    ATTACH/CANCEL verify it FAIL-CLOSED (fleet signature vs the trust root, not expired, audience ==
    this project, `br_kind == run-cap`, the carried `run_id` equals the path, the scope grants the
    needed right), then build the run engine from the token's VERIFIED tenant scope — so a token for
    run A can never attach run B, and a token minted under tenant X's scope composes X's key and so can
    never reach tenant Y's run. These two routes are therefore UNGATED at the RBAC layer (handler-
    verified, like `/api/cluster/join`); START keeps its project invoke right. Minting needs an ISSUING
    node (a fleet signer) — a non-issuing node returns `501` at START.
  - **Drop-cancel on disconnect.** An SSE/WS attacher that drops before a terminal event cancels the
    run (when the run armed drop-cancel), so a dropped external watcher stops the target; the ephemeral
    per-attach consumer group is cleaned up on every teardown. Long-poll does not drop-cancel (a poll
    gap is not a disconnect). The terminal/idle-run TTL sweep stays the tracked enable-precondition for
    flipping the posture on — unchanged by P2.
  - **INFO-1 doc fix.** Corrected a dangling symbol in `boatramp-core::run`'s security-invariant
    comment (`MessagingHost::resolve_topic` → the real `MessagingBinding::namespace`).
- **Scoped run streaming — enable-readiness: the TTL / idle-run sweep + P2 Security LOW/INFO
  hardenings.** The HARD precondition for turning `allow_guest_run_streaming` on (the posture stays
  OFF in every profile — this only makes the capability SAFE to enable; an operator still opts in).
  - **Terminal / idle-run TTL sweep (the main deliverable).** P1 pins a run's retained log for LIFE
    via the never-advanced `ret` retention group, and drop-cancel is best-effort (an abrupt instance
    or connection teardown leaves a run `Active` with its log pinned) — so without a sweep a run's
    bytes are NEVER reclaimed. A new scheduler-driven sweep (on the existing maintenance tick that
    already runs the consumer-group retention sweep + session reap — once a minute per project,
    leader-only, off the hot claim path) reclaims: **(a) a TERMINAL run** after a retention TTL
    (default 24 h — kept that long so a reconnecting client can still fetch the result); **(b) an
    IDLE/ABANDONED run** — `Active`, no emit for an idle TTL (default 1 h) AND no live attacher —
    which it CANCELS (emits the terminal `cancelled`, the stop signal a returning emitter observes)
    then reclaims. An actively-emitting run (recent emit) OR a currently-attached run (a live, non-`ret`
    consumer group) is NEVER reclaimed. TTLs are configurable (`RunSweepTtls`, defaulting to the
    `RUN_TERMINAL_RETENTION_MS` / `RUN_IDLE_TTL_MS` constants). Reclaim is a COMPLETE purge of the run
    topic — a new `Messaging::purge_topic` removes the work-queue index + payloads, the retained
    grouped log + payloads, EVERY group (incl. `ret`) + dead-letters, and the ready/logmax/policy/pause
    markers (`delete_group` + `retention_sweep` alone leak the work-queue meta records a grouped
    publish writes), plus the control-plane run-state record. On a cluster the purge is a REPLICATED
    delete (explicit, version-independent — like the cluster retention sweep). The sweep is
    host-internal and per-run WITHIN each scope — it never crosses a tenant boundary. Cheap when no
    runs exist (an empty prefix scan), and reclaims runs left behind even while the posture is off.
  - **TTL-sweep Security review — self-DoS fix + boundary hardenings (SHIP-WITH-FIXES).**
    - **MEDIUM-1 (unbounded purge = messaging-delivery self-DoS).** A maxed run's purge is up to
      ~4×`RUN_MAX_EVENTS` (~400k) deletes. Single-node `purge_topic` no longer holds the instance-GLOBAL
      `claim_lock` across all of them (which starved consumer delivery — the claim path — on EVERY
      topic for seconds-to-minutes): it enumerates lock-free and deletes in bounded 1024-key chunks,
      RELEASING + re-acquiring the lock between chunks so other topics' claims interleave at every
      boundary. The cluster purge splits its delete set into bounded `WriteOp::Batch` proposals (≤1024
      each) instead of one ~400k-op Raft entry that would stall the apply loop. The sweep caps how many
      runs it reclaims per tick (`RunSweepTtls::max_reclaim_per_tick`, default 256) so one tick can't do
      unbounded work (this also bounds the blast radius of a single per-run failure); the remainder
      drains on later ticks. The purge stays COMPLETE + IDEMPOTENT across a chunk-boundary interruption
      (every delete is a no-op if absent, and the control-plane run-state record is removed only AFTER
      the purge finishes, so a later sweep re-enumerates + finishes any partial). On the IDLE→cancel→
      reclaim path the cancel has already made the run TERMINAL, so a purge that then FAILS leaves a
      now-terminal run that re-reclaims via the terminal arm only after the terminal-retention window
      (~24 h), NOT on the next tick — bounded, never a permanent leak.
    - **LOW-2 (terminal arm live-attacher).** The terminal-retention arm now also skips a run with a
      LIVE attacher, so a client replaying a 24h-old terminal log right at the retention boundary isn't
      purged mid-replay; it reclaims on a later tick once no reader is attached (the same guard the idle
      arm uses).
    - **LOW-3 (serde-default `Active` 0-clock).** A legacy/pre-sweep `Active` record that deserializes
      `created_ms` / `last_emit_ms` as `0` is backfilled to `now` at the sweep's read, so an
      idle-since-1970 clock can't satisfy the idle test and get the run spuriously cancelled on the
      first sweep.
  - **LOW-2 — long-poll stream permits.** The long-poll attach now acquires the SAME per-scope +
    per-IP stream permits SSE/WS do (keyed by `run:{run_id}`), so concurrent long-polls — and the
    ephemeral-group churn each opens on the holder's own run — are bounded (shed to `503`/`429`)
    exactly like the streaming transports, rather than being an un-capped hole.
  - **INFO-1 — START target shape.** Documented that a START `target` is a bus TOPIC PATH (a real
    `bus:` topic is dotted/slashed, e.g. `concept.generate` / `orders/created`), screened with
    `validate_object_key` (rejects traversal, control bytes, `*`, and the reserved `.boatramp*`
    namespace) rather than a single `validate_resource_name` segment (which would wrongly reject those
    topics); the start is confined to `{project}/bus/<target>`, so a screened target can never escape
    the bus or reach the run keyspace.
  - **LOW-1 / INFO-2 / INFO-3 — documented.** The run-cap is a plain bearer (ATTACH/CANCEL bypass the
    middleware's PoP / `require_channel_bound_tokens`): a leaked `attach_token` grants attach+cancel on
    ONE run for its short mandatory TTL (3600 s) with no in-TTL revocation (INFO-3) — never broad creds,
    never cross-run / cross-tenant / cross-project, and now further bounded by the sweep (a reclaimed
    run's token resolves to `NotFound`). cnf-binding the run-cap (a holder-key `cnf` + per-request PoP
    on the RBAC-ungated attach/cancel routes, plus the external-client contract change that implies) is
    a LARGER change assessed and DEFERRED as an enable-time follow-up (NOT implemented; no posture
    flipped). The ghost-tenant START (INFO-2 — a start for a non-existent target, RBAC-gated, matching
    the bus precedent) and the orphan run it leaves (INFO-4) are noted; the orphan self-heals via the
    idle-run sweep.
- **Scoped run streaming — the GraphQL-subscription face (P3).** A GraphQL subscription can now ATTACH
  to a durable RUN by id and watch its events stream back over the already-shipped graphql-sse
  transport — the third door onto the same P1 run primitive, alongside the guest `run` binding and the
  P2 external HTTP door. **D2 Option A (owner-confirmed): boatramp stays GraphQL-AWARE, not an engine.**
  The guest's own `async-graphql` resolver runs in-guest and owns the subscription's authz — its START
  mutation (via the P1 `run` capability) mints + hands the client an unguessable `run_id`; boatramp
  NEVER executes the resolver. A subscription whose single root field is one of the site's declared
  `[handlers.graphql] run_subscriptions` fields AND carries a `run-id` argument (named `id` / `runId`, a
  string literal or a `$variable`) is ATTACHED to that run via P1's `RunEngine::attach`; each
  `RunEnvelope` payload is framed as a graphql-sse `next` event (`id:` = the `seq`, for `Last-Event-ID`
  resume), ending with a graphql-sse `complete` on the run's terminal event. Behind the SAME
  OFF-by-default posture `allow_guest_run_streaming` (+ the `run-streaming` cargo feature) as P1/P2.
  - **Authz = the guest-resolver path (D2-A), not a new credential.** The host resolves the
    SUBSCRIBER's own-tenant from the request bearer under the site's `/graphql` tenancy declaration
    (the same gateway caller-facts resolution the guest `run.create` door uses for a bearer `token`/`domain` tenant — but NOT the extra `session_cookie`/`signed_context`/`sealed_state`/`preauth` sources `build_bindings` also accepts, so a run created under one of THOSE resolves to None or a different scope and is simply not attachable via this face ⇒ `404`, always fail-closed, never a cross-tenant read) and attaches under `run_grant_scope` —
    fail-closed exactly like the guest door: a subscription can NEVER attach a run outside its own
    tenant (a foreign-tenant id composes a different key ⇒ `404`), and an untenanted subscription under
    a multi-tenant posture is REFUSED. Within a tenant the guest resolver's START decision + the
    unguessable id are the fence. (The run request is already authenticated by the site's own bearer
    auth, so no separate run-cap token is minted here; P2's run-scoped token remains the path for a
    purely external, no-site-principal client.)
  - **NO new guest-facing WIT.** The run-binding rides the guest's OWN GraphQL schema (a declared
    subscription field + the guest's START mutation over the existing P1 `boatramp:handlers/run`
    interface) and a host config knob (`run_subscriptions`) — no new/changed WIT surface, so no shim
    rev for P3 beyond P1's.
  - **No drop-cancel on this face.** graphql-sse is a RESUMABLE transport (the client reconnects with
    `Last-Event-ID`), so a transient `EventSource` drop must NOT cancel the run — that would kill a run
    on a normal reconnect and defeat resume. A genuinely abandoned run is reclaimed by the idle-TTL
    sweep; an explicit stop goes through the guest `run.cancel` or the P2 cancel route. The ephemeral
    per-attach consumer group is still GC'd on teardown; the per-run connection caps (per-scope +
    per-IP, keyed by `run:{run_id}`) match the other stream transports.
- **Run streaming — folded review follow-ups.** (a) **LOW-1 (cluster payload-orphan).** The cluster
  `RaftMessaging::purge_topic` now frees object-store payloads BEFORE proposing the index deletes
  (mirroring the single-node inline free), so a propose-failure partway through a multi-batch purge can
  no longer orphan a payload permanently — the ids are already freed (idempotent), and any index keys
  left behind are re-enumerated + re-freed by the next sweep. (b) Corrected the single-node
  `purge_topic` lock-discipline comment: the between-chunk anti-starvation rests on the YIELD + the
  executor polling the woken waiter first, NOT on `futures::lock::Mutex` being FIFO-fair (the
  uncontended fast path would otherwise let the purge re-win the lock every chunk). (c) Corrected the
  MEDIUM-1 CHANGELOG note: on the IDLE→cancel→reclaim path a purge that then fails leaves a now-terminal
  run that re-reclaims via the terminal arm only after the ~24 h terminal-retention window, not on the
  next tick.

- **Operator work-queue reclaim — `queue purge` + a subscriber-aware orphan signal (#15).** Recovery for the ungrouped work-queue (competing-consumer, delete-on-ack) backlog that otherwise grows without bound when a topic has NO consumer. (1) A new `Messaging::purge_work_queue(topic)` drops every live `mq/{topic}/{id}` record + its payload + the per-topic ready marker — scoped to the topic's OWN work-queue (direct children only), never the dead-letter store nor any grouped fan-out state; single-node deletes locally, the cluster impl routes an EXPLICIT replicated delete proposal through the leader (mirroring `gc_grouped` / `purge_dead_letters`). Exposed as two fail-closed operator endpoints — site-scoped `POST /api/sites/{site}/_boatramp/queue/purge` (`Site·Write`) and bus-scoped `POST /api/projects/{project}/_boatramp/bus/queue/purge` (`Project·Admin`) — plus a typed response, a `queue purge` CLI command, and a client method. (2) The scheduler's orphaned-ready signal (the `boatramp_orphaned_ready_topic` gauge + warn) is now subscriber-aware: a work-queue topic drained by an externally-registered consumer group (a durable SSE/WS subscriber) or a webhook sink is no longer false-flagged as orphaned. See `crates/boatramp-core/DESIGN-workqueue-retention.md`.

### Security

- **Data-integrity hardening: a failing SQL commit is no longer swallowed (silent lost writes).**
  `SqlSession::finalize` closed each per-invocation transaction with `let _ = txn.commit()…` — a
  COMMIT that errored was discarded with no log and no surfaced error, so an invocation could be
  acked-as-done (a messaging **consumer**) or `200`'d (a `wasi:http` handler) while its SQL writes
  were LOST at commit. `finalize` now returns the commit/rollback outcome and **never swallows it**:
  every failure is logged at `ERROR` with the database name and whether it was a commit or a
  rollback, and a failed COMMIT on a clean invocation is turned into a real failure:
  - **Consumer / session / tcp-connection lanes** — a commit that fails after a clean `handle`
    becomes a new `HandlerError::CommitFailed`, so the consumer drain **NACKs / redelivers** (and
    eventually dead-letters, `last_error = commit-failed`) instead of acking the lost write. The
    consumer's instantiation-error early return now also explicitly rolls back (symmetry with the
    post-call path).
  - **`wasi:http` lane** — the response head is produced via the out-param before finalize and
    cannot be un-sent, so a post-response commit failure is logged **and metered** on a new
    per-component `commit_failed` stat (the alertable signal for a silent lost write); documented as
    a known limitation — keep commit-critical work on the consumer path.
  - **New `commit_failed` per-component counter** on the admin instance-stats snapshot (every
    nonzero value is a lost write to investigate).
  - The by-design commit-condition divergence (an http handler commits unless it traps; a
    consumer/session/tcp handler commits only on an `ok` return, else rolls back and redelivers) is
    now documented in the `sql` handler guide and the `finalize` binding doc.
  - `HandlerError` is now sealed **`#[non_exhaustive]`**. The same cut adds the `CommitFailed(String)`
    variant, so this is the one breaking event; the seal lands with it so every *future* variant is
    additive (per the non-exhaustive-public-struct policy). Downstream (cross-crate) exhaustive matches
    must carry a wildcard `_ =>` arm mapping an unknown variant to a safe 500-class / generic-error
    outcome (never a silent success); in-crate matches are unaffected.
  - **Breaking (`boatramp-handlers` published crate → uchron / luigi):** both the new
    `HandlerError::CommitFailed(String)` variant **and** the `#[non_exhaustive]` seal break any
    downstream exhaustive `match` on `HandlerError` — such a match must add a wildcard `_ =>` arm
    (which also absorbs every future variant). Relay to uchron / luigi before they bump.

### Changed

- **Gateway request-buffering (`buffer_requests`) slow-client guard is now throughput-aware
  instead of a flat wall-clock cap — a steadily-progressing large upload no longer
  false-`408`s.** The v0.73.0 buffering guard aborted a length-unknown upload once total
  buffering time crossed a flat ~120 s whole-phase budget, regardless of progress — so a large
  upload that was merely slow (a 1 GiB layer trickling at a legitimate 5 MB/s takes ~200 s)
  was wrongly cut with `408 Request Timeout` (the latent secondary behind the tokenfield
  git-LFS incident; the active cause, an h2 `Expect: 100-continue` deadlock, was fixed in
  v0.75.0). The guard is now three parts, each aborting with `408`:
  - **read-idle** (`--buffer-read-timeout-ms` / `buffer_read_timeout_ms`, default 30 s) —
    unchanged; catches a fully-stalled client.
  - **minimum-throughput floor** (NEW `--buffer-min-rate-bytes-per-sec` /
    `buffer_min_rate_bytes_per_sec`, default **1024** = 1 KiB/s, averaged over the NEW
    `--buffer-min-rate-window-ms` / `buffer_min_rate_window_ms`, default **30 s**) — replaces
    the flat whole-phase cap as the primary backstop. It cuts a stalled OR a drip-feed
    slow-loris that never idles, while letting a steadily-progressing upload of **any** total
    size finish as long as it clears the floor. Set the floor to `0` to disable it (rely on
    read-idle only); a positive floor below the **64 B/s minimum-effective** threshold is treated as
    *near-disabling* (too low to cut a drip) and follows the same rule as a disabled floor — see the
    validation note below.
  - **absolute ceiling** (`--buffer-total-timeout-ms` / `buffer_total_timeout_ms`, now default
    **1 hour, ON**) — a hard per-connection upper bound on total buffering time regardless of
    throughput. The throughput floor alone leaves a residual gap: a client dripping just over the
    floor clears the rate check AND never idles, so with no ceiling it could hold a connection slot +
    up to `max_buffer_bytes` of temp spill for `max_buffer_bytes ÷ floor` (≈ 12 days at the 1 GiB +
    1 KiB/s defaults) before the `413` cap fires. The 1 h default is anchored to a realistic minimum
    legitimate rate (~291 KiB/s to fill 1 GiB in an hour — no real registry push is that slow), so it
    does not false-`408` a legitimate upload the way the old flat 120 s cap did. Set
    `--buffer-total-timeout-ms 0` to DISABLE it (opt-out for a rare genuinely-huge/slow-link
    upstream) — permitted only while the throughput floor stays on.
  - **node-wide buffering-concurrency cap** (NEW `--max-concurrent-buffering` /
    `BOATRAMP_MAX_CONCURRENT_BUFFERING` / `[serve] max_concurrent_buffering`, default **128**) — the
    structural total-exposure bound. Gateway buffering does not go through `max_concurrent_uploads`
    (that gates only the blob/storage path), so a process-wide semaphore now caps simultaneous
    buffering operations across all listeners/upstreams; beyond the cap, further buffering fails fast
    with `503 Service Unavailable` (a local pre-dial refusal — it never contacts a backend, so it does
    not affect passive health / eject a backend). Worst-case node temp spill is bounded at
    `limit × max_buffer_bytes`. A configured `max_concurrent_buffering: 0` is **rejected at config
    load** (the cap is a DoS bound and cannot be disabled — omit it for the default instead); the
    runtime keeps a `≥ 1` clamp as defense-in-depth.

  Default-off upstreams are unchanged (the new config fields are skipped when unset, so stored
  gateways are byte-identical). Declare-time validation rejects a buffering knob set without
  `buffer_requests`, a zero read-idle / window, and — to disable OR near-disable the throughput floor
  (`buffer_min_rate_bytes_per_sec: 0`, or a positive value below the 64 B/s minimum-effective floor) —
  requires an explicit positive absolute ceiling, so the floor and the ceiling can never both be off
  (that would leave buffering bounded only by the per-read idle timeout, letting a ~1 B/s drip hold a
  slot for years). A zero absolute ceiling (`buffer_total_timeout_ms: 0`) means "ceiling disabled"
  (the opt-out), not an error.

## [0.75.0] — 2026-11-26

### Added

- **New `boatramp handlers secrets` CLI verb — edit a site's handler↔secret bindings without a
  content redeploy (roadmap #4).** `[handlers].secrets` (ENV name → secret-ref) lives in the site's
  mutable config, not the deployment; folding a rotation into an `apply.cfg`
  `config.handlers.secrets` block also deploys + activates the site's content — overkill for adding
  or rotating one reference. The new verb edits just that map through the SAME site-config API
  `apply`/`sync` use (a read-modify-write, config-only, no reactivate):
  - `boatramp handlers secrets list <site>` — print the current ENV name → secret-ref bindings.
  - `boatramp handlers secrets set <site> ENV_NAME=secret-ref …` — insert or update one or more
    `ENV=reference` pairs (repeatable).
  - `boatramp handlers secrets unset <site> ENV_NAME …` — remove the named ENV key(s) (an absent
    name is a no-op, not an error).
- **Runtime-editable handler egress authorization — widen a workload's outbound-TCP allowlist at
  runtime, no redeploy (roadmap #12).** A handler / consumer / cron / session can now reach a
  per-customer host known only at RUNTIME (e.g. `imap.gstruct.com:993`) by registering it in a new
  runtime-editable overlay, instead of baking every host into the deploy manifest:
  - **Shape** — a `handlers.egress_allow` map on the site config (`HandlersSiteConfig`, the
    runtime-editable `handlers.secrets` analog), keyed by the workload's dispatch identity (a
    handler/cron `route`, a consumer `topic`); its value is a list of ADDITIONAL static `host:port`
    / `ip:port` / `CIDR:port` targets (the same grammar as the deploy `egress_allowlist`). Edited
    via the EXISTING authenticated `PUT /api/sites/{site}/config` — the same path that edits
    `handlers.secrets`, so no new endpoint. **Host-authoritative** (control-plane config, never
    guest-supplied at dial). Each entry is validated fail-closed-loud at the PUT.
  - **Semantics** — the overlay is **unioned** onto that workload's deploy-time `egress_allowlist`
    at dispatch, then fed to the **UNCHANGED** dial-time gate. Strictly **additive — reach, not
    authority**: it widens WHICH global `host:port`s a workload may reach; it does NOT grant
    `wasi:sockets`, flip the node posture, or relax the `is_global_ip` SSRF floor — an
    internal/metadata/RFC1918/loopback entry is still refused at dial. The static overlay is
    consulted on BOTH the `connect-tls` (IMAPS) and `connect-plaintext` (POP3) legs. Empty overlay
    ⇒ byte-identical to the deploy allowlist alone (`empty ⇒ deny-all` preserved). Cluster
    propagation + TOCTOU safety ride the existing content-addressed site-config mechanism (no new
    machinery), exactly as `handlers.secrets` does.
  - **Operator integration (replace-set)** — the overlay IS the registered set: register = a PUT
    adding the `host:port`; de-register = a PUT omitting it. Re-registering a present host is a
    byte-identical no-op; drift self-heals to the last PUT.
- **Host-mediated guest egress self-register capability (`boatramp:handlers/egress-register`).** The
  guest-facing companion to the control-plane edit above, so a workload can self-manage the hosts it
  dials from INSIDE its guest (e.g. a mailroom fetch handler replace-sets its own IMAP/POP3 upstreams
  each tick) with no control-plane token: `set-egress(hosts)` REPLACE-SETs the `host:port`s, written
  to the SAME `handlers.egress_allow` overlay. **Self-scoped (load-bearing):** the guest passes ONLY
  the host set — the HOST bakes the invocation's OWN per-workload key (the handler/cron `route`, the
  consumer `topic`, the session route — the SAME key its dial reads, so write and read cannot drift),
  so a guest can set ONLY its own workload's egress, never another's. Gated by a new node posture
  **`allow_guest_egress_register`** (OFF by default in every profile; an operator opts in) + the
  `egress-register` grant — deny-by-default at every layer. Every entry is grammar- + SSRF-floor-
  validated at register (all-or-nothing); the dial-time floor stays authoritative. The persist is a
  lock-atomic per-workload overlay write, so concurrent self-registers for different workloads
  converge (no clobber). A self-register takes effect on the next dispatch (overlay binds at dispatch).
- **A broad typed DDL (schema-change) builder — `boatramp-core::ddl` (roadmap #13).** A pure AST →
  validated-SQL emitter (the schema-creation counterpart to the `orm` query compiler: no I/O, no
  credential, no authority), whose output runs **only** on the already-gated owner-role
  `project migrate` seam (`Project·Admin`) — so it grants **zero new runtime authority**; it is pure
  codegen that makes migration DDL typed and identifier-safe. v1 operation set:
  - `CreateTable` — with a **tenant-scoped variant** that additionally emits the RLS policy (keyed on
    the `rls_session` tenant-GUC convention, `USING`/`WITH CHECK current_setting(…)`) **and**
    `ALTER TABLE … FORCE ROW LEVEL SECURITY`, so a builder-made tenant table can never ship RLS-less.
  - `AddColumn`, `CreateIndex` (btree/hash/gin/gist/**hnsw/ivfflat**), `CreateType` (enum).
  - `DropTable`/`DropColumn`/`DropIndex` + `AlterColumnType`/`RenameTable`/`RenameColumn`, each behind
    an explicit `destructive: true` acknowledgement (a DX guard against accidental data loss — NOT a
    new authority boundary; a raw `Sql` step can already `DROP` at the same owner altitude).
  - Portable scalar column types + `jsonb`/`uuid`/**`vector(N)`** (the Postgres-specific types,
    tenant RLS, indexes, and enum `CREATE TYPE` are Postgres-only and fail closed elsewhere).
  - **No-injection by construction:** identifiers go through the shared `orm` ident rule and reject
    any dot (so a schema-qualified name can never be emitted); defaults are a **closed enum**
    (`literal` / `now()` / `null` / `gen_random_uuid()`), never a free-SQL string; the builder refuses
    the host-owned `boatramp_migrations`/`schema_migrations` ledger namespace; it **never** emits
    `CREATE EXTENSION` (that stays the operator-allowlisted `Extension` step). The vector
    metric→opclass→query-operator coupling (`vector_cosine_ops`⇒`<=>`, `vector_l2_ops`⇒`<->`) is
    derived from one `Metric`, so an index and its kNN query can't drift; `CONCURRENTLY` surfaces a
    `no_transaction` flag for the migration step.
  - The public `ddl` enums (`Ddl`, `ColumnType`, `ScalarDefault`, `TableConstraint`, `TypeBody`,
    `IndexMethod`, `DdlError`) are `#[non_exhaustive]`, so the specced growth (composite/domain/range
    types, further operations) stays additive.

### Changed

- **`orm-vector` graduated Experimental → Stable** — the metric set (cosine `<=>` / L2 `<->`) and the
  `vector-literal(string)` value round-trip are settled; no WIT or `value`-variant change.

### Breaking

- **`#[non_exhaustive]` + builder seal of `StreamConfig`** (deferred from v0.74.0, which added
  `cors_allowed_origins`: a bare seal there broke a cross-crate struct literal, even one using
  `..Default::default()` — sealing a struct forbids a struct literal from outside its defining
  crate regardless of `..Default`). `boatramp_types::config::StreamConfig` is now
  `#[non_exhaustive]`, so a later field add stays non-breaking for downstream crates (uchron,
  luigi). **Downstream construction must migrate**: build via
  `StreamConfig::builder(route).topics(..).websocket(..).publish_topic(..).authz(..).cors_allowed_origins(..).build()`,
  or `StreamConfig::default()` followed by field assignment — never an exhaustive or
  `..Default::default()` struct literal. Every in-tree cross-crate construction site (all in
  `boatramp-server` test code: `tests/conformance.rs`, `src/lib.rs`, `tests/connect_server_stream_live.rs`)
  is migrated.
- **`HandlersSiteConfig` sealed `#[non_exhaustive]` + builder** — this long-published site-config
  struct is now `#[non_exhaustive]` with a fluent `HandlersSiteConfig::builder()` covering every
  field (including the new `egress_allow`). A cross-crate struct literal (even
  `HandlersSiteConfig { … , ..Default::default() }`) no longer compiles; migrate to the builder (or,
  in-crate, `Default::default()` + field assignment). Sealing it makes every future field add — like
  `egress_allow` itself — a non-breaking change.
- **New `Resource::HandlerPolicy` authz right** (roadmap #12): the grouped control-plane right that
  gates runtime handler-policy facets (`<project>/<site>/<facet>`, facet ∈ {`egress`} today), carried
  by the global `admin` role by default. `Resource::ALL` grows 11 → 12; downstream crates
  (uchron/luigi) that match the `Resource` enum exhaustively or compile the Cedar closures must add
  the new arm (the enum stays non-`#[non_exhaustive]`, so adding a variant is the relayed break).
- **Guest capability surface `HOST_HANDLERS_VERSION` 0.14.0 → 0.15.0** — a NEW
  `boatramp:handlers/egress-register` import (additive: a pinned older guest that does not import it is
  unaffected; a pre-#12 host rejects the unknown import at link). The guest-facing WIT is vendored into
  `boatramp-uchron-shim` the same cycle (the new import off-by-default feature-gated).

### Fixed

- **HTTP/2 serving: a request carrying `Expect: 100-continue` no longer deadlocks.** boatramp
  advertises h2-first in ALPN, so a client that negotiates HTTP/2 and sends its upload (e.g.
  git-lfs doing a `PUT`) issues the request HEADERS with `expect: 100-continue` and then **waits**
  for an interim `100 (Continue)` before sending any DATA. The h2 serving layer had no
  `Expect: 100-continue` handling and never emitted that `100`, so a body-reading handler — a
  reverse-proxy forward leg blocked on `data.next()` — hung waiting for a body the client was
  withholding: zero bytes forwarded upstream, no response, the client timing out and retrying
  forever (the h1 path already handled this). The h2 driver now emits a genuine **interim** `100`
  (a `:status 100` HEADERS with **no** `END_STREAM`, so the stream stays open for the real final
  response) **lazily, on the handler's first read of the request body** — matching Go's
  `net/http2` server (`requestBody.Read` → `write100ContinueHeaders`) and a Go/Caddy reverse
  proxy, which **terminate** the 100-continue handshake at the server leg (auto-send the `100`,
  then forward the body) rather than relaying an upstream `100`. The `100` is sent at most once; a
  client that ignores the handshake and streams its DATA without waiting still completes (a late,
  harmless `100`, never a double-send), and a request without `Expect` is unchanged. A new
  real-h2-stack regression gate (`boatramp-http/tests/h2_expect_continue.rs`, driven by the
  reference `h2` client's `poll_informational` against `serve_connection_mux`) covers it: without
  the fix the client's wait for the `100` deadlocks; with it the `100` arrives on the first body
  read and the upload flows to completion.

### Security

- **Runtime egress authorization is capability-grade — gated above a pure config edit, and
  per-workload-scoped.** Editing the `handlers.egress_allow` overlay (adding OR removing a host)
  changes an outbound network surface: deploy-grade authority a pure `Site·Write` holder (a console
  config editor) must NOT wield. Any change to `egress_allow` vs the stored config requires the new
  **`HandlerPolicy·Write`** right on the MANDATORY-FACET target `<project>/<site>/egress`; a
  byte-identical re-PUT needs only the base `Site·Write` (so a declarative re-apply by a non-policy
  principal still works). The facet segment is mandatory: a facet-less `HandlerPolicy` grant
  authorizes nothing, a different facet never retroactively widens to egress, and only a deliberate
  project/global wildcard (`admin`) spans facets. The guest `egress-register` capability writes the
  SAME overlay but **self-scoped** — the host bakes the invocation's OWN per-workload key, so a guest
  can set ONLY its own workload's egress, never another's — and is off by default (node posture
  `allow_guest_egress_register` + the `egress-register` grant, deny-by-default at every layer). The
  overlay is strictly **additive — reach, not authority**: it never grants `wasi:sockets`, flips the
  node posture, or relaxes the dial-time `is_global_ip` SSRF floor, which stays authoritative on both
  the `connect-tls` and `connect-plaintext` legs (an internal/metadata/RFC1918/loopback entry is
  still refused at dial).

## [0.74.0] — 2026-11-26

### Added

- **Non-wasm bus-consumer delivery — external clients can consume their own project/site topics
  without busy-polling.** Three consumer-selectable transports over the existing durable
  claim/ack/nack lease + redelivery + DLQ core, on a new authenticated control-plane surface (NOT
  the in-cluster shim), tenant-fenced by a new `Messaging` right:
  - **Long-poll** — `POST /api/projects/{project}/bus/claim/{*topic}?wait_ms&lease_ms&max&group&…`:
    the claim parks on a publish wake (zero busy-poll, bounded by `wait_ms`) and returns a batch, or
    empty at the deadline; `POST …/bus/ack` / `POST …/bus/nack` settle via the opaque handle.
  - **Durable stream** — `GET /api/projects/{project}/bus/subscribe/{*topic}?group&start&lease_ms&max_ack_pending`
    (SSE, or WebSocket on `Upgrade`): a per-subscriber `group` lease with ack/nack (inline WS
    frames, or the shared ack side-channel for SSE), `max_ack_pending` back-pressure, resume,
    redelivery on lease expiry, and DLQ at `max_attempts`. Delivery rides the leader-serialized
    grouped claim, so it is cluster-correct with no extra fan-out.
  - **Webhook sink** — a host-run signed-POST consumer, registered at runtime
    (`PUT`/`DELETE /api/projects/{project}/bus/sinks/{name}`, `Messaging·Admin`) or declaratively
    (`routing.webhook_sinks`): HTTP 2xx = ack, non-2xx/timeout = `nack_after(backoff × attempts)`,
    DLQ at `max_attempts`. Each POST is HMAC-SHA256-signed over `id + attempt + timestamp + topic +
    body` (`X-Boatramp-Signature` + `X-Boatramp-Timestamp`); the destination is a sealed secret,
    SSRF-floored (https-only, `is_global_ip`, DNS-rebind-pinned) at both register and delivery, with
    a per-sink `egress_allow` allowlist (empty ⇒ deny-all).
  - A new `Resource::Messaging` right fences consumers to their own project (`Messaging·Read` on
    `<project>/<topic>` for claim/subscribe/ack/nack; `Messaging·Admin` on `<project>` for sinks).
  - A new built-in **`messaging_consumer`** default role grants exactly `Messaging·Read` on the
    project wildcard (`<project>/*`) — the least-privilege way to grant external bus-consume access
    (claim/subscribe/ack/nack across every topic on one project's `{project}/bus/`) so a consumer
    never needs global `admin` or a hand-authored policy; it does **not** grant webhook-sink
    registration (`Messaging·Admin`) or any non-messaging right.
- **Native (host-served) SSE/WebSocket stream routes support CORS.** A per-stream
  `cors_allowed_origins` allowlist on `StreamConfig` answers the `OPTIONS` preflight and echoes the
  matched origin (never `*`-with-credentials, never `Allow-Credentials`; off by default =
  same-origin only), so a browser app on an allowed origin can read a host-served stream.
- **Compute workloads can declare ephemeral tmpfs scratch mounts.** `ComputeSpec.ephemeral_mounts`
  (`boatramp compute set --mount <path>[:<size_mib>]`) mounts a sized, RAM-backed, per-workload
  tmpfs at a declared path on the container, Docker, and micro-VM backends — `nosuid,nodev`,
  size-capped (charged to the workload's own memory), content-hash-neutral when unset, and
  multi-tenant-safe without posture-gating (never shared across workloads, never snapshotted).

### Security

- The messaging consumer surface is fail-closed and tenant-fenced: the project is taken
  structurally from the request path (never a client field or the opaque ack handle); the consumer
  `group` is validated as a single segment at the core and at every surface (a `/`-bearing group can
  no longer collide another topic's group-state keyspace to cause cross-topic message loss); `ack`
  accounts inline-budget bytes from the authoritative stored record, not the client-supplied handle;
  and the subscription knobs (`lease_ms`, `max_attempts`, `max_ack_pending`), per-project sink count,
  and retry backoff are all clamped as DoS bounds.

### Breaking

- **`boatramp-types`: new `Resource::Messaging` enum variant.** Downstream crates (uchron/luigi)
  that `match` on `Resource` exhaustively without a wildcard arm must add a `Messaging` (or `_`) arm;
  `Resource::ALL` grows 10 → 11. Only the global `admin` role carries the new right by default.
- **`boatramp-types`: `StreamConfig` gained a `cors_allowed_origins` field.** Downstream code that
  constructs it with a fully-exhaustive struct literal must add the field or use
  `..Default::default()` (serde/`Default` round-trips are unaffected). (Sealing it `#[non_exhaustive]`
  is deferred to a later release, to land with a builder.)

## [0.73.1] — 2026-11-25

### Fixed

- **HTTP/2 serving: a `HEAD` response that declares a `Content-Length` is no longer reset.** The
  h2 serving writer framed any response carrying a `Content-Length` as a declared-length body
  regardless of the request method, so a `HEAD` (whose body is empty) tripped the defensive
  RFC 7540 §8.1.2.6 declared-length **under-run** check (`0 < len`) and the stream was
  `RST_STREAM`'d — dropping the already-queued HEADERS. A real `HEAD /v2/<name>/blobs/<digest>`
  relayed over HTTP/2 to the edge was therefore reset instead of completing, breaking registry
  blob-existence checks (and any h2 `HEAD` to a `Content-Length`-bearing resource, e.g. a static
  file). The h2 writer now applies the same **`no_body`** rule the h1 writer already did (`HEAD` /
  `1xx` / `204` / `304`): it sends HEADERS — **including** the `Content-Length` — with `END_STREAM`
  and **no** DATA, and does not treat the expected-empty body as an under-run. The defensive
  under-run RST is unchanged for every other response: a non-`HEAD` body that falls short of its
  declared `Content-Length` still resets. This completes the v0.70.0 response-path
  `Content-Length`-preserve fix, which kept the header but did not stop the h2 writer from
  resetting the stream. A new real-h2-stack regression gate
  (`boatramp-http/tests/h2_head_framing.rs`, driven by the reference `h2` client against
  `serve_connection_mux`) covers it — the in-process tower `oneshot` conformance path bypasses the
  writer, which is why this slipped through.
- **Gateway: the HTTP-upgrade decline passthrough no longer strips `Content-Length`.** When an
  upstream *declines* a WebSocket/HTTP upgrade and returns an ordinary (non-101) response, the
  gateway passed it through but dropped `Content-Length`, forcing the re-streamed body to chunked /
  length-unknown — a latent inconsistency with the v0.70.0 response-path `Content-Length`
  preservation. The known length is now kept (the `101 Switching Protocols` path is unaffected), so
  a declined upgrade keeps progress/range and relays a `HEAD`'s `Content-Length`.

## [0.73.0] — 2026-11-25

### Added

- **N4-B: the cluster peer-mesh + TLS runtime substrate is lifted into the `boatramp-node` library
  (turnkey library `run-node` — PLAN-node-library N4 / N4-B).** The cluster mesh mutual-TLS listener
  config and its non-loopback-empty-trust fail-closed guard (`boatramp_node::cluster`), the
  joiner-side dynamic cluster-join (root-anchored join-ticket redemption against a seed's control
  plane + the node's mesh-key possession proof, adopting only root-verified members —
  `boatramp_node::join`, driven by the `cluster::bootstrap` run-entry), and the static-identity TLS
  listener config assembly (the rustls `ServerConfig` builders for the `--tls custom` / `--tls rpk`
  listeners and the HTTP/3 variant, plus the shared cert-PEM / ACME extra-CA-trust helpers —
  `boatramp_node::tls`) all move out of the `boatramp` binary's `serve.rs` / `run_cluster` into the
  `boatramp-node` library crate, so an embedder gets a turnkey cluster + TLS node from the library
  and the mesh/TLS posture + fail-closed invariants are unit-testable in-process. The binary keeps
  the file reads, the RPK-identity load/generate, the Raft store open, join/dial, the ACME renewal
  loop, and the serve loop; it calls the lifted helpers to *build* the config. Behaviour-preserving
  (a pure move); `cluster` / `tls` feature-gated (`cluster` implies `tls`).
- **Gateway `buffer_requests`: opt-in per-upstream request-body buffering (Caddy `request_buffers`
  parity).** A new per-upstream `buffer_requests` flag
  (`boatramp gateway upstream add --buffer-requests`, default **off**) makes the reverse-proxy
  forward leg read a **length-unknown** request body (an HTTP/2 `END_STREAM`-delimited body, or an
  inbound `Transfer-Encoding: chunked` body) to a **bounded, per-request unnamed temp file**
  (`tempfile::tempfile_in`, unlinked at creation — no reachable/guessable path, no symlink/TOCTOU
  target, reclaimed on every exit path incl. 413, I/O error, panic), establish its length, and
  forward it with a `Content-Length` instead of chunked. This is for a strict upstream that rejects a
  **length-less request body** and demands a declared `Content-Length`. (Note: a normal `docker push`
  is **not** such a case — its blob `PUT` carries a `Content-Length`, which the proxy preserves
  unchanged across h1/h2; the blob-`HEAD` `Content-Length` issue some registries hit on older edges
  was a separate **response-path bug fixed in v0.70.0**, unrelated to this flag.) The buffer is
  hard-capped by a per-upstream
  `max_buffer_bytes` (default **1 GiB**, checked before every write → `413 Payload Too Large`), so
  buffering can never grow memory unbounded (RSS stays flat; the body lives on disk, not in a `Vec`)
  or fill the disk. A body that already declares a `Content-Length` is never buffered (it forwards
  fixed-length, unchanged), and the flag is off for every existing upstream, so default behavior is
  byte-identical. Drives the shared `UpstreamClient::send` seam, so both the site-tier and
  absolute-URL forward paths honor it. Config validation refuses a dangling `max_buffer_bytes`
  without `buffer_requests` and a zero cap.
- **Compute `blob` site-targeting via the new `ComputeBinding.site` field.** A `blob` binding can
  now **deliberately share a site's blob tape** with a native worker: set `ComputeBinding.site`, or
  on the CLI append `@<site>` to the bind — `--bind blob@blog` (whole site tape) or
  `--bind blob:assets@blog` (one container) resolves to `hblob/{project}/blog/…`, the exact objects
  a `wasi:blobstore` handler for that site sees. The share is **gated at `compute set`**: the site
  must be a real site in the **workload's own project** (the project is taken from the workload's
  key, never the binding — the tenant invariant), the site name must be a valid slug, and the caller
  must hold that site's blob-write right (`Site·Write` on `<project>/<site>`); the resolver
  additionally fails closed on a malformed site. `@<site>` is valid only on a `blob` binding. The
  new field is additive and **content-hash-neutral** when unset (omitted from the wire, so existing
  specs keep their `ComputeSpec::id()`) — the same zero-churn pattern as `writable_root` /
  `priority`. `boatramp compute bind-blob --site <s>` (the dev/CI loop) is unchanged for callers — it
  now reaches the site's tape through the explicit `site`.

### Changed

- **Compute `blob` bindings no longer auto-share a same-named site's tape; share is now an explicit,
  authorized opt-in (behavior change — tenancy).** Before v0.73.0 a compute workload's `blob`
  binding resolved its namespace under the **workload name** as the site-identity segment
  (`hblob/{project}/{workload}/…`), so a workload *named after a site* implicitly read and wrote that
  site's blob tape — an undiscoverable, error-prone coupling (and a workload named after nothing wrote
  to an invisible namespace of its own). That name-match convention is **dropped**: a `blob` binding
  with **no explicit `site`** now resolves to the workload's own **private reserved namespace**
  `hblob/{project}/_compute/{workload}/…`. The `_compute` segment can never be a site name (it is not
  a valid resource slug), so this namespace is provably **disjoint from every site's blob tape** — a
  compute workload can no longer silently collide with a same-named site. To share a site's tape
  instead, set the new `ComputeBinding.site` field (see **Added**), which resolves into
  `hblob/{project}/{site}/…` and is same-project and authz-gated. The `kv` binding is unchanged (it
  still resolves under the workload name). **Migration: none required** — a fleet survey found no
  production workload relying on the name-match (all `blob`-bound workloads were already explicit or
  sql-only); a workload that *was* relying on it must now add `--bind blob:<container>@<site>` to
  keep sharing a site's tape.

### Fixed

- **`rls_session` now ENGAGES live on an already-serving managed Postgres — no restart (tenancy).**
  v0.72.0 made `rls_session` *adoptable* on an already-provisioned managed Postgres (the reconcile
  creates the missing non-superuser **app role** in place), but a running node did not actually
  start serving under it without a pod cycle: the warm, process-cached serving backend — built as
  the bootstrap **superuser** while the cell was rls-off — was never invalidated when the config
  flipped, so RLS stayed silently off until the pods recycled. The reconcile now **invalidates the
  cached serving backend on the adoption success path** (after, and only after, the app role is
  confirmed created), so the next request rebuilds the serving backend as the restricted app role
  and RLS engages live. Fail-closed is preserved end to end: the invalidation fires only once the
  app role exists, and an rls-on cell never falls back to serving as the superuser — a missing or
  unconnectable app role refuses the request instead.
- **Provision-then-serve closes the cold-boot ordering window for an rls-on managed Postgres
  (tenancy).** The compute reconcile loop is spawned detached, so on a cold boot the serve listener
  could bind slightly before the first reconcile tick provisioned the app role — a brief window
  where an rls-on cell's serving identity could route to a not-yet-created role. The serve path now
  **ensures the app role exists before binding the serving identity to it** — provisioning it in
  place (as the bootstrap superuser) if absent — so there is no timing window by construction. If
  the role cannot be provisioned the request is refused (fail-closed); the serve path never falls
  back to the superuser while `rls_session` is on. The role-creation DDL is shared with the
  reconcile's provisioning pass, so the app role is byte-identical whichever path creates it first.
- **Native `container` backend honors `port: 0` (no-ingress) consumer workloads in `health`.** The
  native container backend's health check TCP-probed the app port unconditionally, so a no-ingress
  consumer workload (`port: 0`) — one that only *consumes* bindings and exposes no port — probed
  `<ip>:0`, always failed, and false-looped `Unhealthy`, never reaching `Provisioned`. It now
  derives such a workload's liveness from its container run-state (the same cgroup liveness the
  orphan reaper uses), matching the docker backend, so a no-ingress consumer becomes healthy across
  both backends. A workload that exposes a port keeps the TCP readiness probe unchanged.

### Security

- **Gateway request buffering is time-bounded (inbound slow-loris closed).** The buffering loop
  reads an untrusted body to the temp file *before* the upstream write, so it was bounded by neither
  `request_timeout_ms` (which wraps only the upstream write + response head, after buffering) nor the
  connection idle timeout (which never fires on an actively-trickling stream). A slow-trickle client
  (e.g. one byte every few seconds) could therefore hold a connection slot + a growing temp file
  indefinitely. The inbound body read is now bounded by **two** per-upstream timeouts, defaulted so
  the attack is closed out of the box: a **read-idle** timeout (`buffer_read_timeout_ms`, default
  **30 s**) on each inbound read, and a **whole-phase wall-clock budget** (`buffer_total_timeout_ms`,
  default **120 s**) over the entire buffering phase — the backstop the per-read timeout cannot
  provide against a trickle that never idles. On either, buffering aborts with `408 Request Timeout`,
  dropping the temp file and releasing the slot; `408` is a 4xx, so passive health never ejects the
  (healthy) backend for a client-side stall. Covers both the HTTP/2 and inbound-chunked paths (one
  buffering loop). Config validation refuses either timeout without `buffer_requests`, and a zero
  value; set them via `boatramp gateway upstream add --buffer-requests [--buffer-read-timeout-ms N]
  [--buffer-total-timeout-ms N]`. A normal fast/large upload completes well within the bounds and is
  unaffected.
- **Direct-S3 blob-upload STS write path now anchors on the resolved site, not the workload name
  (HIGH — tenancy / `Site·Write` write-side bypass).** The explicit-site targeting above fixed the
  HMAC blob shim's read/write resolution (`BlobShimResolver::scope`), but the **direct-S3 STS mint**
  path (`contribute_blob_sts`, injected as `AWS_*` credentials for an off-the-shelf S3 client) was a
  *separate* derivation that still hardcoded the mint scope's site to the **workload name**. The
  minted write credential therefore anchored at `hblob/{project}/{workload}/{container}/`, ignoring
  `binding.site` and the `_compute` default — reviving the exact name-match coupling on the **write**
  side: (1) a no-site `blob` binding on a workload *named after a site* minted an **ungated write
  credential to that site's real tape** (the `Site·Write` set-time gate only fires for an explicit
  `binding.site`), and (2) an explicit `@site` share minted creds anchored at the workload name rather
  than the authorized site, so the gated share was non-functional over the S3 client. Both stayed
  **within the workload's own project** (not cross-tenant). The STS mint is now anchored on the SAME
  resolved `BlobScope` the HMAC path uses: an explicit-site binding mints for `MintScope.site =
  binding.site` (the resource prefix `keypath::container_prefix` composes is pinned byte-identical to
  the HMAC `site_prefix` + container, failing closed to the HMAC shim on any divergence), and a
  **no-site binding skips the direct-S3 mint entirely** — its private two-segment
  `hblob/{project}/_compute/{workload}/` namespace has no single-segment site tape to mint into, and
  the HMAC shim already provides its full confined R/W, so no S3 write credential to any site tape is
  issued. Only a `blob-upload`-enabled build with a wired cloud STS minter was affected.

## [0.72.0] — 2026-11-24

### Fixed

- **`rls_session` adoption on an already-provisioned managed Postgres (data-safety / tenancy).**
  Turning `rls_session` **on** for a managed Postgres that was already provisioned *without* it (a
  database first created under an earlier version, then re-`apply`d with `rls_session: true`) failed
  closed: the non-superuser **app role** the runtime must be served as was never created. Flipping the
  flag does not change the container launch spec, so the DB replica is never relaunched and never
  re-enters `Starting`, and the one-shot post-ready provisioning pass that creates the app role never
  re-ran — the serving path then routed to an absent role and failed closed indefinitely (a k8s pod
  rollout does not reset the observed `Provisioned`). The reconcile now **detects** this on an
  already-`Provisioned` replica (a read-only probe, scoped to the `rls_session` + Postgres
  superuser-owned cell whose app role is missing) and **re-runs the idempotent provisioning in place**
  to create the app role — connecting as the bootstrap superuser on the **same data volume**, never
  destroying/recreating the volume and never rotating the base credential. Adoption now "just works"
  on the next reconcile with no restart. Fail-closed is preserved: the binding still refuses to serve
  as a superuser / `BYPASSRLS` while `rls_session` is on, and never serves before the app role exists.

### Security

- **`REVOKE CONNECT` on the shared server's own init database (Shared+default RLS review INFO-1).**
  Every per-tenant NON-default `Shared` database is provisioned with `REVOKE CONNECT … FROM PUBLIC`
  + an explicit per-role `GRANT CONNECT`, so a stray cluster role can never reach it. The shared
  server's OWN default database, however, is created by the container image's `initdb`, which leaves
  Postgres's default everyone-in-`PUBLIC`-can-connect grant in place — so a per-tenant cluster role
  minted for some *other* tenant could `CONNECT` to the default database (it reads nothing there —
  no table grants, RLS binds the non-superuser app role, and PG ≥ 15 ships no `PUBLIC` `CREATE` on
  schema `public` — so this was defense-in-depth, not a live leak). The shared-server reconcile's
  post-ready pass now runs the same lockdown on the default database: it re-admits the bootstrap
  superuser (and, when the cell opts into `rls_session`, the STABLE non-superuser app role), then
  `REVOKE CONNECT … FROM PUBLIC`. Idempotent (re-asserted every reconcile), data-safe (pure CONNECT
  privilege tightening — no data, schema, or ownership change), and Postgres-only (MySQL has no
  cluster-wide `PUBLIC` connect default to strip). A live-gated mutation test proves a stray role
  can connect before the lockdown but not after, while the superuser and the rls app role keep
  connecting across an idempotent re-run.

### Added

- **Cross-node scale-to-zero for native container (CRIU) workloads (U14 follow-up).** A parked
  container can now wake on a node that never ran it, reaching parity with the microVM backend
  (which has had cross-node scale-to-zero since U14). On a cross-node wake the resume node
  **re-materializes the container's root filesystem** from its content-addressed source —
  re-staging the tar rootfs blob, or re-pulling + overlaying the digest-pinned image — into the
  exact path the CRIU restore expects, *before* restoring the checkpoint, the same way a microVM
  re-materializes its content-addressed kernel/rootfs blobs. The exported CRIU checkpoint rides the
  same tenant-scoped snapshot store U14 added (a per-project `csnap/<project>/…` key on the
  project's own backend, an authenticated-integrity seal verified fail-closed on import, and an
  import byte-cap), so a node can only ever fetch its own tenant's snapshot and rootfs inputs.
  - **Boundary (surfaced, not forced).** A container is cross-node-capable only when its rootfs is
    deterministically re-materializable offline and it carries no node-local-only state: the source
    is a **tar blob** or a **digest-pinned image** (`…@sha256:…`), and the workload declares **no
    persistent volume**. A mutable-tag image (not content-addressed) or a volume-bearing workload
    (node-local data) stays **same-node**, exactly as before — it still parks and wakes on its home
    node, just isn't re-placed elsewhere.
  - **Fail-closed.** A failed re-materialization or CRIU restore on the resume node drops the parked
    record and cold-starts the replica cleanly on the next reconcile — never a partial or wrong
    container.

## [0.71.0] — 2026-11-23

### Breaking

- **`#[non_exhaustive]` audit of the published compute/config library types (U26 follow-through,
  #12).** Continuing the v0.69.0 work that sealed `ComputeSpec` / `ComputeBinding` / `VolumeRef` /
  `BackendKind`, the next tranche of growable public types in `boatramp-types` / `boatramp-core` /
  `boatramp-cwt` are now `#[non_exhaustive]` with an additive constructor/builder, so a later
  field/variant is a non-breaking change for the peers (uchron, luigi, mailroom) that build against
  the published crates. **Downstream crates that constructed these with a struct literal, or matched
  the enum exhaustively, must migrate** (pre-1.0, called out here per the format note above):
  - `boatramp_types::compute::PlacementConstraints` — construct via
    `PlacementConstraints::new().with_regions(..).with_labels(..)` instead of a struct literal.
  - `boatramp_types::compute::PostLaunchAction` (enum) — a `match` on it now needs a `_` arm; the
    runtime fails an action kind it does not understand, fail-closed (a newer-client spec on an older
    node surfaces as a provisioning failure, never a silent skip).
  - `boatramp_types::compute::ReadinessGate` — construct via
    `ReadinessGate::new().with_answerability(..)/.with_routing(..)/.with_migration(..)`.
  - `boatramp_types::daemon_config::ComputeDefaults` — construct via
    `ComputeDefaults::new().with_vcpus(..)/.with_mem_mib(..)/.with_default_kernel(..)`.
  - `boatramp_core::compute::PlacementExplain` / `BackendCandidate` and
    `boatramp_cwt::CredentialChain` are library **outputs** (the engine builds them; consumers only
    read their fields), so sealing them is additive — no constructor is needed and only a downstream
    that *destructured* one exhaustively (none in-tree) is affected.

- **`#[non_exhaustive]` + builder seal of the compute-backend return/input family and the client DB
  struct (owner-approved follow-up to the audit above).** The wide-blast-radius surfaces the audit
  deferred are now sealed, each with an additive constructor/builder whose defaults preserve PRIOR
  behavior (a consumer that omits a new field gets exactly the pre-field semantics). **Every backend
  impl and in-tree construction site migrated to the constructors/builders** (pre-1.0; downstream
  `uchron` / `luigi` that construct these — or match `Artifact` exhaustively — must migrate the same
  way):
  - `boatramp_core::compute::Capabilities` — `Capabilities::new(isolation)` + `with_scale_to_zero` /
    `with_persistent_volumes` / `with_max_vcpus` / `with_max_mem_mib` / `with_preemptible`. Every
    optional axis defaults to the conservative pre-field value (not preemptible, no
    scale-to-zero/volumes, unbounded); `isolation` is a required constructor arg (no safe default).
  - `boatramp_core::compute::SourceSupport` — `SourceSupport::new(accepted_sources)` +
    `with_private_registry_credential` (default `false`, fail-closed) / `with_primary_source`
    (default `None`). `SourceSupport::any()` is unchanged (reseated onto the builder).
  - `boatramp_core::compute::LaunchRequest` — `LaunchRequest::new(project, workload, replica, spec,
    artifact)` + `with_redaction` (default empty set) / `with_priority_class` (default `None`).
  - `boatramp_core::compute::Snapshot` — `Snapshot::new(project, workload, replica, data_ref)` +
    `with_exported` (default `false` = the pre-U14 home-node-only confinement).
  - `boatramp_core::compute::InstanceHandle` / `Endpoint` / `Instance` / `ExecOutput` /
    `SnapshotArtifact` — `::new(..)` over the current (all-required) fields.
  - `boatramp_core::compute::Artifact` (enum) — a `match` on it now needs a `_` arm; every in-tree
    `materialize`/launch match already carries a fail-closed catch-all, so the seal is
    behavior-neutral in-tree.
  - `boatramp_types::compute::ApplyDatabase` — `ApplyDatabase::new(name, kind)` + a `with_*` setter
    per optional knob; `new(name, kind)` equals deserializing a minimal `{name, kind}` manifest
    (every knob at its serde default = prior behavior).
  - `boatramp_types::authz::Right` / `GrantedRole` / `RightTemplate` — already had constructors
    (`Right::new`; `GrantedRole::global`/`scoped`/`parse`; `RightTemplate::any`/`scoped`/
    `project_wildcard`); now `#[non_exhaustive]` so a future field stays additive (no in-tree site
    used a struct literal, so nothing migrated).

  Deliberately **kept exhaustive (NOT sealed)**, matching the audit's own reasoning: the growable
  enums heavily exhaustively-matched in-tree (`BindingKind`, `RootSource`/`RootSourceKind`,
  `RestartPolicy`, `IsolationRequirement`, `PullPolicy`) and the small closed DB-projection enums
  (`ApplyDatabaseKind`/`Tenant`/`Scope`/`Size`, `ReadinessLevel`, `DbRestartPolicy`) — sealing these
  would force `_` arms across many in-tree matches and erode the compile-time exhaustiveness we rely
  on, for low external payoff (peers construct, rarely match them). The security-control enums
  (`authz::Action`/`Resource`/`TargetKind`/`TargetScope`, `cwt::TokenAlg`/`TokenPublicKey`/
  `LocalSigner`) stay sealed-by-exhaustive-match as a deliberate control (an endpoint can't go
  unclassified, a crypto alg unhandled).

### Added

- **Single-mode RLS opt-in.** `rls_session: true` is now honored for single/default-mode
  managed-Postgres projects (previously only the Shared non-default cell): boatramp provisions a
  stable **non-superuser app role that owns nothing** (the bootstrap superuser still owns the
  schema, sidestepping PG ownership-orphaning) and serves guest connections as that role, so a plain
  `ENABLE ROW LEVEL SECURITY` binds the guest. A broad fail-closed guard — a live
  `rolsuper OR rolbypassrls` probe on the handler path, a static by-name backstop on the DSN
  composition path — refuses to serve any `rls_session` Postgres posture as a superuser/BYPASSRLS
  role. The migration/superuser identity stays off the default guest DSN. Default (un-opted) serving
  is byte-for-byte unchanged; a mutation-proven cross-account live gate is wired into CI.
- **`rls_session` enforcement extended to the Shared+default cell (closes the last silent
  fail-open).** The same non-superuser app-role machinery now covers the Shared+default
  managed-Postgres cell, and the broad fail-closed `rolsuper OR rolbypassrls` guard no longer
  excludes it — so an operator's `rls_session: true` is enforced (or fail-closed refused), never
  silently un-enforced, in **every** posture (single/default, single/non-default, Shared/non-default,
  Shared/default). The internal `single_*` serving/provisioning helpers were renamed to the
  posture-neutral `rls_*`/`rls_cell_*`. Lighthouse-verified live gate.
- **Mutual-RPK TLS + channel-bound tokens (rpk-bootstrap-tls stage 5).** The control-plane RPK-TLS
  listener can now require **mutual** raw-public-key auth and bind a holder (`cnf`) token to its TLS
  channel: the client presents its token's `cnf` key as the RFC 7250 client identity and the server
  asserts the presented key equals the token's `leaf_cnf`, so a stolen token replayed off its
  channel — or a MITM — fails. Additive to the per-request DPoP proof (never replaces it); gated by
  a new tighten-only `require_channel_bound_tokens` posture (off by default); closes the documented
  cross-node DPoP replay window. Stages 1–4 are unchanged when the posture is off.
- **Cross-node scale-to-zero (U14).** A parked compute replica's snapshot is now exported to
  **tenant-scoped Storage** (sealed with an authenticated-integrity envelope over the archive
  digest) so it can wake on a different node, not only the one that parked it: the planner prefers
  the home node and re-places cross-node only when home is gone/full **and** the export succeeded,
  with a clean cold-start fallback. Off by default (`[compute] cross_node_scale_to_zero`); microVM
  workloads get full cross-node, container (CRIU) stays same-node until rootfs re-materialization
  lands. The snapshot store is swept on project teardown and bounded by an import byte cap.
- **Sub-path mounts (`base_path`).** An opt-in additive `base_path` on a deploy config serves an app
  under a path prefix (e.g. `/myapp`) instead of only at the site root; the mount is stripped before
  app-internal routing and re-added on server-generated redirects, mirrored on the Cloudflare edge.
  The operator gateway tier (routes + reserved paths) is judged on the **full external path**, so a
  tenant `base_path` can never shadow an operator-reserved route (an overlapping operator route
  wins; a disjoint one 404s on that based deploy — fail-closed).
- **`boatramp config set` refuses a posture-invalid write at set time.** A `config set` that would
  loosen a tighten-only posture knob or exceed a posture-derived ceiling is now refused client-side
  with an explanatory error **before** the request, instead of surfacing as a bare server `400`. The
  posture ceilings are advertised by the admin-gated `GET /api/daemon/config`; the server remains
  authoritative (validate-before-commit retained as defense in depth).
- **`brt_` token prefix.** Freshly minted plain tokens now carry a `brt_` transport prefix (appended
  after signing, outside the signed bytes); verification is lenient — the prefix is stripped before
  decode — so legacy prefix-less tokens still verify unchanged.
- **Testable control-plane library seam (node-library N3/N4).** The reconcile `trait ControlPlane`
  and the apply driver (helper sequencing + dry-run plan assembly) moved out of the CLI binary into
  `boatramp_node::reconcile`, so the ordering contract (config-before-activate; tenancy/databases
  before sites; deferred compose after functions) is now covered by mock-driven library tests. CLI
  behavior is byte-for-byte unchanged.
- **Shared `KvStore` conformance for SlateDB + Cloudflare-KV, plus snapshot drift-guards.** The
  SlateDB backend now runs the shared `KvStore` conformance suite at the merge gate (Cloudflare-KV
  as a credentialed, `#[ignore]`-gated capability marker); new `insta` snapshot tests pin the MCP
  tool-schema and the on-disk/API config serialization against silent drift.

### Security

- **OCI pull disk-fill bounds (#11a).** On top of v0.70.0's compressed-download caps, layer unpack
  is now bounded against **decompressed** size (a gzip zip-bomb aborts fail-closed before filling
  the node disk — per-layer and whole-rootfs ceilings), against **hard-link copy amplification** (the
  `fs::copy` fallback's bytes are charged against the same decompressed budget), and against
  **inode exhaustion** (a `max_tar_entries` cap). All operator-configurable under
  `[compute].registry_pull_limits`.
- **Image pull decoupled from the serial reconcile (#11b).** A slow or large image pull no longer
  blocks the reconcile of every other workload on a node: each workload's pull runs as a background
  task the reconcile polls, and the launch side-effects (dynamic DB credential mint, shim-token
  registration, privilege) now run only **after** the pull is ready — which also removes a
  pre-existing leak where the old inline path minted a fresh credential/token on every in-flight or
  failed tick. Same-content stagers are serialized by a per-content lock (the content cache is
  public-images-only; per-project pull-auth is unchanged).

### Changed

- **Default managed-compute kernel bumped to the signed v0.3.0 vmlinux (6.12 LTS, Landlock ABI
  ≥5).** The built-in per-arch content-hash trust anchor now pins the 6.12 kernel (verified
  end-to-end against the unchanged built-in signing pubkey); an operator pinning an older kernel can
  extend `kernel_allowed_hashes` in their own config.

## [0.70.0] — 2026-11-22

### Added

- **`boatramp config convert <file> --to <ron|json>` — convert a config FILE between RON and
  JSON.** Works for BOTH config kinds (the node daemon config `boatramp.cfg` and the project config
  `project.cfg`). It reuses the one existing config parser — RON ⇒ `ron`, JSON ⇒ `serde_json`, both
  decoding into the SAME typed structs — and re-serializes the parsed value in the target format
  (`ron` pretty / `serde_json` pretty), so there is no second parser. The source format is
  auto-detected by extension (`.json` ⇒ JSON, else RON; override with `--from`) and the kind by
  filename/content (`boatramp.cfg` ⇒ node, `project.cfg` ⇒ project, else inferred from the top-level
  keys; override with `--kind`). It is **lossless at the typed level** — RON→JSON→RON and
  JSON→RON→JSON preserve the config value — but it converts the config **value**, so source comments
  and formatting are dropped. Purely client-side; the converted document is printed to stdout.
- **`boatramp config diff <a> <b>` — semantic config diff + a CI drift-lint.** Both files are parsed
  into the same typed config and the typed values compared, so a pure RON-vs-JSON **format**
  difference reports **no** diff — only real value/topology changes do. Each file may be in either
  format and of either kind (node or project; the two must match). `--exit-code` turns it into a
  fail-closed drift-lint that exits non-zero when the configs differ (after printing the diff, like
  `git diff --exit-code`), so `config diff --exit-code prod.json dev.json` can gate CI on topology
  drift. `--topology` narrows the comparison to the deployment topology (routes, handler↔component
  bindings, functions, consumer topics, and the `imports`/`invoke_targets` capability grants),
  dropping the dev/prod expected-to-differ set — the per-route `tenancy`/`token_claims` block,
  domains, and the project's publish target (`PLAN-dev-prod-manifest-overlay`). Both renderings honor
  `--output-format` (human text or JSON).
- **Compute workload scheduling priority + a tenancy-safe preemption engine.** A two-axis
  `Priority { class, rank, min_available }` on the MUTABLE `ComputeWorkload` (never the
  content-addressed spec, so a reprioritize is a pointer update) with an operator class catalog
  (`system`/`standard`/`spot`, tiers + preemption modes) and a per-project `priority_ceiling`
  (default `standard`) enforced fail-closed at `compute set`. The reconcile placement sort becomes
  the global comparator `operator_tier DESC → project → rank DESC → name` (because `project`
  outranks `rank`, a tenant's rank can never leapfrog another project), and a pure
  `plan_preemptions` engine evicts lower-priority replicas under real contention — same-project
  higher-rank, or cross-project only for a `CrossTenantOptIn` strictly-higher tier (two `standard`
  tenants never preempt) — with dry-run-before-evict strict improvement, Park (snapshot→zero) vs
  Drain dispositions, `min_available` floors (hard same-tier, advisory to a higher tier) and an
  anti-thrash cooldown. A reconcile-time ceiling CLAMP neutralizes a stored over-ceiling class at
  placement + preemption time, completing the revocation the write-time gate alone cannot. Scoped
  by a new `Capabilities::preemptible` gate (vmm/container/docker/vz true; cloudflare/kubernetes
  delegated — for k8s the tier maps to a native `PriorityClass`). Surfaced via `compute status`
  (PRI/REASON columns, tenant-redacted preemptor attribution), `compute events`, `compute get`, and
  a `compute set --dry-run` blast-radius preview. Defaults omit from the wire, so existing workloads
  deserialize to `standard`/rank-0 with zero churn/eviction on upgrade (schema stays v1).
- **Anycast-VIP support (PLAN-anycast).** Drain-aware `/readyz` (flips to 503 on SIGTERM/Ctrl-C for
  a configurable `drain_delay`, default 5s, `--drain-delay` / `[serve] drain_delay_secs`, while
  `/healthz` stays 200) so an Anycast/ECMP load balancer withdraws a node before it stops accepting
  — closing the rolling-restart connection blip; routable QUIC Connection IDs (`--anycast-node-id`
  encodes the node id in byte 0 of every CID for a CID-steering L4 LB; `--http3-advertise false`
  keeps clients on H2/TCP behind a plain VIP; a node with no id keeps quinn's random CIDs,
  unchanged); a startup self-check warning on Anycast-unsafe config (node-local fs blobs, per-node
  rate limiting, H3 advertised without a node id); and an "Expose a cluster behind an Anycast VIP"
  how-to.
- **Two-tier System-Admin opt-out for guest-log secret redaction (PLAN-guest-log-secret-redaction).**
  On top of v0.64.0's on-by-default redaction: a node-global `[compute].redact_guest_log_secrets`
  (default on), a node-global admission gate `[compute].allow_per_project_redaction_override`
  (default off), and a System-Admin per-project opt-out
  (`/api/compute/log-redaction/{project}`, set/get/clear) honored ONLY when the node admits
  overrides. A per-project opt-out can only ever DISABLE redaction (never re-enable past a
  node-global off) and only for that one project's workloads. The decision composes in ONE place
  (`boatramp_guestlog::should_redact`), which both the native-container and docker backends gate
  `build_log_redactor` on. Fail-secure: the admission gate defaults off, and a per-project read
  error leaves redaction on and never holds placement.
- **ACME capability requests U19–U22 (`boatramp-acme`).** U19: a caller-selectable rustls crypto
  provider (`CryptoProviderChoice` + `install_crypto_provider`) installed before instant-acme's
  no-arg `ClientConfig::builder()` runs, fixing the panic when a process links both `ring` and
  `aws-lc-rs`. U20: multiple TXT records per name (`DnsProvider::upsert_txt_set`) so a wildcard+apex
  order's two `_acme-challenge` values coexist instead of racing one to `invalid` (Cloudflare +
  manual providers converge the RRset; multi-value refused with a typed error, never a silent
  drop). U21: a typed `AcmeError::RateLimited { retry_after, detail }` parsed from the ACME
  `rateLimited` problem. U22: the propagation self-check resolver no longer caches
  (`cache_size = 0`), so a freshly-published TXT is never masked by a cached negative.
- **RFC 2136 dynamic-DNS provider for self-hosted authoritative nameservers (BIND/PowerDNS/Knot).**
  An 11th `DnsProvider` speaking the DNS-wire dynamic-UPDATE protocol with RFC 8945 TSIG signing
  over `hickory-proto` (already in-tree — adds NO new crate, only its `dnssec-ring` feature; the
  UDP/TCP transport is hand-rolled over tokio, no async-client/rustls stack). Additive TXT upsert
  (coexisting wildcard+apex values; a duplicate add is a protocol no-op, so retries are idempotent),
  atomic A/AAAA/CNAME replace, idempotent delete. The TSIG secret is a credential (env
  `RFC2136_TSIG_SECRET` or a sealed/`env:` ref, never a manifest literal, never logged); an owner
  outside the configured zone is refused before any packet leaves the host. Wired into
  `dns --provider rfc2136`, `serve --acme-dns-provider rfc2136`, and the `[serve.dns_providers]`
  multi-zone registry.
- **HTTP body streaming (U27–U29, `boatramp-http`).** U27: h2 request bodies stream to the handler
  as DATA frames arrive (the concurrent mux no longer buffers to END_STREAM), mirroring h1/h3 —
  receive flow control, the request-body cap and content-length validation preserved and now
  feeding a `BodyError` on a truncated/malformed body. U28: the h1 loop stops draining an abandoned
  request body once a closing response is written (e.g. an early 413) instead of reading a large
  rejected upload in full (a keep-alive response still drains to keep the pipeline framed). U29: a
  declared-length streaming body (`Body::StreamSized`) framed with `Content-Length` (h1 raw, not
  chunked, force-closing on over/under-run; h2 via header), and the proxy stops stripping an
  upstream `Content-Length` — so a proxied known-length download keeps its length (client progress +
  range) instead of being forced to chunked.
- **OCI registry-pull bounds (U30/U31).** U30: operator-tunable `[compute].registry_pull_timeouts`
  (`connect_secs`/`read_secs`/`response_secs`, node config, never guest-influenced) so a registry
  that accepts the connection then never answers can no longer hold a pull — and, because reconcile
  is serial across all projects, every tenant's launches behind it — open forever. U31: a hostname
  registry resolving to a non-global address now surfaces a typed `ScreenRefusal` carrying the
  `[compute].allow_private_registries` hint instead of reqwest's opaque transport error (the
  node-resolved IP is withheld from the tenant-facing message to deny a DNS→IP reconnaissance
  oracle; it is persisted to `LaunchFailed.reason` for `compute status`).
- **Operator-configurable bin-packing reservation floor.** `[compute].unresolved_reservation_vcpus`
  / `_mib` override the conservative reservation the cumulative pre-pass charges a still-running
  replica whose own launched spec AND its workload's active spec are both unresolvable (was a
  hardcoded 1 vCPU + 1 GiB); unset keeps the built-in default exactly. Operator-scope (System-Admin,
  node-side), never tenant-settable.
- **Per-call `Limits` override on the world-lane `call_export` (authz follow-up).** A handler
  invocation can carry a per-call resource-limit override, with the load-bearing per-request Cedar
  schema check locked by a regression test.

### Changed

- **Single per-workload reconcile fetch (bin-packing follow-up).** The bin-packing pre-pass, the
  per-workload planning loop, and the new preemption pass share ONE `get_compute_spec` +
  `list_replica_states` read per workload per tick instead of two — output-identical (the pre-pass
  is read-only and the planning loop only ever writes the CURRENT workload's own replica states;
  specs are immutable, content-addressed), proven by a counting-store test (N reads, not 2N).

### Security

- **h2 receive backpressure for the mux request-body path** (Security HIGH, folds into U27): the
  streaming request-body reader honors receive flow control so a client cannot force unbounded
  buffering while uploading.
- **OCI pull slow-drip + unbounded-allocation hardening** (Security HIGH + LOW×2): an overall
  per-pull wall-clock deadline (`[compute].registry_pull_timeouts.overall_pull_secs`, default 600s)
  bounds a slow-drip that beats the per-chunk idle timeout, and each layer streams to disk with a
  byte cap enforced DURING the read (`[compute].registry_pull_limits` `max_layer_bytes` 10 GiB /
  `max_image_bytes` 20 GiB defaults, config/manifest reads capped the same way) so node memory is
  O(one chunk) instead of the whole blob + all layers — both vectors amplified because the pull
  runs on the serial reconcile critical path.
- **Anycast cluster TLS + Connection-ID hardening** (Security review): TLS-ALPN-01 (`--tls acme`)
  is refused in a clustered posture at startup (the validation connection can land on any node;
  steer to `--tls acme-dns` / the cluster cert store), and QUIC Connection-ID generation is
  fail-closed on a CSPRNG.
- **ACME Cloudflare TXT converge scoped to own-created records** (+ empty-set and `Retry-After`
  absolute-year handling), and **RFC 2136 UPDATE replies are TSIG-authenticated**, not just the
  request (reply-auth F1).

## [0.69.1] — 2026-11-21

### Fixed

- **`computeShimUrls` turnkey networking now works on a docker-only node (no `compute = true`).**
  The NixOS module's compute-shim env (`BOATRAMP_COMPUTE_*_SHIM_URL`) and the derived firewall
  admit rule were gated on `services.boatramp.compute = true` — but that flag exists only to relax
  the systemd sandbox for the **native** container/microVM backends (ambient `CAP_SYS_ADMIN`/etc.,
  `/dev/kvm`, namespace/mount relaxations). The **docker** backend needs none of that relaxation,
  so a docker-only node that set `computeShimUrls` (leaving `compute = false`, as it should) got no
  shim env and no firewall opening — the whole turnkey-networking feature was silently inert for it.
  The shim env and the shim-port firewall rule are now driven by
  `computeShimUrls`/`computeShimPorts`/`computeTrustBridges` **independently of `compute`**, so a
  docker-only node gets its shims configured and its boatramp bridges admitted while keeping the
  tight sandbox. Everything genuinely native-backend-only — the ambient/bounding caps, the
  `/dev/kvm`+`/dev/net/tun` `DeviceAllow`, and the `PrivateDevices`/`RestrictNamespaces`/`AF_NETLINK`
  relaxations — stays gated on `compute` and is unchanged. The firewall rule itself is **unchanged**
  (still interface-scoped to `br-boatramp` + the per-project docker `boatramp-*` bridges and
  port-scoped to the shim ports; off-node stays default-DROP) — only *when* it is installed changed.
  On a docker-only node `br-boatramp` does not exist and that arm of the rule harmlessly never
  matches. No new off-node exposure. (nix-module only; no Rust/behavioral change.)

## [0.69.0] — 2026-11-21

Four fixes reported by the uchron team integrating boatramp 0.67.0 — native-container
backend defects, an over-strict registry SSRF screen, and a published-crate API-hygiene miss
— plus a docs callout.

### Breaking

- **Published compute lib types are now `#[non_exhaustive]`, with constructors/builders.** The
  growth-prone public structs peers (uchron, luigi) build against —
  [`ComputeSpec`](https://docs.rs/boatramp-types) + [`ComputeBinding`] + [`VolumeRef`] in
  `boatramp-types`, and [`BackendKind`] in `boatramp-core` — are now `#[non_exhaustive]`, so a
  field or variant added in a later release is a non-breaking change (v0.67.0's
  `ComputeSpec.require_backend` addition broke uchron's struct-literal build — U26). Adding
  `#[non_exhaustive]` is itself a one-time breaking change: **a downstream struct literal
  (`ComputeSpec { … }`) no longer compiles**. Use the new ergonomic constructors instead, which
  never need a literal and stay source-stable across field adds:
  - `ComputeSpec::builder(root, vcpus, mem_mib, port)` → a fluent `ComputeSpecBuilder` with a
    `.with_*`-style setter per optional field and `.build()`.
  - `ComputeBinding::new(kind)` with `.with_name(…)` / `.with_url_env(…)` /
    `.with_migration_url_env(…)`.
  - `VolumeRef::new(mount, name, size_mib)`.
  - `BackendKind::new(id, isolation)` with `.with_persistent_volumes(…)` /
    `.with_scale_to_zero(…)` / `.with_accepted_sources(…)` /
    `.with_private_registry_credential(…)` / `.with_primary_source(…)`.

### Added

- **Operator allow-list opt-in for private/internal registries
  (`[compute].allow_private_registries`).** The v0.66.1 registry SSRF hardening refused EVERY
  non-globally-routable pull target with no override, so an operator's in-house registry on a
  private network (RFC-1918 / ULA / CGNAT) could not be used (U25). An operator can now exempt
  NAMED private registries — exact `hosts` and/or `cidrs` — while the screen stays
  **block-by-default** (an unset/empty allow-list refuses every non-global address, exactly as
  before) and cloud instance-metadata endpoints (`169.254.169.254` and the whole link-local
  range, Alibaba `100.100.100.200`, AWS IMDSv6 `fd00:ec2::254`) stay **always blocked** even if a
  broad CIDR would contain them. Operator config only (System·Admin, node-side — never
  influenced by a tenant's image reference); a malformed CIDR fails config load closed. A `cidrs`
  entry is coarse (any name resolving into the range becomes reachable); prefer an exact `hosts`
  entry or the narrowest CIDR. See
  [Run a container or microVM](https://boatramp.dev/how-to/compute.html).

### Fixed

- **Native-container entrypoint resolves against the CONTAINER's `PATH`, not the worker's host
  `PATH`** (U23). A bare (non-absolute) entrypoint was resolved by glibc `execvpe`, whose `PATH`
  search reads the worker PROCESS's environment (`getenv("PATH")`), IGNORING the `PATH` in the
  env it is handed — so on a host whose `PATH` lacks `/bin` (e.g. NixOS) a bare `sh` / `pg_dump`
  failed with `ENOENT`. The worker now searches the container's own `PATH` (the image/spec
  `PATH`, else the OCI runtime-spec default) and `execve`s the resolved absolute path. An
  absolute-path entrypoint is unchanged.
- **The image config's `Env` and `WorkingDir` now apply on the native-container LAUNCH path**
  (U24), not only the one-shot ephemeral path. A long-running `RootSource::Image` workload now
  starts with the image's `PATH`/env (the spec's own env winning on conflict) and `WorkingDir`,
  through a single shared `SandboxPlan::apply_image_config` seam both paths call — so a stock
  image's bare entrypoint resolves (pairs with U23) and its working directory is honored.

### Security

- **Registry SSRF screen: closed a parser-differential bypass (HIGH).** The OCI pull screen
  introduced in v0.66.1 validated the registry/realm host with Rust's strict IP parser, but the HTTP
  client decodes non-canonical IPv4 literals (hex `0xa9fea9fe`, decimal `2852039166`, octal
  `0251.0376.0251.0376`, short/overflow forms) per the WHATWG URL rules — so a tenant image reference
  whose registry host was such a literal could be dialed directly, past both the literal screen and the
  screening resolver, reaching internal/non-global addresses including cloud instance metadata
  (present in v0.66.1–v0.68.1; mitigated in practice by the hard-forced `https://` scheme, since cloud
  IMDS is HTTP-only). The screen now normalizes the host the same way the client resolves it (screens
  `url::Host` at every pull entry point and the token-realm path) and fails closed on an unparseable
  host, so non-canonical literals are decoded and refused through the un-exemptable metadata gate.

### Documentation

- Document that the **microVM (`firecracker`/VMM) backend hard-requires `nft`** under every
  posture — beyond the multi-tenant anti-spoof filter, it builds guest egress NAT with `nft`, so
  a microVM has no outbound connectivity without it even on a single-tenant/dev node.

## [0.68.1] — 2026-11-21


### Fixed

- **Docker compute: a legacy per-project network migrates to the scoped bridge on relaunch.** v0.68.0
  pins each per-project docker network's Linux bridge to a scoped `boatramp-<hash>` name so the NixOS
  compute-firewall can admit the shim ports on it, but the name applies only at network CREATE — a
  network left over from before the upgrade kept its old unscoped `br-<hash>` bridge, which the firewall
  does not match, and `stop()`'s best-effort reap raced the reconcile relaunch so a plain `compute
  restart` re-used the stale network. `ensure_project_network` now inspects the existing network and,
  when it is on a non-scoped bridge **and has no attached containers**, removes and recreates it with the
  scoped bridge (same name, same per-project isolation labels) — so a `compute restart` of a project's
  last workload migrates it automatically. A network with a live attached container is never torn down
  (guarded on an explicitly-empty container set, with docker's own refusal to delete a network with
  active endpoints as the backstop); a multi-workload project migrates once its workloads are cycled.

## [0.68.0] — 2026-11-20

### Added

- **Turnkey, firewall-coherent compute networking (docker + native container).** `--bind
  blob/messaging/sql/kv` compute workloads are now reachable on a default-firewall NixOS host
  without the operator hand-wiring per-bridge gateway IPs or `trustedInterfaces`:
  - **Docker shim reachability.** The docker backend runs each workload on a per-project bridge, so a
    shim bound on the host loopback is the container's OWN loopback and there is no single gateway to
    pin into every guest. At launch the backend now adds `host.docker.internal:host-gateway` to the
    container and rewrites any bind-local shim URL (loopback / `0.0.0.0` / `localhost`) to
    `http://host.docker.internal:<port>` — one stable name that resolves to the host from ANY
    per-project bridge. A URL that already names a routable host (the host-gateway IP, a managed-DB
    DNS alias, an external endpoint) is left untouched.
  - **Scoped docker bridge name.** Per-project docker networks now pin their Linux bridge interface to
    a boatramp-scoped, deterministic `boatramp-<hash>` name (≤ 15 bytes) via the
    `com.docker.network.bridge.name` driver-opt, so the firewall can trust a boatramp prefix instead
    of the broad `br-+`.
  - **NixOS firewall.** `services.boatramp.compute = true` now also opens the firewall for the
    compute-shim data plane on the boatramp compute bridges ONLY (`br-boatramp` +
    `boatramp-*`), across both the iptables and nftables backends. New
    `services.boatramp.computeShimUrls` is the single source for the shim URLs — fed to the server as
    `BOATRAMP_COMPUTE_*_SHIM_URL` AND parsed for the `:port` the firewall opens, so the least-privilege
    (shim-ports-only) rule is the default and the operator needn't hand-list ports.
    `computeShimPorts` adds extra ports; `computeTrustBridges` opts out to trusting the whole
    (boatramp-scoped) interface. The shims stay unreachable off-node (bound host-internal; the
    firewall admits only traffic arriving on a boatramp bridge).

### Upgrade notes

- **Cycle docker compute workloads after upgrading.** The scoped docker bridge name applies only at
  network CREATE — a pre-existing `boatramp-net-<project>` keeps docker's old `br-<hash>` bridge, which
  the new firewall rule does NOT match, so that workload's shim traffic is DROPped (fail-closed) until
  its per-project network is recreated. After upgrading, redeploy/cycle docker compute workloads (stop
  the last replica of each project so the network is GC'd, then relaunch) so their networks recreate
  with the scoped bridge name. Native-container/firecracker (`br-boatramp`) is unaffected.

## [0.67.0] — 2026-11-20

### Added

- **Operator and tenant control over compute backend selection.** Building on v0.66.2's
  capability-aware scheduler, backend selection is now policy-driven through one matcher (backend
  capabilities ⋈ workload requirements ⋈ policy):
  - **Operator policy** at NODE scope (`[compute.policy]` in the config) and PER-PROJECT scope
    (System·Admin; `PUT/GET/DELETE /api/compute/policy/{project}`): `allow` (allowlist — only these
    backends may run compute in scope), `forbid` (denylist), and `prefer` (a soft default affinity).
    Node and per-project policy compose by intersecting `allow`s and unioning `forbid`s, and a
    per-project record can only NARROW the node's bounds — it carries no isolation field, so it can
    never relax the node's posture. This makes e.g. "docker-only on this node" a declared, reversible
    config instead of an out-of-band workaround.
  - **Tenant policy** per workload: `compute set --prefer-backend <id>` (soft) and
    `--require-backend <id>` (hard — the workload is left legibly unscheduled if that backend is not
    eligible). A tenant choice is honored only WITHIN the operator's bounds and the capability floor:
    it can never escape an operator `forbid` or the isolation posture.
  - **Placement legibility:** `compute get` now reports, per candidate backend, whether it was
    eligible and (if not) why — forbidden by node/project policy, can't run the source kind, no
    credential for a private image, insufficient isolation, or no capacity — and a no-placement
    surfaces that reason rather than a bare stuck-at-0.
  Fail-closed throughout: no capable/permitted backend ⇒ the workload is left unscheduled (never
  crash-looped onto an incapable one), and a per-project-policy store-read error HOLDS new placement
  (without tearing down running replicas) rather than silently reverting to a more-permissive bound.
  No policy configured = the prior all-capable behavior, with v0.66.2's capability floor underneath.
  (Design: `PLAN-backend-policy-dx`.)

## [0.66.2] — 2026-11-20

### Fixed

- **Compute scheduler no longer selects a backend that can't run the workload** (hotfix for a
  v0.66.1 regression). v0.66.1 made the native `container` compute backend available on nodes where
  it previously was not (the NixOS compute-caps fix), and the scheduler's backend eligibility checked
  isolation / volumes / scale-to-zero but NOT the workload's source kind or its registry credential —
  so with the native `container` backend sorting first, an `image()` workload carrying a `pull_secret`
  (a private-registry image) was handed to the native container backend, which cannot apply a registry
  credential, and crash-looped (`launched=0`, "cannot apply a registry credential"). Backend
  eligibility is now **source- and credential-aware**: each backend advertises which `RootSource` kinds
  it can run (`ComputeBackend::source_support()`) and whether it can apply a private-registry
  credential; a workload places only on a backend that accepts its source kind, and a private
  (`pull_secret`) image places only on a credential-capable backend (docker / cloudflare), never the
  native container or firecracker backends. A default source-affinity tie-break keeps an `image()`
  routing to an image-native backend over the native container backend when both are eligible — so a
  dual-backend node preserves the documented `image()`→docker behavior while a container-only node
  (e.g. a daemonless fly.io guest running a co-located managed database from a public image) still
  places. Fail-closed throughout: a workload with no capable backend is left unscheduled (a legible
  no-placement) rather than crash-looped onto an incapable one.

## [0.66.1] — 2026-11-20

A compute-backend security-hardening release (plus two live-service fixes and a NixOS-module
fix). Every item below was independently security-reviewed; the per-tenant L2 anti-spoof and the
OCI-unpack containment are live-proven on a real kernel. (0.66.0 was tagged but never published —
its release preflight failed on a TOML-formatting check; 0.66.1 is the first published cut of this
slate, adding only that formatting fix.)

### Security

- **OCI image unpack hardened against a tenant-image host escape.** The OCI layer unpack (run in
  the privileged node process, used by both the firecracker `compute build` and native-container
  image staging) now resolves EVERY destination — layer unpack, whiteout delete, hard-link target,
  and the post-unpack init/config/`resolv.conf` writes — through a cross-platform
  `RESOLVE_IN_ROOT`-style containment that follows in-root symlinks (so usrmerge base images still
  work) but contains any escape, closing an arbitrary root-owned host write/delete/read via a
  symlink planted in a tenant image. The registry client now screens the `WWW-Authenticate`
  auth-realm and every redirect hop against an SSRF block-list (loopback / RFC-1918 / link-local
  incl. `169.254.169.254` / CGNAT / ULA / v4-mapped, 6to4, Teredo and v4-compatible IPv6 /
  multicast), https-only, with DNS screened at resolution time so there is no rebind window; and a
  digest-pinned pull now verifies the manifest body (sha256 + sha512, fail-closed on an unknown
  algorithm), not just the layer blobs.
- **Per-tenant L2 anti-spoofing on the shared compute bridge.** Both embedded-VMM taps and
  native-container veths now install a per-port nftables filter (pinned MAC + source IP + ARP
  sender IP/HW; non-ARP/IPv4 ethertypes dropped; installed fail-closed BEFORE the port joins the
  bridge), closing cross-tenant ARP / source-IP spoofing. Gated by node security posture: under
  multi-tenant, a node where the filter cannot be installed REFUSES compute launches (fail-closed);
  single-tenant warns and proceeds. The guest MAC is now deterministic and unique per IP.
- **Embedded-VMM lifecycle + secret-handling hardening.** VMM worker processes re-arm a
  parent-death `SIGKILL` after the capability drop; a boot sweep reaps orphaned workers and stale
  taps and reserves in-use IPs before allocating, with a release quarantine on reuse; and the worker
  config (which carries per-binding identity tokens) is delivered over stdin instead of argv, with
  snapshot artifacts written `0600` — so tokens no longer land in host `/proc/<pid>/cmdline` or
  world-readable files.
- **Least-privilege secrets management on the default project.** The bare `/api/secrets` and
  `/api/email` endpoints (the default-project credential surfaces the CLI uses) are now authorized
  by `Secrets` on the default project instead of falling through to node-global `System·Admin`, so a
  `project_admin` can manage the default project's secrets without a node-global `admin` token.

### Fixed

- **Gateway: body-carrying uploads forward correctly.** A client `Content-Length: 0` on a bodied
  request (a docker registry blob-upload finalize `PUT`) is now preserved when forwarding upstream,
  fixing a persistent 502 on `docker push` through the gateway. The gateway also no longer forwards
  `Expect: 100-continue` upstream (it terminates that handshake itself) and skips any interim `1xx`
  on the upstream read, closing a pooled-connection response desync.
- **`project sync` / `clone` survives a severed long transfer.** The long-held `/clone/from`
  transfer now resumes on a transport interruption (e.g. an edge idle-timeout cutting the near-idle
  heartbeat connection) instead of failing the whole multi-GB clone, converging via the existing
  server-side per-blob resumability.
- **NixOS: `services.boatramp.compute = true` can create the compute bridge.** The module now grants
  the ambient `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`/`CAP_SETUID`/`CAP_SETGID` and the `AF_NETLINK` address
  family the non-root, `NoNewPrivileges` service needs to create `br-boatramp` and plumb
  container/VMM networking — previously those caps were only in the bounding set and `AF_NETLINK`
  was absent, so bridge creation silently failed and the container/VMM backends were disabled.

### Changed

- **`boatramp-firecracker` rust-vmm dependencies pinned to exact versions** (`vm-memory`,
  `linux-loader`, `virtio-queue`, `vm-superio`, `vmm-sys-util`, `kvm-bindings`, `kvm-ioctls`) for a
  deterministic, co-embeddable dependency graph.
- **`boatramp-container` exports its re-exec worker** (`SANDBOX_SUBCOMMAND` + `run_sandbox_worker`),
  so an embedder can run the container backend's sandbox worker without copying the handshake —
  matching `boatramp-firecracker`'s `VMM_RUN_SUBCOMMAND`.

### Added

- **Cumulative bin-packing across workloads in the compute reconcile scheduler.** The scheduler
  previously sized each workload's placement against every node's _full advertised_ free capacity
  afresh, so N workloads that each fit a node alone could collectively over-subscribe it. Each
  reconcile pass now seeds one shared remaining-capacity ledger (`NodeCapacities`) — advertised
  capacity minus the reservation of every currently-running replica (a pre-pass, resolving each
  replica's spec by content hash with a conservative never-charge-zero floor for an unresolvable
  one) — and threads it (mutable) through every workload's placement in a deterministic
  `(project, workload)` order, debiting each launch and each scale-to-zero wake. A workload the
  ledger cannot fit is left unscheduled on a stable basis (it does not flap) rather than packed
  onto a full node, and that rejection composes with the placement-observability surfacing above:
  the ledger decides _not placeable_ and the unplaced ordinal is reported through
  `ReconcilePlan::unscheduled` as a "not scheduled: no eligible backend with capacity" entry (never
  silently dropped). A durable `LaunchFailed` marker — recorded `Running` but holding no live
  instance — is excluded from the pre-pass so it neither phantom-occupies its node nor blocks its
  own relaunch.
- **Compute workloads can reuse a locally-loaded image via `compute set --pull-policy`
  (`always` | `if-not-present` | `never`).** The default `always` re-pulls from the registry
  every launch (unchanged behavior). `if-not-present` reuses an image already in the node's
  local store — a `docker load`'d `nix dockerTools` tarball, a `k3d image import`'d image, or a
  cached pull — and pulls only on absence; `never` requires it present already (air-gapped) and
  fails otherwise. Honored on both the docker and Kubernetes backends (on k8s it maps to the
  pod `imagePullPolicy`). **Local-image reuse is a single-tenant-only relaxation**: on a node
  whose image store is shared across tenants, reusing a co-tenant-cached `name:tag`/digest would
  bypass this tenant's registry-auth check and expose tag poisoning, so under the multi-tenant
  posture a non-`always` policy is **refused**. Even single-tenant, reuse is sound only for a
  digest-pinned reference (`repo@sha256:…`); a mutable-tag opt-in is accepted but warns.
- **`compute set --port 0` declares a no-ingress worker.** A pure bus consumer / background
  worker that listens on no port now has a first-class value: `--port 0` publishes no host port
  and the gateway never routes to it (the docker health probe is container-run-state, so such a
  worker still reports healthy). Documented on the flag and in the compute how-to.
- **A `compute set` with a `blob`/`kv` binding now warns when the workload's name matches no
  site in the project.** Such a binding resolves its namespace under the WORKLOAD name as the
  site segment (`hblob/<project>/<workload>/…`), so a worker shares a site's store only when
  named after that site — a misnamed worker silently uses an empty namespace of its own. The
  advisory (and the mutable-tag pull-reuse nudge) is returned in the `PUT /api/compute/:name`
  response and printed by the CLI, not only logged node-side.

- **Silent compute placement/launch failures are now surfaced on the status plane.**
  A replica that could not be scheduled (a capacity/eligibility shortfall) or whose launch
  returned an error previously vanished from `compute status` with zero diagnostics — the blind
  spot behind a multi-hour live incident. Reconcile now reports the unplaced tail per-ordinal
  (with a resource-need reason) instead of silently truncating it: each unplaced ordinal is logged
  as a structured warn and recorded in `report.errors`, firing the aggregated "compute reconcile:
  partial" warning. A launch that errors now persists a durable `Readiness::LaunchFailed { reason }`
  replica record carrying the backend error; `compute status` shows the ordinal + reason (new
  READINESS column) and `db status` reports `launch_failed` + reason instead of "no
  replicas"/pending, while reconcile keeps retrying each tick (a success overwrites the marker) and
  `db ensure --wait` treats `launch_failed` as terminal. `compute get` gains an additive
  `active_spec` summary (image ref/source + pull-secret name) so an operator sees what is pulled and
  with which credential, and an image that resolves to an anonymous pull now warns — scoped to the
  actionable cases (a named `pull_secret` that still resolved to anonymous, or a non-default/private
  registry host) so a routine public `docker.io` pull stays quiet.

### Security

- **`boatramp-cwt` / control-plane tokens: closed a chain-prefix _truncation_ escalation and
  tightened token-kind domain separation.** A presented delegation credential is now verified
  "sealed-or-PoP": the non-proof-of-possession gates (protected previews, `whoami`) require a
  _sealed_ leaf (the terminal block names no further holder, or the root's own key), so a holder of
  an intermediate delegation key can no longer strip the trailing narrowing blocks and present the
  shorter prefix to recover the parent's un-narrowed authority; the caveat-enforcing authz path keeps
  its per-request proof-of-possession of the leaf key. The role verifiers now also enforce the token
  kind on **both** the plain-token path (`cose::verify`) and the chain/role-gate path
  (`verify_credential`/`verify_presented`), so a sealed, root-signed non-role credential — such as a
  node's internal `cluster-write` capability — is no longer accepted as a role credential at any
  control-plane role gate.

### Changed

- **The live documentation site (`docs.boatramp.dev`) is now published automatically by the release
  pipeline, no longer by hand.** A terminal `deploy-docs` job in `.github/workflows/release.yml`
  runs at the end of every `vX.Y.Z` release — after the GitHub Release, the GHCR images, and the
  crates.io publish have all succeeded — and builds the mdBook, then `boatramp sync`s it to the live
  site. It reuses the release's already-built static musl `boatramp` binary (no workspace rebuild)
  and is non-blocking: being a terminal job that runs strictly after the shipping jobs, a docs-deploy
  failure cannot fail or un-ship a release. The same job is re-runnable on demand via the workflow's
  `deploy_docs` dispatch input (with an optional `ref`) for a docs backlog or a re-deploy. The
  publisher token is the `BOATRAMP_TOKEN` repository secret, read by the CLI from the environment on
  the sync step only (never logged). `just deploy-docs` remains as the local/manual escape hatch.

- **The Kubernetes compute backend now sets an explicit `imagePullPolicy` on every launched pod
  container (default `Always`), from the spec's `pull_policy`.** Previously no policy was set, so
  the kube-apiserver's tag-dependent default applied — `Always` for a `:latest` tag but
  `IfNotPresent` for any other tag. A non-`:latest` workload that relied on that implicit
  `IfNotPresent` (e.g. an air-gapped cluster running a pre-`image import`'d tagged image) must now
  pass `compute set --pull-policy if-not-present` explicitly. This is the safe direction (it closes
  the same shared-node-store cross-tenant reuse hazard the docker backend has) and brings the two
  backends to one pull-policy model; local-image reuse is refused under the multi-tenant posture.

- **A holder-bound (`cnf`) or attenuated control-plane token presented WITHOUT a proof-of-possession
  is now rejected (401) at the "any valid token" gates — protected previews and `whoami` — where it
  was previously accepted as a plain bearer.** This closes the truncation vector above and is
  consistent with how the authz path already treats such tokens. Present the sealed delegate (no
  onward `cnf`), or include the per-request `Boatramp-PoP` proof.

### Fixed

- **`db drop database` now reclaims a dedicated (`tenant: single`) managed database's data volume as
  part of the drop, on every compute backend, so a same-name re-provision initializes fresh against
  its new credential.** Previously the drop tore down the container + binding + sealed credential but
  LEFT the workload's data volume behind; re-provisioning a managed Postgres of the same name then
  silently re-attached that stale volume (whose cluster was `initdb`-ed with the OLD credential), so
  the fresh credential never took and every connection failed `password authentication failed … data
  volume was initialized with a different credential`. The Single-tenant drop (the explicit `db drop
  database`, and the project/site delete that tears a tenant down — never a restart/reconcile/heal,
  which reattach the same volume) now stops the container and removes its per-`(project, workload)`
  data volume across BOTH on-node layouts: the FLAT docker named volume / bind dir, and the SCOPED
  native-`container` PGDATA (`<data_dir>/compute/volumes/@<scope>/…`) and the Kubernetes PVC
  (`data-<workload>`). The remote-Docker backend also gained `remove_volume`/`list_volumes` (it had
  neither), so `compute volume rm` and `GET /api/compute/volumes` now work against docker-managed
  volumes; docker refuses to address a native-container `@<scope>` directory when the two backends
  share a `data_dir`.
- **A managed database re-provisioned with a fresh credential is now picked up LIVE by running
  handlers, with no `serve` restart.** The serve process caches a managed `sql` binding's resolved
  backend (with its credential) for the process lifetime; after a `db drop database` + re-create
  minted a new credential, a running handler kept using the stale cached credential and failed auth
  until the serve was restarted. The credential-deleting paths — `db drop database`, the
  `--orphan` drop, AND a project/site delete — now bump a per-`(project, database)` credential epoch
  that the binding caches (the static per-tenant composite cache and the apply-declared resolver
  cache) consult, so the next use after a re-provision (including a same-name project recreate)
  re-resolves and rebuilds against the new credential. The rebuild is atomic (the backend is swapped
  whole under the cache lock) and scoped to exactly the re-provisioned binding.
- **A compute node now advertises its REAL schedulable memory instead of a hardcoded 1 GiB.**
  `[compute].mem_mib = 0` (the default) previously advertised a fixed `1024` MiB to the scheduler
  regardless of the host's actual RAM, so any workload requesting more than 1 GiB (e.g. a docker
  workload with `mem_mib = 2048`) failed the placement fit-check (`node.free_mem_mib >= spec.mem_mib`)
  on EVERY node — even a 64 GiB box — with an opaque placement shortfall. vCPUs were already
  host-detected; only memory was hardcoded. The node now **auto-detects** its memory total (the
  smaller of `/proc/meminfo` `MemTotal` and the process's cgroup limit — cgroup v2 `memory.max`, else
  cgroup v1 — so a containerized node advertises its cgroup ceiling, not the whole host) and advertises
  that minus an OS/boatramp reserve. A new `[compute].mem_reserve_mib` (env
  `BOATRAMP_COMPUTE_MEM_RESERVE_MIB`) tunes the headroom; `0` (default) uses the policy of the larger of
  1 GiB or 6.25% of the detected total. An explicit non-zero `[compute].mem_mib` still pins the
  advertised capacity verbatim. Detection failure (non-Linux / unreadable) falls back to the
  conservative legacy 1 GiB so an undetectable host never over-advertises into OOM.

## [0.59.2]

### Fixed

- **`project sync --apply --include-pg` (and `--include-mysql`) into an ABSENT/fresh managed-DB
  destination now lands the data CROSS-NODE against ANY source version** — including a pre-v0.59.1
  source (e.g. a production node still on v0.49.0). The v0.59.1 shadow-swap fix is split across the
  source and target: it needs the SOURCE to emit a `managed_restore=shadow-swap` marker in the
  streamed bundle head (new in v0.59.1). A pre-v0.59.1 source silently drops the unknown
  `managed_restore` query param and streams a LEGACY data-only head, which the v0.59.1 target
  correctly refuses for a managed binding — so a new node cloning FROM an older prod failed. Sync now
  requests a **FULL bundle** for an absent managed dest (the schema+data shape every source version
  understands) with a **data-plane-only clamp**: the target applies the managed-DB (+ blob/libsql)
  members via the SAME safe non-superuser shadow+swap, but SKIPS the full bundle's control-plane KV
  slice entirely. So the managed DATA lands source-version-independently while the source's control
  plane — critically its DOMAIN layer (`domainverify`/`alias`/the `SiteConfig.domains` field) — never
  carries onto the fresh target: that would silently ignore `--exclude-domains` and break the
  `--identity fresh` guarantee that domain proofs are re-earned, not carried (construens acceptance
  bar D). The control plane is instead carried by sync's existing SELECTIVE KV-stratum path (which
  honours `--exclude-domains`, drops `domainverify`/`alias`, and rewrites the `domains` field under
  `--identity fresh`). An EXISTING managed dest keeps the v0.59.1 DataPlane + shadow-swap incremental
  path unchanged (no control-plane slice dragged into a mirror).
- **A managed-DB restore that was requested as shadow-swap but arrives as a legacy data-only Overlay
  now fails with a distinct VERSION-SKEW error** naming the cause ("the source node did not emit a
  shadow-swap bundle head … upgrade the source to v0.59.1+, or re-export as a full bundle"), instead
  of the generic data-only-overlay RCE refusal — so a source/target version skew is never again
  mistaken for a missing feature. The genuine RCE guard (a deliberate data-only overlay into a
  managed binding) keeps its refusal; this only sharpens the message, keyed on the caller's
  requested managed-restore mode (`project sync`/clone sets `shadow-swap`; the clone orchestrator and
  `project import` both carry it into the import).

## [0.59.1]

### Fixed

- **`project sync --apply --include-pg` into a managed-Postgres (or managed-MySQL) destination now
  LANDS the data, instead of being refused on the DB member.** Sync drove the managed-DB restore
  through the schema-less `--data-only` overlay, which the import categorically refuses for a
  managed binding (an overlay onto a live schema as the bootstrap superuser is an RCE risk). Sync
  now requests the SAFE path — provision + the non-superuser atomic shadow+swap the `--force` clone
  already used — so a managed Postgres OR MySQL binding of EITHER tenancy lands (a dedicated/single
  server via the chunked shadow, a Shared-tenant server via the sidecar shadow+swap), with the
  control-plane KV slice still excluded.
- **Shared-tenant managed MySQL now syncs**, via a new `mysql_sidecar_shadow_restore` — the MySQL
  analogue of the Shared-pg sidecar shadow+swap. A Shared binding's mysql export is framed
  sidecar/tables-only (positional `<db>`, no `CREATE DATABASE`/`USE`) so it restores into a
  differently-named per-tenant shadow db as the ephemeral least-privilege apply user, then the
  verified shadow is atomically `RENAME TABLE`-swapped into the self-provisioned per-tenant target.
  MySQL has no PUBLIC-connect surface (so no restore-window lockdown is needed) and the tenant's
  db-level grant already covers the swapped-in tables (so no post-swap re-provision is needed) —
  simpler than the Shared-pg path. The engine-agnostic sidecar-apply classifier (renamed
  `sidecar_managed_apply`) now routes both the pg and mysql sidecar arms; the RCE guard is preserved
  (a genuine `Overlay`-into-managed-MySQL stays refused fail-closed).
- **Managed MySQL sync/clone now carries triggers, stored routines, scheduled events, and views**
  (both the dedicated chunked and the Shared sidecar path), restored SAFELY as a non-privileged user.
  The staged dump adds `--routines --events` (triggers are mysqldump's default; views are captured by
  name post-restore), and the driver rewrites every `DEFINER=` clause to the ephemeral apply user
  before applying — so the objects create under the non-superuser restore (a non-SUPER user cannot
  create an object with a foreign `DEFINER`). The rewrite is precise: it re-points only the ONE
  structural object-definer per line — a stored PROCEDURE/FUNCTION definer on a plain
  `CREATE DEFINER=… {PROCEDURE|FUNCTION}` header AND a trigger/event/view definer inside a
  `/*!… DEFINER=…*/` comment — and never a `DEFINER=` inside row data or a routine body. After the
  atomic swap the driver re-points each carried object's `DEFINER` to the tenant's OWN db-scoped login
  role (Shared) — or strips it to the served identity (dedicated) — via drop+recreate as the admin
  (MySQL has no `ALTER … DEFINER`; triggers/routines/events/views are re-created in the live db since
  routines/events/views do not ride `RENAME TABLE` and a trigger blocks a cross-schema rename).
  REQUIREMENT: on a binary-logging server MySQL 8.0 refuses a non-SUPER `CREATE TRIGGER`/
  `CREATE FUNCTION` (ERROR 1419) unless `log_bin_trust_function_creators=ON`, so the managed-mysqld
  spec now bakes that on alongside `--log-bin` (benign under `--binlog-format=ROW`; a managed server
  launched before this change must relaunch to adopt it). SECURITY INVARIANTS: the apply user never
  gains SUPER/SET_USER_ID (and `trust_function_creators` does NOT grant foreign-DEFINER ability, which
  stays gated by `SET_USER_ID`, so the DEFINER rewrite is still load-bearing); the re-pointed DEFINER
  is ONLY ever the tenant's own role (a malicious object body then runs with the tenant's own grants —
  its own risk, never cross-tenant or server-wide); an object requiring a privilege the tenant role
  lacks fails the import fail-closed rather than escalating.
  The attacker-controlled object names that reach a `mysqldump` run as the admin are fenced: the
  by-name VIEW capture passes a literal `--` end-of-options marker and the driver validates each view
  name fail-closed (rejecting a leading `-` / control characters), so a view named `--all-databases`
  or `--host=…` cannot inject a `mysqldump` option (cross-tenant dump / superuser-credential redirect).
- **Managed MySQL now authenticates over the isolated per-project network** (pre-existing bug,
  affecting every managed MySQL — dedicated and Shared). The official `mysql:8.0` image defaults new
  accounts to `caching_sha2_password`, whose first auth over plain TCP needs TLS or the server's RSA
  public key; boatramp's clients connect with only host/port/user + password (no TLS, no public-key
  exchange), so no managed-MySQL account could authenticate. The managed-mysqld launch spec now
  defaults accounts to `mysql_native_password` (`--default-authentication-plugin`), so password auth
  works over the plain-TCP intra-project link — the SAME trust-the-isolated-network posture managed
  Postgres already uses. (Caveat: `--default-authentication-plugin` is deprecated and removed in
  MySQL 8.4; a future image bump past 8.0 must serve `caching_sha2_password` with TLS or
  `--get-server-public-key` instead.)
- **The overloaded `data_only` flag that caused the bug is SPLIT into two orthogonal concepts**,
  threaded end-to-end (export options → the bundle manifest → the clone/sync wire → import routing):
  - **`BundleScope` (`DataPlane` | `Full`)** — WHAT the bundle carries: the data plane only (pg/mysql
    rows + libsql + blobs) vs everything (plus the control-plane KV slice + identity reseal).
  - **`ManagedRestore` (`Overlay` | `ShadowSwap`)** — HOW managed engine members are dumped+restored:
    a schema-less `--data-only` overlay (refused for a managed binding) vs a full dump → shadow+swap.
  The RCE guard is preserved: a genuine `Overlay`-into-managed still refuses fail-closed; only the
  now-expressible `DataPlane + ShadowSwap` combination (what sync requests) reaches the safe
  shadow+swap. The bundle manifest records `managed_restore` as a back-compatible `serde` field, so a
  pre-split bundle reads unchanged (legacy coupling: `data_only → Overlay`, full → `ShadowSwap`).
- **`project sync`'s dry-run preflight now classifies each carried DB's restore FEASIBILITY**, so an
  unrestorable database fails in the PLAN (in seconds) rather than at apply: a managed pg OR MySQL
  binding of EITHER tenancy carries; only an external/BYO binding (or an unknown engine) is
  `Skip`ped with a clear reason (surfaced by `--strict` and the skipped count).
- **Stale `project sync` help** calling `--apply` "increment 2 / not-yet-implemented" is corrected —
  `--apply` shipped in v0.56.0.

### Notes

- **Mixed-version fleets.** The new `managed_restore` wire field (clone `managed_restore` query
  param / `clone/from` body field, and the bundle manifest's `managed_restore`) is **silently
  ignored by a pre-0.59.1 node**: an older source or target falls back to the legacy coupling
  (`data_only → Overlay`), so a cross-node `project sync` of a managed DB only lands the data when
  **both** ends run v0.59.1+. The degradation is graceful (an older node refuses the managed member
  exactly as before — never a silent wrong restore); it matters only while a fleet straddles the
  upgrade.

## [0.59.0] - 2026-11-06

### Added

- **Per-control-plane-domain ACME challenge override (`[serve.control_plane_tls]`).** A new
  file-only `{ domain, challenge }` list (mirroring the `[serve.dns_providers]` idiom) lets each
  `--acme-domain` control-plane domain be obtained via a different challenge — `dns-01` or
  `tls-alpn-01` — overriding the node-wide `--tls` default (`acme-dns` ⇒ DNS-01). So one
  control-plane host can be validated on the node's own `:443` edge (TLS-ALPN-01, no DNS write)
  while the zone wildcard stays on DNS-01, from the same `serve`. A domain with no entry uses the
  `--tls` default, so an existing flat config is unchanged. A `tls-alpn-01` override on a wildcard
  domain (and a blank domain) is refused at config load, fail-closed (only DNS-01 can satisfy a
  wildcard). This is **Concept 1** (how the node obtains its OWN cert) and is deliberately separate
  from `[serve.on_demand_tls].challenge` (Concept 2).
- **BREAKING (config format) — `[serve.on_demand_tls].challenge` is now a quoted string, and is
  settable from a config file and the environment.** The on-demand engine's challenge (Concept 2 —
  how it issues OTHER/tenant domains' certs) was effectively unsettable: its kebab tokens
  (`tls-alpn-01` / `dns-01`) are not valid RON identifiers, so the previous bare-variant encoding
  could not be written from a RON file at all. It now (de)serializes as a quoted **string** in both
  RON (`challenge: "dns-01"`) and JSON (`"challenge": "dns-01"`), and every `[serve.on_demand_tls]`
  scalar — including `challenge` — is env-settable via `BOATRAMP_ON_DEMAND_TLS_*` (the `serve`
  segment dropped, like `[serve.alerts]`), so the block can be configured with no config file.
  **Migration:** if you set `challenge` explicitly in the old bare-token form, quote it —
  `challenge: dns01` → `challenge: "dns-01"` (the canonical token; parsing is lenient and
  case-insensitive, so `"dns01"` / `"dns"` / `"dns_01"` are also accepted). The default is
  `"tls-alpn-01"`, so a config that never set `challenge` needs no change. See
  [Upgrade boatramp → Breaking config-file changes](docs/src/how-to/upgrade-boatramp.md).

### Fixed

- **`use_node_cert` listeners now serve the node's control-plane cert directly, so a pure
  control-plane domain is served (mailroom cap-req #29).** A `use_node_cert` listener was routed
  through the on-demand (Concept 2) engine, which cannot see the node's own `--acme-domain`
  (Concept 1) cert — it re-issued, used the wrong challenge, and was refused by the tenant
  verify/attach gate for a pure control-plane FQDN, so such a name could not be served on a listener
  at all. The listener resolver is now three clearly-separated tiers: a name in the listener's
  `server_names` allowlist resolves against the node's shared, hot-swappable control-plane cert
  source (a renewal reaches the listener live) and is served directly, with no on-demand issuance or
  tenant gate; the on-demand catch-all and the static `cert_file` tiers are unchanged.
- **`use_node_cert` no longer requires `[serve.on_demand_tls] enabled`.** Because it now serves the
  control-plane cert directly instead of through the on-demand engine, a `use_node_cert` listener
  needs only the node running `--tls acme-dns` (a serve-time precondition enforced fail-closed — a
  listener with no node cert source refuses to bind) and a non-empty `server_names`. A
  `use_node_cert`-only listener keeps its on-demand catch-all off, so a non-managed SNI still fails
  closed.

## [0.58.0] - 2026-11-05

### Added

- **`project sync` now carries the control-plane KV strata (`settings` / `graphql` / `history`).**
  Completes the v0.56.0 gap where these three were refused over the CLI ("not carried"). A new
  project-scoped node-side endpoint `GET`/`POST /api/project-kv-stratum` (`Project·Admin` on both
  ends, reusing the export/import key-scoping) lets `project sync --include-settings` /
  `--include-graphql` / `--include-history --apply` reconcile them to a target, with structural
  per-project key-scoping (only the authenticated project's prefixes; a fail-closed target-scope
  gate on the write), the `history`→`siteconfig` dependency resolved per item (skip-and-report;
  `--strict` refuses), and idempotent resync. KEK-sealed secret families are refused on both verbs.
  The system-principal activation marker (`current-principal`) is **neutralized on every
  control-plane carry** (sync dest-write and `project import`), so a replica never inherits the
  source's system authority — a dest-side `System·Admin` activation is required to (re)grant it.
- **Host-owned TCP `[serve.listeners]` listeners can serve the node-managed ACME cert
  (`use_node_cert`).** A new per-listener `[serve.listeners.<name>.tls] use_node_cert = true` makes
  the listener present the node's managed/on-demand cert for a verified+attached domain in its
  `server_names` — cert parity with the `:443` HTTP path, reusing the same on-demand resolver,
  issuance budget, verified-domain gate, and per-project scope. `cert_file`/`key_file` become
  optional (a static cert, if present, stays the fallback for SNIs the node does not manage and for
  an SNI-less handshake). Requires `[serve.on_demand_tls] enabled = true` and a non-empty
  `server_names`. Fail-closed: a `tls` block with neither a static cert pair nor `use_node_cert` is
  refused at config load; a managed SNI with no cert and no static fallback fails the handshake
  rather than serving a wrong cert. (mailroom cap-req #29.)
- **`compute status --project <p> <workload>` polls a workload's readiness per-project, without
  node-global admin.** It now routes to the project-scoped `/api/projects/<p>/compute/status`
  (authorized by `Project·Read`), returning the same `healthy`+`running` signal as the node-global
  form — so a tenant's CI can gate its own deploy readiness with a `project_admin` token instead of
  a node-global `admin` one. Bare `compute status` (no `--project`) stays node-global
  (`System·Admin`), unchanged; the project-scoped reader is confined to the tenant's own compute
  state (never another tenant's).

### Fixed

- **docker compute backend: an existing managed DB adopts the ≤63-octet network alias on upgrade,
  with no manual recreate.** v0.57.0 fixed managed-DB DNS registration on Docker 29 for FRESH
  deployments, but upgrading a managed DB created pre-v0.57.0 (with the old ~69-octet alias) left a
  half-applied state — the reconcile recreated the consumer (new short DSN host) but not the
  producer, so the DB kept answering only its old long alias and the consumer got NXDOMAIN. The
  reconcile now also recreates a producer whose live network alias differs from the current
  `managed_db_alias(workload)` (volume-preserving), so an upgraded deployment self-heals on the
  first reconcile.

## [0.57.0] - 2026-11-05

### Added

- **Apply-declared databases are auto-wired as the runtime `sql` binding (mailroom cap-req #28).**
  A database declared through the manifest (e.g. `databases: [(name: "default", …)]`) with no
  node-static `[handlers.bindings.sql.databases]` entry now resolves a handler's `sql.open("")` to
  the managed server, instead of silently falling through to the built-in libsql/SQLite store (the
  `no such table` mailroom symptom). A transient control-plane read while resolving a declared
  binding surfaces as the same retryable `503` readiness gate a not-yet-ready managed DB uses
  (never a hard "sql not granted"), and the declared fallback is attached only on a node that
  actually runs a compute backend (`[compute]` configured).
- **Declared managed-DB extensions are auto-created once the replica is ready (mailroom cap-req
  #28).** Extensions listed on a declared database (e.g. `extensions: ["vector"]`) that are also on
  the `migrate_trusted_extensions` allowlist are created with `CREATE EXTENSION IF NOT EXISTS` by an
  owner-gated post-ready provisioning pass — so a declared `vector` is present without a manual
  migration step; non-allowlisted extensions are skipped.

### Fixed

- **docker compute backend — managed-DB per-project-network DNS now registers on Docker 29.x.** The
  per-project-net alias (and the DSN host a consumer resolves) is now a ≤63-octet, DNS-valid label.
  A long managed-DB workload name (`bramp-db-<hash>-<project>_<id>`, ~69 octets) exceeded the RFC
  1035 single-label cap, which Docker 29.x libnetwork refuses to publish as an embedded-DNS
  service-discovery record (Docker 28 tolerated it) — so the name never resolved and a managed-DB-
  bound workload crash-looped on an unresolvable DSN. `launch()` now emits a stable 34-octet
  `bramp-db-<hash>` alias (128-bit collision-resistant, injective per project) as both the
  `--network-alias` and the DSN host; short/valid workload names pass through unchanged.
- **docker compute backend — no-port workloads launch on Docker 29.x.** `launch()` no longer emits
  a `0/tcp` port specification for a workload with no port — Docker 29.x rejects it with a 400
  (`invalid port specification: "0/tcp"`) where Docker 28 tolerated it.
- **Kubernetes managed DB on ext4 PVCs (mailroom cap-req #28 defect A).** A managed database's data
  directory is now bound to a `pgdata` **subPath** of its PVC rather than the mount root, so an
  ext4 volume's root-level `lost+found` (the Hetzner CSI default and most cloud CSIs) no longer
  makes Postgres `initdb` refuse `PGDATA` as "not empty" and CrashLoopBackOff the DB container. The
  in-container mount path is unchanged. (`kind`-based CI uses `lost+found`-free local-path/hostPath
  volumes, which is why this slipped.)
- **Kubernetes managed-DB readiness surfaces now agree (mailroom cap-req #28 defect B2).** `boatramp
  db status <db>` and `GET /api/sql/<db>/status` now report the same readiness (both resolved via
  the canonical digest workload), instead of `db status` stalling at `pending` forever while the
  `/api/sql` surface reported `provisioned`.

### Changed

- **MIGRATION — Kubernetes managed DB data location.** Because of the ext4 subPath fix above, a
  managed database **provisioned by boatramp ≤ v0.56.1** kept its `PGDATA` at the **PVC root**;
  this version expects it under the `pgdata` subPath. On upgrade, boatramp does **not** silently
  re-`initdb` a blank database over the stranded root data: a pre-flight init-container guard
  inspects the PVC root and, if it is non-empty but has no `pgdata` subdirectory (i.e. pre-fix data
  is present), **refuses to start the DB with actionable guidance** rather than starting an empty
  one. To migrate such a volume, mount the PVC (e.g. a maintenance pod), move its root `PGDATA`
  contents into a new `pgdata/` subdirectory (keeping `lost+found` at the root), then restart the
  database. Fresh volumes (empty, or only `lost+found`) and already-migrated volumes are unaffected.

## [0.56.1] - 2026-11-05

### Fixed

- **docker compute backend — per-project-network DNS now resolves for workloads.** Long-lived
  workloads are created with their per-project user-defined network as the PRIMARY attachment
  (`HostConfig.NetworkMode`), so docker's embedded DNS (127.0.0.11) + service discovery publish
  them and siblings resolve each other by name/alias (e.g. a managed-DB-bound workload reaching
  `@<db-workload>:5432`). The v0.55.0 secondary-attach left names unresolvable. The export/import
  one-shot keeps its dual-attach (default bridge + per-project net) so it still reaches a DB on any
  network.
- **docker compute backend — spec-change redeploys now recreate the container.** The reconcile had
  no spec-change detection, so a redeploy (a new active spec hash) emitted no action and `launch()`
  never re-ran. Reconcile now recreates a replica when its launched spec differs from the active
  spec, or when its actual primary network does not match the per-project net — auto-healing
  pre-upgrade workloads on the first reconcile after the upgrade, with the data volume preserved
  across the recreate.
- **docker compute backend — `compute status` reports actual container state.** Health keys on the
  container's real `State.Status` (and a declared healthcheck) rather than the `running` bool alone,
  so a crash-looping or restarting container surfaces as unhealthy instead of a masked "healthy".

## [0.56.0] - 2026-11-05

### Added

- **`project sync`** — idempotent, selective, coherence-preserving project replication, the
  successor to the one-shot `import --clone-from` for environment replication. Reconciles a target
  project toward a source for a selected set of pieces (`--include-<piece>` / `--exclude-<piece>`
  over `pg`, `blobs`, `sites`, `domains`, `settings`, `databases`, `graphql`, `history`, `secrets`;
  plus per-item `--exclude-site` / `--exclude-db`), rewriting site configs so the result is always
  coherent — excluded pieces are preserved verbatim, and the `domains` field inside an included
  site config is preserved from the destination under `--exclude-domains` (no re-authorization on a
  resync). Dry-run preflight is the default; `--apply` requires `-y`. The source may be another node
  (reuses the `--clone-from` URL transport; `Project·Admin` on both ends; source token via
  `--clone-source-token-file` / `BOATRAMP_CLONE_SOURCE_TOKEN`). An absent destination is created and
  provisioned. Coherence is resolved per item (atomic skip-and-report with a non-zero skipped count
  for CI); `--strict` flips skip into refuse-all. A cross-node `--include-domains --apply` is refused
  without `--allow-domain-cutover` (the destination's host-uniqueness guard is same-node only, so a
  blind carry risks a second simultaneously-live owner). Every source-derived site/database name is
  validated before URL interpolation (cross-tenant path-traversal guard); `settings`/`graphql`/
  `history` are not carried over the CLI yet and an `--apply` naming one is refused up front (never a
  half-sync).

## [0.55.0] - 2026-11-04

### Added

- **Kubernetes compute backend (`[compute].backend: kubernetes`).** A fifth `ComputeBackend`
  (`boatramp-k8s`, id `"kubernetes"`) for boatramp running **as a pod** on Kubernetes/k3s, where k8s is
  already the orchestrator and the VM / native-container / remote-docker backends don't fit. It
  delegates boatramp's own managed compute to native k8s objects through the in-cluster API (kube-rs,
  the serve pod's own ServiceAccount — the same in-cluster config the operator already uses, no second
  auth path): a **managed database → `StatefulSet` + `Service`** (the `pg-<ident>` in-cluster DNS the
  sql-shim/bindings resolve) **+ `PVC`** on the default (or configured) `StorageClass`
  (CSI-snapshottable/resizable — closing remote-docker's node-local durability caveat); a **generic
  stateless workload → `Deployment`**. Implements `launch`/`stop`/`health`, `exec` (pod exec
  subresource), pod logs, PVC volume management, the orphan-reaper probe, and CSI `VolumeSnapshot`
  snapshot/restore (gated on a configured `VolumeSnapshotClass`; a clean "unsupported" otherwise).
  Selected by `[compute].backend: kubernetes`, env `BOATRAMP_COMPUTE_BACKEND`, or
  `--compute-backend kubernetes`, **plus in-cluster auto-detect** (`KUBERNETES_SERVICE_HOST` + a mounted
  ServiceAccount token); when used it is the node's sole compute backend (the capability-detected
  docker / native-container / VMM backends are suppressed). A pod is shared-kernel
  (`IsolationClass::Container`), so `require_strong_isolation` excludes it exactly like the other
  shared-kernel backends. (mailroom cap-req #26)
  - **Credentials via a k8s `Secret`:** the managed-DB server-init credential (and any workload env)
    is written to a per-workload `Opaque` `Secret` (`<workload>-env`, namespace-scoped, deleted on
    teardown) and referenced from the pod by `secretKeyRef` — **no credential is a plaintext value in
    the StatefulSet/Pod spec**, so a reader with `get statefulsets/pods` no longer sees it.
  - **Least-privilege RBAC:** the helm chart ships a **namespace-scoped** `Role` + `RoleBinding`
    (+ optional `ServiceAccount`), gated on `computeBackend.kubernetes.enabled` (off by default). No
    `ClusterRole`, no wildcards; pods are read-only to the backend. The only secret authority is a
    **write-only** `secrets: [create, patch, delete]` (no `get`/`list`/`watch`, so the token can
    neither enumerate nor read secret *values*), for the per-workload credential Secret above.
  - **Hardening:** launched pods drop privilege escalation + all Linux capabilities (adding back only
    an allowlisted `cap_add` under the single-tenant posture) + pin the runtime's default seccomp
    profile, and do **not** auto-mount a ServiceAccount token. A per-project sealed pull credential is
    **refused** (fail-closed) — the private-registry path is an operator-configured `imagePullSecret`
    (`[compute].k8s_image_pull_secret`).
  - **Multi-tenant isolation (`strict` posture).** Under a multi-tenant posture the launched pod's
    `cap_add` is dropped entirely and its root filesystem is read-only (with `/tmp` + `/run`
    `emptyDir` scratch so a stock image still boots), at parity with the docker / native-container
    backends. Every managed workload is fenced by a default-deny-ingress `NetworkPolicy` plus a
    per-workload allow admitting only same-project siblings and the serve pod (labelled
    `boatramp.dev/compute-consumer`) — so one project's workloads cannot reach another's `Service`.
    **This requires a NetworkPolicy-enforcing CNI** (Calico / Cilium / Antrea / …); on a
    non-enforcing CNI such as stock flannel the policies are silent no-ops (logged at startup). The
    operator places a compute-hosting cluster's serve pod in a **dedicated namespace** with the
    namespace-scoped compute `ServiceAccount` (never the operator's cluster-wide SA) and the consumer
    label; generic-workload object names are collision-resistant per `(project, workload, replica)`.
    Creating a `BoatRampCluster` is cluster-admin-only and must not be delegated — its
    `serviceAccountName` selects the serve pod's identity.
  - **Default-inert:** without the `k8s-backend` cargo feature the crate is a shell that pulls none of
    the kube-rs / k8s-openapi tree; the backend is registered only when selected or auto-detected.

- **`project prune` — reclaim a project's provably-orphaned control-plane state.** A new
  `Project·Admin` maintenance operation (CLI `boatramp project prune`, `GET`/`POST
  /api/project-prune`) that garbage-collects a project's dead-site routing/config leftovers and
  foreign-domain verification records that nothing live references. **Dry-run by default** — a report
  enumerating every key with its reason; `--apply` performs the deletion and requires `-y` (or an
  interactive confirmation). Strictly scoped to the project's own key prefix (sealed secrets and
  managed-DB credentials are never touched); refuses to run when the control-plane KV is in a
  degraded/recovering state (fail-closed); never removes a record a live site still answers; keeps
  verified or in-flight domain-ownership proofs; and leaves managed-DNS ledgers to the auto-DNS
  reconcile sweep, which retracts the external records before removing them.

### Fixed

- **Remote-Docker managed-DB DSN resolution.** The remote-Docker `ComputeBackend` placed every
  container on the daemon default bridge, which has no embedded DNS, so a name-based managed-DB DSN
  (`postgres://…@<db-workload>:5432/db`) never resolved and a dependent workload crash-looped (broken
  since the v0.52.0 managed-DB DSN phase-1, only now exercised). Each project's workloads now share a
  **per-project user-defined network** with a DNS alias equal to the workload name — docker's embedded
  DNS resolves siblings by name, and its inter-network isolation keeps one project from resolving or
  reaching another's. The managed-DB export/import one-shot additionally joins that network (keeping
  default-network reach) so `pg_dump` / `pg_restore` / `psql` reach the DB whether it lives on a
  per-project network or (external DSN / pre-upgrade) on the default bridge.

## [0.54.0] - 2026-11-04

This release makes DNS provider configuration a **per-zone provider list** so a single `serve` can be
authoritative for **many zones at once** — the natural completion of the config surface the
`dns-publish` and ACME DNS-01 features established, where the provider was *selected* in config but its
identity + credential were still pinned to one zone by process-global environment variables.

### Added

- **Per-zone DNS provider list (`[serve.dns_providers]`).** A list of named providers, each with a
  `zone_root` and its identifying + credential fields given as standard boatramp **`type:value`
  pointers** — a bare literal, `env:VAR`, or a sealed-store `boatramp:NAME` reference — resolved
  independently per provider. **Both** consumers route to the provider whose `zone_root` is the
  **longest label-boundary suffix** of the record's / certificate's owner name: the guest
  `dns-publish` writer (cap-req #24/#25) and the ACME DNS-01 certificate issuer (static set, renewals,
  and the on-demand per-SNI engine). All 11 provider kinds are supported. Guest `dns-publish` opts into
  the registry with `--dns-publish-provider list` (the per-handler `dns_publish_zones` allowlist and
  the `allow_guest_dns_publish` posture still gate every write; the registry is node-global, so scope
  each allowlist tightly — see the reference). (cap-req #27)
  - **Secret hygiene:** a credential field must be a reference (`env:` / `boatramp:`) — a plaintext
    secret literal is refused at startup; a `boatramp:` reference with no `[secrets]` envelope fails
    closed; `env:`/ambient references are honored only under the posture's `allow_env_secret_refs`.
    Per-zone scoped tokens need no account-wide credential. Resolved secrets are redacted from logs
    and `Debug`.
  - **Backward-compatible:** an empty/absent `dns_providers` is byte-for-byte the previous
    single-provider, environment-seeded behavior; a single provider is simply a list of one. Duplicate
    or malformed `zone_root`s, unknown provider kinds, and missing required fields are refused loudly
    at startup; no authoritative zone for an owner name fails closed (no DNS write, no ACME order).

## [0.53.0] - 2026-11-03

This release closes the **single-node / cluster capability gap**: the full guest-serving path is now
shared code, so an operator gets the same capabilities on a single-node edge as in a replicated
cluster — the only axis that differs is what is *allowed by default* for a single-tenant vs
multi-tenant posture, which has nothing to do with the level of clustering. On the way there, the two
previously-divergent serve tails (`run` and `run_cluster`) were **consolidated into one
`serve_assembled`** path, so the behaviours cannot drift apart again. It also hardens two
credential/tenancy surfaces — **managed-DB credential fencing** (opt-in Postgres row-level-security
session scoping) and the **cluster messaging payload-spill store**, now sealed to the same
operator-selected backend as the rest of serve instead of falling back to ambient credentials — and
makes **streaming clone/import/export** robust to partial failures without ever spooling to local
disk. Finally, the **documentation is restructured** end-to-end (Diátaxis how-to taxonomy, generated
reference, and a CI drift gate).

### Added

- **On-demand per-SNI TLS on a single node.** On-demand certificate issuance for a newly-added custom
  domain (ACME, per-SNI) is no longer gated behind cluster mode — it runs on a single-node edge under
  the `acme-dns` feature, with the cross-node certificate-request queue simply inert when there is one
  node. Adding a domain to a running single-node serve no longer requires a wildcard or a restart.
- **Managed-DB Postgres row-level-security fencing (opt-in `rls_session`).** When enabled for a
  managed Postgres, the dynamic per-workload role carries a role-default tenant GUC
  (`ALTER ROLE … SET`) and a `SECURITY DEFINER` event trigger upgrades **only** the tables that have
  already opted into row-level security (`ENABLE` → `FORCE`), surgically and without touching tables
  that have not. Off by default; a defence-in-depth layer, not a replacement for the structural
  tenant predicate.
- **Clone/import robustness flags.** `import --clone-from` and `export` gained `--continue-on-error`
  (optionally scoped by member kind, e.g. `--continue-on-error=blobs`; the default remains a hard
  fail on the first error), `--only-blobs` to re-stream just the blob members of an existing target,
  and HEAD-recovery plus skip-manifest handling so an interrupted streaming clone can resume. All of
  this stays **streaming-only** — there is no local spool at any point.

### Changed

- **Serve path consolidated (`serve_assembled`).** `run` and `run_cluster` now share a single
  assembled-serve tail; clustering injects only the leader predicate and the certificate-refresh
  strategy (`Local` vs `Replicated`). The guest-serving capability surface — per-project blob
  backends, the cloud blob minter and sealed base credential, on-demand TLS, and the certificate
  store — is identical on one node and on many.
- **Documentation restructured.** The how-to guides were reorganised from a flat list of ~62 pages
  into 11 task-oriented groups (Diátaxis), the CLI/config/endpoint reference is now generated
  (`cargo xtask gen-docs`) and guarded by a CI drift check (`gen-docs --check`), and the crate was
  split bin → lib (`boatramp::main_entry()`) so the reference generator and tests can call into it.
  Adds an upgrade guide and an on-demand-TLS how-to.

### Fixed

- **Cluster messaging payload-spill store is now sealed.** The cross-node messaging payload-spill
  store previously fell back to ambient credentials because the serving node needs a storage backend
  before the sealed credential vault exists (a boot ordering gap). It is now **late-bound**: the store
  is created unbound and fails closed until it is wired, post-KV, to the same sealed, operator-selected
  backend as the rest of serve. No guest-facing store reaches ambient credentials.
- **Managed-DB credential handling hardened** across several lower-severity findings from the security
  review, and the managed-DB **migration DSN is now opt-in** rather than always injected.

## [0.52.0] - 2026-11-02

This release delivers **Connect / gRPC-web** as a first-class transport — typed-protobuf unary and
server-streaming over the hand-rolled HTTP stack, with **client code generation from `.proto`** so a
client in any language can call a boatramp service; the first slice of **managed-service credentials
for compute workloads** — a managed-DB-bound container now receives a real, operator-templatable
`postgres://`/`mysql://` DSN in its environment, so an off-the-shelf driver works with no
boatramp-specific client; a new **pre-auth tenant source** that lets a multi-tenant IdP resolve the
firm for an unscoped SSO login-start; and the **serve-side wiring** that finally lets an operator
enable guest DNS-publish. Plus an ACME DNS-01 propagation fix and a project-clone self-provisioning fix.

### Added

- **Connect / gRPC-web transport + client codegen.** Two new published crates —
  `boatramp-connect-frame` (the shared Connect/gRPC-web wire-framing codec) and
  `boatramp-connect-client` (a typed client shim) — plus `.proto` → client code generation
  (`just codegen`), so clients generate code from `.proto` and call boatramp unary and
  server-streaming endpoints. Served over the existing HTTP stack via the `application/proto`,
  `application/connect+proto`, and `application/grpc-web+proto` content-types.
- **Managed-DB DSN for compute workloads (phase 1).** A compute workload bound to a managed,
  co-located Postgres/MySQL (`boatramp compute … --bind sql`) now receives a real
  `postgres://`/`mysql://` DSN in its environment, so an off-the-shelf driver, ORM, or migration
  tool Just Works with no shim or boatramp-specific token. The injected env var(s) are
  **operator-templatable** — `{{sql.host|port|user|password|database|dsn}}`,
  `{{sql.migration_*}}`, and `{{secret.NAME}}` rendered server-side into whatever variable names
  the workload expects (`url_env` / `migration_url_env`), with a sensible full-DSN default. The
  credential is the stable managed role; a dynamic per-replica credential is a follow-up.
- **Pre-auth request tenant source (`pre_auth_request`).** A new tenancy source that resolves the
  firm for a **pre-auth, unscoped SSO login-start** from a configurable request location — host,
  query, path, or body. It is **seal-only** (no data access at `/sso/start`; it only scopes the
  sealed OIDC `state`), resolves only to a configured firm (fail-closed, uniform outcome), and is
  opt-in and sole-source per route. The sealed firm is a pre-auth *claim*, authoritative only once
  the IdP authorization-code exchange + PKCE/nonce complete at the callback.

### Fixed

- **Guest DNS-publish is now operator-enablable.** `[serve.dns_publish]` /
  `--dns-publish-provider` / `BOATRAMP_DNS_PUBLISH_PROVIDER` install the guest DNS-publish provider
  source at serve boot — the v0.51.0 DNS-publish capability shipped without this serve wiring, so it
  was inert. Same provider grammar and creds-from-env as `--acme-dns-provider` (a distinct
  authority), with a `manual` provider for an offline proof; still gated by `allow_guest_dns_publish`
  and `dns_publish_zones`.
- **ACME DNS-01 propagation pre-check now queries the zone's authoritative nameservers** directly,
  so a recursive resolver's negative cache can no longer stall issuance.
- **Project clone (`import --clone-from`) now provisions and safely restores a fresh managed-DB
  target, including a Shared-tenant managed Postgres.** The target database is self-provisioned
  before member restore (a clone into a fresh project/tenant no longer fails with "database does not
  exist"), and a Shared-tenant managed-pg dump is applied through a **non-superuser shadow + atomic
  swap** — the untrusted dump runs only as an ephemeral `NOSUPERUSER` role in an isolated shadow DB
  (`REVOKE CONNECT FROM PUBLIC` + a terminate sweep close the cross-tenant window), closing the
  bootstrap-superuser RCE path that previously forced the Shared-tenant managed-pg clone to refuse.

## [0.51.0] - 2026-11-02

This release ships five programs in one cut: guest **DNS-publish** (mailroom #24) — the write
counterpart to `dns-resolve` — across every writable record type behind a three-layer fail-closed
gate; the **compute kv-shim**, completing `boatramp compute set --bind kv`; a console **GraphQL
coverage slice** (edge posture, cookie-auth, safelist and federation views — UX + a11y reviewed);
**managed-dependency readiness** (one authoritative readiness endpoint plus a teardown drain for
managed-SQL dependents); and a leader-gated, verified-only **auto-DNS reconcile** task that keeps
custom-domain DNS records converged without a manual `dns configure-domain` step.

### Added

- **Guest DNS-publish (mailroom #24).** A granted guest can now have the host write DNS records on
  its behalf — `upsert`/`delete`/`upsert-set`, covering every writable record type
  (A/AAAA/CNAME/TXT/MX/SRV/CAA/HTTPS/SVCB/NS/PTR/TLSA; SOA, apex-NS, and DNSSEC records remain
  unrepresentable by construction). No zone-write token ever crosses to the guest — the host performs
  the mutation through its own `DnsProvider`. Fail-closed three-layer gate: (a) a node posture
  `allow_guest_dns_publish` (off by default); (b) a per-grant writable-zone allowlist constraining the
  record's **own name only**, never the rdata target (empty ⇒ deny-all); (c) a store-resident rate
  budget plus a redacted audit sink — ahead of a central `validate_writable` guardrail (apex-NS
  refusal, per-provider supported-kind check, malformed-rdata rejection) that runs before any adapter
  dispatch. A separate operator posture (`allow_guest_dns_publish_ns`: `Any`/`None`/`Allowlist`,
  fail-closed default `None` on a MultiTenant profile) additionally gates sub-zone NS delegation.
  `HOST_HANDLERS_VERSION` → `0.12.0`.
- **Compute kv-shim — `boatramp compute set --bind kv` is now backed.** A native compute workload
  can now read/write the same key/value entries a wasm handler sees via `wasi:keyvalue`, completing
  PLAN-compute-bindings' Phase 2 alongside the existing `--bind blob`/`--bind messaging`. The node
  spawns a kv-shim (`[compute].kv_shim_url`) serving the per-site `hkv/{site}/{key}` (default bucket)
  and `hkv/{site}/{bucket}/{key}` (named bucket) namespace over the same control-plane `KvStore`
  through a small HTTP API, with a per-node-secret HMAC token bound to `(project, workload, name,
  replica)` — the site is carried by the token, never a client field, so cross-site is structural and
  cross-bucket is rejected for a bucket-pinned token. PUTs are size-capped
  (`kv_shim_max_value_bytes`, default 1 MiB). Also declares the `invoke` binding kind
  (compute→function, Phase 3) — parses and round-trips, no shim resolver yet.
- **Console GraphQL coverage slice.** Per-site edge posture under Handlers (presence + guard-active
  toggle, max-depth/max-complexity caps, introspection tri-state, persisted-queries/safelist,
  federation, GraphiQL, endpoint route, and a deny-by-default typed data connector) plus a new
  project-scoped `/graphql` section (a read-only federation supergraph view; an operation-safelist
  manager). Rides the existing verbatim `SiteConfig` PUT and the project's GraphQL registry APIs — no
  new write endpoints. UX + a11y reviewed (both gating reviews returned FIX-THEN-SHIP; all findings
  closed before ship — including live-region save/error announcements and accessible names on the
  hand-rolled data-connector inputs).
- **Managed-dependency readiness.** `GET /api/sql/{db}/status` (`Project·Deploy`) is the single
  authoritative readiness signal for a managed database binding — covering either a node-static or a
  project-declared binding — reporting the same `pending`/`starting`/`service_ready`/`provisioned`/
  `provision_failed` vocabulary as `boatramp db status`, with a `retry_after_secs` hint while not yet
  usable (a bring-your-own `url_env` binding reports `external`). Deleting a compute workload that
  other workloads depend on through a managed-SQL binding now **drains** those dependents first —
  flipping their replicas unhealthy (so the serve-time gate stops granting new connections
  immediately), waiting a bounded grace period, then proceeding to the delete.
- **Auto-DNS reconcile.** A leader-gated periodic task (opt-in `--dns-target`; the manual `dns
  configure-domain` one-shot path is unchanged) diffs each site's verified custom domains against a
  per-raw-host DNS ledger: it upserts A/AAAA/CNAME records for newly-verified hosts and retracts
  orphaned ledger entries (a detached host, or a deleted site), re-asserting every host's verification
  immediately before each upsert (fail-closed if verification is later dropped). A provider/ledger
  error is logged and retried next tick, never crashes the loop.

### Breaking

- **Hetzner DNS migrated to the Hetzner Cloud API.** The classic `dns.hetzner.com` DNS API is
  decommissioned (every request now 301-redirects), so the adapter was dead for all record types.
  `HETZNER_DNS_TOKEN` must now be a **Hetzner Cloud API** bearer token, not the classic DNS token, and
  `HETZNER_ZONE_ID` is no longer read — the zone is now addressed by its `HETZNER_ZONE` **name**. The
  migrated adapter also gains HTTPS/SVCB/PTR record support (unavailable on the classic API).

### Changed

- Every genuinely-supporting DNS adapter (Cloudflare, GCP, DNSimple, Akamai, NS1) now advertises
  HTTPS/SVCB record support, for ACME and DNS-publish callers alike.

### Fixed

- **DNS-publish zone-escape (Security review CRITICAL-1/MEDIUM-2).** The guest-supplied record name
  was authorized against the writable-zone allowlist via a trim-normalized copy while the **raw**
  name was dispatched to the provider — a crafted name could be authorized under one zone's glob and
  dispatched into a different zone's provider path (cross-tenant zone takeover). Fixed by
  canonicalizing the guest name once and using that single canonical string for both the allowlist
  check and the dispatched `DnsRecord.name`; the canonicalizer also rejects anything that could escape
  a URL path segment (`..`, oversized labels, non-LDH characters, control/non-ASCII bytes).
- **`dns-publish` capability no longer advertised when the feature is compiled out.** It was
  unconditionally mapped as a `Stable` host capability regardless of the `dns-publish` cargo feature
  — a fail-open admission gap where a lean host still advertised it and then failed to instantiate a
  dependent guest. Now advertised, as `Experimental`, iff the feature is actually compiled in.
- **Auto-DNS reconcile no longer clobbers a verified wildcard's apex.** The reconcile ledger is now
  keyed per **raw** host (wildcard preserved) rather than per normalized apex, so a wildcard and its
  apex base are tracked, pointed, and retracted independently instead of collapsing onto one shared
  record.

## [0.50.0] - 2026-10-31

This release hardens project-clone/export against a real-world failure mode — an aborted clone that
fail-closed at ~96% on a legacy blob size mismatch — fixes an overlay-tunnel crash, and ships
multi-arch GHCR images.

### Added

- **Clone/export blob-integrity tooling.** A blob-key integrity classifier (`der`/`base`/`primary`);
  `--enumerate-mismatches` and `--skip-member-mismatch` (`der/`-scoped by default — `base`/`primary`
  members still hard-fail) plus a louder `--skip-member-mismatch-any-blob`; `blob verify` now detects
  a declared-vs-stored **size** mismatch; a guarded `blob reconcile` and `blob purge
  --legacy-derivatives`.
- **Multi-arch GHCR images.** `release.yml` now builds and publishes a `linux/amd64` +
  `linux/arm64` manifest list for the base and cloudflare images.
- `kubernetes-helm` added to the cluster-bring-up dev shell.

### Fixed

- **Clone/import member-mismatch tolerance.** The atomic bundle reader now tolerates a tolerable
  (`der/`-scoped) member mismatch instead of failing the whole clone/import late in the transfer; the
  target-side bundle format version is unchanged, so a v0.50.0 target can still pull from a v0.49.0
  source.
- **Overlay-tunnel DoS.** An inbound IPv4 frame with an unspecified (`0.0.0.0`) source could crash the
  tunnel's smoltcp network stack; such frames are now dropped at ingest (found by the privsep nightly
  fuzz job).

## [0.49.0] - 2026-10-30

A nine-item slate, built release-ready and cut in one pass: a stateless, sealed pre-auth tenancy
source for SSO, authenticated private-registry pulls, a new guest TCP session-escalation capability,
Stage 2 node-health alerting, clone-UX fixes, and a libsql double-free fix.

### Added

- **Sealed-state OIDC tenancy source.** The pre-auth `/sso/callback` tenant is now recovered from an
  AEAD-sealed `state` token (host-sealed via the secrets-at-rest key envelope, AES-256-GCM) instead of
  a server-side `pending_sso_login` row — stateless, with the guest `mint` operation host-forced to
  its own tenant.
- **Compute registry-auth.** Authenticated pulls from a private container registry: a project
  `pull_secret` or an operator `[compute].registry_auth`, scoped by repository-path prefix, fail-closed
  when no secret backend is configured.
- **Session→connection escalation (`promote-connection`, mailroom cap-req #22).** A `mode =
  "session"` inbound-TCP listener guest may, **after authenticating the connection**, call
  `session::promote-connection(host, port, tls, sni, preamble)` to escalate that one connection out
  of the re-entrant session model into a **persistent duplex splice** — a long-lived authenticated
  upstream socket spliced bidirectionally with the client for the connection's life (the transparent
  imap-proxy bridge, so a legacy-IMAPS mid-migration bridge no longer needs a native serving
  process). The host dials the guest-named upstream through the **same** egress/connect gate every
  `tcp-egress` dial uses (the `allow_guest_tcp_egress` posture + the listener's `egress_allowlist` +
  the `is_global_ip` SSRF floor + the DNS-rebinding choke), optionally terminating TLS
  (`implicit-tls`), writes the guest's `preamble` (e.g. a replayed, client-tagged `LOGIN`), then
  splices both ways — waking on **both** directions, with the upstream socket **persisting** across
  what were per-frame hibernation points. Promotion is **fail-closed and widens nothing**: it
  requires the **same deploy-time grant a raw `tcp-egress` dial requires** — the listener must be
  granted `wasi:sockets` (declared in `imports`) **and** list the upstream in `egress_allowlist`,
  with the posture on and the SSRF floor applied — so a promote lacking the egress grant, or to an
  un-allowlisted/private upstream, is refused `not-authorized` **before any connect** (no bytes reach
  the upstream) and the session continues in the re-entry model. The persistent splice runs on its
  **own** budget — a node-global ceiling (`[handlers].max_promoted_splices`, default 4096) plus
  a per-listener sub-cap (`[serve.listeners.<name>].max_promoted_splices`, default 256, so one
  listener can't monopolize the node budget on a multi-tenant node), never the session re-entry pool
  or the shared async request lane (the v0.36.0 lane-isolation lesson) — and is torn down
  deterministically on either side closing, on an idle timeout (a **monotonic** watchdog, immune to a
  wall-clock step), on `max_conn_duration_ms` (which also bounds the preamble write), or on node
  shutdown. Guest-facing WIT addition (`session.promote-connection`, off-by-default feature-gated in
  `boatramp-uchron-compat`); `HOST_HANDLERS_VERSION` → `0.11.0`.
- **Node-health alerting, Stage 2.** `node_health` now reports `replicas_unhealthy`; a leader-gated
  daemon-side `[serve.alerts]` webhook/email notifier.
- `dns-resolve` dev/test resolver override (mailroom #21 residual) for the consumer-lane DNS seam.

### Changed

- Clone UX: a cheap plan-only dry-run, parallel blob diff, and live apply progress.

### Fixed

- **libsql 0.9.30 → 0.10.0** — picks up the upstream connection double-free-on-drop fix, replacing
  the v0.48.0 exec-serialization mitigation.
- `[serve.handlers]` config-path references corrected to `[handlers]` in docs and in a user-facing
  error string.

### Security

- **Promote-connection (#22) Security review** — strict egress-grant parity with a raw `tcp-egress`
  dial, a per-listener splice sub-cap, a deadline-bound preamble write, and a monotonic idle watchdog
  folded in before ship.
- **Compute registry-auth Security review** — a path-traversal guard and digest-parse hardening folded
  in on top of the repo-path-prefix scoping.
- **Node-health alerting Security review** — the alert webhook URL is no longer logged (it can carry a
  secret), plus a node-local reaper guard.
- **Sealed-state Security review** — the unseal input is length-capped, plus a KEK-rotation guard.

## [0.48.0] - 2026-10-29

This release adds streaming project-clone and re-gates project export/import to a self-serve project
permission, alongside an ACME fix and a cryptography migration.

### Added

- **Streaming project-clone.** `boatramp project import --clone-from <source-url>`: a target-driven
  pull that diffs the source's manifest against the target's own content-addressed store and streams
  only the missing blobs/members — no staging on either end (closes the env-clone disk-fill that could
  take a target down on a large clone).

### Changed

- **Project export/import re-gated to `Project·Admin`** on the project (was `System·Admin`) —
  self-serve, mirroring the new clone surface. (`kv-export`/`kv-import` remain `System·Admin`.)
- **ES256 COSE/CWT cryptography migrated to p256 0.14 / the RustCrypto-0.14 ecosystem** (boatramp-core
  + signer fixtures), wire-compatible with the 0.13-ecosystem known-answer vectors.

### Fixed

- **ACME `dns-persist-01` fix.** instant-acme bumped 0.7.2 → 0.8.5, fixing a tokenless
  `dns-persist-01` serde rejection that could crash-loop a staging certificate renewal.
- RUSTSEC advisory clearances: tokio 1.54.1, ctutils 0.4.7, aws-sigv4 1.6.4 (removes the last
  crypto-bigint 0.5.5 source); a justified `deny.toml` ignore added for the 4 unfixable zstd 0.13.3
  decompress advisories (wasmtime 50 already pins the latest available zstd).

### Security

- **Project-clone Security review Part B** — an SSRF guard on the source-manifest fetch, a bounded
  manifest size, and re-key hardening, folded in before ship.

## [0.47.0] - 2026-10-28

This release brings up **Hetzner cluster** support (mailroom #11) and completes the **overlay service
tunneler** (mailroom #3) across all five platforms.

### Added

- **Hetzner cluster bring-up (#11).** `nix/hetzner-k3s.nix` (a prebuilt-binary derivation) + `kubectl`
  in the dev shell + a cluster-on-Hetzner how-to.
- **Overlay service tunneler, complete (#3).** R1 SOCKS5 core · R2 Linux TUN front-end · R3 macOS TUN
  (utun + `/etc/resolver` split-DNS) · R4 Windows (wintun, a hardened NRPT split-DNS path, bundled
  signed `wintun.dll`) · R5 a SOCKS-codec fuzz target. The release now ships `boatramp.exe` with the
  `tun,overlay` feature union and a service-tunneler how-to. A signed Windows installer/certificate is
  deferred.

### Changed

- The release preflight matrix now compiles the exact release-feature-union **Windows** build on
  `windows-latest`, so a release-only-target break (as in v0.46.0) is caught before the tag, not
  during the cut.

## [0.46.0] - 2026-10-27

This release completes the **SQL true-delta** export program (mailroom #5) across all three managed-
SQL engines, adds a managed-database config-restart primitive, and closes a managed-DB volume
cross-tenant isolation gap.

### Added

- **SQL true-delta export, all three engines.** libsql/SQLite session-changeset capture, Postgres
  logical-WAL (pgoutput decode, snapshot-pinned base dump, overlap-window proof), and MySQL
  binlog/GTID capture — each restorable through a multi-delta **chain** restore.
- **`boatramp db restart`** (`POST /api/databases/{name}/restart`, `Project·Admin`) — a managed-DB
  config-restart primitive, with opt-in `delta_capture` staging.
- **Turnkey applied-DB reach.** `sql exec`/`sql query`/`sql migrate` and the sealed owner credential
  now resolve an APPLIED managed database via `resolve_binding` (with a deploy-store fallback) on an
  env-configured (turnkey) node, not only a deploy-store-backed one.
- **`db ensure database`/`db ensure user`/`db drop user`.** Operator CLI surface to provision a
  managed-DB database or login role ahead of the owning components, including a `--password-secret`
  bring-your-own option.
- A configurable SQL-pool warm-floor (`pool_min`) for the external SQL pool and the KV pool.
- `db status` now surfaces a data-dir-ownership health signal.

### Fixed

- **Managed-DB volume tenant isolation.** A reused co-located managed-DB volume is now scoped per
  `(project, workload)` — closing a cross-tenant `data`-volume collision — and is mapped to the
  detected runtime uid rather than chowned, preserving existing data on reuse.
- A managed DB's init process now launches as its detected runtime uid.
- **Windows release build break** — the data-dir ownership scan used a Unix-only `MetadataExt` call
  unconditionally, breaking the Windows release target (not caught by per-push/nightly CI, which don't
  build Windows); it's now routed through a platform shim.
- A deterministic-shadow same-db import race that could lose data on import is closed (HIGH).

## [0.45.0] - 2026-10-24

This release lands four mailroom capability requests for TCP listener guests — connection-security
visibility, per-source-IP admission with PROXY-protocol support, host-mediated outbound TCP egress,
and a guest-facing DNS resolver — plus the next slice of declarative/operator database provisioning
and a resumable export/import operator surface.

### Added

- **`tcp-connection-context` TLS-active indicator (mailroom #16).** A TCP listener guest can observe
  whether its current connection is TLS-secured, flipped live by the STARTTLS pump.
- **Per-source-IP connection-rate admission + PROXY protocol (mailroom #18).** Host TCP listeners now
  admit connections through a per-source-IP rate limiter (bounded LRU, IPv6 keyed by /64 prefix) and
  support PROXY protocol v1/v2 (fail-closed, trusted-CIDR gated, with an explicit
  `proxy_protocol_trust_any` opt-out).
- **Host-mediated outbound TCP egress for listener guests (mailroom #19).** A listener guest can
  request an outbound connection that the host dials and (optionally) TLS-terminates on its behalf —
  connect-only, SSRF-floored, allowlist-gated; the guest never holds a raw socket.
- **Guest-facing DNS resolver (mailroom #20).** `dns-resolve` lets a guest resolve a hostname through
  the host's resolver (hickory), with a per-invocation (and, for session listeners, per-connection)
  resolve budget, and the same SSRF floor applied to resolved addresses.
- **Declarative DB provisioning parity.** `databases` joins the project-scoped declarative config
  families.
- **Compute readiness lifecycle.** A `ComputeSpec` post-launch action-runner plus a configurable
  per-surface readiness gate (`Starting` → `ServiceReady` → `Provisioned`), distinct from raw TCP
  health.
- **Resumable export/import (T3).** The export/import operator surface now resumes from a per-member
  object layout instead of restarting a whole bundle transfer.

### Fixed

- wasmtime 50's implicit pre-connect bind on `wasi:sockets` is now permitted (closes a regression
  introduced by the v0.44.0 engine upgrade).

### Security

- **Per-IP admission bypass (HIGH).** The #18 hardening masked a v4-mapped IPv6 peer
  (`::ffff:a.b.c.d`) to its /64 prefix, zeroing the v4 bits and collapsing every IPv4 client on a
  dual-stack `[::]` listener into one bucket — defeating per-IP limiting (and letting one client lock
  out all IPv4 traffic). Fixed: a v4-mapped address is now unwrapped and keyed as its distinct IPv4
  /32 before masking.

## [0.44.0] - 2026-10-23

This release upgrades the wasm engine, clears the full RUSTSEC advisory backlog, moves to a newer
Rust toolchain, and switches release image signing from keyless to key-based.

### Changed

- **wasmtime engine upgraded 30 → 50** — re-ported the engine and bindings onto current main, with a
  programmatic compile-cache API.
- **Toolchain bumped to rustc 1.99** (workspace MSRV → 1.97).
- **Key-based release image signing.** GHCR images are now cosign-signed with a committed public key
  (`cosign.pub`), verifiable via `cosign verify --key cosign.pub` (previously keyless).
- Full RUSTSEC advisory remediation (`cargo deny` green) via a batch of dependency currency bumps
  across the workspace.

### Security

- **Guest `wasi:http` DNS-rebinding TOCTOU.** Guest-facing `wasi:http` egress is now pinned to the
  DNS-validated IP at connect time, closing a time-of-check/time-of-use window between resolution and
  connect.

## [0.43.0] - 2026-10-22

This release completes the overlay fabric's **enrollment & pairing** program and the **project
export/import streaming** program. On the overlay, two parties with no prior trust can now pair over
the relay-blind rendezvous with a commit-then-reveal SAS (`boatramp overlay pair`, or a human-typeable
short code), each flow is gated by a per-flow access policy that addresses **services, not IPs** (the
OpenZiti-style model — internal numbering is irrelevant), a cluster can **expose** a local service
into the mesh (reverse ingress), and external programs can link the overlay directly through a new
embeddable client SDK. On export/import, a project's databases now stream through a verifiable,
chunked **format-v2 bundle** restored into a throwaway shadow and swapped in atomically, applied by an
ephemeral **non-superuser** role so a crafted bundle cannot escalate on import — the fix for the
env-clone disk-fill, now safe for big databases.

### Added

- **Overlay enrollment & pairing.** A relay-blind `bropair1` rendezvous; a commit-then-reveal **SAS
  pairing** handshake (`boatramp overlay pair`, direct-dial) with human-typeable **short codes**; and
  mint/redeem **join tokens** with a live `TrustSet` admit, so two parties with no prior trust
  establish a holder-bound channel without a control-plane round-trip.
- **Per-flow overlay access policy.** A per-flow ACL gates the dial/publish-capability mint, expressed
  as a `node/<id>` flow-policy resource in a dedicated Cedar `Overlay` namespace, with a console
  **flow-policy editor + explain view**.
- **Per-relay pairing PARK.** Each relay operator chooses whether pairing is offered as an open or an
  authenticated service — a per-relay operator config, not a global switch.
- **Embeddable overlay client SDK** (`boatramp-overlay-client`, a new crate). A lean, linkable
  client-edge crate external programs use to dial, forward, expose, and pair over the relay-blind
  overlay (no relay/egress/control-plane roles), with an **iOS + Android** cross-compile lane for the
  mobile SDK.
- **`boatramp expose` — reverse ingress.** Publish a local service into the cluster over the overlay
  (the inverse of `forward`): self-serve, with a dynamic service directory, gated by `Overlay·Admin`.
- **Console overlay directory view.** Browse and inspect the cluster's overlay services (discovery).
- **Project export/import streaming.** A streamable **format-v2 bundle** (an ordered member list with
  a per-member sidecar) streamed through live export/import at **O(largest member)**, plus inc2's
  **atomic shadow-restore** across libsql / Postgres / MySQL — chunked trailing-SHA members verified
  before an atomic swap, with a corruption-abort gate that leaves the live database untouched.

### Changed

- **Overlay flow policy addresses services, not IPs.** The dead source-IP condition slot is dropped;
  a flow policy targets service identities, matching the fabric's service/identity addressing
  (internal IP numbering is dynamic and irrelevant, the OpenZiti model).
- **Project exports are taken `--no-comments`.** The inc2 non-superuser shadow-restore apply cannot
  replay an owner-only `COMMENT ON EXTENSION` for a NON-trusted extension the operator pre-provisions
  (e.g. pgvector, whose control file sets no `trusted = true`, so only a superuser can install and
  thus own it). The extension's own comment is re-set by `CREATE EXTENSION` from its control file, so
  nothing is lost for the extension; object comments are not carried through a project export (a
  fidelity limitation, not a correctness one).

### Fixed

- **inc2 live Postgres/MySQL export-import gate green against real servers.** `run_ephemeral` kept
  only a client container's stdout and dropped its stderr on a non-zero exit, so a failed managed
  import surfaced a causeless error; the shadow `pg_restore` now runs under `sh -c '… 2>&1'` so
  Postgres's real error reaches the captured sink (also a production diagnostics fix). On the back of
  that, the pgvector round-trip now restores under the non-superuser apply (superuser pre-create +
  `--no-comments`), and the crafted superuser-only escape test uses a `CREATE EVENT TRIGGER` payload
  (a `LANGUAGE c` function cannot be created in the source on PG16 even with
  `check_function_bodies=off`). All 13 live round-trip tests are a hard preflight gate.

### Security

- **Overlay pairing/exposer rate-limits bounded + fail-closed** (HIGH-1): the short-code guess
  limiter is bounded and the capability mint fails closed; the pairing PARK budget and the
  exposer-registration budget are each bounded separately from live flows.
- **Export/import RCE-on-import confinement** (inc2 HIGH-1): the untrusted bundle dump is applied by a
  freshly-minted ephemeral **non-superuser** role, never the binding's configured (often superuser)
  user — a SQLite authorizer confines the libsql apply (no `ATTACH`/`load_extension` escape), and an
  ephemeral `NOSUPERUSER` role confines the Postgres/MySQL apply; import carries a symmetric
  scope-filter + an import-over guard.

## [0.42.0] - 2026-10-20

boatramp gains its own **overlay network fabric** — the `bro` fabric — a from-scratch boatramp-idiom
reimplementation of a relay-blind, capability-gated overlay (no vendored code). A remote operator can
now `boatramp forward 127.0.0.1:5432 svc/db` and reach an in-cluster service over the overlay: the
dial is gated by a holder-bound COSE capability, the bytes are end-to-end encrypted so the relay
carries only ciphertext, and the flow transparently promotes from the relay onto a direct
hole-punched link when one is reachable — surviving the relay being severed. The same fabric can now
carry boatramp's own Raft cluster mesh. This release also completes mailroom #13 (shared site-blob
binding for consumers and standalone functions).

### Added

- **Overlay fabric** (two new crates: `boatramp-overlay-proto`, the pure protocol/crypto core, and
  `boatramp-overlay`, the async runtime):
  - identity + peer policy over the existing Ed25519 / `TrustSet` substrate, and an offline,
    holder-key-bound COSE **overlay-dial capability** + gate (no control-plane round-trip);
  - QUIC on RFC-7250 **raw-public-key TLS** (reusing `boatramp-rpktls`);
  - a one-round hybrid-KEM **relay-blind E2EE** splice — the relay sees only ciphertext;
  - a **resumable circuit** that survives a link swap with zero loss or duplication;
  - ICE + **direct-path promotion** (a QUIC hole-punch pinned to the E2EE-learned identity), so a
    flow migrates off the relay and keeps running after the relay is gone.
- **`boatramp forward` + the overlay serve roles.** The `boatramp forward <local> <target>` CLI (a
  plain client-edge, explicit per-port forward, no OS capture), plus the **relay/ingress** and
  **egress/terminator** roles served from a new `[overlay]` config section (`relay_listen` +
  `allowed_clients` + `routes`; `egress_listen` + `services`), so a cluster can accept a forward.
- **`boatramp overlay grant` + one-flag forward.** An admin mints a holder-bound dial capability for
  a service (offline, signed by the cluster root) and gets a single `brfwd1` **forward ticket**
  bundling the relay, the pinned identities, and the token; the operator redeems it with
  `boatramp forward <local> --ticket <blob>` — the `ssh -L`-shaped one-liner. The five explicit flags
  remain as the escape hatch.
- **Self-serve forward discovery.** `boatramp forward 127.0.0.1:5432 svc/db` with no topology flags:
  the relay, egress, and a holder-bound dial capability are resolved from the operator's own boatramp
  token via the control plane (`/api/overlay/dial`, `/api/overlay/services`), the overlay identity is
  auto-managed, and the relay's client-auth posture is auto-detected. `boatramp overlay ls` and
  `boatramp overlay resolve <name>` list and inspect the cluster's overlay directory. An eager
  preflight dial validates reachability before the local port is bound, so a failure is immediate and
  actionable rather than a silently dead port. The explicit `--relay` / `--egress-id` / `--ticket`
  flags remain for control-plane-less forwards.
- **Cluster mesh on the overlay.** `[cluster.mesh] transport = "overlay"` carries the Raft peer mesh
  (consensus RPCs + client-write forwarding + stream fan-out) over overlay QUIC instead of HTTP,
  reusing the mesh's existing raw-public-key identity + **live** trust set. Default stays HTTP.
- **Standalone-function site-blob binding** (`FunctionConfig.blob_site`, mailroom #13). A
  bus-triggered standalone function can bind a named site's shared blob namespace, matching the
  consumer / handler / producer scope — gated by the same `allow_imports` consent + container
  allowlist + per-tenant confinement, fail-closed.

### Fixed

- **Host stream fan-out was unreachable by any deployed producer** (mailroom #14). The host stream
  surfaces subscribed the bare-site scope `{site}/<topic>`, but a deployed guest `wasi:messaging`
  binding publishes the project-qualified `{project}/{site}/<topic>`, so no handler, function, nor the
  #12 messaging shim could reach a host stream's keyspace, and two projects on the same site-name
  shared one keyspace (a cross-project collision). The subscription scope is now project-qualified
  structurally via `ProjectRef::qualified` across all three fan-out surfaces — SSE (`serve_stream`),
  WebSocket (`serve_ws_stream`), and GraphQL-SSE subscriptions (`serve_graphql_subscription`) — each
  with a ≥2-tenant test asserting a foreign tenant's events are never delivered.

### Security

- The overlay was reviewed to convergence. The egress is **zero-trust**: it re-authorizes the sealed
  dial capability end-to-end against its own trust root and the cryptographically-proven client
  identity before connecting a backend, so a compromised or misrouting relay cannot reach one;
  authorization is anchored to the service the egress actually fronts. The consensus mesh and the
  network-exposed egress are bounded against resource-exhaustion (handshake timeouts + concurrency
  caps + chunked reads). No reference-project vocabulary survives in the shipped crates.
- The self-serve relay runs **capability-only** by default — any client may connect at TLS, and the
  signed, scoped, holder-bound dial capability plus the egress's end-to-end re-authorization are the
  authority; the posture is an explicit `[overlay] client_auth` setting with no silent accept-any
  fallback (`mutual-pin` keeps a static client-certificate allowlist where wanted). The dial
  capability's TTL is clamped (`max_dial_ttl_secs`, default 24h; the per-request default is 1h), so an
  offline-verified, irrevocable capability cannot grant unbounded access. Minting the capability
  (`Overlay·Write`) is admin-only by default; delegating self-serve to a non-admin operator takes an
  explicit overlay role grant.

## [0.41.0] - 2026-10-20

The compute messaging bind is now live. A native or container workload can use the project messaging
bus the same way it already uses SQL and blob storage: `compute set --bind messaging` is a real
binding, symmetric with `--bind sql` and `--bind blob`. Previously the binding was parsed but dead —
only a WebAssembly guest could reach the bus — so a native MX edge, a batch producer, or an event
consumer had no way to enqueue or drain work. Now it can both publish to and consume from
`{project}/bus/<topic>` over a scoped local shim.

### Added

- **Compute `--bind messaging` shim.** `compute set --bind messaging` injects a live
  `BOATRAMP_MESSAGING_URL` plus a project/topic-scoped `BOATRAMP_MESSAGING_URL_AUTH_TOKEN`. The shim
  serves the project bus `{project}/bus/<topic>`:
  - `POST /publish/{topic}` — publish (optional `delay_ms` / `ttl_ms` / `priority`);
  - `POST /claim/{topic}` — lease up to `max` messages for `lease_ms` (at-least-once, competing
    consumer), returning each payload plus an opaque ack handle;
  - `POST /ack` — delete a claimed message; `POST /nack` — redeliver it (optionally after `delay_ms`).

  The project is taken only from the token's bus prefix, so cross-project access is impossible, and a
  claimed message's ack handle is re-authorized through the same scope check on `ack`/`nack` — a
  forged handle cannot escape the token's scope. A new **`boatramp compute bind-messaging [--export]`**
  dev/CI affordance lets a local process use the bind in offline proofs, mirroring `bind-blob`. Closes
  mailroom request #12.

### Security

- Publish and consume enforce the same project / topic confinement, proven by a mutation-verified CI
  gate: a cross-topic, traversal, or unauthenticated `claim`/`ack` each fails the gate.

## [0.40.0] - 2026-10-20

Per-subscriber-filtered, authorized live streams. A host `stream` (the SSE / WebSocket topic fan-out)
can now authorize each connection and deliver only the topics it is entitled to — the streaming
analog of the platform's per-request tenancy scoping. A subscriber to a shared inbox, a chat room, or
a per-user feed receives events only for the scopes it belongs to; a non-member is refused, and a
cross-scope event is never delivered. Off by default: a `stream` with no `authz` broadcasts exactly
as before.

### Added

- **Per-connection stream authorization** (`routing.streams[].authz`), in two forms:
  - **`scoped`** — the host verifies the connection's bearer (`token_claims`, the same app-IdP
    verification handlers and the data connector use), resolves the route's `:name` scope capture,
    and requires every membership check to pass: **`claim`** (a verified-token claim enumerates the
    scopes the subscriber may join) and/or **`sql`** (a parameterized predicate against the site's
    managed database). The connection then subscribes only its `{name}`-substituted topics.
  - **`guest_mediated`** — the host invokes a guest authorizer function (forwarding the bearer, and
    the host-verified principal when `token_claims` is set); it returns the per-subscriber topic set,
    confined to the declared `topics` templates.
  - A missing / invalid token is `401`; a non-member (or a non-existent scope — no oracle) is `403`.
    A bidirectional WebSocket stream scopes its inbound `publish_topic` per connection too.
- A **"Per-subscriber scoped streams"** how-to, plus a pre-release documentation pass that fixed
  accumulated drift (broken route examples, stale CLI output flags, wrong API endpoints) and filled
  gaps (a project export / import / clone how-to; the streams-`authz` and per-site-subgraph reference
  rows).

### Changed

- **Release process:** the full nightly preflight matrix (all-features tests + nix checks + the
  NixOS-service VM + the operator kind-e2e) is now a structural **precondition** of publishing — the
  Release workflow runs it on the exact release commit and gates the GHCR images, the GitHub release,
  and the crates.io publish on it, so nothing ships unless it is green. The matrix is defined once in
  a reusable workflow that the scheduled Nightly also calls.

### Security

- The disclosure boundary is fail-closed and was security-reviewed (no critical / high findings).
  Apply-time validation rejects an ungated `topics` / `publish_topic` scope template, an empty
  membership set, a scoped `token_claims` with no JWKS source, and a guest-mediated templated
  `publish_topic`. The SQL membership predicate **binds** its `$name` placeholders as parameters
  (never string-interpolated); a guest authorizer's principal header is host-set only (not
  client-spoofable); `.`/`..` scope segments are rejected. A multi-member isolation gate (2
  subscribers × 2 mailboxes) proves 403-non-member + zero cross-delivery, with an end-to-end libsql
  SQL-membership CI gate.

## [0.39.0] - 2026-10-19

Per-site GraphQL subgraph composition. A `federated` gateway site can declare an explicit subgraph
**include list** and then composes a genuinely distinct supergraph from exactly that subset —
planning, execution, **and introspection** reflect only those subgraphs. An excluded subgraph is
*absent* from that host's schema (invisible to introspection, unplannable, uncallable), not merely
unreachable, with no dependence on the introspection switch. This turns "one project = one GraphQL
API" into purpose-built per-host surfaces (admin vs. tenant, public vs. internal, full vs. partner
slice) from one project and one subgraph library. Off by default: a site with no `subgraphs` composes
one supergraph for every host, exactly as before.

### Added

- **Per-site subgraph composition** (`[handlers.graphql] subgraphs: Option<Vec<String>>`): an include
  list of registered subgraph names a `federated` site composes. Absent ⇒ all registered subgraphs
  (backward-compatible, byte-identical). Each distinct resolved set composes and caches its own
  supergraph, keyed by a stable hash of the canonical (sorted, deduped) name set — two sites with the
  same set share one composed supergraph, and recomposition still happens only on a registry-version
  change.
- **Federation introspection** on the gateway edge: a `__schema` / `__type` query against a
  `federated` site is now answered from that site's composed (subset) type system, so introspection
  honestly reflects only the site's subgraphs. Federation machinery (`@key` / `@external` /
  `@shareable` / `@tenant` / `@edgeHidden` / `@link` directives, the `_Service` / `_Entity` / `_Any` /
  `_FieldSet` types, the `_service` / `_entities` roots) is stripped, and edge-hidden roots are omitted
  too — so introspection never reveals a root that plans as unknown. Internal paths (`graphql::run`,
  `emit::invoke`) continue to compose the full project supergraph, independent of any site's subset.
- A **"Per-host GraphQL surfaces"** how-to section with the admin-vs-tenant example and a
  composition-selection-vs-edge-reachability (`subgraphs` vs `edge_hidden_*`) comparison.

### Changed

- **A `federated` site with `introspection = true` now serves a real composed `__schema`.** Before
  this release the federated edge could not answer introspection at all (`__schema` planned as an
  unknown root); it now returns the site's (subset) schema. Introspection still defaults to **off** and
  the query guard enforces the policy, so only a site that has explicitly enabled introspection is
  affected — but such a site will now disclose its composed schema. Audit the `introspection` flag on
  existing federated sites if that is not intended.

### Security

- **Fail-closed at apply.** A site's `subgraphs` set is validated at both site-config write paths (the
  HTTP config PUT and the guest `admin` path) before it is stored: an empty list, an unregistered
  include, a non-`federated` gateway, or a set that is not a valid Federation subset (an included
  subgraph references an entity whose base-owning subgraph is excluded) is rejected with a precise
  error. A serve-time backstop re-validates, so a subtly-invalid live subset fails closed rather than
  serving a broken schema. A safelisted operation declared for a subset site is rejected at apply if it
  selects a root the subset does not contain.
- The introspection disclosure boundary holds by construction — the synthesizer is built only from the
  subset's SDLs and has no handle to the full project or any excluded subgraph — confirmed by a
  security review with no critical/high findings; its low-severity findings (single-underscore
  user-type stripping, dangling-name hardening, subscription over-rejection) are fixed.

## [0.38.0] - 2026-10-19

Symmetric two-tier gateway. The reverse-proxy gateway, previously operator-only (`SiteConfig.gateway`),
becomes a grant/reference model shared by a **site operator** (owns `SiteConfig.gateway` + the ceilings,
via `Site·Write`) and an **app author** (`project.cfg`/`DeployConfig.gateway`, bounded by the site,
deny-by-default), under a global-admin posture floor. Invariant: a tier may only DECLARE reach it already
holds; reaching further requires REFERENCING a grant from the tier that holds it, and references only
narrow. Off by default (a `project.cfg` with no `gateway` behaves exactly as before).

### Added

- **Project-tier gateway** (`DeployConfig.gateway`): an app author may declare `upstreams` + `routes`.
  A project upstream may target only its **own compute** (by name), a **public** host, or a **shared**
  site upstream (by name) — a raw private/loopback/metadata/ULA address is REFUSED at the project tier,
  **posture-independently** (a relaxed node posture cannot open it), enforced at declare AND on every
  resolved address at serve (HTTP + websocket-upgrade, no TOCTOU).
- **Site grants + ceilings**: a site upstream may be `shared` (its NAME enters the project namespace,
  opaque — the project never sees its target/creds); `GatewaySiteCaps` (max project upstreams, max
  backends/fan-out, a `project_egress_hosts` glob allowlist); and `reserved_paths` (globs a project route
  can never shadow — operator-routes-win precedence, enforced structurally at resolution).
- **Node posture floor** `[security] gateway_egress_allow` (global admin): a project raw-target host must
  clear BOTH the site allowlist and this node allowlist.
- **Declarative `gateway apply <file> [--dry-run]` / `gateway export [file]`** (RON/JSON): round-trip a
  site's whole gateway + ceilings as one `GatewayDoc`. Project gateways ride the existing `project.cfg`
  apply; the project-tier ceilings are enforced at server-side deployment activation (the
  reference-opacity-correct point — the app author can't read the site config; the server can).

### Security

- The project egress-host allowlist parses an upstream target with the **authoritative WHATWG `url`
  parser** (the one `reqwest::Url` uses to dial), not a hand-rolled split — so the allowlist decision and
  the connection agree by construction (a `\`/`@` authority trick can't make them diverge). Verified by an
  A2+B+C security review + a mutation gate that proves the reserved-path and egress checks are load-bearing.
- The reserved-path guard fails **closed** on a malformed glob; `validate_site_gateway` runs at the core
  config-write chokepoint (so a raw-API or guest `admin:site` write can't persist an invalid gateway).

### Notes

- Site ceilings (`max_project_upstreams`/`max_backends`) are enforced at deployment **activation**; tightening
  them re-bounds a project on its next activation, not retroactively.
- A guest granted `admin:site` is the site operator for its project and can write the gateway grants/ceilings
  (it cannot relax the posture floor or the project-tier private-reach bright line).
- `gateway export` serializes the operator's own `SiteConfig.gateway`, which may include upstream credential
  headers — treat exported files as secret-bearing. An IPv6-literal egress-allowlist entry is written
  bracket-free (e.g. `::1`, not `[::1]`).

## [0.37.0] - 2026-10-19

Consistent command output across the whole CLI. Every `boatramp` subcommand now produces a *typed
result* that is rendered once, at the dispatch boundary, as human-readable text (the default,
unchanged) or machine-readable JSON — replacing the ad-hoc `println!` scattered through each command.
The same command reports the same facts whatever the caller: a terminal, a captured pipe, or a script
that wants JSON.

### Added

- **Global `--output-format human|json` (env `BOATRAMP_OUTPUT_FORMAT`, default `human`).** Applies to
  every subcommand. `human` reproduces the previous text output; `json` emits the command's result as a
  typed JSON object — a status as `{"result": "…", …}`, a listing as a real array, a report as a
  structured object — for scripting and other callers. (Internals: a `crate::output::Rendered` trait
  with a single `emit` at the dispatch boundary; ~43 command modules converted. Progress/status go to
  the `tracing` sink, errors propagate as before.)

### Changed / BREAKING (CLI)

- **`--output-format` is the single output control; the legacy per-command output flags are removed.**
  `version --json`, `capabilities --json`, `db --json`, `blob {migrate,drain,purge,status,verify,rehome}
  --json`, `sql query --format`, and `compute status --format` no longer exist — pass
  `--output-format json` instead. (`capabilities --check`, `blob mint-upload --emit`, and `serve --format`
  — the `boatramp.cfg` decoder — are unaffected; they are not result-format flags.) JSON output is now the
  canonical typed envelope, which differs from some commands' former ad-hoc JSON shapes.
- **Progress, status, and diagnostics now go to the `tracing` sink (stderr), not stdout.** A command's
  *result* is what renders to stdout (or as JSON); intermediate steps ("uploading…", per-item progress,
  resolved-backend echoes) are `tracing` events on stderr, consistent with the server and with
  `BOATRAMP_LOG_FORMAT=json`. Pipeable *data* — listings, exports, the `blob put` hash, `compute exec`'s
  passthrough stream, the `logs --follow` tail — stays on stdout.

### Notes / script impact

- Scripts that parsed a command's confirmation/progress *text* from stdout should use the exit code or
  `--output-format json`; the final result text/JSON remains on stdout.
- A few commands print failure detail to stderr and exit non-zero on error (the typed result renders
  only on success): `function test`/`invoke` (failure), `scrub` / `domain verify-records` (findings),
  `project doctor` (findings).
- `logs --follow` streams human lines and does not honor `--output-format json`; a bounded `logs` fetch
  does.

## [0.36.0] - 2026-10-18

The whole mailroom capability-request backlog, bundled into one release: host-side support for
first-party apps (mailroom) to run as boatramp guests. Every feature is off by default or inert
until configured — a node that enables none behaves exactly as before.

### Added

- **On-demand per-SNI TLS at scale (`[serve.on_demand_tls]`, default off).** A multi-tenant edge
  fronting many customer-owned hostnames issues (and caches) a cert on the first TLS handshake for an
  unknown-but-**verified** SNI, instead of pre-registering one per hostname. The authorization gate is
  the #02 verified-domain allowlist: an SNI must resolve to a site AND hold an **ownership-verified**
  record (exact, or a DNS-verified ancestor zone covering the subtree) — mere resolvability never
  issues, so a flood of unknown names can't become an ACME storm. Default challenge TLS-ALPN-01 (the
  443 edge, no extra port); `dns-01` via the node's ACME DNS provider. Cluster-aware: the leader
  issues (sole DNS-01 writer) and followers serve the replicated cert via a cross-node certreq queue;
  the ACME account persists (envelope-wrapped) across restarts. A dedicated host-owned **listener**
  (e.g. a mail port) can opt in (`[serve.listeners.<name>.tls] on_demand`) and gets per-SNI issuance
  the same way — protocol-agnostically (TLS management is unaware of what speaks over the connection)
  and **scoped to its own project's** verified domains.

- **Per-listener TLS termination for inbound guest listeners.** The host terminates TLS and hands the
  guest a decrypted plaintext stream (the guest does no crypto): **implicit TLS** (465/993) via
  `[serve.listeners.<name>.tls]` cert/key, and **declarative STARTTLS** (25/587/143) via a
  `tls.starttls` grammar. STARTTLS is a generic, protocol-agnostic trigger→response→wrap pump — the
  only protocol-specific datum is the operator-declared `trigger`/`response` (SMTP/IMAP/POP3 shapes are
  config, not code) — and is injection-safe against the RFC 3207 §4 / CVE-2011-0411 class (byte-at-a-
  time pre-TLS, the trigger line never forwarded, post-trigger bytes consumed only by the TLS layer).

- **Session-over-listener mode (`[serve.listeners.<name>] mode = "session"`) — idle-connection
  suspension.** Drives a listener connection through the re-entrant session model instead of the
  long-lived `tcp-connection-handler`: the host owns the socket and re-enters the guest's
  `session-handler` per inbound batch with a host-held checkpoint, holding **no wasm instance between
  batches**. A mostly-idle connection (IMAP IDLE, long-poll) costs ~a socket + a small in-memory
  checkpoint, not a pinned instance, and a protocol-idle-but-alive connection is never evicted for
  inactivity (only `max_conn_duration` + a dead peer end it). The guest holds neither `wasi:sockets`
  nor `wasi:io` (opaque frames only). Re-entries run on a dedicated concurrency pool (never the shared
  async lane), each bounded by a per-re-entry wall-clock deadline, under a node-global connection
  ceiling.

- **Handler SSE / server→client push — documented end to end** (`background-work.md`,
  `deploy-handler.md`): the host `[stream]` topic→SSE fan-out and the guest-authored streaming-response
  lane (`#[handler(stream)]`), now with the streaming lane holding its concurrency permit for the
  stream's life + an idle/max-duration reclaim.

- **Debug GHCR image variants** — additive `-debug` tags (busybox + strace/ltrace/procps/lsof) built
  in the Release GHCR step, for live diagnostics without a separate toolbox.

- **`boatramp compute bind-blob` — a dev/CI blob-shim affordance.** Mints a blob-shim
  `BOATRAMP_BLOB_URL` + token for a **non-managed local process** (the blob analogue of pointing a
  process at `DATABASE_URL`), so a test harness can exercise a handler↔native-worker shared-blob
  round-trip offline. `boatramp compute bind-blob --site <s> [--container <c>] [--project <p>]
  [--export]` prints the env to export. Backed by `POST /api/compute/dev-bind-blob`
  (**`System·Admin`**, node-global) and gated by a new **`allow_dev_blob_bind`** posture knob
  (env `BOATRAMP_SECURITY_ALLOW_DEV_BLOB_BIND`) that is **on only in the `dev` profile** (off in
  single/multi-tenant; an operator opts in explicitly). The credential reuses the exact managed
  binding path, so it carries the **identical** site/container confinement a managed workload gets.
  `501` when the blob-shim is inactive.

- **Warm floor for latency-critical handlers (`[handlers] keep_warm_max`).** Pins up to N request
  components in a never-serve-evicted set so a latency-critical face does not cold-start under cache
  pressure. Absent/`0` ⇒ off (the plain LRU). Env `BOATRAMP_HANDLERS_KEEP_WARM_MAX`.

- **Portable cross-node AOT component cache (`[handlers] aot_artifact_cache`, default off).** When
  enabled on a node that has a `[secrets]` envelope, each request component's precompiled artifact is
  published (cluster-authenticated) to the shared blob store, and a **fresh replica hydrates it
  instead of recompiling** — removing the first-request compile on a new/restarted/rolled replica.
  Security: the artifact is loaded via `Component::deserialize` (native code), so every artifact is
  wrapped in an **HMAC keyed by a per-cluster secret** (a dedicated 32-byte root, sealed via the
  `[secrets]` envelope, stored in the control-plane KV, unsealed fleet-wide) and the MAC is **verified
  before deserialize**; any miss/verification-failure/incompatibility **falls back to compiling the
  content-addressed source** (never serves unverified code, never fails a request). A node without an
  envelope never participates. Tunable per-artifact ceiling `[handlers] aot_artifact_max_bytes`
  (default 32 MiB). Env `BOATRAMP_HANDLERS_AOT_ARTIFACT_CACHE` / `_AOT_ARTIFACT_MAX_BYTES`. The
  existing on-disk wasmtime compile cache (restart-local) is unchanged and complementary.

- **Zero-copy blob-ref handler responses.** A handler serving a large STORED object (a download,
  an attachment) can now respond with a **blob reference** instead of copying the bytes through the
  guest in 4 KiB WASI chunks: it returns an empty body plus `x-boatramp-blob-ref: <container>/<key>`
  (status + content-type set as usual), and the edge streams that object straight from the handler's
  own blob backend — `sendfile` on a local backend over plaintext, an mmap'd slice on TLS, or a
  host-side stream on a remote backend — so the object bytes never traverse the guest. A single HTTP
  `Range` is honored (`206` + `Content-Range`). The reference resolves through the handler's EXACT
  `wasi:blobstore` confinement (host-stamped `hblob/{project-qualified-site}/` prefix + the
  `blobstore_containers` allowlist + the object-key traversal screen), so it grants no new authority —
  only a faster path to bytes the handler could already read; a traversal / cross-site ref is refused.
  Absent the header, responses are byte-for-byte unchanged (small/generated bodies still buffer). No
  WIT/shim change (a guest library sets the header; the host does the swap).

- **Host-side TLS termination for inbound guest listeners (implicit TLS).** A `[serve.listeners.<name>]`
  may now declare a `tls` block (`cert_file` + `key_file`); the host completes the TLS handshake at
  accept and hands the `tcp-connection-host` guest a **decrypted plaintext** stream — so a guest can
  serve a TLS-mandatory protocol (e.g. SMTPS/IMAPS on 465/993) while staying TLS-free (no in-wasm
  crypto). The private key lives only in the host's rustls config, never reaching the guest; a failed
  handshake drops the connection (no plaintext fallthrough); a TLS-declared listener on a build without
  the `tls` feature, or with an unloadable cert, is not bound (fail-closed). Reuses the HTTP edge's
  rustls stack + conn-lane hardening. No guest/WIT change.

- **STARTTLS for inbound guest listeners (declarative, protocol-agnostic).** The same `tls` block may
  now carry a `starttls` sub-block, turning a listener into a STARTTLS endpoint (25/587/143): the
  connection starts **plaintext**, the host forwards the guest's own dialog (greeting, capability
  advertisement) verbatim, and on a configured trigger line it upgrades the socket to TLS in-band,
  then passes the decrypted bytes through — so a guest can serve SMTP/IMAP/POP3 STARTTLS while doing
  no crypto and with no WIT/shim change (it runs byte-identically to a plaintext listener). The one
  protocol-specific fact is **config data** — `starttls: ( trigger: "STARTTLS", response: "{tag} OK
  begin TLS", tag_capture: true )` (IMAP; omit `tag_capture` for SMTP `STARTTLS` / POP3 `STLS`) — and
  the host runs a generic trigger→response→upgrade engine with no mail-protocol shapes hardcoded.
  **Injection-safe by construction** (RFC 3207 §4 / the CVE-2011-0411 class): the host reads the
  pre-TLS bytes one at a time and stops at the trigger line's terminator, so a byte pipelined after
  `STARTTLS` is consumed only by the TLS handshake (a malformed ClientHello ⇒ the handshake fails and
  the connection drops) — never buffered and replayed as a post-TLS command. A STARTTLS listener
  still requires `cert_file` + `key_file`; a `starttls` block without them, an empty trigger, or a
  `{tag}` response without `tag_capture`, is refused at config load. The per-connection idle /
  max-duration / max-conns bounds apply throughout (a client that connects but never sends the
  trigger idle-times-out).

- **Optional swap-in `-debug` container images.** The Release GHCR step now also builds + pushes
  `…:<tag>-debug` (+ `:debug`) variants of the base and cloudflare images, bundling a shell +
  `strace`/`ltrace`/`procps`/`lsof`/`busybox`/`coreutils` for incident debugging. Additive — the lean
  default images are unchanged (the debug tooling is a separate layer on the same app layer), opt-in by
  tag (swap during an incident, swap back). `gdb` is omitted to keep the image small; `strace`/`ltrace`
  need `--cap-add=SYS_PTRACE` at runtime.

- **On-demand per-SNI TLS issuance at scale (`[serve.on_demand_tls]`, default off).** On a cluster
  `--tls acme-dns` node, enabling this lets the edge **issue + cache a certificate on the first TLS
  handshake** for an unknown custom hostname — so a multi-tenant edge fronting thousands of customer
  domains no longer needs a pre-registered cert per hostname. Issuance is **gated by the #02
  verified-domain allowlist**: only a hostname that has been attached + ownership-verified can trigger
  an order; an arbitrary/unverified SNI is refused with **no ACME order placed**, so a flood of unknown
  names cannot become an ACME / rate-limit storm (a negative cache, a bounded trigger queue, a global
  concurrency cap, and an hourly order limiter bound the worst case). The first handshake for a new
  name fails fast and the client's retry is served once the cert is warm; the cert persists in the
  replicated control-plane store and the **leader is the sole issuer** (followers serve the replicated
  cert, never contacting the CA), so N replicas don't each order. Default challenge is **TLS-ALPN-01**
  on the 443 edge (no extra port), composed with the existing static wildcard resolver (the wildcard
  wins; on-demand handles everything else). Env/config: `[serve.on_demand_tls] enabled`, `challenge`
  (`tls-alpn-01`/`dns-01`), `directory_url`, `contact_email`, `max_inflight`, `negative_ttl_secs`,
  `rate_limit_per_hour`. (Follow-ups: the mail-listener SNI path, DNS-01 on-demand wiring, a replicated
  cross-node issuance queue, and reusing one ACME account across restarts.)

### Fixed

- **Streaming-lane lifecycle: a streaming response now occupies its slot for the stream's whole
  life, and a silent/abandoned stream is reclaimed.** A `#[handler(stream)]` response (SSE, chunked,
  agent token streaming) previously released its streaming-lane concurrency permit and in-flight
  count when it produced the response *head*, while the guest kept streaming the body on a detached
  task — so `streaming_max_concurrency` did **not** actually bound the number of concurrent open
  streams (a slow-client / long-SSE pile-up could exceed it) and a stream was torn down only by the
  absolute `streaming_max_timeout_ms` epoch deadline. Now the lane permit **and** the component
  in-flight guard are carried inside the response body and released only when the body completes or
  the client disconnects (so the bound is real and a dropped connection reclaims the slot promptly),
  and a per-node **idle cap** (`[handlers] streaming_idle_timeout_ms`, env
  `BOATRAMP_HANDLERS_STREAMING_IDLE_TIMEOUT_MS`, default 600 s, floored at 1 s) tears down a stream
  that emits no frame for that long — the slowloris bound for the streaming lane, mirroring the
  inbound-TCP conn-lane idle/max-duration watchdog. A well-behaved heartbeat-sending SSE stream is
  never affected. Each streamed chunk is now also **flushed** to the transport, so a streaming/SSE
  event reaches the client promptly instead of lingering in a buffered TLS record until the next
  chunk. No API/WIT change; a correctly-behaving stream is observably unchanged apart from prompter
  delivery.

### Documentation

- **Server→client push (SSE) from handlers is now documented end-to-end.** "Run consumers, crons,
  and streams" gains the missing **streams** section — declaring a host `[stream]` route that fans a
  messaging topic out to browser `EventSource` clients (presence/assignment/notification feeds), the
  publish side, Last-Event-ID resume, heartbeats, the idle/max-duration + per-scope/per-IP caps, and
  the WebSocket backchannel variant — and "Deploy a handler" gains a **streaming responses** section
  for a guest-authored `text/event-stream` body (`#[handler(stream)]`), including the streaming-lane
  caps above. A decision table maps each push shape (stream fan-out · streaming handler · duplex
  session) to its primitive. (These primitives already shipped; this closes the documentation gap.)

## [0.35.2] - 2026-10-16

**Fix: `project export` / `import` (and `sql exec`) now actually run the SQL client on a
container/firecracker node.** v0.35.1 wired the managed-SQL seam off the native `container` backend, but
two defects in that backend's never-before-exercised ephemeral-one-shot path still broke the real dump on a
no-Docker (fly/firecracker, multi-tenant) node:

- **A `name:tag@digest` image ref 404'd the manifest.** The OCI reference parser split on `@` first and left
  the `:tag` embedded in the repository path, so a digest pin of the form shown in the v0.35.1 docs
  (`pgvector/pgvector:pg16@sha256:…`) resolved to repo `pgvector/pgvector:pg16` and the manifest GET 404'd.
  A ref that carries BOTH a tag and a digest now strips the tag (the digest is authoritative), so the
  documented pin form works; a tag-less digest pin was unaffected.
- **The client ran without the image's `PATH` → `pg_dump … exited 127`.** The native `container` backend's
  one-shot worker `execve`'d the bare `argv[0]` (`pg_dump`) with only the `PG*`/`MYSQL*` connection vars in
  its environment — no `PATH` and no PATH search — so a client binary that lives on a non-default directory
  (e.g. `/usr/lib/postgresql/16/bin` on `pgvector/pgvector`) was not found and the dump exited 127. The
  backend now seeds the one-shot's environment from the **pulled image's OCI config `Env`** (notably `PATH`,
  with the caller's connection vars overlaid on top and winning on conflicts) and honors the image's
  `WorkingDir`, and the worker resolves a bare `argv[0]` against that `PATH` (`execvpe`; an absolute
  `argv[0]` is still used verbatim, so every existing launch is byte-for-byte unchanged). The image config is
  cached in a sidecar beside the staged rootfs, so the cached-rootfs fast path needs no re-pull. Because this
  is the single `run_ephemeral` seam, the one fix covers `project export`, `project import` (`pg_restore`),
  and `sql exec`, for both Postgres and MySQL clients.

## [0.35.1] - 2026-10-16

**Fix: `project export` / `import` (and `sql exec`) now work on a container/firecracker node.** The
managed-SQL seam that dumps/restores a Postgres/MySQL database via an ephemeral `pg_dump`/`mysqldump`/`psql`
one-shot was wired ONLY from the Docker-daemon backend — so on a node without Docker, i.e. every
fly/firecracker (native `container`) node, it silently never wired and `boatramp project export <project>`
failed with `pg/mysql export/import needs the operator-SQL seam … not configured on this node`. It now also
wires off the native `container` backend (which has implemented `run_ephemeral` since v0.32.0), so
export/import/`sql exec` of a managed database work on a container-only node.

### Pin the ephemeral SQL-client image by digest (config)

- New `[compute] pg_client_image` / `mysql_client_image` — env `BOATRAMP_COMPUTE_PG_CLIENT_IMAGE` /
  `BOATRAMP_COMPUTE_MYSQL_CLIENT_IMAGE`. When set, the value is used VERBATIM as the ephemeral client image
  instead of the version-computed `pgvector/pgvector:pg{major}` / `mysql:<maj.min>` tag — so an operator can
  supply a provenance-pinned `name@sha256:<hex>` ref that the **multi-tenant** posture accepts (it refuses an
  unauthenticated on-demand pull of a mutable tag), with **no rootfs staging**: boatramp pulls + runs it
  through the normal on-demand path. A wrong-major pin fails loud at dump time. This is the lighter-weight
  alternative to the air-gap `[compute] client_image_rootfs` map for a node with registry egress; `None`
  (default) keeps the computed tag, and one pin covers export, import, and `sql exec` (a single seam).

## [0.35.0] - 2026-10-15

**One layered config resolver for every subcommand.** boatramp's daemon configuration is now
resolved by a single [figment](https://github.com/SergioBenitez/Figment)-based pipeline —
`built-in defaults → boatramp.cfg → BOATRAMP_* env → explicit CLI flags`, highest wins — that
replaces the three hand-rolled, serve-biased env loaders (the `serve` clap `#[arg(env)]`
layer, `apply_env_overrides`, and the ad-hoc `std::env::var` reads for `serve.kv.*`). Env
coverage used to drift and was serve-only; it is now uniform and single-sourced.

### Added

- **The `BOATRAMP_*` daemon-config env vars now configure every subcommand**, not just
  `serve`: the offline operations `boatramp migrate`, `boatramp blob …`, and `boatramp token
  …` honor them too. A file-less (12-factor) deployment can drive `blob migrate` from
  `BOATRAMP_BLOBS` / `BOATRAMP_S3_BUCKET` / the whole `[serve]` + `[serve.kv]` surface, exactly
  as `serve` does. **Env variable names are unchanged.**
- **`boatramp config dump [--file boatramp.cfg] [--explain]`** — print the fully resolved
  static daemon config (file + env) as JSON, with the secret-bearing fields (auth root key,
  bootstrap secret, azure access key, external-signer key, sealed-credential refs,
  `cluster.join_token`) **redacted**. Client-side; no server contacted.

### Changed

- Resolution precedence is uniform everywhere: **explicit CLI flag > `BOATRAMP_*` env >
  config file > built-in default**. A flag left at its default no longer shadows the file or
  env (the former `--blobs`-explicit-set special case is gone). Config can be given entirely by
  file, entirely by env, or any mix.
- A **malformed value fails loudly at startup** — a non-numeric number, unknown enum, or bad
  address is rejected rather than silently defaulted. Bool values accept the same
  `true/false/1/0/yes/no/on/off` spellings as before (now whitespace-tolerant, so a templated
  `"true\n"` parses).

### Fixed

- **A `[cluster]` section missing its required `listen` is now rejected at load** instead of
  being silently dropped — a misconfigured cluster can no longer boot as a non-cluster node.
- The fail-closed config validators (SQL db-name / blob-project / listener checks) now run on
  the **fully merged** (file + env + flags) config, so an invalid entry introduced by any layer
  fails closed at boot.

No HTTP/WIT/shim change. See `docs/src/explanation/config-model.md` for the config contract.

## [0.34.0] - 2026-10-15

**Migration-safety rewrite + two data-loss fixes.** A routine v0.30→v0.33 roll crash-looped a
production node: `serve --auto-migrate` ran the v0.31 default-scope re-home as a boot side effect, hit
a name collision, and exited non-zero into a restart loop. This release rewrites the control-plane
store migration so a binary roll can never brick a boot, makes the re-home reversible and interactive,
and fixes two independent data-loss bugs the incident exposed. No WIT/shim change.

### serve never bricks on a store migration

- `serve` NO LONGER runs a data re-home as a boot side effect and NEVER exits on a below-version store.
  A store below the current schema version is served on its EXISTING layout via new
  backward-read-compat decorators — so rolling the binary is a true no-op (no crash-loop, no 503
  window, nothing appears to vanish) — and it logs the explicit `boatramp migrate` step. Both the
  single-node and cluster paths.
- Backward-read-compat on all three substrates, selected from the store's schema state and a no-op on
  a fresh/migrated store: KV (`hkv/` + `mq*/` translate to the bare old spelling, reads and writes),
  blob (a pure translating backend), and libsql (an open-path resolver that opens the bare file in
  place — also closing the earlier hazard where a post-flip open auto-created an EMPTY database).
- `--auto-migrate` is kept but made FAILURE-SAFE: it stages at boot (before the runtime is built), and
  on ANY failure logs and falls through to serving the existing layout — it can no longer exit.

### Reversible + interactive migration

- `boatramp migrate --abort` rolls a staged (dual-soak) migration back to the exact pre-forward bytes,
  fail-closed: it refuses (deleting nothing) if any staged key received a write during the soak.
- `boatramp migrate --interactive` + a console **Store migration** wizard (Maintenance page) walk the
  operator through the plan, pausing at each decision (a name collision → rename / skip / abort) and
  staging the chosen routes. The console arms the answers and the node stages them at the next restart
  (before serving), so no process ever serves through a stale layout.
- New `System·Admin` admin API `/api/store-migrate/{status,arm,abort}` backs the console — node-global,
  at a hyphen path that cannot inherit the per-project `/api/migrate/` (SQL-schema) right.

### Default-scope name collisions — data-aware

A default-project `site`/`compute` named `default`, or named like an existing tenant project, would
share a bare keyspace with that project with no provenance to split the two. The re-home is now
**data-aware** about this: when the colliding default-project resource has provably NO data-plane
footprint — its capability ceiling permits neither `wasi:keyvalue` nor `wasi:messaging`, no attributable
`hkv/`/`mq*/` key exists under its name, and (online only) an authoritative blob scan of `hblob/`/`mqp/`/
`mqgp/` finds no object — there is nothing to strand, so the online re-home (the `serve` boot stage, the
console **Store migration** wizard, and the `/api/store-migrate` API) proceeds automatically. This is
the common case, e.g. a marketing `site` that only serves `wasi:http` (the incident's own
affected site).

A **data-bearing** commingle, a resource named literally `default`, a reserved-scope-prefix name, any
store/scan error, and *every* collision seen by the offline `boatramp migrate` CLI (which has no
object-store handle, so it stays conservative and blocks) still refuse — as an offline error, never a
boot brick. Resolve those with existing operator tools: **re-create the colliding resource under a new,
non-colliding name via the normal deploy flow (e.g. `boatramp deploy --site <new> …`), delete the old
one, then re-run `boatramp migrate`** (interactive or not). `--interactive` / the console wizard surface
each collision and re-check it. The old silent-strand `--allow-default-named-resource` flag is removed.

### Data-loss fixes

- **GC deleted live function components.** `collect_garbage` / `blob purge --unreferenced --apply`
  referenced only site-manifest blobs, but a live function's component lives in the same
  content-addressed store (and `delete_function` defers its cleanup to prune) — so a prune deleted the
  component of a LIVE function and every invoke then 404'd. Fixed: GC now references every live
  function's active + retained components. New `boatramp blob verify` (+ `GET /api/blob-verify`,
  `System·Read`) lists dead references (referenced-but-missing blobs); repair by re-uploading
  (`boatramp blob put`, same content hash) or re-deploying.
- **`kv compact --apply` reclaimed no manifests.** The v0.33 manifest GC was a silent no-op after its
  first run — SlateDB advances a `gc/manifest.boundary` file via `PutMode::Update`, which
  `object_store`'s `LocalFileSystem` (a local fly volume) returns `NotImplemented` for, and SlateDB
  swallows the error — so both the offline compact and the online supervised GC deleted zero
  manifests. Fixed (`boundary_files_enabled: false`); both now reclaim the backlog.

### Configuration

- The offline store ops (`boatramp migrate`, `boatramp blob rehome`) now resolve the top-level
  `[serve]` S3 object backend from the environment — `BOATRAMP_BLOBS` plus `BOATRAMP_S3_BUCKET` /
  `_ENDPOINT` / `_REGION` / `_PATH_STYLE` — the same levers `serve` already honored through its flags.
  Previously those five had env parity only on the `serve` path, so an offline `migrate`/`rehome` on a
  file-less node couldn't see the object store from the environment. A file-less fleet (one configured
  entirely through `[env]`) therefore no longer needs a `boatramp.cfg` just to point the offline ops at
  its bucket. The base S3 credential is unchanged — the standard `AWS_ACCESS_KEY_ID`/
  `AWS_SECRET_ACCESS_KEY` chain or a sealed `[serve.s3_credential]`; env never carries raw key material.

## [0.33.0] - 2026-10-14

Control-plane KV **data-volume observability + a durable manifest-GC fix**. A shared node's SlateDB
control-plane KV had grown to 17 GB (87% of the volume — accumulated manifest versions that were
never garbage-collected) and tipped Postgres into `No space left on device`. Root-caused and fixed so
`/data` tracks the logical store (~17 MB) again, plus operator visibility into what's on the volume.

### The manifest-retention leak — root cause + durable fix

- **Root cause:** SlateDB's embedded garbage collector dies permanently on its first transient tick
  error (its dispatcher runs each tick as `handle().await?`, so one error exits the loop and nothing
  restarts it). The compactor is a separate task and keeps running, so `compacted/` stays tiny while
  `manifest/` + `compactions/` grow unbounded.
- **Fix — a supervised online GC on the writer daemon.** A new `[serve.kv.slatedb]`-configured
  background task (`gc_interval`, default 15 min; `gc_min_age`, default 1 h) runs an online-safe
  reclaim — a plain `run_gc_once` over manifest/wal/compacted/compactions, **no checkpoint-drop and no
  compaction**, the same non-fencing list+delete predicate the embedded GC uses — inside a loop that
  **logs and continues on error** (the inverse of the die-on-error dispatcher). Writer-gated (a
  read-replica and every non-SlateDB backend are no-ops); conservative `min_age` so a reader mid-scan
  never loses a referenced object. This keeps `/data` from re-filling even though the embedded GC is
  unreliable.

### Operator tooling + observability

- **`boatramp kv stats`** — physical vs logical footprint + per-subdir (`wal`/`compacted`/`manifest`/
  `compactions`) breakdown and the reclaimable delta. Read-only.
- **`boatramp kv compact [--apply]`** — offline full-merge compaction + GC reclaim (dry-run default;
  `--apply` is irreversible — it drops protective checkpoints + reclaims with `min_age=0`).
  **OFFLINE ONLY:** it cannot detect a running daemon (SlateDB's writer open is take-over, not
  refuse-if-live), so stop the daemon first — the command says so plainly rather than falsely claiming
  a fence will protect you. (A uniform out-of-band daemon lock across the offline `kv` verbs is a
  tracked follow-up.)
- **`/data` composition breakdown** added to `GET /api/node-health` and `/api/instance-stats`
  (`System·Read`): per-top-level-category byte totals (`kv-slate`, `blobs`, `compute`, …). Computed off
  the async worker (`spawn_blocking`) behind a 60 s cache so polling a large store never stalls a
  worker. No per-tenant names are exposed.

No WIT/shim change.

## [0.32.0] - 2026-10-14

Native **project export / import / clone** (env-clone): move or recover one project — its
managed-database data, libsql snapshots, blob objects, and control-plane state — between
boatramp environments as a single self-describing `BRPROJ` bundle. Operator-gated
(`System·Admin`), opt-in, and built to a hard cross-tenant-isolation invariant: a
single-project bundle carries **only** that project's material. New `boatramp project
export|import` CLI, a console "Project transfer" panel (Maintenance), and the
`POST /api/project-export` / `/api/project-import` admin endpoints.

### What a bundle carries

- **Managed Postgres + MySQL**: version-detected, dumped/restored through an **ephemeral client
  container** (`pg_dump`/`pg_restore`/`mysqldump`/`mysql`) run by the compute backend — streamed,
  so a multi-GB dump flows with bounded memory. **libsql**: per-site embedded-DB snapshots
  (no-clobber + integrity-verified on restore). **Blobs**: the project's object store, re-qualified
  to the target project on a rename.
- **Control-plane KV slice (full bundle)**: the project's config, routing pointers, RBAC/personas,
  GraphQL registry, and KEK-sealed secrets — **project-scoped by a fail-closed allowlist**
  (`project/<p>/`, `graphql/<p>/`, `hapq/<p>/`, `managed-sql-cred/<p>/`, plus the content-addressed
  `siteconfig/<hash>` bodies the project's own sites reference). Nothing from the global/shared
  keyspace rides along: no other tenant's keys, **no TLS private keys** (`cert/*`), and no global
  routing-ownership records — a portable bundle never contains a TLS key, and a clone can't claim
  the source's verified domains. A `--data-only` bundle carries application data only (no
  control-plane slice, no identity).

### Identity model (recover the same environment vs. clone to a different one)

- **`export --include-identity`** (default OFF) stages the project KEK in a passphrase-wrapped
  transport container (Argon2id → AES-256-GCM, header bound as AAD; the PKCS#12 pattern). The
  transport passphrase travels only in the `X-Boatramp-Transport-Key` **header** (never a query
  param or a log line); the CLI resolves it from `--transport-key-file`, then
  `BOATRAMP_EXPORT_TRANSPORT_KEY`, then a hidden prompt. Refused for a Vault/KMS KEK (not
  extractable) and for a data-only bundle.
- **`import --identity adopt`** (same-environment backup/recovery) installs the source KEK
  (`O_EXCL`, `0600`, no-clobber) **before** the restore, so the sealed secrets, managed-DB
  credential and SMTP passwords unseal and existing tokens stay valid.
- **`import --identity fresh`** (a different environment) installs no KEK and, after the restore,
  **drops the complete source-sealed keyspace** — operator/app secrets, all per-tenant secrets,
  SMTP profiles, and the managed-DB credential — so the target starts clean and re-provisions under
  its own identity (zero source-sealed artifacts remain). On a project *rename* the imported slice
  is re-qualified source→target first, so the drop removes the right keys.
- A `--data-only` restore is **fail-closed on schema skew**: it proceeds only when the source and
  target schema-ledger fingerprints are both present and equal (override with `--allow-schema-skew`).

### Hardening (security-reviewed)

- The ephemeral export/import client image is pulled on demand by default; under the **multi-tenant
  posture** an unauthenticated pull of a mutable tag is refused — the image must be preloaded via
  `[compute] client_image_rootfs` (air-gap) or pinned by `@sha256:` digest, so a registry/MITM can't
  substitute an image that would run with the managed-DB credential.
- The transport container's Argon2 parameters are clamped before key derivation (a crafted bundle
  can't demand gigabytes of memory to OOM the importer pre-authentication).
- A hard crash mid-export/import leaves no accumulating resource: one-shot `ephm-*` cgroups are swept
  at node startup (the veth pair dies with the container netns; the IP is reclaimed by the IPAM GC).

### Notes

- A full control-plane restore deliberately carries no function/component **code** (deploy artifacts
  live in blob storage, not the KV slice), no TLS keys and no routing ownership; the import report
  names the follow-up on the target — re-deploy code, re-verify + re-attach domains, let ACME
  re-issue certs.
- No WIT/shim change.

## [0.31.1] - 2026-10-13

Fix a lean-build regression (no functional change to the default/batteries build or any shipped
artifact).

- **The minimal `boatramp --no-default-features --features fs` build now compiles.** `serve::Error`'s
  `Kv(#[from] KvError)` variant was gated behind `slatedb`/`cloudflare-kv`, so a build with a blob
  backend but no KV-backend feature lost `From<KvError>` while the serve/assemble path still
  `?`-converts a `KvError` (`E0277`). The variant is now unconditional (`KvError` is always available
  in core). The default/batteries build and every released artifact were unaffected — this only broke a
  supported lean config, which `--all-features` CI didn't exercise (the nightly `capability.yml` caught
  it). The lean `--features fs` build is now part of the **merge gate** so the class can't ship again.

## [0.31.0] - 2026-10-12

Four capability features in one release: the inbound/listening-TCP sequel to v0.30.0's outbound
egress, plus three general platform gaps raised by downstream apps — a compute blob-shim, extension
(WebDAV) HTTP methods in routing, and a generic DNS record-set verifier. Every one is opt-in and
fail-closed; an all-default deployment is unchanged. Each ships behind its own mutation-verified
(and, for inbound-TCP, live) CI gate.

### Inbound/listening TCP for guest handlers

A node can now accept raw TCP connections and hand them to a guest component, so a handler can serve a
non-HTTP protocol (POP3/IMAP/SMTP/LMTP, a custom-protocol broker). Experimental, opt-in, fail-closed.

- **Host-owned declarative TCP listeners (`[serve.listeners.<name>]`).** The **node** (operator
  authority) binds + listens + accepts on a declared bind address and hands each *already-accepted*
  connection to a target guest component as `wasi:io` `input-stream` / `output-stream` resources. The
  **guest receives no `wasi:sockets` authority** — it imports only `wasi:io/streams` and holds no
  bind/listen/connect capability, so the operator (not an untrusted site writer) owns every socket.
  This is why inbound is safe to offer at all. The new guest world `tcp-connection-host` exports
  `handle(peer, input, output)`; peer address is informational only. Tenancy is **operator-pinned** in
  the listener config (a raw socket has no Host/path/principal to resolve from). Phase 1 is
  plaintext-only; `tls` and any non-empty `egress_allowlist` on a listener are **refused at config
  load** (boot-loud), not silently ignored.
- **Posture + two-gate dispatch.** A new posture flag `allow_guest_tcp_listener` gates the feature —
  **off by default under `multi-tenant`**, on under `single-tenant`/`dev`. A connection is dispatched
  only when the operator has **declared** the listener **and** the posture flag is on.
- **Connection lifecycle / DoS containment.** Each connection runs under a dedicated conn lane with a
  per-listener `max_conns` cap, an **idle timeout and a max-connection-duration timeout**, and the
  memory ceiling. The conn lane uses cooperative epoch-yield (not the per-invocation epoch deadline)
  so a compute-bound guest that makes no suspending host call is still preempted at
  `max_conn_duration` — proven by a live integration gate that tears down a busy-looping guest, and a
  security review that specifically drove this path.
- **Admission.** `tcp-listener` is advertised as an Experimental capability feature and requires
  `requires = ["tcp-listener"]`, so a deploy against a pre-feature host is refused cleanly (host
  handler-contract version 0.6 → 0.7). The guest-side shim ships a matching
  `tcp-listener` capability the same cycle. Inbound UDP and guest-driven `bind`/`listen` remain
  future work.

### Compute blob-shim — `boatramp compute set --bind blob` is now backed

A native compute workload can now read/write the **same** blob objects a wasm handler sees via
`wasi:blobstore`, symmetric with the existing `--bind sql`. Previously `--bind blob` parsed but was
inert (no shim backed it, `BOATRAMP_BLOB_URL` was never set). The node now spawns a blob-shim (config
`[compute].blob_shim_url`) serving the per-site `hblob/{site}/{container}/{key}` namespace over the
same `Storage` backend through a small HTTP API (`PUT`/`GET` with `Range:`/`HEAD`/`DELETE`), and
`--bind blob[:<container>]` injects a live `BOATRAMP_BLOB_URL` + a scoped `…_AUTH_TOKEN`. The token is
a per-node-secret HMAC bound to `(project, workload, name, replica)`; the **site is carried by the
token, never a client field**, so cross-site is structural, cross-container is rejected for a
container-pinned token, and keys run the same `validate_object_key` screen as the host binding (no
traversal / reserved-namespace escape). The shim binds **only the host its configured URL names**
(not all interfaces), PUTs are size-capped (`blob_shim_max_object_bytes`, default 5 GiB), and the
bearer token is matched via a salted hash. The identical listener-bind hardening was applied to the
existing SQL shim.

### Extension / WebDAV HTTP methods in edge routing

A route's `methods:` now accepts any valid RFC 7230 method token — the WebDAV verbs (`PROPFIND`,
`PROPPATCH`, `REPORT`, `MKCALENDAR`, `MKCOL`, `MOVE`, `COPY`) CalDAV (RFC 4791) / CardDAV (RFC 6352)
need — plus an explicit per-route `methods: ["*"]` catch-all, while still rejecting non-token junk
(no injection via the method string). Extension verbs reach the handler as `wasi:http`
`method.other("…")`. The `"*"` catch-all is explicit and per-route — it never broadens another route,
and no method-gated security check (CORS, cacheability, gateway retry, static-file serving,
control-plane write classification) is bypassed by an extension verb or the catch-all.

### Generic DNS record-set verifier (Phase 1)

A new operator verb/endpoint verifies an arbitrary expected record set
`[{kind: TXT|MX|CNAME|A, name, value, match: exact|contains|prefix}]`, returning per-record
`ok|mismatch|missing` + an overall `verified` — `boatramp domain verify-records` and a `System·Admin`
control-plane endpoint. It resolves over DoH (pinned, `is_global_ip`-guarded endpoint; a single
long-lived cache with a short negative TTL so a just-published record verifies promptly), with
`contains`/`prefix` legal for TXT only (rejected for A/CNAME/MX at the boundary **and** in the
matcher), CNAME reported verbatim without chasing, and a per-request spec cap + a concurrency cap. The
existing ownership-challenge flow (`domain add`/`verify`) is unchanged. Operator-only for now; an
importable in-guest capability is deferred pending a guest-egress review.

### Default-scope tenancy fix + no-data-loss migration (BREAKING — Security Finding 8)

`ProjectRef::qualified` no longer special-cases the reserved `default` project to a bare, one-segment
data-plane scope. It is now **always** two-segment (`qualified(default, "blog") == "default/blog"`),
so `default` is a normal project, **disjoint** from every named project. The pre-fix bare default
(`qualified(default, "acme") == "acme"`) was a **prefix of** the named project `acme`'s `acme/…`,
letting a `default`-project workload collide with a same-named named project across every
client-composed-key family (`hblob/{scope}/…`, `hkv/{scope}/…`, `mq*/{topic}/…`). Dropping the
special-case closes the collision at the root.

This **re-homes live tenant data** (`{base}` → `default/{base}`). The control-plane schema version is
bumped and the serve-startup guard **refuses to serve** a below-version store until it is migrated
(no silent auto-flip). See [`docs/default-scope-migration.md`](docs/default-scope-migration.md) for
the full operator runbook. In brief:

- **KV (`hkv/` + all `mq*/`).** A new online migration (`default-scope-rehome`, schema version 2) run
  by `boatramp migrate` — which now **stages** by default (and under `serve --auto-migrate`), never
  one-shot, so the dual soak that powers the blob read-fallback is always entered. `--finalize`
  reclaims the old KV keys only after a substrate-complete check (blob retired + libsql re-homed,
  because clearing the soak disengages the fallback). Copy → read-back verify (never deletes), then a
  verify-then-delete finalize. Idempotent + prefix-aware. Consumer-group **offsets** (`mqgstate`)
  re-home in the same forward pass as their log (no lost message, no double-delivery). A fail-closed
  **pre-migration guard** refuses a default-project resource named `default` or like a known project
  (commingling), overridable with `--allow-default-named-resource`.
- **Blob (`hblob/`, `mqp/`, `mqgp/`).** During the soak the node wraps every `wasi:blobstore` backend
  in a **translating read-fallback** (a miss at the new `…/default/…` key retries the old bare key,
  serves it, background-copies it forward). The operator drives `boatramp blob rehome` (drain:
  copy + `head`-verify + never delete) then `boatramp blob rehome --finalize` (retire: delete only
  after the new key verifies — copy-before-delete; sets the marker `migrate --finalize` requires).
  `blob_fallback_when` now also covers `mqp/`.
- **libsql SQL.** `boatramp sql rehome-default --site <site>` copy-verifies local DBs
  (`VACUUM INTO` → `integrity_check` → remove source + WAL/SHM → drop the cached identity); a REMOTE
  sqld binding is **refused** fail-closed (documented manual namespace step). libsql has **no runtime
  fallback**, so the serve path REFUSES to start while a bare default-project `{dir}/{site}.db` exists
  (it would boot onto an empty DB) — run `sql rehome-default` first (pre-serve, no source lock).
- **Managed Postgres/MySQL (RLS) is UNAFFECTED** — no `qualified()` feeds the managed SQL backends;
  their tenancy keys on the tenant-axis column, not the scope string. No RLS migration.

`default` stays reserved at **project-create** (409) and a valid resource-name string everywhere else
(`validate_resource_name` unchanged — DEFAULT_DB_NAME + routing rely on it). Mutation-verified CI
gates: `DEFAULT-SCOPE DISJOINT OK` (restoring the bare-default branch → RED), `DEFAULT-SCOPE RESERVE
OK` (accepting a `default` project → RED), `DEFAULT-SCOPE FALLBACK OK` (disabling the fallback, or
deleting a source before its new key verifies → RED), plus a substrate-readiness gate over the
pre-migration conflict guard + the blob/libsql detectors.

## [0.30.0] - 2026-10-11

Two capability features, built and security-reviewed in parallel: per-project blob backends, and
gated outbound-TCP egress for guest handlers. Both are opt-in and fail closed — an all-global,
no-sockets deployment is byte-for-byte unchanged.

- **Per-project blob backends.** A node can now point individual projects at their own object store
  while everything else shares the node default, configured under `[serve.blob_backends.<project>]`
  (each block takes the same shape as the top-level `[serve]` backend, including a sealed
  `[serve.blob_backends.<project>.s3_credential]`). Resolution is keyed by the serve's host-resolved
  project through a new `BlobBackends` seam (`CompositeBlobBackends`): a configured project gets its
  own fully-built backend (MarkerHeadCache + the opt-in `HedgedStorage`, exactly like the global one),
  and any unconfigured or misspelled project — plus the reserved `default` project — falls to the
  GLOBAL default, never to another project's store, so a missing entry can only fail closed to the
  shared backend and never leak across a project boundary. The reserved `default` key and an invalid
  project name are both rejected at config load. A CI mutation gate (`BLOB PER-PROJECT ISOLATION OK`)
  proves the resolver — forcing it to hand every project the global backend turns the isolation test
  RED. Off unless at least one `[serve.blob_backends.<project>]` is configured.
- **Gated outbound-TCP egress for guest handlers (`wasi:sockets`).** A handler, consumer, session, or
  standalone function can now open outbound TCP connections, but only when it both declares the
  `wasi:sockets` capability AND carries a non-empty `egress_allowlist` of `host:port` / `ip:port` /
  `CIDR:port` destinations — connect-only (no bind/listen), allowlist-checked, and behind the existing
  SSRF floor (a private/link-local/loopback target still requires `allow_guest_private_egress`).
  Deny-by-default at every layer: an empty allowlist, an un-granted capability, or a posture with
  egress off all deny every connection. A new posture flag `allow_guest_tcp_egress` gates the feature —
  **false under `MultiTenant`**, true under `SingleTenant`/`Dev`. A CI mutation gate
  (`TCP-EGRESS ALLOWLIST OK`) proves the runtime decision: admitting a non-allowlisted destination,
  admitting a bind/listen, or ignoring the posture each must turn the gate RED. Inbound/listening
  sockets remain unimplemented, reserved as a future posture-gated epic.

## [0.29.0] - 2026-10-11

Image-serve-latency, continued — the remaining boatramp-side wins after an on-node investigation
settled that the dominant cost on a small shared-CPU box is CPU-steal, not boatramp logic (measured:
moving the node to dedicated CPU collapsed a 48-image cold burst from ~11s to ~0.4s, and per-phase
timing showed the serve path itself — secret resolution, binding resolve, instantiate — at sub-millisecond
once CPU was available). The levers that *are* boatramp's: cache the hot absent-secret lookup, cut the
per-read SQL round-trips, hedge the slow blob fetch, and make every serve knob env-settable so a
12-factor fleet can tune them without a `boatramp.cfg`. Plus a security hardening of the negative cache.

- **Negative-lookup caching for secrets (scoped).** `CachedKv` now caches an ABSENCE as well as a
  present value, so a declared-but-unset `boatramp:<NAME>` secret ref — re-resolved on every serve —
  stops re-hitting the backing LSM (a negative lookup scans SST filters to prove absence; ~240–400 ms
  per missing secret per serve on a network-volume control plane). **Security:** the absence cache is
  ANCHORED to the secret keyspace only (`secret/…`, `project/<p>/secret/…`, `project/<p>/tenant-secret/…`).
  Every other key — token-revocation markers, access policy, domain routing — stays read-through on
  absence, because those encode "absent ⇒ permit" and a stale tombstone would mask a peer node's
  freshly-written revoke/deny under shared/multi-writer HA. Present values are cached for every key
  (invalidated by the existing write signals); only the absence is scoped.
- **Fewer SQL round-trips per read.** A per-serve read transaction's open + RLS setup now ships as ONE
  Postgres simple-query command (`BEGIN READ ONLY; SELECT set_config(…), …`) instead of a separate
  `BEGIN` then `SELECT set_config` — and the N per-GUC `set_config` calls fold into one statement. The
  inlined GUC literals are escaped with the `E'…'` escape-string form (doubling both `'` and `\`), so
  the inlining is injection-safe regardless of the server's `standard_conforming_strings` setting; the
  names are fixed config and the values are host-resolved, path-segment-safe ids (never guest text).
- **Hedged blob reads (`HedgedStorage`).** An opt-in decorator over any blob backend: when a serve's
  object GET has not returned within `[handlers] blob_hedge_delay_ms`, it races a second GET and takes
  whichever lands first (blob reads are idempotent; the loser is cancelled), capped by
  `blob_hedge_max_inflight` so a store-wide brown-out can't amplify load. This trades spare CPU for a
  tighter fetch tail — measured on Tigris at concurrency 96, the serve-path `blob_range` p99 dropped
  **491 ms → 92 ms** with hedging on. Off by default.
- **Bounded blob-backend transport.** The S3 client now sets explicit connect/attempt timeouts
  (2 s / 10 s); GCS gets a timeout-bounded HTTP client (2 s / 30 s); Azure caps its retry window
  (2 retries / 15 s). These bound a stuck external-store fetch instead of hanging a serve; no change to
  auth, credentials, or TLS verification.
- **12-factor serve knobs (env parity).** The per-component serve-admission gate
  (`BOATRAMP_HANDLERS_SERVE_CONCURRENCY`), the sync/async lane ceilings
  (`…_SYNC_MAX_CONCURRENCY` / `…_ASYNC_MAX_CONCURRENCY`), the blob-hedge knobs
  (`…_BLOB_HEDGE_DELAY_MS` / `…_BLOB_HEDGE_MAX_INFLIGHT`), and the blob-upload minter's cloud-brokering
  policy (`BOATRAMP_S3_INGRESS_CLOUD_*`) are now env-settable. Together with the existing
  `BOATRAMP_BLOBS` / `BOATRAMP_S3_*` and `…_POOL_MAX`, an env-only deployment no longer needs a
  `boatramp.cfg` for the serve path. These are operator config / policy toggles only — no secret or
  credential value is accepted via env (the signing credential stays the sealed `[secrets]` one).
- **Component-scoped secrets (`no_secrets`)** + a `gate_wait` serve phase and a `secretget` timing
  phase for serve-path observability.

## [0.28.0] - 2026-10-10

Image-serve-latency Ask B-3 — the remaining warm-serve floor, plus a security hardening. A local
harness reproduced the serve path on a laptop (no production node), and a SlateDB get benchmark
settled the mechanism: a warm, block-cached control-plane get is **~8 µs** (the default 512 MiB foyer
block cache works, and holds under churn + compaction), and the tenancy-schema decode lands in the
`resolve` phase (small for a normal schema). Neither was the floor. The floor was **`resolve_env`
resolving a site/handler's `boatramp:` secrets with a SERIAL `store.get().await` per secret**, in the
untimed post-messaging `bindgap` region — so N secrets cost N × per-get latency (and each serial
`.await` also pays scheduling latency on a saturated node).

- **Per-serve secret resolution is now concurrent.** `resolve_env` classifies the refs once, then
  fetches all `boatramp:` secrets at once (`join_all`) instead of one-at-a-time — `N × latency` →
  `~1 × latency`. Still fetched FRESH every serve (no caching, so a rotation takes effect immediately);
  semantics unchanged (unique guest-var keys keep the dedup order-independent, a fetch error still
  fails closed, a missing store is still refused up front).
- **The `Server-Timing` response header is now DEFAULT-OFF.** The per-phase breakdown
  (`session`/`bindings`/`bindgap`/`serve`/…) is valuable operator observability, but exposing it on the
  wire leaks internal phase structure + a timing side-channel to every client. It always goes to the
  structured phase-timing LOG; the response header is now opt-in via `[handlers] server_timing` (config)
  or `HandlerRuntime::set_server_timing` (runtime), and the node logs when it is enabled. **Upgrade
  note:** if you scrape `Server-Timing` from a boatramp response, set `[handlers] server_timing = true`
  to restore it (or read the per-request phase log instead).
- **`secretget;dur=` phase** split out of `bindgap` (in the phase log, and the now-opt-in header), so
  the real per-serve secret-resolution cost is measurable on a node.
- CI gate `SECRET-RESOLUTION PARALLEL OK` proves the secret fan-out does NOT scale with the secret
  count (8 secrets at a 25 ms/get stay ~one get, not ~200 ms serial), and `SERVER-TIMING DEFAULT-OFF
  OK` proves the header is absent unless enabled. Local diagnostics (ignored): `latency_floor_repro`
  (serve path) and `slatedb_get_latency` (raw get latency, warm/cold/under-churn).

## [0.27.0] - 2026-10-10

Image-serve-latency Ask B — the fix for the warm `/img` gallery stall, now that the Ask B-2
`bindgap` sub-instrumentation (below) proved it. Measured on the live 2-vCPU node: a gallery firing
~48 requests at ONE component put 48 dispatch tasks into the `build_bindings` + instantiate +
serve-to-head region at once — far more runnable tasks than tokio workers — so their await-resumptions
queued and the wall-clock piled into `bindgap` (4–7 s @48). It was **not** any binding construction
(`blobbuild`=0.0 ms, `msgbuild`=0.2 ms) — it was scheduling park. Host/daemon-side only; no WIT/shim
change.

- **Per-component serve-admission gate.** A `tokio::sync::Semaphore` keyed by component content hash,
  acquired before `build_bindings` and held through serve-to-head, bounds how many requests to one
  component are in that expensive region at once; the rest WAIT cheaply on the semaphore (a parked
  waiter does not poll, so it does not add to the thrash) — the ecosystem-standard "limit concurrency
  before the scarce resource" fix. New `[handlers] serve_concurrency` knob: `0` disables it (legacy
  unbounded serve), absent ⇒ `available_parallelism × 4` (floored at 8), so a small-core node is
  bounded out of the box. Cancellation-safe (a client hangup releases/never-takes the permit). A bonus:
  capping concurrent serves also caps the cold-burst's concurrent new object-store connections, so a
  gallery's first load no longer stampedes a fresh connection pool.
- **`KeyedSemaphores`.** The open-coded `Mutex<HashMap<key, Arc<Semaphore>>>` "lazy per-key gate"
  pattern (per-site, per-stream, per-consumer) is now one audited type that owns the invariant in a
  single place (the lock is never held across an `.await`) and rebuilds a gate when its cap changes —
  so a `max_concurrency` / `max_stream_connections` reload now takes effect without a restart (the old
  `or_insert_with` silently ignored cap changes until then).
- **`bindgap` sub-instrumentation (Ask B-2).** The opaque `binding_build_us` phase is split into
  `blobbuild` (the `wasi:blobstore` binding construction), `msgbuild` (the per-publish signed-context
  mint), and `bindgap` (the unaccounted remainder) in both the `boatramp::handler` log line and the
  `Server-Timing` response header, so a multi-second bindings phase is attributable to a specific
  sub-cost — or, as here, to scheduling park (a large `bindgap` with the others ≈ 0).
- **The federated GraphQL gateway is gated too.** The `/graphql` federation path serves off the
  composed supergraph and fans out to subgraph functions via `serve_lane` directly — a path that
  `return`s before the per-handler gate — so a burst of concurrent `/graphql` requests oversubscribed
  the workers the same way (measured on the live node: subgraph fanout ~17ms→~1s at 24 concurrent).
  The gateway entry now takes the same admission permit, keyed per project, with the same
  self-egress exemption. `serve_concurrency` bounds both the handler and the gateway paths.
- **The global sync lane now scales with host size.** The per-component gate hands off to the engine's
  node-wide sync-lane ceiling, which was pinned at a fixed `64` with no operator knob — so above ~16
  vCPU, adding cores bought no extra concurrent live throughput (the gate scaled, the lane behind it did
  not). New `[handlers] sync_max_concurrency` knob, defaulting to `available_parallelism × 4` floored at
  **64**: byte-identical to the old fixed 64 on any node up to the ~16-vCPU crossover (purely additive —
  no node that worked before is tightened) and scaling past it so a bigger box actually raises aggregate
  live throughput. The node logs both the per-component gate and the sync-lane ceiling at startup. (With
  `pooling` on, a larger value enlarges the shared-pool reservation, as the existing lane-sizing note
  says; the non-pooling default is unaffected.)
- Deterministic CI merge-gates prove the admission bound holds on BOTH paths — `SERVE-ADMISSION-GATE
  OK` for the `/img` plain handler and `GATEWAY-ADMISSION-GATE OK` for the federated `/graphql` gateway
  (each: max concurrent serves ≤ cap enabled, > cap disabled) — so a regression that silently drops
  either gate fails the merge.

> **Upgrade note — the serve-admission gate is ON by default.** A component that previously sustained
> more than `available_parallelism × 4` (min 8) concurrent requests now queues the excess (bounded
> latency, nothing dropped). If a handler legitimately needs deeper in-flight concurrency, raise
> `[handlers] serve_concurrency`, or set it to `0` to restore the pre-0.27.0 unbounded serve. The node
> logs the effective cap at startup. A re-entrant self-egress call (a guest making a blocking HTTP call
> back to its own node) is exempt from the gate (nonce-verified) so it can never deadlock against the
> outer request's permit. `serve_concurrency` is read once at startup — changing it needs a restart.
>
> The new host-scaled `sync_max_concurrency` default is additive on the concurrency axis (≤ 16 vCPU it
> stays 64), but if you run `[handlers] pooling` on a large host (> ~16 vCPU), the auto-scaled sync lane
> enlarges the shared instance pool's up-front virtual reservation on upgrade. That reservation is
> fail-closed (an implausible one refuses boot with a message naming the knobs to lower), so pin
> `sync_max_concurrency` explicitly, or lower a `*_max_memory_mb`, if a large pooling node won't start.

## [0.26.0] - 2026-10-09

Image-serve-latency, driven by what the v0.23.0 instrumentation measured on the live `/img` leg — which
moved the dominant cost off the blob path entirely. Two fixes: a durable wasm compile cache (Ask A, the
~14 s post-deploy first hit) and sub-instrumentation of the opaque `bindings_us` phase (Ask B step 1, the
~7 s warm steady-state, observability-first). Host/daemon-side only; no WIT/shim change.

- **Durable wasm compile cache (Ask A).** The persisted compile cache is now pinned to the operator's
  **persistent data volume** (`<data_dir>/wasmtime-cache`) instead of wasmtime's default location —
  which resolves to `~/.cache/wasmtime` on the *ephemeral container rootfs* of a distroless node and is
  therefore WIPED on every restart/roll. The symptom: the first visitor after each deploy paid a full
  cranelift compile (≈1 s p50, ≈5 s worst case for a ~900 KB component), and on a small node a ~48-way
  concurrent gallery burst stampeded behind that one compile → a measured 13–16 s first reload. With the
  cache on `/data` the artifact survives a restart, so the first request **deserializes in ms**. The
  cache self-bounds at wasmtime's 512 MiB soft limit with its own cleanup worker (and `/data` headroom is
  already surfaced by v0.24.0's node-health). The pinning is **best-effort**: an unwritable dir logs a
  warning and degrades to no caching — never a boot failure (the prior `cache_config_load_default()?`
  could in fact *hard-fail* engine construction when no `$HOME` resolved; that is fixed too). The cache
  dir is created `0700` and its config `0600` (best-effort, unix): the cache holds *executable* native
  artifacts, so `/data` must stay serve-user-owned and not group/other-writable or network-shared — an
  independent security review flagged `/data` as now an RCE trust boundary (no guest-reachable write
  path: the blob FS backend at `<data_dir>/blobs` is `..`-confined and can't traverse to it).
  Mutation-verified gate `COMPILE-CACHE DURABLE OK`: a real component compiled under a threaded data dir
  must land its artifact there, and a `#[cfg(test)]` severance seam forcing the ephemeral default makes
  the same assertion go empty (so a reversion to the default location turns the gate RED).
- **`bindings_us` sub-instrumentation (Ask B, step 1 — observability).** The `boatramp::handler` phase
  line and the `Server-Timing` header now split the previously-opaque `bindings_us` into `resolve_us`
  (auth / token-verify + in-site tenancy-resolve + the per-table tenancy-schema KV load), `binding_build_us`
  (the remaining per-import binding construction), and `messaging_build_us` (the one post-resolution
  binding that does real per-request async work — `wasi:messaging` mints a per-publish signed context).
  This localizes a multi-second warm bindings phase from the log alone, exactly as Ask 1 did for the
  whole dispatch. Behavior-frozen (timings only); the Ask B *fix* follows once the split is measured live.

## [0.25.0] - 2026-10-09

Blob marker-`HEAD` dedup — part of the image-serve-latency work (Ask 3a). Eliminates the
per-serve `.boatramp-container` marker `HEAD` round-trip (one of two serial object-store round-trips per
blob serve) without weakening Dim-0 blob tenant confinement. Host/daemon-side only; no WIT/shim change.

- **`MarkerHeadCache`** — a process-wide, transparent `Storage` decorator fronting the shared blob
  backend that memoizes a VERIFIED `.boatramp-container` marker, so a container open skips the redundant
  `HEAD`. Positive-only (caches only an `Ok` marker — never a `NotFound` or a backend fault, so a
  403-as-fault can't become a cached "owned"); keyed by the fully-resolved, tenant-confined marker key
  (never a guest name — two tenants can't collide); invalidated on the marker's `delete`/`put` (a
  destroyed container re-probes and fail-closes; a re-created one refreshes). Wired INSIDE the per-request
  `TimingStorage` so a cache hit shows `blob_head_us≈0` in the v0.23.0 phase timing. `[handlers]
  blob_marker_cache_entries` (default 4096; 0 disables).
- **Confinement is unchanged:** the binding's `container_access` choke still runs on every op and refuses
  a cross-tenant/foreign container BEFORE the cache is consulted — the decorator only removes a
  round-trip, never the authorization. An independent security review confirmed the cache cannot collapse
  confined keys, fabricate ownership, or outlive a destroy. Mutation-verified gate `MARKER-DEDUP
  CONFINEMENT OK` (`KeyByBasename` / `CacheNegative` / `SkipInvalidation` each turn it RED).
  `supports_watch`/`watch` delegate to the inner backend (a non-delegating decorator would silently
  disable blob-change triggers — caught by the review + a regression test).

The provable half of image-serve-latency Ask 3; the connection-layer serialization (Ask 3b) and the
read-through blob cache (Ask 2) follow, driven by what the v0.23.0 instrumentation measures on the
cold/uncached path.

## [0.24.0] - 2026-10-09

Node-health observability — Stage 1 of the node-health-alerting request (incident: a node's
`/data` silently filled to 100%, managed Postgres couldn't create its sandbox, and every DB-backed
request failed with no alert). Host/daemon-side only; no WIT/shim change. (Stage 2 — the alerting loop,
sealed-secret webhook/email channels, and the orphaned-replica reaper — follows as a separate, security-
reviewed release.)

- **`/data` filesystem headroom** — the signal whose absence hid the incident. A POSIX `libc::statvfs`
  read (no new dependency; `None` off-unix or on any error, never panics) surfaces `data_bytes_total` /
  `data_bytes_used` / `data_used_pct` as **additive** fields in the node instance-stats response (so
  `boatramp stats --instances` shows them; existing fields unchanged for console back-compat).
- **`GET /api/node-health`** — a node-global health snapshot (the `/data` figures today; managed-SQL
  health in Stage 2), gated **`System·Admin`** by an **explicit** authz arm — never a per-project
  `/api/*` mapping — with a test asserting a project-scoped admin is refused.
- **Startup blob-backend log fix** — the serve log reported the clap default (`Fs`) instead of the
  effective resolved backend; it now logs the effective backend (and the flag separately).

Known Stage-2 item: the `/data` figures + `/api/node-health` are currently `handlers`-gated (carried via
the handler runtime, like `/api/instance-stats`), so a lean (no-handlers) node doesn't yet expose them;
Stage 2 threads `data_dir` via `ServerOptions` so the disk signal is available regardless of handlers.

## [0.23.0] - 2026-10-09

Per-phase latency observability for plain handlers (`boatramp-image-serve-latency`, Ask 1 —
the primary ask). Extends the v0.21.0 federated-gateway instrumentation to EVERY handler dispatch, so a
plain `#[handler]` route's host-side cost is attributable instead of a single opaque `duration_ms`.
Host/daemon-side only; no WIT/shim change.

- **`boatramp::handler` phase-timing log + `Server-Timing` header** on every plain-handler dispatch,
  covering `session` / `component` (cold component-blob read) / `bindings` (auth + tenancy-resolve +
  binding build) / `instantiate` / `serve` (time-to-head) / `body`, in microseconds, plus `total_us`
  (true wall-clock — a gap vs the phase sum points at un-instrumented work). Durations + the route
  pattern only (no token/claim/path), so no new log cardinality or leak. The existing `duration_ms`
  metric is byte-identical.
- **Host blob-op timing via a transparent `TimingStorage` decorator:** the object `GET` and the
  per-serve container-marker `HEAD` — which otherwise hide inside `serve_us` (the guest buffers the
  blob before producing the head) — now surface as separate `blob_get_us` / `blob_head_us` /
  `blob_range_us` counters. `TimingStorage` wraps the already-confined `Arc<dyn Storage>` per request
  and delegates every method verbatim, timing only the three reads — no path/prefix/marker/confinement
  change.

This is the observability half of the image-serve-latency work: it makes the serialization *localizable*
(S3-client connection layer vs the twice-per-request tenancy KV read vs the marker-HEAD doubling) rather
than guessed. The serialization fix + a read-through blob cache (Asks 3 + 2) follow in a subsequent
release, driven by what this instrumentation measures on the cold/uncached path.

## [0.22.0] - 2026-10-09

Adds a `TableScope::Owned { column }` tenancy variant for scoping MANY-rows-per-owner collections by a
non-unique ownership column on the own axis (`boatramp-owned-column-scope`). Host/daemon-side
only; no WIT/shim change.

- **`Owned { column }`** scopes a table by `column = <resolved own value>` — the per-row analog of
  `Tenant`, on an operator-named column instead of `default_tenant_key`, for collections (a designer's
  portfolio, chats) where the owner column is non-unique by design. It is the sibling of `TenantKeyed`
  (the one-row-per-owner identity variant) without the uniqueness contract. Config:
  `{"kind":"owned","column":"owner_user_id"}` in the project tenancy `tables` map.
- **Isolation is inherited, not reimplemented:** `Owned` lowers to the same `ResolvedScope::Column` as
  `TenantKeyed`/`Tenant`, so reads confine to `column = <own>` (fail-closed `1 = 0` when unresolved),
  writes host-stamp `column = <own>` and overwrite a forged value, and it is refused as an unscoped-write
  target — all unchanged. Non-uniqueness is safe because plain `Tenant` already confines a non-unique
  column (`tenant_id`); uniqueness was never load-bearing on the confine path. Stays on
  `ScopeAxis::Tenant` (no new axis). The route's own-axis source must resolve to the owner id (e.g. a
  token `sub`); a wrong resolution fails closed, never open.
- **Mutation-verified isolation gate:** a real-engine test seeds two owners under the same `tenant_id`
  but different `owner_user_id`, each with duplicate owner values, and asserts owner A never
  reads/updates/deletes B's rows and a forged owner stamp is overwritten. Two mutations (compiled out of
  shipped builds via `owned-gate-mutation`) turn it RED — `unscoped` (drop confinement) and
  `wrong_column` (confine on the shared `tenant_id`). Gated on libsql in CI and mirrored across live
  Postgres + MySQL. An independent security review confirmed no cross-owner leak on the non-unique column.
- Corrected the `TenantKeyed` doc, which inaccurately claimed its key uniqueness was "validated at schema
  load" — it is a caller contract for the identity case, not host-validated.

## [0.21.0] - 2026-10-08

Removes the ~1 s of per-request overhead inside the **federated GraphQL gateway**
(`boatramp-federated-gateway-overhead`) and makes a `/graphql` request's time attributable. The JWKS
fetch on the token-claims auth path — the one uncached phase (compose + plan were already memoized per
composition version) — was paid on every request. It is now served from a cache and refreshed in the
**background**, so no request blocks on it.

- **Cached + background-refreshed (the ~1 s fix, zero-hiccup):** a warm request — including the common
  case of a token with an unknown / rotated-out / keyless `kid`, which previously forced a fresh ~1 s
  fetch on every call only to then fail verification — is served from the cached verifier with no
  network hop. When an entry passes its `refresh` age it is refreshed by a **single-flight background
  task** while the current keys keep serving, so (after the one cold fetch per issuer) **no request
  ever blocks on a JWKS fetch**. A cold miss, or an entry past its `hard_ttl` revocation bound, blocks
  on that single-flight fetch and **fails closed** if it fails — a verifier older than `hard_ttl` is
  never served without a fresh fetch, bounding how long a key revoked at the IdP can keep verifying.
- **Two tiers, operator-tunable:** `own` (first-party, operator-fixed `jwks_url`/`jwks_env`) and
  `foreign` (user-declared multi-issuer `issuer_trust`+`jwks` discovery, less trusted → tighter bound).
  Each tier has a `refresh` and a `hard_ttl` knob under `[handlers]`
  (`jwks_refresh_secs` / `jwks_hard_ttl_secs` / `jwks_foreign_refresh_secs` /
  `jwks_foreign_hard_ttl_secs`, also `BOATRAMP_HANDLERS_JWKS_*`), defaulting to own 120 s/600 s and
  foreign 60 s/300 s, floored at 60 s and validated `refresh < hard_ttl`. `jwks_prewarm` (default on)
  fetches the first-party JWKS at startup so even the first request is instant.
- **Fail-fast + leak-proof cache:** both fetch paths — the own-tier pooled client and the foreign-tier
  SSRF-guarded client — carry a 3 s connect / 5 s request timeout, and the fetch is additionally capped
  by an absolute deadline, so a hung IdP's refresh gives up fast (the current keys keep serving until
  `hard_ttl`) and can never pin the single-flight lock. A short negative-cache collapses an IdP-outage
  request pile-up to one fetch per window (still fail-closed). The cache is keyed by
  `(url, issuer, audience)` — never URL alone — so two routes sharing a `jwks_url` but pinning a
  different issuer/audience can't cross-serve verifiers, and both the cache and the per-key single-flight
  bookkeeping are capped (oldest-evicted) so a misconfigured broad trust policy can't grow them unbounded.
- **Per-phase gateway observability:** every federated `/graphql` request now emits a structured
  `boatramp::gateway` phase-timing line (`auth_us` / `compose_us` / `plan_us` / `fanout_us` /
  `total_us`) and a `Server-Timing` response header, so where a request's time goes is visible from the
  log or an external probe without subtracting subgraph durations by hand.

Host/daemon-side only; no WIT/shim change. An independent security review confirmed the background
refresh, the single-flight, the `hard_ttl` revocation bound and the cache-key hardening. The fix ships
behind a CI-hard **end-to-end performance gate** reproducing the failure shape: a 20-subgraph
federation + single-issuer JWKS, firing an empty query under a 50-way concurrent mass-call against a
delayed JWKS mock, asserts the fetch collapses to O(1) and every warm request stays ≪ the mock delay
(ms, no spike) — and is mutation-verified (a `disable_cache` seam, compiled out of shipped builds,
forces a per-request fetch and turns the gate RED). The trust-path invariants stay mutation-verified by
the existing issuer-trust gate.

## [0.20.0] - 2026-10-08

Completes the `on_unresolved:"pass"` + observability/perf follow-ups surfaced by v0.19.0 — honoring
`pass` on the last surface, closing the per-request component re-read on every lane, and delivering
the rest of the memory-observability asks.

- **`on_unresolved:"pass"` on the `/graphql` gateway:** a gateway-level `pass` now propagates into
  subgraph fetches (and the in-process `graphql::run` fan-out), so an unresolved caller confines to
  zero rows instead of fail-closing — completing "every surface" (blob + SQL/ORM + marker shipped in
  v0.19.0). The direct-serve site-handler path got the same parity. Writes stay denied and a resolved
  principal is never downgraded; an independent security review confirmed no widening/leak, and the
  plumbing is guarded by two severance-verified (non-hollow) tests.
- **Warm-path component re-read closed on every lane:** the v0.14.0 HTTP warm-skip now also covers the
  function-invoke / durable-consumer / cron-queue / webhook funnel, the cron-route path, and the
  `wasi:messaging` consumer lane (with an empty-bytes guard added to `consumer_pre`). A warm
  invocation no longer re-fetches and discards the component blob.
- **Per-invocation cold/instantiate timing:** the `handler invocation` signal now carries `cold` and
  `instantiate_ms`, so the gap between dispatch and execution is attributable (observability ask #3).
- **Per-component instance stats:** `/api/instance-stats` gains an additive `component_stats`
  (per-component warm resident bytes, in-flight, and rejection/`overloaded` count) plus instantiate/
  compile **p50/p99** histograms (ask #4). `warm_components` is unchanged (console back-compat).
  Admission is fail-fast (no waiters queue), so "queue depth" = in-flight + rejections; the per-topic
  messaging outstanding is surfaced with the forthcoming `/api/node-health`.
- **`boatramp function get`** now reports a route's **effective** tenancy (including the site-level
  fallback and `on_unresolved`), so pass-vs-deny is confirmable without black-box probing.

Host/daemon-side only; no WIT/shim change. The gateway-pass confinement is mutation-verified (rides
the v0.19.0 `deny_pass` gate); its plumbing is continuously guarded by the non-hollow gateway tests.

## [0.19.0] - 2026-10-08

Fix: an applied **`on_unresolved: "pass"`** route is now honored on every tenant-scoped surface a
request can hit, not just the SQL/ORM read path. A null-principal request (an unknown host with no
resolvable tenant) confines to its own/empty space — reads see nothing, writes refuse — instead of
hard-refusing with a 500.

- **Blob storage (`wasi:blobstore`):** a `{tenant}`-templated container (e.g. `assets-{tenant}`)
  under a null principal now resolves to an empty own-space — reads return empty/not-found, writes
  refuse — the blob analog of a scoped read's `1 = 0`, instead of the hard "no resolved tenant to
  expand a `{tenant}` entry" refusal that 500'd the guest. It never reaches another tenant's
  container (even a crafted `assets-<other>` only sees an empty space); a non-permitted container
  still hard-denies.
- **Legacy SQL `{scope}` marker path:** a null-principal scoped read confines to `1 = 0` (zero rows)
  rather than refusing (writes still deny) — defensive parity for a path with no live funnel caller
  today (the live raw-SQL confinement is the AST rewrite, which already honored `pass`).
- **Observability:** `boatramp function get` now reports each route's effective tenancy, including
  `on_unresolved` (pass vs deny), so an operator can confirm what was actually applied/activated
  without black-box probing.

Not changed: the SQL/ORM AST read path already honored `pass`. Known follow-up: the `/graphql`
gateway does not yet propagate a gateway-level `pass` to subgraph fetches — it fail-closes (refuses)
there, so there is no leak; a subgraph still gets `pass` from its own route tenancy.

Host/daemon-side only; no WIT/shim change. Writes stay denied under `pass` on every surface.
Mutation-verified: a `deny_pass` mutation (compiled out of shipped builds) reverts the confinement on
the blob and marker surfaces and turns the CI gate RED on both, proving it load-bearing. An
independent security review confirmed a null-principal `pass` can only narrow access — never reach
another tenant's data or an all-tenant namespace.

## [0.18.0] - 2026-10-08

Web **console UX polish** — design-system, accessibility, and safety hardening across the console,
from an independent UX Architect review (and re-verified by a second UX pass before release).
Console-only; no server, WIT, or shim change.

- **Keyboard & screen-reader access:** the dashboard site cards (the primary drill-down) are now real
  `<button>`s, not bare clickable `<div>`s; every interactive control has a visible focus ring —
  including the node-ops danger buttons (blob drain/purge, KV import, cluster promote/revoke).
- **Scope clarity (safety):** the nav is split into labelled **project** (Sites, Functions) and
  **node** (Monitoring, Maintenance, Tokens) groups, and the project selector renders inert with a
  "node scope" note on node-global pages — so a node-wide, irreversible op can no longer look as if
  it's scoped to the selected project. The Maintenance page gained a heading + a node-scope caption.
- **Contrast:** removed sub-WCAG-AA text colors (`slate-400` text, `-600`/`-500` colored body text)
  in favor of AA-passing shades; status still always carries a text label, never color alone.
- **Destructive-action affordance:** a shared `Button` primitive with Primary / Secondary / Danger
  (solid, irreversible) / DangerSubtle (reversible) weights and a built-in in-flight disable — which
  also fixes double-fire on Prune "Delete now" and token minting. Token revoke and root-anchor remove
  are now at the solid-danger weight their blast radius warrants.
- **Fewer footguns:** the config editor tracks unsaved changes (an "unsaved changes" pill, a Discard
  button, Save disabled when clean, and the "saved" pill resets on the next edit); the shown-once
  minted token and cluster join-token each get a Copy button; narrow-screen tables scroll instead of
  overflowing; `<th scope>` and a styled file input round out the a11y pass.
- Shared `Section` (optional header-action + description slots) and `INPUT`/`SELECT` focus-ring
  constants reduce the hand-duplicated markup the view code had drifted into.

Deferred to later stages: a sticky in-page section nav, deep-linkable per-site tabs, type-to-confirm
on the few irreversible node ops, and a dark theme.

## [0.17.0] - 2026-10-08

Web **console alignment (stage 3)** — multi-project foundation. The console was implicitly scoped to
the `default` project; it now carries an **active project** and a header selector to switch and create
projects, so every project-scoped view (and the family stages to come) operates under the chosen
project. Console-only; no server, WIT, or shim change.

- **Project selector** in the header: lists projects (`GET /api/projects`), switches the active
  project, and creates one inline (`POST /api/projects`). The active project persists across reloads;
  a token that can't list projects degrades to the current project as a static label.
- The `ApiClient` now carries the active project and rewrites project-scoped family paths
  (`/api/sites…`, `/api/functions…`, `/api/tenancy…`) to their qualified form
  `/api/projects/<proj>/…` for any non-`default` project — so the existing Sites and Functions views
  (and their config / deployments / aliases / domains / logs) re-scope with no per-call changes.
  Node-global pages (Monitoring, Maintenance, Tokens) are unaffected. The live-log SSE stream is
  routed through the same rewrite, so logs follow the active project too.

A dedicated projects page (per-project tenancy-schema view/edit, project delete) is a later stage;
this stage establishes the scope selector the family stages build on.

## [0.16.0] - 2026-10-08

Web **console alignment (stage 2)** — node operations. The Maintenance page becomes a sectioned
node-ops surface (Certificates / Blobs / Control-plane KV / Cluster / Trust & RBAC), adding the
`System·Admin` operational endpoints the console lacked. Console-only; no server, WIT, or shim change.

- **Blobs**: blob **drain** (`POST /api/blob-drain`) and **purge** (`POST /api/blob-purge`), both as
  live NDJSON progress streams (fetch-based, Bearer-carrying), alongside the existing prune/scrub.
  Dry-run is the default; the real action is behind a confirmation naming exactly what it changes.
  A 422 (no `[serve.blob_fallback]`) and a 409 (unsafe unreferenced GC while a fallback is attached)
  surface as the server's own message.
- **Control-plane KV**: **checkpoint** (`POST /api/kv-checkpoint`), **export**
  (`GET /api/kv-export`, downloaded as an opaque binary dump — sealed secret ciphertext + config +
  RBAC, never rendered), and **import** (`POST /api/kv-import`, file upload) with a dry-run plan by
  default, a confirmed apply, and a separate explicit **force** toggle for commingling onto a
  non-empty control plane.
- **Cluster**: membership table (`GET /api/cluster/members`), **join-token** minting (shown once),
  and confirmed **promote** / **revoke**. On a non-cluster node the endpoints 501 and the surface
  shows "This node is not a cluster node."
- **Trust & RBAC**: root trust anchors (`GET/PUT/DELETE /api/auth/root`) with make-before-break
  guidance (add-then-remove, each removal confirmed), plus **read-only** views of the dynamic daemon
  config (`GET /api/daemon/config`) and the RBAC policy (`GET /api/authz/policy`) — their editors
  come in a later stage.

Every destructive action defaults to dry-run and requires a confirmation that names its exact
effect; secret values are never displayed. Reviewed for UI safety before release.

## [0.15.0] - 2026-10-07

Web **console alignment (stage 1 of a staged series)** — bringing the embedded management console
(`--features console`) back in step with the control-plane API it had drifted behind. This stage
adds node-global monitoring.

- **New "Monitoring" page** (admin, read-only, `System·Read` node-global) surfacing operator signals
  that previously had no home in the console:
  - **Wasm instances** (`GET /api/instance-stats`): per-lane (request / consumer / session) warm /
    cold-miss / eviction / instantiation counts, instantiate + cold-compile durations, the resident
    warm set vs capacity, in-flight vs ceiling, and process RSS vs the per-instance limit — the
    v0.14.0 observability, now visible in the UI. (Shown as "not available" when the server is built
    without the `handlers` feature.)
  - **Blob storage** (`GET /api/blob-status`): whether a read-fallback secondary is attached
    (a blob migration in progress).
  - **Control-plane KV** (`GET /api/kv-status`): health state (ok / degraded / recovered) + detail.
  - the Prometheus **metrics** dump, folded in from the old standalone tab.
- **Node-version badge** in the header (`GET /api/version`) — which build is actually running.
- The console crate + its lockfile are **re-aligned to the workspace version** (they had drifted at
  0.4.24); no functional change elsewhere.

Console-only; no server code, WIT, or shim change (the SPA is baked into the server binary at build).

## [0.14.0] - 2026-10-07

Node wasm **instance-lifecycle + memory observability**, plus the serve-path latency fix it
surfaced — so an operator can tell a cold start from queueing from execution, from DATA.

- **Warm-path latency fix:** the HTTP handler path re-read the entire component `.wasm` blob
  from storage on EVERY request and passed it to the engine — which, on a warm cache hit, serves
  the already-compiled module and discards the bytes. On a remote blob backend (S3/Tigris) that was
  a per-request network round-trip of a discarded payload. The request path now reads the component
  ONLY on a cold compile miss (`HandlerEngine::request_component_warm`), serving a warm component
  from memory with zero backend hit (a trivial endpoint drops from ~0.5 s to ~1 ms). Safe by
  content-addressing: a changed component has a new (SHA-256-verified) hash ⇒ cache miss ⇒ it is
  fetched; a matching hash is provably identical bytes.
- **`GET /api/instance-stats`** (admin, `System·Read`, read-only, node-global): per-lane warm-hit /
  cold-miss / eviction / instantiation counts + compile & instantiate durations, the resident
  (warm) component set vs capacity, in-flight vs ceiling, and process RSS vs the per-instance limit.
  Also `boatramp stats --instances` and a `boatramp=info` log on every cold compile.
- **`[handlers] instance_cache_size`** — the per-lane warm compile-cache capacity is now operator-
  configurable (default 64, clamped to ≤16384) instead of hardcoded; size it ≥ your component count
  (the stats' `warm_capacity`/`evictions` make that measurable) so nothing is evicted.

Host-side only — no WIT/shim change. Shipped after an independent security review (SHIP; the
endpoint's node-global `System·Read` gating + the warm-skip's content-addressing correctness were
the focus).

## [0.13.0] - 2026-10-07

First-class **`system` principal** — a no-tenant platform/super-admin identity class
(`PrincipalKind { Tenant, System }`), so a cron can run with real authority and an
admin need not fake a sentinel tenant. A `System` principal has NO tenant: its SQL
effect is base/`IS NULL`-only (reads fall to `tenant_id IS NULL`, the tenant RLS GUC
is left unset) plus an `app.principal_kind = 'system'` session GUC so a managed-DB RLS
policy (and a reserved-GUC screen, so a guest cannot forge it) can tell the system
principal from an anonymous null principal. It is **provenance-bound** — produced ONLY
from a verified system source, recognised ONLY by a positive signed marker, never
inferred from a missing tenant. Three producers:

- **Login token (P1):** an operator may opt a verified first-party token into the
  system principal via `token_claims.system_when` — but ONLY when the verified `iss`
  is EXACTLY the single `issuer` or an `issuer_trust.allow` member (never a
  `suffix`-matched or discovered issuer); enforced at apply and re-checked at runtime,
  and such a source may not be mixed with any tenant-producing source.
- **Self-service cron (P2):** a cron declaring `run_as: deployer` fires as the system
  principal iff the verified actor who ACTIVATED the serving deployment held the
  node-global `System·Admin` right. The class is captured per-(project, site) on the
  activation record (id-bound), never on the global content-addressed deploy metadata,
  so it cannot be inherited across sites or by re-activating shared content; a
  non-System·Admin (or background-alias) activation fails the cron closed.
- **Emit propagation (P3):** a system producer's `emit` seals a system `signed_context`
  (positive `br_scope_kind = system`, no tenant), which a `signed_context` consumer
  resolves back to the system class instead of dead-lettering on a missing tenant.

No guest-facing WIT change: the `sealed-principal` record is unchanged, and a no-tenant
seal reads as `none` for the guest (the class is enforced host-side), so already-deployed
`tenancy-persona` guests keep linking. Provenance is covered by four CI-hard,
mutation-verified anti-hollow gates (activation / seal marker / exact-issuer /
deploy-class). Shipped after an independent security-review loop that caught and closed
a cross-tenant escalation in the initial content-keyed capture.

## [0.12.9] - 2026-10-05

Scaling (prefix-scoped, paginated guest blob list): the guest `wasi:blobstore`
`container.list-objects()` can only list the WHOLE container, eagerly, to completion — no prefix
filter, no resumable cursor. Past ~tens of thousands of objects a single `list()` 504s a sync-lane
handler, so first-class blob GC and prefix-scoped maintenance cannot run at scale (a blob
GC that snapshots a 21k+ object container times out before any delete). This adds a server-side prefix
filter and a bounded, resumable page. Guest-facing WIT addition ⇒ the shim revs in
lockstep (0.0.4 → 0.0.5). Addresses `boatramp-blob-list-prefix`.

### Added

- **`blob-list` capability** — a new BOATRAMP-owned WIT interface (`boatramp:handlers/blob-list`; the
  vendored `wasi:blobstore` is untouched) with one host op `list-page(container, prefix?, after?,
  limit) -> page { names, cursor? }`. The shim builds both guest shapes from it:
  `blob::Container::list_prefix(prefix)` (drain all keys under a prefix — e.g. one source's
  `der/<sha>/…`) and `blob::Container::list_page(prefix?, after?, limit)` (one bounded page + an opaque
  cursor the caller carries across invocations). The existing `list()` is unchanged. Unlike
  `list-objects`, `list-page` reaches NESTED keys (the whole point — GC must see `der/<sha>/…`).
- **`Storage::list_page`** (boatramp-core) — one bounded page under a prefix, resuming after an opaque
  cursor. S3/GCS/Azure override it with native single-request pagination (the backend's own
  continuation token — the whole keyspace is never buffered, which is the scaling fix); a default
  drain-and-slice body (opaque hex cursor) keeps every other backend correct; the cache delegates.
- The capability is advertised for `requires`-admission whenever handlers are compiled, so a guest's
  `requires = ["blob-list"]` is admitted on a v0.12.9+ host and refused cleanly on an older one
  (instead of failing to instantiate at runtime). The shim import is off-by-default
  (`@unstable(feature = blob-list)`).

### Security / confinement

- `list-page` rides the SAME `wasi:blobstore` grant and the SAME single `container_prefix` confinement
  choke (`hblob/{site}/{container}/`, allowlist + `{tenant}`-gated) as every other blob op — no new
  grant. The guest `prefix` is screened then JOINED under the container prefix and the returned keys
  are STRIPPED back to container-relative, so a crafted/escaping prefix or a forged `after` cursor can
  only ever list WITHIN the guest's own container (the host re-applies the prefix every call; the
  backend's own prefix filter is the boundary regardless of the token). The reserved `.boatramp*`
  namespace (the container marker + host-internal multipart staging) is fenced from BOTH the names and
  the cursor. Backend faults stay coarse (`blob backend unavailable`); the cursor is opaque.
- Mutation-verified anti-hollow gate (merge-gate-wired): `blob_list_prefix_confinement_gate` goes RED
  under each `BOATRAMP_BLOBLIST_MUTATION` — `escape_prefix` (the join ignores the container prefix),
  `no_strip` (a raw internal/foreign key leaks), `show_marker` (the reserved namespace leaks). Marker
  `BLOB LIST PREFIX-CONFINEMENT OK`. Independent Security review: SHIP (CLEAN; no cross-tenant /
  cross-container escape; the three folded fixes are the reserved-namespace fence, the opaque
  default-body cursor, and the GCS empty-token guard).

## [0.12.8] - 2026-10-04

Observability (blob-read error granularity): a failed blob READ (`get`/`get_range`/`head`) used to
collapse into one opaque `StorageError::Backend` string with NO HTTP status / error code / request-id
in the logs — so a 403 (an under-scoped credential), a 416, a throttle/5xx, or a transport fault were
indistinguishable from a genuine 404. That ambiguity caused a multi-hour misdiagnosis of a
real blob-read incident. Each S3/Tigris/R2 read fault is now classified and logged with its concrete
outcome. Host-only; no WIT/shim change. (This is Ask 1 of the originating request; Ask 2 — an
async-vs-sync read discrepancy — was the v0.12.7 consumer-scope bug and is already fixed: both lanes
share one backend/credential/bucket, and the only divergence, the scope, is now project-qualified.)

### Added

- **Granular blob-read fault classification + structured logging.** A new shared classifier
  (`boatramp-storage::blob_fault`) maps a read fault to a distinct kind — `NotFound` / `AccessDenied`
  (403) / `InvalidRange` (416) / `Throttle` (429/503) / `ServerError` (5xx) / `Transport` (no
  response) / `Other` — and emits ONE structured line per failed read carrying `op`, `key`, HTTP
  `status`, backend `code`, `request_id`, and the measured `latency_ms`. The level is chosen against
  the `boatramp=info` default so the incident shape is visible without flooding: a `get`/`get_range`
  404 (an unexpected content miss, the incident) logs at **INFO** with its request-id — so a failed
  consumer read is operator-visible and can be correlated against a sibling lane's success — while a
  `head` 404 (a routine existence probe) stays at DEBUG, and every abnormal fault (403/416/throttle/
  5xx/transport) logs at **WARN** and returns the new structured
  `StorageError::BackendRead { reason, status, code, request_id }`, so an operator can tell a real miss
  from a credential/throttle/server/transport fault at a glance. Wired on
  the S3 backend (the Tigris path and the incident); GCS/Azure reuse the same classifier as
  a ready follow-up.

### Security / custody

- The new detail is **operator-only**. The structured log and the error value carry solely
  `op`/`key`/`status`/`code`/`request_id`/`latency` plus a short backend reason — never the object
  bytes (the body stream is read only after a successful `get`) and never a credential (the SDK error
  display redacts secrets). Both consumer-facing audiences collapse to a coarse reason: the wasm-guest
  `wasi:blobstore` binding maps `BackendRead` to `"blob backend unavailable"`, and the public
  serve/dispatch HTTP path (`deploy_error_response`) now collapses `Storage(BackendRead|Backend|Io)`
  to `"backend unavailable"` instead of echoing the error `Display` into the response body — so the
  backend status/code/request-id (and the pre-existing SDK-context) never reach a client.
- Mutation-verified anti-hollow gate (merge-gate-wired): `classifier_distinguishes_every_read_outcome`
  asserts each outcome maps to a DISTINCT kind (a 403 is never a 404); RED under
  `BOATRAMP_BLOBFAULT_MUTATION=flatten_403` (which collapses `AccessDenied`→`NotFound`, reproducing the
  exact incident). Plus two custody tests (the error/log carry no value or credential; the public HTTP
  body hides backend internals). Independent Security review: SHIP (CLEAN after folding in the one
  LOW info-disclosure fix — the public-body collapse above).

## [0.12.7] - 2026-10-03

Bug fix (correctness + project isolation): a `#[consumer]`'s / cron's `wasi:blobstore` binding scope
and plain-topic namespace were the BARE site name, while the HTTP-handler and function lanes use the
PROJECT-QUALIFIED scope. On a non-default project this meant a consumer addressed an empty,
cross-project-colliding `hblob/{site}/…` — it could not read the blobs its own handlers wrote, and its
plain-topic delivery mismatched the (qualified) producer. Host-only; no WIT/shim change.

### Fixed

- **Consumer/cron binding scope is now project-qualified**, identical to the handler and function
  lanes (`project.qualified(...)`) — so a consumer's `wasi:blobstore` (`hblob/{scope}/…`) and its
  plain-topic namespace resolve to the SAME namespace this project's handlers use, and are isolated
  across projects that share a site name. Covers the current deployment, each background alias, and the
  cron path (one chokepoint). `qualified` is a no-op for the default project ⇒ byte-identical there.
  Within-container `{tenant}` confinement is untouched (only the `{scope}` qualifier changes). The
  plain-topic change is a repair (non-default delivery was already broken producer-qualified vs
  consumer-bare); `bus:` topics were already project-qualified and are unaffected. Incidentally also
  separates the per-consumer concurrency-gate key across same-named sites in different projects.

### Security / correctness

- Mutation-verified anti-hollow gate (merge-gate-wired): `consumer_scope_is_project_qualified_and_isolated`
  asserts the consumer scope equals the handler's qualified scope + the default-project no-op +
  cross-project distinctness; RED under `BOATRAMP_CONSUMERSCOPE_MUTATION=bare_scope`. Independent
  Security review: SHIP (clean, regression-free isolation fix).

## [0.12.6] - 2026-10-03

Multi-issuer trust on `token_claims`: a route may now verify a token against a trusted-issuer POLICY
(an explicit allow-list and/or an anchored `https` host-suffix pattern) and discover each verified
issuer's JWKS per-`iss` (OIDC `.well-known`, or a `{iss}` template), instead of one fixed issuer+URL.
It is the trust-axis dual of the v0.12.2 claim transform (which made the tenant-key axis "any org");
this makes trust "any org" under one operator-authored policy. Additive, deny-by-default,
host-evaluated; with the new fields absent the single-issuer path is byte-identical. Host-only, no WIT
change.

### Added

- **`token_claims.issuer_trust: ( allow, suffix )`** — trust an explicit set of issuers and/or an
  anchored `https` host-suffix family (e.g. `.my.salesforce.com`), matched at a label boundary over the
  parsed URL host (never a raw-string suffix; rejects userinfo/port/non-https/bare-TLD). Plus
  **`token_claims.jwks: ( discover: "oidc" )`** or **`( template: "{iss}/id/keys" )`** — resolve each
  verified issuer's JWKS from an issuer-derived, operator-fixed URL. `iss` is checked against the policy
  BEFORE any network fetch (fail-closed); the signature is then pinned to that issuer's JWKS (and to the
  JWK's own algorithm, never the token header `alg`), and the shipped claim-transform tenant-key
  derivation runs unchanged. Shared by route `token_claims`, the GDC `claims_from_token`, and the
  tenancy `Token` source. Mixing the single-issuer and multi-issuer forms is an apply-time error.
- **`boatramp token test-issuer --iss <iss>`** — offline: print whether an issuer is trusted by a policy
  and the JWKS URL it would resolve to.

### Security / correctness

- JWKS discovery is gated behind the `iss`-policy check and a host SSRF guard (https-only, resolve +
  require a public IP, pin the resolved address against DNS-rebind, and **never follow redirects** — any
  3xx is a fetch failure); for OIDC discovery the discovered `jwks_uri` host is pinned to the verified
  `iss` host. The pre-existing single-issuer `jwks_url` path (operator-fixed) is unchanged.
- Mutation-verified anti-hollow gates, wired into the merge gate: a fast `write_target`-style unit gate
  plus a live mock-OIDC/JWKS end-to-end itest, each RED under a `BOATRAMP_ISSUERTRUST_MUTATION` arm
  (`skip_iss_policy`, `loosen_suffix_anchor`, `skip_jwks_host_pin`, `skip_ssrf_guard`, `follow_redirects`).
  The deny taxonomy (`iss_not_trusted | jwks_discovery_failed | jwks_no_usable_key`) never logs the
  token or claim value. Independent Security review looped to CLEAN (one MEDIUM — a redirect-following
  SSRF escape — found and fixed during review).

## [0.12.5] - 2026-10-03

A `tenant_or_base` table's base partition (`tenant_id IS NULL`, shared-read by every tenant) is
writable at runtime by a route granted `write: "null"` — this has shipped since v0.4.16
(`AccessMode::Null` → `ScopeMode::NullOnly`), but was easily mistaken for a gap because the
`write_target` doc comments described only the own-mode behavior. This release regression-locks the
capability and closes one defense-in-depth gap on the target-write path. Host/core only; no WIT change,
no shim rev.

### Fixed / hardened

- **A TARGET route may no longer write a `tenant_or_base` base row.** A target scope carries only the
  target tenant `B`; its only legitimate write to a base-inclusive table is an own-mode stamp of `B`
  (B's own partition). A `NullOnly` (stamps NULL) or `All` (no stamp → the tenant column defaults to
  NULL) target write would land the SHARED baseline under `B` — a cross-boundary write — and is now
  refused (`OrmError::TargetBaseWrite`), at the same level the `SharedWritable` / `TenantOrSession`
  target refusals already enforce. This is defense-in-depth parity: the production tenancy builder
  already caps a target write axis to own/none, so the path was not reachable from a shipped build; the
  guard makes `write_target` fail-closed independently of that upstream invariant.
- Corrected the misleading Own-mode-only doc comments on the `tenant_or_base` write stamp
  (`orm::Scope::write_target`, `ResolvedScope::TenantOrBase`) that read as if a base write were
  impossible.

### Security / correctness

- Mutation-verified anti-hollow gates, wired into the merge gate: a fast `write_target` unit gate (the
  NULL stamp + the target refusal; RED under `BOATRAMP_BASEWRITE_MUTATION=leak_stamp` /
  `skip_target_guard`) and a live `catalog_persistence` itest on a real libsql engine (a base write
  stamps NULL and touches no tenant's candidate — even one sharing a match key; an own-write can't touch
  the base; a target base write is refused). The `tenant_id IS NULL` confinement is injected
  structurally (AST-level), never a SQL-text marker. No change to the base⊕own read fold or to any
  tenant partition's isolation.

## [0.12.4] - 2026-10-03

Async-lane hardening (two internal requests) plus a workspace-wide Rust-idiomaticity/perf review.
The async lane — where durable, retryable, no-client-connected work runs — gains a raisable per-lane
memory ceiling and a per-consumer concurrency budget, so a memory-heavy worker (image decode/resize)
and a bursty one (thumbnail backfill) can each be sized without starving the others. A follow-up
review then swept the round's code for redundant per-operation work on hot paths and fixed what it
found. Host/node only; no guest-facing (WIT) change, so no shim rev.

### Added

- **Raisable per-lane WASM linear-memory ceiling**
  (`boatramp-async-lane-memory-budget-request`). New `[handlers]` `async_max_memory_mb` /
  `sync_max_memory_mb` / `streaming_max_memory_mb` raise a lane's per-component memory ceiling above
  the 64 MiB default. A component right-sizes itself *down* with its own `limits.memory_mb` / site
  `max_memory_mb`; a component with neither inherits the (raised) lane ceiling. A per-component value
  above the ceiling still clamps to it — fail-closed, operator-gated; no component can self-raise.
  Default host unchanged (64 MiB everywhere). With `pooling`, the allocator sizes its virtual
  reservation off the max-of-lanes ceiling × summed lane concurrency and fails loudly if it can't be
  reserved (never a silent first-invocation OOM); without pooling there is no up-front reservation.
- **Per-consumer async concurrency override**
  (`boatramp-per-consumer-concurrency-request`). A `wasi:messaging` consumer may declare
  `max_concurrency` to cap its own in-flight messages at `min(cap, async_max_concurrency)`, so one
  consumer's burst can't occupy the whole async lane and starve the others. Unset ⇒ shares the lane
  as before. Pure admission control — ordering, at-least-once, and retry/DLQ semantics unchanged.
- **`out-of-memory` terminal outcome.** A guest that exhausts its linear-memory ceiling is now
  classified `OutOfMemory` (distinct from an opaque `trap`), so the async-lane DLQ reason and the
  `/metrics` `boatramp_handler_invocations_total{outcome="out-of-memory"}` counter tell memory
  exhaustion from a logic crash.

### Performance

- Control-plane **SQL KV reads run in autocommit** (no per-read `BEGIN`/`COMMIT` round-trip) on
  Postgres/MySQL; writes keep full transactions.
- **`KvStore::scan_prefix`** returns keys+values in one scan; the shared-mode live-member count uses
  it instead of a list-then-get-per-key N+1 (one round-trip, not one per member).
- **SQLite SQL-KV caches one PRAGMA-tuned connection** instead of reconnecting + re-running PRAGMAs
  per op; a cancelled write's transaction is healed on the next acquire so the shared connection can
  never be left mid-transaction.
- **Claim-transform compile cache** moved to `RwLock<HashMap>` (concurrent reads on the auth hot
  path, exclusive lock only on first compile) with a generation-clear bound.

### Security / correctness

- The two new lane clamps are mutation-verified anti-hollow gates: a per-invocation memory override
  may only LOWER a lane ceiling, and a per-consumer cap is floored to the lane budget — each goes RED
  under a mutation that removes the clamp.
- The SQLite connection-cache change closes a cancellation hazard (a dropped write future could have
  left the shared connection mid-transaction and bricked later control-plane writes) — healed on
  acquire, with a mutation gate proving the heal is load-bearing.
- No tenancy/isolation change: the autocommit reads touch only host-owned control-plane keys and keep
  full parameter binding (no injection); the `scan_prefix` SQL override is a bound half-open key range,
  not a `LIKE` form.

## [0.12.3] - 2026-10-02

Additive — close the `handlers.bindings.sql` env-mapping gap so a file-less (fly `[env]`-only) fleet can
set the migration trusted-extension allowlist (and the declared-DB ceilings) without a `boatramp.cfg` edit
and a server roll (`boatramp-migrate-trusted-extensions-env-request`). Host/node only; no
guest-facing (WIT) change; no change to any allowlist or migration semantics.

### Added

- **`BOATRAMP_HANDLERS_SQL_MIGRATE_TRUSTED_EXTENSIONS`** (comma-separated, e.g. `pg_trgm,pgcrypto`) — the
  owner-gated migration trusted-extension allowlist, previously the one `handlers.bindings.sql` scalar with
  no env lever. Plus **`BOATRAMP_HANDLERS_SQL_MAX_DECLARED_DATABASES`** and
  **`BOATRAMP_HANDLERS_SQL_MAX_DECLARED_VOLUME_MIB`** (the two other env-unsettable scalars, same gap
  class). Field-level **env-over-file** precedence, exactly like the sibling scalars: a file value is
  overridden only when the var is set; unset ⇒ the file value (which stays empty = the safe deny-all
  default for the allowlist).

### Security / correctness

- Purely an additional **input path** to existing fields. The migrator's allowlist enforcement is
  unchanged: an `Extension` migration step may enable only a listed extension (an unlisted name is refused
  fail-closed), and a raw `sql` step still may not `CREATE EXTENSION` at all. Env and file are the same
  operator-trust level, so this adds no trust boundary. A `every_sql_binding_scalar_has_an_env_mapping`
  guard (a compile-time destructure of `SqlBindingConfig` + a registry assertion, the v0.4.18 forgot-a-knob
  shape) fails the build if any future scalar field lacks its `BOATRAMP_HANDLERS_SQL_*` lever.

## [0.12.2] - 2026-10-02

Additive — a bounded, declarative **claim transform** on the `token` tenant source, so a multi-IdP app
can *derive* its tenant key from a verified JWT claim instead of injecting the claim verbatim
(`boatramp-feature-token-claim-transform`). Host/daemon only; no guest-facing (WIT) change; the default
preserves today's behavior exactly (no `extract`/`namespace` ⇒ verbatim, byte-identical).

### Added

- **`extract` + `namespace` on a `token` tenant source.** `extract` pulls the tenant key out of a verified
  claim — a `{tenant}`/`{_}` path **template** (recommended), or a single-named-capture `(?<tenant>…)`
  **regex** escape hatch — and `namespace` prepends a per-issuer tag joined with a host-owned `:` delimiter
  (e.g. a Salesforce `sub` identity URL `https://login.salesforce.com/id/<org>/<user>` → `sfdc:<org>`).
  The common multi-IdP mapping now needs no IdP-side custom claim.
- **`boatramp tenancy test-extract`** — a local, server-less dry-run through the host's real derivation:
  prints the resolved tenant key, or the exact deny stage (the same taxonomy the host logs). Debugs a
  silently-failing pattern in seconds.

### Security / correctness

- Runs **only** on the already-verified claim (post-JWKS/`iss`/`exp`); **deny-by-default** — a missing or
  non-string claim, a non-matching or empty extraction, or a derived key that fails the key-safety screen
  resolves **no** tenant (the scoped op fails closed; it never falls back to unscoped or to the verbatim
  claim). The guest-facing outcome is uniform (no oracle); the host logs a precise reason + a
  `transform_denied` counter.
- The namespace is **collision-free by construction**: the reserved `:` delimiter can appear in neither the
  namespace (a strict operator slug) nor the extracted segment (an ASCII key-safe alphabet that excludes
  it), so `namespace:segment` splits uniquely — two issuers can never derive the same key. A route may not
  mix a namespaced source with an un-namespaced one on the same column; this is enforced at apply **and**
  as a runtime backstop in the host's source resolution (fail closed even if admission is bypassed).
- The derived value is screened at resolution (load-bearing on the raw-SQL escaped-literal path; inert-but-
  screened on the bound ORM path). The extraction uses the linear-time `regex` engine (no backtracking),
  compiled once and cached, with the capture ASCII-screened (a Unicode homoglyph denies, never keys a
  tenant). The async `present-token` lane seals the **derived** key, so a `signed_context` consumer agrees.
  Reviewed by Security (SHIP-WITH-FIXES → fixes landed); a mutation-verified CI gate on a real libsql engine
  proves the derived key is screened, denies on no-match, and keeps the namespace injective — and goes red
  under each of four mutations that disable one screen.

### Note

- The transform covers the `token` source (handler / plain-wasm routes and the async lane); it does **not**
  change the GraphQL data connector's verbatim `row_filter`. Do not scope the same tenant column through
  both a transformed `token` source and a GDC `row_filter`, or the two surfaces will key one principal
  differently. Point `claim` at an issuer-authoritative field (not a user-editable attribute), and bind each
  `namespace` to one verified issuer.

## [0.12.1] - 2026-10-02

Additive — an opt-in soft domain-tenancy source for public wildcard hosts
(`boatramp-optional-domain-source`). Host/daemon only; no guest-facing (WIT) change; the default preserves
today's behavior exactly.

### Added

- **`on_unresolved: pass` on the `scoped` route tenancy** (default `deny`, unchanged). When a route opts
  in and resolves no principal — e.g. an unknown wildcard subdomain with no domain context — the handler
  runs under a **null principal** instead of the scoped op being refused, so a public `*.base` portal can
  return a tenant-agnostic response (a 302 to the apex, a 404, a neutral landing) for an unclaimed host
  rather than a 500.

### Security / correctness

- The pass-through relaxes **only** the pre-query deny, never the row scoping: a null-principal scoped
  READ fails closed to **zero rows** via the same structural AST confinement — an unsatisfiable `1 = 0`
  predicate conjoined on every table reference (root, joins including the `ON` of a LEFT JOIN, subqueries,
  union arms, aggregates) across both the typed `orm` and raw-SQL paths — with the Postgres RLS session
  GUC left unset as defense-in-depth. `TenantOrBase`/`OwnOrNull`/`TenantOrSession` yield `1 = 0` under a
  null principal (never a base/shared row). Writes under a null principal stay denied; a resolved host is
  unchanged (`read: own` enforced). Reviewed clean by Security; a mutation-verified CI gate proves the
  null-principal read returns zero rows and goes red if the confinement is removed.

### Note

- Under a null principal an ungrouped `COUNT(*)` returns one row of `0` (correct zero-rows semantics, not
  an empty result set) — handlers should expect zeroed aggregates.

## [0.12.0] - 2026-10-01

A SQL-backed control-plane KV backend family (SQLite/libsql, Postgres, MySQL) alongside the SlateDB
object-store family, with a second, database-coordinated HA model — so a deployment's coordination is an
intrinsic property of the backend it chooses, not a separate knob. Default stays `slatedb`; the Raft
cluster path is unchanged. Host/daemon only; no guest-facing (WIT) change.

### Added

- **`kv-sql` backend family** — `[serve.kv] backend = sql` with `sql = { kind = sqlite|postgres|mysql,
  url_env, path, pool_max }` (the connection URL is named indirectly by an env var, never written in
  config, mirroring the `databases:` idiom). Each backend DECLARES its writer model; coordination is
  DERIVED: single-writer backends (slatedb, sqlite, memory) use Raft for multi-node; multi-writer
  backends (postgres, mysql) self-coordinate — N stateless nodes share one database, no Raft.
- **Embedded SQLite/libsql KV** — a simple single-node/dev backend (WAL + `synchronous=FULL`) that avoids
  the SlateDB manifest/compaction machinery entirely.
- **Multi-writer shared mode (Postgres/MySQL)** — N equal stateless nodes over one database: a
  linearizable value-CAS serializes control-plane writes, a non-Raft CAS-lease elects the single actor
  for the leader-gated reconcilers, and a positive control-plane identity (a `cp-id` + member roster,
  shown in the boot banner and `kv-status`) makes cross-node commingle / split-brain visible every boot.
- **`boatramp kv export` / `import`** and **`kv migrate`** over one portable, backend-agnostic dump
  format (`BRKVDUMP`) — logical backups that restore to a *fresh* store (immune to the physical-corruption
  classes that make volume snapshots fragile), and SlateDB⇄SQL migration. `GET /api/kv-export` /
  `POST /api/kv-import` are op-gated `System·Admin`; a dump carries sealed ciphertext (no plaintext
  secrets) and never the envelope key.
- **`kv-status` is backend-aware** — reports the backend, the derived coordination (none/raft/shared),
  connection health, and (shared) cache-coherence staleness; the SlateDB recovery fields nest under
  `durability` and `state` stays at the root for back-compat.

### Security / correctness

- Control-plane crown-jewel writes (secret rotate/delete, tenant secrets + their name cap, the RBAC
  policy edit) are now compare-and-swap / If-Match with conflict-on-race — no blind read-modify-write —
  so N concurrent writers cannot lose a rotation, resurrect a deleted secret, lose a revoke/grant, or
  bypass the cap. (This also fixes a latent cross-process double-execution risk in the pre-existing
  shared-SlateDB-on-S3 topology, whose `supports_cas` was only in-process.)
- A NOTIFY-independent max-age fence over the authz keyspace (`authz/policy`, `authz/revoked/*`, and the
  GraphQL registry) forces a read-through (or sheds) rather than serving a revoked grant / hidden field
  from a stale cache after a missed invalidation; authz reads and control-plane writes fail *closed* on a
  database error in shared mode (single-writer/Raft behavior unchanged).
- Durable commit is enforced at open (Postgres `synchronous_commit=on`; MySQL
  `innodb_flush_log_at_trx_commit=1` + `sync_binlog=1`); the change log and notifications carry
  key+version only, never value bytes. The backend was built behind a 3-role design panel and a Security
  implementation re-review, with a mutation-verified CI gate battery (Postgres + MySQL service
  containers) in which each security property goes red under a seam that disables it.

### Config

- `[serve.kv]`'s SlateDB-only `checkpoint_interval`/`close_deadline` moved under a `[serve.kv.slatedb]`
  sub-block (they don't apply to `backend = sql`). Configuring a multi-writer SQL backend alongside a
  `[cluster]` Raft section is refused at startup (the two coordinators are mutually exclusive).

### Follow-ups (noted, not in this release)

- An online consistent-snapshot `kv export` mode (today's export is offline/quiesced; the SQL path is a
  single MVCC-consistent read), an optional whole-dump `--encrypt` at-rest seal, and open-time enforcement
  (vs documentation) of TLS + disabled statement logging for a shared SQL control-plane database.

## [0.11.1] - 2026-10-01

Completes the control-plane KV cold-open recovery for two shapes v0.11.0's manifest rollback could not
handle on its own. Host/daemon only; no guest-facing (WIT) change.

### Fixed

- **Recover a corrupt `.compactions` (compactor-state) object.** A store whose manifest + SSTs are intact
  but whose slatedb `.compactions` object is torn fails `Db::open` with `invalid compaction` on a
  compactor-on open — a generation-independent fault a manifest rollback cannot fix. The self-heal open
  path (and `boatramp kv recover`) now detect this via `Admin::read_compactions`, quarantine
  `compactions/*` and the `gc/compactions.boundary` marker, and reopen so the compactor rebuilds a fresh
  compaction state from the manifest's current SST set. Lossless: `.compactions` holds only compactor
  bookkeeping — no acked data (that lives in the manifest + WAL + SST files).
- **Select the recovery generation by open-ability, not decode-ability.** The last-good-generation walk
  now adopts the newest manifest generation that actually *opens* (full open + range scan), skipping a
  generation that decodes but references a missing/torn SST, instead of stopping at the first that merely
  decodes. Fails loud (`NoOpenableManifest`) if none opens, never adopting an unopenable generation.

### Notes

- Both recoveries are SelfHeal-only; `--strict-kv` and a cluster node-local store fail loud with zero
  mutation. All quarantines retain the original objects (copy → record → delete). A mutation-verified CI
  battery proves each recovery step is load-bearing (the gate goes red if the reset, the boundary delete,
  or the openability walk is disabled).
- Emergency lever (documented, not a fix): a store with a corrupt `.compactions` also opens with the
  compactor disabled, but that stalls writes once L0 SSTs accumulate unless the L0 caps are raised — use
  the `.compactions` reset above instead.

## [0.11.0] - 2026-10-01

Control-plane KV survives an unclean process exit. A machine stop (a fly image roll) that killed the
daemon before SlateDB finalized its manifest could leave the on-disk manifest empty, so the next
cold-open found no durable frontier and refused to boot — taking every site on the node to a 503. This
release makes that boot path recover automatically and losslessly, and adds a repair verb for a store
that is already stuck. Host/daemon only; no guest-facing (WIT) change.

### Fixed

- **fsync on every local KV write (the durability precondition).** The `LocalFileSystem` object store
  backing a file-system KV now opens with `with_fsync(true)`, so a manifest/WAL object is durable before
  its name becomes visible. Without it a torn manifest was page-cache-visible to the running process and
  WAL-GC could advance past a not-yet-durable generation — the exact window that made an unclean exit
  leave the store unbootable. S3/R2 backends are unaffected (durable on ack).
- **Auto cold-open recovery from the last good manifest generation.** On an empty/torn *latest* manifest
  with an intact WAL, the self-heal open path rolls back to the highest decodable manifest generation and
  replays the WAL from its frontier, then opens clean — instead of refusing. Crown-jewel writes (sealed
  secrets, RBAC, token revocations, domain proofs, tenancy/posture) are WAL-durable before the
  frontier-advancing manifest, so the rollback neither drops an acked write nor resurrects a deleted or
  revoked one. The recovery is **lossless-for-acked or fail-loud — never a silent lossy rollback**: if the
  WAL replay range has a hole, the open refuses rather than lose data.

### Added

- **`boatramp kv recover` now repairs an empty/absent manifest.** The dry-run prints the plan (the
  fallback generation, the reconstructed frontier, the quarantined manifest suffix, the discard window)
  and mutates nothing; `--apply` performs the last-good-generation recovery non-destructively (the torn
  manifest suffix is quarantined under `manifest-quarantine/`, not deleted outright). Refuses on a cluster
  node-local store (wipe-and-rejoin).
- **`boatramp kv checkpoint --live`** forces a durable manifest while the server runs, returning only
  after the frontier is persisted — a pre-roll quiesce for a deploy runbook.
- **`GET /api/kv-status` reports `frontier_source` and `last_durable_seq`** (on both the live store and
  the recovery-mode listener); a lossless manifest rollback is surfaced as `RECOVERED (lossless)`.

### Security / correctness

- Manifest recovery runs only under the default self-heal policy on a single node; `--strict-kv` and a
  cluster node-local (Raft) store fail loud on a torn manifest with zero mutation. A mutation-verified CI
  gate battery proves the recovery is lossless-for-acked in both directions (a crown-jewel write survives;
  an acked tombstone is not resurrected) and pins the upstream SlateDB WAL-GC retention invariant the
  empty-range guard depends on.

### Operations

- A sample `fly.toml` sets `kill_timeout = 30` with the sizing formula, and `deploy/prod/README.md` gains
  a post-0.11.0 roll runbook (a snapshot restore is now DR hygiene, not a precondition for a routine roll).

## [0.10.0] - 2026-09-30

Additive — a grouped-aggregate completion for the typed `orm` builder
(`boatramp-orm-groupby-request`). `GROUP BY` / `HAVING` and the `count`/`sum`/`avg`/`min`/`max`
aggregates were already supported end-to-end (typed builder → WIT → host, tenant-confined); this fills
the last gap and proves the confinement.

### Added

- **`count_distinct` aggregate** (`count(DISTINCT col)`) — the one grouped aggregate not previously
  representable. New `Agg::CountDistinct` in the typed builder + an append-only `count-distinct` variant
  on the WIT `agg` enum (ordinal-preserving; an old host rejects it rather than misdecoding) + the shim
  `count_distinct()` constructor (coordinated shim rev). `count_distinct(*)` fails closed. Confined
  identically at both the direct-aggregate and correlated (`RelatedAggregate`) render sites.

### Security / correctness

- **Grouped aggregation is proven tenant-confined pre-aggregation.** The host-forced `own`/`target`
  tenant predicate is injected structurally into `WHERE` before `GROUP BY`/`HAVING`/`ORDER BY`, so a
  grouped `COUNT`/`SUM`/`AVG`/`MIN`/`MAX`/`COUNT(DISTINCT)` run as one tenant can never include another
  tenant's rows in any group or aggregate. A `GROUP BY` that could cross tenants is a bug; this closes
  the previously-untested assurance gap with a CI-hard, mutation-verified gate (a grouped aggregate
  under the host scope must equal a single-tenant baseline; dropping the pre-aggregation scope makes it
  red) plus a LEFT-JOIN aggregate-semantics test. Security review: SHIP.

### Notes

- No host behavior change for existing grouped queries; guests already on a shim with the grouped
  builder (`group_by`/`having`/`count_star`/`count`/`sum`/`avg`/`min`/`max`) need no change. Update the
  shim only to use `count_distinct`.

## [0.9.0] - 2026-09-30

**Control-plane KV recovery: an ordinary restart no longer leaves the server unbootable.** A torn/partial
trailing WAL tail — the expected on-disk state after any non-graceful stop — used to `exit(1)` on cold
open → crash-loop → total outage, recoverable only by a manual flag or a snapshot restore. v0.9.0 makes
the common case self-heal and the rare case a reachable one-command recovery, **without ever silently
dropping acked crown-jewel state** (sealed secrets, RBAC, domain proofs, tenancy posture).

### Changed (BEHAVIOR — durability default flipped)

- **Self-heal a safe torn WAL tail on open, by default.** On a cold open that fails with a torn-tail
  signature, boatramp now runs a dry-run whole-store scan; a **sole safe trailing torn WAL tail strictly
  beyond the durable frontier** is quarantined (copied aside, never deleted) and the store opens, with a
  logged, bounded loss window. An **unsafe shape** — a torn compacted/L0 SST, a mid-range gap, a WAL-id
  hole, or an unreadable manifest — still **fails loud and mutates nothing** (those can hold durable
  data). `--strict-kv` / `BOATRAMP_KV_STRICT=1` restores the previous always-fail-loud behavior. The
  active mode is logged every boot; a stale `--repair-wal` / `BOATRAMP_KV_REPAIR=1` is now a no-op.
- **Crown-jewel writes advance the durable frontier before they ack.** Sealed-secret / SMTP / DB-cred
  set+rotate, RBAC & root-anchor & token-revocation, domain-ownership proofs, per-host `sitecontexts`
  bindings, tenancy posture, daemon-config, and project/site/function/database identity writes now freeze
  to L0 (`checkpoint()`) before returning success — so a self-heal can never drop an *acked* crown-jewel
  record. Derived/recomputable state (`current/*` pointers, content-addressed manifests, async-lane
  records, metering, …) stays frontier-async by design.
- **The graceful-close budget is configurable and the hardcoded 3 s abort is gone.** `quiesce_and_close`
  was capped at a hardcoded 3 s — *below* fly's grace and *below* a real store's compactor/GC drain — so
  a graceful roll could be abandoned mid-close, leaving the frontier un-advanced (the torn-tail state).
  It is now `[serve.kv] close_deadline` (env `BOATRAMP_KV_CLOSE_DEADLINE`, default **20 s**, `0` clamps up
  to the default); a budget-hit is a distinct WARN. Raise fly `kill_timeout` to cover it (see `fly.toml`).
- **Cluster/Raft nodes default strict and refuse to self-quarantine their log tail** — a cluster recovers
  by failing loud then rejoining peers, never by dropping a local Raft-log tail (which could regress below
  the committed index). Self-heal-on-open is single-node only.

### Added

- **`[serve.kv] checkpoint_interval`** (env `BOATRAMP_KV_CHECKPOINT_INTERVAL`, default-ON 10 s,
  dirty-gated) — a periodic WAL→L0 checkpoint so the trailing tail (and any self-heal loss window) stays
  tiny; `0` disables. Also runs on graceful shutdown.
- **`boatramp kv checkpoint`** — flush to a consistent on-disk state (a KV-consistent snapshot can then be
  taken from it). **`boatramp kv recover [--apply] [--adopt-volume <path>]`** — a daemon-independent
  superset of `kv repair`: dry-run diagnoses; `--apply` repairs a safe tail in place, else adopts an
  operator-attached volume after validating it opens clean + zero-torn and printing the discard-delta,
  retaining the crashed copy until the recovered store verifies. **`boatramp kv status [--ack]`** — reads
  the persistent degraded breadcrumb (see below).
- **Recovery-mode listener** — a fatal/unrecoverable KV open no longer `exit(1)`s into a crash-loop; the
  node binds the port and serves **503** for sites (never 000) plus an unauthenticated diagnostic
  `GET /api/kv-status` (ids/stamps/counts only — no secret material), directing the operator to
  `kv recover`. **`GET /api/kv-status`** (`System·Read`) and **`POST /api/kv-checkpoint`** (`System·Admin`)
  on the running server.
- **Persistent degraded state** — a self-heal that dropped a non-empty tail writes a `DEGRADED.json`
  breadcrumb (quarantined ids, loss window, quarantine dir) surfaced on `kv-status` and cleared with
  `kv status --ack`; a zero-loss self-heal is a single INFO line.

### Security / correctness

- Self-heal never mutates on an unsafe shape (dry-run-first), never quarantines at/below the frontier,
  and never touches a compacted SST or manifest. Post-repair verification is a **real store open**, not a
  footer re-scan (defeats a truncated edge misread as valid). The `kv recover --adopt-volume` path never
  destroys the only good copy and never adopts a still-torn volume. Reviewed to a Security SHIP; guarded
  by a CI-hard mutation-verified **linchpin** gate (an acked crown-jewel write survives a torn-tail
  self-heal; a frontier-async write does not).
- A quarantined torn WAL object preserves raw bytes for forensic scavenging only — acked KV pairs in a
  torn version-0 SST are **not** recoverable; the loss is logged, never silent.

### Migration

- No config change is required to benefit. Recommended: raise fly `kill_timeout` to cover the measured
  drain+close time (see `fly.toml` guidance), and take volume snapshots after `boatramp kv checkpoint`
  (or rely on the default periodic checkpoint) for a first-try-bootable restore. Host/daemon only — no
  shim/WIT change; existing guests are unaffected.

## [0.8.0] - 2026-09-30

**BREAKING — multi-tenant blob confinement.** Closes a live cross-tenant blob read+destroy hole: the
plain `wasi:blobstore` binding was scoped to the site (`hblob/{site}/`) but NOT to the tenant, so on a
multi-tenant single-site deployment a component granted `wasi:blobstore` could `open("assets-<other-
tid>")` and get/list/put/**delete**/clear another tenant's objects. The host now confines every
container operation to the invocation's host-resolved OWN tenant — the one data path that previously did
not host-force the tenant (`sql`/`orm` and the blob-UPLOAD mint path already did).

### Added

- **`blobstore_containers` — a per-component `{tenant}`-templated allowlist** of the containers a
  `wasi:blobstore` importer may open, on `HandlerConfig`/`ConsumerConfig`/`FunctionConfig` (paired with,
  and separate from, `upload_containers`; no inheritance). Each entry is host-expanded with the resolved
  own tenant and exact-matched (e.g. `["assets-{tenant}"]` confines a guest to its own
  `assets-<own-tid>`; a plain entry like `["shared"]` is an operator opt-in site-shared container). The
  key layout is unchanged — no data migration.

### Changed (BREAKING)

- **A multi-tenant site/function that grants `wasi:blobstore` must declare `blobstore_containers`.**
  With the capability granted but no allowlist declared, every container op is denied (fail-closed); the
  error names the one-line remedy. A single-tenant / dev deployment (no tenancy declared) stays
  permissive.
- **`wasi:blobstore` is now a Dimension-0 tenant-scoped data capability, like `sql`/`orm`.** On the
  strict multi-tenant posture (`require_tenancy_declaration`), a component that imports `wasi:blobstore`
  must declare a `tenancy` decision (`scoped` — confined; or `disabled` — explicit single-tenant), the
  same requirement a `sql`/`orm` importer already has. An undeclared blob importer on such a project is
  refused at bind (closing the escape where a blob-only GC sweep with no `tenancy` block ran permissive).
- **Guest container and object names are now validated on the plain blob path** (key-safe container
  segment; `validate_object_key` on object names — `..`/leading-or-doubled `/`/`\`/`*`/control bytes and
  the reserved `.boatramp*` namespace refused), including on the single-tenant permissive path. A guest
  that relied on an unusual container/object name (a space, `>63` bytes, a `..` segment) is now refused.

### Security

- Cross-tenant blob **read and destruction** is refused fail-closed on every container op
  (create/get/has/list/delete-object/clear/delete-container and copy/move — both endpoints), at the
  single `BlobHost::container_prefix` choke point. Refusals are distinct, greppable authorization errors
  (never collapsed into "no such container" and never routed through the backend-fault mask), and
  `container_exists`/`has` return an error, not a silent `Ok(false)`, on a forbidden target (no existence
  oracle). Reviewed to a clean Security SHIP; guarded by two CI-hard mutation-verified gates (`BLOB
  TENANT-CONFINEMENT OK`, `BLOB DIMENSION-0 GATE OK`).

### Migration

- A multi-tenant component that opens `assets-<tid>` containers: add `blobstore_containers:
  ["assets-{tenant}"]` and a `tenancy` decision (`scoped { … }`) to its manifest. A genuinely
  single-tenant component: declare `tenancy = disabled` (stays permissive). Host-side only — no shim/WIT
  change; existing guest binaries are unaffected other than the confinement above.

## [0.7.5] - 2026-09-29

Additive, non-breaking. Host-only blob-read fix.

### Fixed

- **Whole-object blob reads no longer 404 on strict S3-compatible backends (Tigris/R2/MinIO).** A guest
  reads a whole object via `wasi:blobstore` `get-data(0, u64::MAX)` ("the host clamps the range to its
  size"), but the S3 backend forged an out-of-range `Range: bytes=0-18446744073709551614`. AWS S3
  tolerates that (returns the object); **Tigris/R2/MinIO reject it with `416 InvalidRange`**, so every
  full-object read failed and the storefront served no images. The backend now honours the clamp
  contract: a whole-object read from offset 0 carries **no `Range` header** (a plain `GetObject`,
  a guaranteed 200 on every backend), a to-end read from a non-zero offset uses the RFC-7233 open-ended
  `bytes={offset}-`, and a bounded partial read keeps its exact `bytes={start}-{end}`. The
  `get-data(_, u64::MAX)` whole-object sentinel is mapped to a to-end read before it reaches any
  backend, and the gcs/azure range paths were hardened against the same out-of-range/overflow class.
  (This is the true cause of the earlier "blob read 404" — surfaced by v0.7.4's new host-side blob
  logging; it was a range bug, not a credential-scope issue.)

## [0.7.4] - 2026-09-29

Additive, non-breaking. Three fixes in the S3-blob / operator-surface area (two from internal bug
reports). The presigned blob-upload path pulls the cloud minters into the default build (new SDK
dependencies), but nothing is enabled without operator config + a guest grant.

### Added

- **`boatramp version` — an operator-gated version read.** New `GET /api/version` (returns
  `{version}`, gated `system·read` — operator-only, the same tier as `/api/metrics`; there is
  deliberately no unauthenticated version surface) and a `boatramp version` CLI subcommand that reports
  this binary's version locally (default, no server/token) or a running daemon's via `--server <url>` /
  `--remote` (an operator query using the control-plane token). Coexists with clap's `--version` flag.

- **Presigned blob-upload against an STS-less S3 backend (Tigris/R2/MinIO).** The `blob-upload`
  presigned-ingress capability (v0.5.9) is now **registered** in the host capability surface — it lists
  in `boatramp capabilities` and `capabilities --check` accepts a component that imports it — and the
  cloud minters ship in the default build (`blob-upload-cloud` in `default`; still runtime-opt-in via
  `[serve.s3_ingress_cloud]` + a guest grant, so compiling them in enables minting for no one). A new
  `aws_presigned_only = true` mode mints a **single-object presigned PUT with no STS** (reusing the
  sealed `[serve.s3_credential]`), for S3-compatible backends that have no STS; a prefix/multipart/
  temp-credentials mint against such a backend is cleanly refused, and `aws_presigned_only` is mutually
  exclusive (fail-loud) with `aws_role_arn`/`aws_use_federation_token`. All existing upload screens
  (content-addressing, `create_only`/`require_sha256`, `{tenant}` allowlist, metachar/traversal, TTL/
  max-bytes, host-forced project+site) are unchanged.

### Fixed

- **Blob reads no longer mask a backend/permission fault as a silent 404.** A `403 AccessDenied` (e.g.
  an S3 credential lacking `s3:GetObject`) previously collapsed into the same bare error a genuine
  `NoSuchKey` yields, with nothing logged — so an under-scoped credential 404'd every read invisibly.
  Every guest-reachable object-store operation (get/head/put/list/delete + the read-stream drain) now
  logs the real object-store error host-side (the actual `403`/`404`/transport fault, keyed by object)
  and returns the guest a **coarse, stable category** — a genuine not-found stays a not-found (→ 404),
  but a backend/transport fault becomes a fixed "blob backend unavailable" (→ 5xx). The raw
  object-store/SDK error string (which can carry endpoint/bucket/caller/access-key metadata) is written
  only to the operator log, never handed to a guest. The required S3 permission set (`PutObject`,
  `GetObject`, `ListBucket`, `DeleteObject`, `AbortMultipartUpload`) is documented for the S3 backend.

## [0.7.3] - 2026-09-29

Additive, non-breaking. Host-side + a coordinated guest-shim compat rev (new
`current-principal` import on the `tenancy` interface, gated behind the shim's
`tenancy-persona` feature and a deploy-time `requires` — old guests unaffected).

### Added

- **Async-lane persona/RBAC propagation.** A message consumer's `graphql::run` sub-fetch can now
  authorize a `role(…)`-gated federated field, completing the async-lane principal propagation the
  tenant axis already had (v0.4.6/v0.4.17). At `present_token` the host additionally seals the
  producer bearer's **persona/role** — the value of a new operator-configured
  `[handlers…] token_persona_claim` (a single scalar, extracted from the already-host-verified JWT) —
  into the `signed_context` COSE envelope alongside the tenant (`br_persona`, one signature, so it is
  bound to the same verified tenant and shares the envelope's TTL). On the consumer lane the host
  exposes the verified `{tenant, persona}` to the guest via a new `current-principal()` host import;
  the shim maps it (through a new fail-closed `Authorizer::authenticate_sealed`) to a principal, so a
  `role(…)` field authorizes identically to the same principal on the sync/HTTP lane. **Host-sealed,
  guest-blind, fail-closed, no widening:** the persona comes only from the host-verified bearer (the
  guest names neither the claim nor the value); a forged/absent/expired/wrong-tenant seal yields no
  persona and the field fails closed; the sealed persona is exactly the presented bearer's persona
  (an intersection, never a superset). A new `tenancy-persona` capability feature gates it, so a
  `present_token`-only guest is not forced onto this host. Mutation-verified gate battery.

- **Legible terminal-outcome taxonomy for the async lane.** A dead-lettered consumer message now
  carries a distinct, operator-legible reason instead of an opaque `trap`: `consumer-error` (a clean
  guest `Err` — now WITH the guest's returned text, length-bounded + control-char-sanitized — distinct
  from a real wasm panic `trap`), and, for a templated (`{tenant}`) consumer, `context-seal-expired`
  (the durable seal aged past its TTL before it was consumed — re-ingest from source),
  `context-seal-missing`, and `context-seal-invalid` (distinct from the existing
  `tenant-seal-mismatch`). Each is a distinct DLQ `last_error` + metric label, so `dlq ls/show`
  diagnoses a denied downstream op in one read.

## [0.7.2] - 2026-09-28

Additive, non-breaking. **P0 control-plane durability fix.** Host-side only (no
WIT/shim/guest-ABI change).

Fixes a control-plane SlateDB KV that became unbootable after a clean restart —
`Data error: InvalidVersion { supported_versions: [1, 2], actual_version: 0 }` on
WAL read. The KV was never actually corrupt on disk in a way slatedb couldn't
model; the store was simply never **closed** cleanly on shutdown.

### Fixed

- **Clean shutdown now `close()`s the control-plane store instead of `flush()`ing it
  (Part A, always-on).** Graceful shutdown previously called `Db::flush()`, which
  pushes the in-memory WAL buffer to a WAL object but does **not** freeze memtables to
  L0 or advance the durable frontier, and slatedb has no `Drop` for `Db` — so the WAL
  writer was abandoned at process exit and a crash-consistent volume snapshot could
  freeze a torn/partial (version-0) tail WAL object that the next cold open refused to
  read. Shutdown now fully **quiesces every KV writer** — the scheduler and its detached
  children (delivery drainer, per-site blob watchers, in-flight crons), the reconcile
  loops, and (cluster) the Raft apply/log writer via `raft.shutdown()` **before** the
  store close — then calls `Db::close()`, which freezes memtables to L0 and advances the
  durable frontier so the next cold open replays an **empty** WAL range. The
  quiesce+close tail is bounded by a 3 s deadline (under fly.io's 5 s SIGTERM grace); a
  timed-out close is no worse than the old flush (fail-safe). Applies on **every** serve
  path — plaintext and all TLS variants (custom cert, ACME, ACME DNS-01, RPK, and
  cluster-managed ACME DNS-01). Operators should ensure `kill_timeout` covers the HTTP
  drain plus the close budget.

### Added

- **Opt-in WAL-tail repair to recover a store that is already stuck (Part B).** The
  default cold open still fails **loud** on a torn tail (now naming the repair in the
  error, and closing a pre-existing coverage gap: the >10-byte version-0 partial tail,
  not just the 0-byte tail tolerated since v0.5.5). Recovery is opt-in via
  `boatramp kv repair [--data-dir <dir> | --kv-s3 …] [--apply]` (dry-run by default,
  prints the plan), the `serve --repair-wal` flag, or the `BOATRAMP_KV_REPAIR=1`
  environment variable (redeploy-able — no shell access to the node needed). Repair is
  **provably non-destructive of acknowledged data**: it quarantines only a WAL object
  that is physically torn **and** strictly trailing **and** strictly beyond the durable
  frontier read from the manifest; a torn object mid-range, or an unreadable manifest,
  makes it **refuse and fail loud** rather than risk gapping acked-but-not-yet-L0 data.
  Quarantined objects are **copied** (byte-identical) to `wal-quarantine/<stamp>/` with a
  `MANIFEST.json` before the originals are removed, and the store is re-verified before
  it opens. On a hard crash the repair may lose the most recent acked-into-WAL-not-yet-L0
  writes; Part A makes the graceful-shutdown case lossless.

## [0.7.1] - 2026-09-28

Additive, non-breaking. Host-side only (no WIT/shim/guest-ABI change).

### Added

- **`{tenant}` template in queue-consumer subscription topics (per-tenant fan-in).** A consumer whose
  subscription `topic` carries the `{tenant}` segment (e.g. `bus:sync/{tenant}/import`) now services **all**
  the concrete per-tenant topics (`bus:sync/<tenant>/import`) from one static declaration. Previously the
  work-queue dispatch matched the subscription topic as an **exact string**, so a `{tenant}` (or `+`)
  segment matched nothing and the consumer — though active — silently never claimed (no error, no
  dead-letter, no group). Now the scheduler enumerates the concrete ready topics that match the template
  and dispatches **per concrete topic**, so per-tenant **group cursor, DLQ, lag, and `queue pause`/drain**
  are preserved (each tenant independent). `{tenant}` matches exactly one segment (never crosses `/`); a
  non-template topic keeps its exact-match fast path unchanged. Publishing is unchanged (producers still
  emit concrete topics). Reuses boatramp's existing host-resolved `{tenant}` convention (as in
  `stats_topics` / `upload_containers`) — not a new wildcard syntax.
- **Bind-and-verify against the sealed tenant (security win over a blind wildcard).** For a `{tenant}`
  match, the host verifies the concrete topic's `{tenant}` segment **equals** the message's
  cryptographically-sealed `signed_context` tenant (same `verify_context` the tenancy source uses — a
  signature + expiry + kind check, not a parse). A mismatch — or an absent/unverifiable seal — is
  **quarantined fail-closed** (dead-lettered into that concrete topic's DLQ, never delivered, never
  plain-retried). A message sealed for tenant A can never run off `sync/B/import`. The topic segment only
  *selects* which sealed value must match; the seal remains the sole tenancy authority.

- **Orphaned-work signal (surface a silently-stuck backlog).** A topic that accrues claimable work with
  **no** consumer subscription covering it (exact or `{tenant}`-match) now raises a `warn` log, an
  `orphaned_ready_topic{topic}` metric, and an `orphaned` count in `stats` — so a declared-but-unroutable
  consumer (or a typo'd topic) can no longer fail silently.

## [0.7.0] - 2026-09-28

BREAKING. Resource names (project / site / database / function / compute / workflow) are now
validated against a strict ASCII slug allowlist at every operator, control-plane, and URL-path
boundary. Names accepted by the previous path-traversal denylist but that are not valid slugs —
e.g. `${PROJECT}`, names with `$ { } ( ) ; | & % # " '`, a leading/trailing `-`/`_`, an interior
`.`, or a Unicode homoglyph — are now REJECTED at create AND at config load / request routing.

BEFORE UPGRADING: run `boatramp project doctor` on your current release. It lists every
non-conforming name, what it affects, and the exact fix — delete an inert name with
`boatramp project rm <name>`, or migrate a live one. `boatramp apply` and `boatramp serve` on
v0.7.0 refuse a config carrying a non-conforming name and point back at `project doctor`.

Allowlist (project/site/database/function/compute/workflow): start and end with an ASCII letter
or digit; interior may add `_` and `-`; 1–63 bytes. Data-plane tenant identities and their
`{tenant}`-expanded blob containers keep the looser key-safety rule (a signed `tid` may be an
email or dotted domain), so email/dotted tenants are unaffected.

### Security

- **Closed the resource-name injection class (root cause of an accepted `${PROJECT}` project).**
  The old validator was a path-traversal denylist that permitted template/shell metacharacters
  (`${…}`, `{}`, `;`, `|`, backtick, quotes, `$`, `(`,`)`), a latent injection for any future sink
  formatting a name into a shell / `.env` / DNS / SQL string. It also under-guarded two ingresses:
  a **token role target** (`publisher:${PROJECT}`) was never validated at mint AND had no
  authz-match backstop, and the project-scope path segment was only empty-checked. And the
  container DNS `search`-line sink (`/etc/resolv.conf`) was a newline-injection whose only guard
  was the very denylist being replaced.
- **Fixes.** ASCII byte-loop allowlist (homoglyph-safe); token target validated at all mint feeders
  (create/bootstrap/OIDC/offline) AND a fail-closed screen at authz-match time (a non-conforming
  target — incl. on an already-minted or offline token — matches nothing / denies), segment-aware
  for `project`/`project/site`/`project/*`; project-scope path segment validated (generic 400,
  pre-auth, no existence oracle); resolv.conf drops the `search` line for a non-conforming project.
- **New:** `boatramp project doctor` (scan for non-conforming names, `--json`, non-zero exit),
  and `boatramp project rm` accepts a non-conforming name as an admin-gated, source-only teardown
  key so a stray inert name can be removed. A general project-rename is intentionally out of scope
  (a project name is embedded in signed tokens, hashed DB workloads, and a non-transactional KV
  subtree — a rename is a separate, gated migration).

## [0.6.5] - 2026-09-28

Additive, non-breaking. JSON as an alternative config input format (for interop —
generate configs from Nickel), plus a documentation catch-up.

### Added

- **JSON accepted for config input (`--format <ron|json>`).** Operator-authored config files (the
  `apply` manifest, the `serve`/node config, and the project config) may now be JSON as well as RON.
  Format is auto-detected by extension (`.json` ⇒ JSON, else RON) and can be forced with `--format` on
  `boatramp apply` and `boatramp serve`. JSON deserializes into the exact same typed schema —
  externally-tagged enums preserve variant names and `deny_unknown_fields` still rejects typos — and all
  post-parse validation (db-name screening, routing compile-check, the env-override merge) runs
  identically. There is no content-sniffing: a file is decoded strictly per its resolved format.
  **Headline use case:** author configs in **Nickel** and `nickel export --format json > apply.json`,
  then `boatramp apply -f apply.json`. JSON input is **current-schema only** (no legacy JSON exists) —
  an old `version:` in JSON errors clearly (regenerate current-schema JSON, or migrate the RON source
  with `boatramp config migrate`); the RON version-migration path is unchanged. See the new
  "Author configs in RON or JSON" how-to.

### Documentation

- **Prose-docs catch-up for v0.6.0–v0.6.5.** The mdbook was last comprehensively updated for v0.6.0
  Stage A; this fills the gap for everything since. CLI reference: `blob migrate`/`drain`/`purge`/
  `status`, `db ls|get|status`, `config migrate`, `apply`/`serve` `--format`. `boatramp.cfg` reference:
  `[serve.s3_credential]`, `[serve.blob_fallback]`, `[serve.s3_ingress*]`. apply-manifest reference: the
  `databases:` block, typed `compute` (`ComputeSpec`), `version:`+migration, the `safelist` →
  `enforce_safelist` rename + `safelisted_ops`, and the `upload_containers` `{tenant}` template. API
  reference: the `/api/blob-{drain,status,purge}`, managed-database, and repair routes. New how-tos:
  blob-backend migration, managed databases, and config formats.

## [0.6.4] - 2026-09-28

Additive, non-breaking. A general, provably-safe blob purge + queryable migration status.

### Added

- **`boatramp blob purge` + `POST /api/blob-purge` (general, provably-safe blob reclaim).** A
  daemon-mediated, `System·Admin`, **dry-run-by-default** (`--apply` to execute) purge with structured
  output. Two fail-closed modes — it never deletes referenced or non-duplicated data:
  - `--unreferenced` — prune content-addressed blobs that **no live manifest references** (on-demand
    garbage collection over the control plane, the everyday storage reclaim). Refused (409) while a
    `[serve].blob_fallback` is attached — drop the fallback first.
  - `--drained-source` — after a migration, delete the fallback secondary's objects that are
    **byte-confirmed present in the primary** (the single safety decision is a pure predicate: deletable
    iff the primary holds that exact key at a matching size). An unconfirmed object is kept, never
    deleted. Lets a managed node reclaim the decommissioned old backend over the control plane, no SSH.
- **`boatramp blob status` + `GET /api/blob-status` (System·Read).** Queryable, structured migration
  posture — `{ "blob_fallback_active": bool }` — so automation/monitoring reads whether the node is in
  transition mode instead of grepping the startup log warning.

## [0.6.3] - 2026-09-27

Additive, non-breaking. Daemon-mediated blob drain — complete a zero-downtime blob-backend migration on
a managed node reachable only over the control plane (no local/SSH access).

### Added

- **`boatramp blob drain --server <url>` + `POST /api/blob-drain` (daemon-mediated fallback drain).** The
  v0.6.2 `boatramp blob migrate` is offline/node-local — it builds both backends in the CLI process, so on
  a managed node with no shell access a configured `[serve].blob_fallback` could never be drained (the node
  was stuck serving via the fallback indefinitely). This adds a **control-plane** drain: the client guides,
  the running daemon (which already holds both backends open) executes. The daemon copies its **own**
  configured `blob_fallback` **secondary → primary** using the shared copy engine (idempotent, resumable,
  read-only on the source), streaming NDJSON progress and a final `SECONDARY FULLY DRAINED — safe to remove
  [serve].blob_fallback` report. The client names **no** source/dest — the daemon drains only its own
  configured pair — so it is a tighter authorization surface than the offline CLI. Gated at **`System·Admin`**
  (node-operator; a project admin / publisher / deployer cannot reach it — enforced by the auth middleware
  and re-asserted in the handler). No fallback configured ⇒ 422. `--dry-run`/`--concurrency`/`--prefix`/
  `--json` pass through. Because the copy is resumable, a dropped connection is safe to re-run (sidesteps an
  edge idle-timeout on a long drain). The offline `boatramp blob migrate` stays for pre-boot / volume-local
  copies. (Internally, the copy engine moved from `boatramp-node` to `boatramp-storage` — it is pure over
  the `Storage` trait — so both the daemon route and the offline CLI share it; a no-op for users.)

## [0.6.2] - 2026-09-27

Additive, non-breaking. Blob-backend migration: an offline copy command + an optional zero-downtime
read-fallback backend, so switching the node blob backend (fs→cloud, provider→provider, region→region)
no longer strands every site behind a re-apply.

### Added

- **`boatramp blob migrate --from <config> --to <config>` (offline copy).** A node-local command that
  builds a source and destination blob backend from two node config specs (reusing `build_blobs` +
  the `[secrets]` sealed-credential path) and copies every object `get`→`put`, skipping any already
  `head`-present with a matching size. Content-addressed + immutable ⇒ the copy is idempotent and
  resumable (a re-run after an interruption is a near-no-op). Read-only on the source (never deletes) —
  the source stays authoritative until the operator flips `[serve].blobs`. Bounded `--concurrency`,
  `--dry-run` (probes reachability; copies nothing), `--prefix`, `--json`, and a final per-key
  **verify** (heads every source key in the destination; lists any missing; non-zero exit on any miss
  or copy error). `--to` defaults to the running node's own configured backend; a bare `blob migrate`
  with a `[serve].blob_fallback` configured drains the fallback → primary. The resolved source/dest
  identity is echoed and an equal source==dest is refused. (Unrelated to the top-level `boatramp
  migrate` secrets-store re-key — the help text cross-disambiguates.)

- **`[serve].blob_fallback` — a zero-downtime read-fallback secondary blob backend.** A read-fallback
  composite serves the primary (new) backend first and, on a definitive miss of a fallback-eligible
  key, reads through to a strictly read-only secondary (old) backend — so a backend switch has no
  serving gap. Rollout: deploy `primary=new, blob_fallback=old` → `boatramp blob migrate` drains
  old→new → remove `[serve].blob_fallback` and restart. The secondary supports its own sealed
  `s3_credential` (#505). Security-hardened (3-role panel + a mutation-verified gate):
  fall-through happens **only** on a definitive `NotFound` — any transient primary error propagates
  (never serves stale/secondary bytes on a blip); the fall-through is **prefix-allowlisted** to
  content-addressed blobs, `hblob/`, and `mqgp/` (a control-plane-shaped key never resurrects off the
  secondary); `put`/`delete` are primary-only; keys are forwarded byte-identical (tenant isolation,
  enforced above the storage layer, is preserved); and blob GC **refuses to prune** while a fallback
  secondary is attached (a union `list` over a primary-only `delete` would otherwise report a
  secondary-only orphan reclaimed while a read resurrects it — drain, drop the fallback, then GC). The
  node logs a prominent transition-mode warning while a fallback is active.

## [0.6.1] - 2026-09-27

Additive, non-breaking. Sealed-store sourcing for the base S3 credential (#505).

### Added

- **Node-level sealed base S3 credential (`[serve.s3_credential]`, #505).** The S3 blob **object
  backend** (`--blobs s3`) and the AWS blob-upload **cloud minter** (`[serve.s3_ingress_cloud]`) can
  now source their base AWS credential from boatramp's `[secrets]` sealed store instead of the ambient
  `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` env chain. ONE shared node-level source feeds BOTH (it is
  the same bucket key). Shape:

  ```ron
  ( serve: ( s3_credential: (
      access_key_id: "tid_public_akid",              // a public identifier — plain config
      secret_access_key: "boatramp:tigris-secret",   // a sealed secret REFERENCE, not the secret
  ) ) )
  ```

  The `secret_access_key` is a secret **reference** in the same scheme a guest `secrets` map uses:
  `boatramp:<name>` (the project-scoped sealed store, resolved under the reserved default project via
  the `[secrets]` `KeyEnvelope` — mirrors `ManagedSqlCredentials`), or `env:<VAR>` / a bare `<VAR>`
  (the operator's own environment, honored only when the posture's `allow_env_secret_refs` is set). The
  resolved plaintext is held in memory only and is **redacted from `Debug`/logs** (never
  env/argv/git). Seal it once with `boatramp secrets set` (default project), then reference it here.

  - **Fail-closed:** a `boatramp:`/`env:` sealed ref configured with NO `[secrets]` envelope is a
    **startup error** — boatramp does NOT silently fall back to the ambient env chain (that would mask
    the misconfig).
  - **Backward compatible:** with `[serve.s3_credential]` **absent**, the ambient AWS env chain is
    used exactly as before (unchanged).
  - **Cluster note:** on a cluster, the blob storage is built before the replicated control plane, so a
    `boatramp:` (KV-backed) node-cred ref is refused fail-closed with a clear message (a *structural*
    scheme check, not an incidental store miss) — use an `env:<VAR>` ref there. Additionally, the AWS
    cloud minter is wired on the **single-node** path only (not `run_cluster`), so **sealed-cred +
    cloud-minter is single-node this release**: a cluster uses `env:<VAR>` for the blob backend base
    credential and gets **no cloud minter**. (A KV-backed cluster node-cred — and the cluster cloud
    minter — are documented follow-ups.)
  - The SlateDB R2/S3 control-plane KV store (`--kv-s3`) still uses the ambient AWS env chain (out of
    scope this release).

  Mutation-verified by the `S3 SEALED-CRED SOURCING OK` CI gate (a configured source uses the SEALED
  value not the env value; a no-envelope ref fails closed; the secret is redacted from `Debug`; absent
  ⇒ the ambient chain).

## [0.6.0] - 2026-09-27

Local-development surfaces (#501) — a **breaking** release. The major-version bump signals a
deliberate config break: JSON blobs no longer belong in the `apply` manifest, and the GraphQL
safelist switch is renamed. Existing manifests that use the old shapes need a one-line change and a
migration (below); a version-less manifest that omits the new `compute[].spec` typing fails with a
message that points straight at the fix.

> This entry covers Stage A (typed compute + config versioning + the GraphQL safelist rename and
> declarative registration + the domains note), Stage B (the declarative managed `databases:`
> block + its project-scoped binding persistence/merge/authz layer — see **Managed databases**), and
> Stage C (the `upload_containers` host-forced `{tenant}` template + the offline `check_import`
> recognition of the blob-upload grant — see **Managed uploads**).

### Breaking

- **Typed compute (`apply` manifest).** `compute[].spec` is no longer an untyped `serde_json::Value`
  JSON blob — it is now the **typed `ComputeSpec`**, with sibling `replicas` and `placement` fields
  mirroring the server's `PutComputeRequest`. The manifest and the wire now share ONE schema: the
  request type was promoted into `boatramp-core::compute::PutComputeRequest` (re-exported from
  `boatramp-types`), so the server handler and the CLI deserialize the same type — no duplicated
  schema. The client parse is an **additive fail-fast gate**; the server still runs its own semantic
  validation. A pre-v0.6.0 manifest that wrote a raw-JSON `spec` now fails to parse with a wrapped
  error naming v0.6.0 and the migration path.

  Before (v1) → after (v0.6.0):

  ```ron
  // v1 (pre-0.6.0): the spec was a raw-JSON PutComputeRequest-shaped blob
  compute: [
    ( name: "api", spec: { "spec": { "root": { "image": "nginx:latest" }, "vcpus": 1, "mem_mib": 256, "port": 8080 }, "replicas": 2 } ),
  ]

  // v0.6.0: the typed ComputeSpec (root is the snake_case newtype variant `image(…)`)
  compute: [
    ( name: "api", spec: ( root: image("nginx:latest"), vcpus: 1, mem_mib: 256, port: 8080 ), replicas: 2 ),
  ]
  ```

- **GraphQL safelist switch renamed.** `[handlers.graphql].safelist: bool` → **`enforce_safelist:
  bool`** — the *enforcement* switch is now distinct from the new declarative *source* of operations
  (`safelisted_ops` / `safelisted_ops_path`, below). Rename the field in any site config that set it.

### Added

- **Config versioning + a migration framework.** The `apply` manifest gains an optional top-level
  `version: <u32>` with the semantic **absent = current**: a version-less manifest is parsed strictly
  against the latest typed schema, and an old-shaped one that omits `version` fails with a helpful
  error. Declaring `version: N` older than the current schema opts the document into a **loose-parse →
  migrate → typed** pipeline: it is parsed loosely, run through a registered migration chain
  (vN → … → current), then deserialized into the current typed manifest. The **first migration
  (v1 → v0.6.0)** mechanically converts the raw-JSON `compute[].spec` blob into the typed `ComputeSpec`
  shape; a database-shaped workload (e.g. a `pgvector/pgvector:pg16` image) draws a warning suggesting
  the new managed `databases:` block (Stage B) — advisory only, the migration still succeeds. A new
  client-side verb **`boatramp config migrate <file> [--write]`** runs the pipeline and prints (or
  rewrites in place) the upgraded manifest, which omits `version:` (current = absent).

  **Declare the schema you wrote against to get migration support; omit `version:` and your manifest
  is parsed as current.** The strict-parse failure for a version-less pre-v0.6.0 manifest reads:

  > this manifest does not match the current (v0.6.0) schema: `<parse error>`
  >
  > The most likely cause is a pre-v0.6.0 `compute[].spec` written as a raw JSON blob — v0.6.0 makes
  > `compute[].spec` the typed `ComputeSpec` (breaking).
  > If this is a pre-v0.6.0 manifest, add `version: 1` at the top and run
  > `boatramp config migrate <file>` to upgrade it in place.

- **Declarative GraphQL safelist registration.** `[handlers.graphql]` gains **`safelisted_ops:
  Vec<String>`** (inline operation texts) and **`safelisted_ops_path: Option<PathBuf>`** (a file,
  read client-side, resolved relative to the manifest dir) — the declarative *source* of persisted
  operations, mutually exclusive (a parse/apply error if both are set). A new per-site apply step
  registers each declared operation through the **existing** control-plane
  `POST /api/projects/{proj}/graphql/safelist` endpoint (server-side `guard_query` → `register`
  validation — never a direct KV write; `safelisted_ops_path` is read client-side, so only operation
  *text* crosses the wire). Registration is **register-only (union)**: applying only ever ADDS
  operations, it **never deletes or prunes** — removal stays the explicit `boatramp graphql safelist
  rm`. (Pruning a deny-by-default allowlist on apply would be a self-inflicted DoS and a silent
  boundary narrowing.)

### Domains

The existing **`boatramp domain add --unverified`** CLI is the local-dev path for attaching an
unverified hostname. There is deliberately **no** manifest/site-config path that attaches an
unverified domain: the manifest domain path keeps routing through the `check_added_domains_verified`
refusal, which rejects attaching a not-yet-verified hostname. That refusal is a routing-hijack guard
(an unverified domain could otherwise steal traffic destined for another tenant's verified host) and
**stays** — v0.6.0 adds nothing that bypasses it.

### Managed databases

- **Declarative managed-database block (`apply` manifest, Stage B).** The `apply` manifest gains
  **`databases: [ ApplyDatabase, … ]`** — the project-scoped DECLARATIVE front door onto the
  daemon-level managed-database provisioning stack (which already provisions a per-tenant Postgres/
  MySQL, mints and seals its credential, and follows the workload across restarts). Declaring a
  database no longer requires an operator to hand-edit `boatramp.cfg`; a project author adds an entry
  and runs `boatramp apply`. Reconciled **before** sites/functions/compute, so a handler shipped in
  the same apply binds an already-provisioned DB. **Additive within schema v2** (an absent
  `databases:` still parses — no version bump, no migration).

  `ApplyDatabase` is a **typed, SAFE projection** of the internal `ExternalDatabaseConfig` — it
  carries only the fields a project author may safely declare:

  - **Included (safe):** `name`, `kind` (`postgres`/`mysql`), `version` (engine major), `extensions`,
    `size` (a `small`/`medium`/`large` PRESET → bounded vcpus/mem/volume, NOT raw VM knobs), `tenant`
    (`single`/`shared`), `tenant_scope` (`project`/`site`), `read_only`, the RLS knobs
    (`rls_session`/`tenant_guc`/`session_guc`/`tenant_all_marker`), and `pool_max`/
    `connect_timeout_secs`/`startup_grace_secs` (each **capped** to an operator ceiling — a DoS /
    disk-full guard).
  - **Excluded — the security contract (these are NOT fields; a manifest that names one fails to
    parse):** `image` (arbitrary-OCI RCE), `password_env`/`url_env`/`read_url_env`/`migration_url_env`
    (BYO-secret / SSRF / arbitrary host), `path` (host-fs traversal), and `compute` (the workload is
    DERIVED per-project, never author-named). Omitting `password_env` is what makes a declared
    database **definitionally the boatramp-fully-manages-and-seals-the-credential path** — the
    manifest NEVER carries or references a secret.

  ```ron
  databases: [
    ( name: "app", kind: postgres, version: 16, size: medium,
      tenant: shared, tenant_scope: project, extensions: ["pgcrypto"],
      rls_session: true, tenant_guc: "app.tenant_id" ),
  ]
  ```

- **Project-scoped binding persistence + node merge.** A declared database is persisted to a new
  control-plane store at **`project/{project}/database/{name}`** (cluster-replicated, under the
  `project/<proj>/` prefix so a `purge_project` teardown reaps it). The live
  binding resolution consults BOTH this per-project store AND the node-static
  `[handlers].bindings.sql.databases` map at ONE merge point, where **daemon-static config WINS,
  fail-closed on a same-name conflict** — a project manifest may never shadow / override / downgrade a
  node-operator's bring-your-own binding (enforced at the merge point, so a node reloading config with
  both present refuses, not merely the apply CLI).

- **`Project·Admin`-gated.** Declaring a database mints owner-role identities (CREATE ROLE / owner-role
  DDL as superuser), so the declare + provision route (`PUT /api/projects/{proj}/databases/{name}`,
  `POST …/ensure`) gates at **`Project·Admin`** — the same owner-grade placement as `/api/migrate/`
  and `/api/repair/`, ABOVE the project-deploy catch-all, so a `project_publisher`/deployer can NEVER
  reach it. The `GET` reads (`ls`/`get`/`status`) are `Project·Read`.

- **Caller's-project binding + destructive-change refusal + inert on removal.** The provisioning is
  bound to the caller's project (the per-project server workload is derived, project-qualified — a
  manifest can only ever provision onto its OWN project's server). A re-apply that changes an identity
  field (`kind`/`tenant`/`tenant_scope`) of an existing declared database is **refused** (silent
  data-loss / orphan guard). Removing a `databases:` entry NEVER drops the database, volume, or
  credential — teardown stays an explicit imperative verb (no coupling to manifest removal). Eager
  provision: after registering the binding, apply triggers the idempotent `provision_tenant` so the
  DB exists when `apply` returns.

- **Read-only `boatramp db` CLI.** `boatramp db ls | get <name> | status <name>` inspect the
  project's declared databases (read-only). There is deliberately **NO `db create`** — the manifest
  `databases:` block is the SOLE authoring surface (a create verb would compete as a second source of
  truth).

- **Stage B Security-review hardening.**
  - **Injective server-workload derivation (HIGH-1).** The derived per-project managed-DB server
    workload name is now **injective over the `(project, name)` pair** — folded through the codebase's
    existing collision-resistant identifier digest (a length-prefixed pair encoding → the 128-bit
    SHA-256/base-36 disambiguator that keeps `sanitize_ident` injective) rather than a `bramp-db-
    {project}-{name}` hyphen-join. Because `-` is legal in both a project and a database name, the old
    join was ambiguous (`("acme-app","db")` and `("acme","app-db")` both → `bramp-db-acme-app-db`);
    since a `Shared` server workload and its superuser credential are registered under the reserved
    default project (a node-global namespace), two distinct projects could have collided onto ONE
    server and SHARED its superuser credential. The digest keeps every distinct pair distinct.
  - **Per-project managed-database ceilings (MEDIUM-1).** A `Project·Admin` can no longer declare an
    unbounded number of databases (each eagerly provisioning a 10–200 GiB volume). Two
    operator-configurable per-project ceilings — `handlers.bindings.sql.max_declared_databases` (count,
    default 16) and `handlers.bindings.sql.max_declared_volume_mib` (aggregate volume, default 512 GiB)
    — are enforced **fail-closed at declare** (a `422` before any provision), counting/summing the
    project's existing declarations plus the incoming one (a same-name re-apply consumes no fresh slot).
  - **Reserved `bramp-db-` compute prefix (LOW-2).** The `bramp-db-` compute-workload prefix is reserved
    for derived managed-DB servers; a static `[handlers].bindings.sql.databases.*.compute` that uses it
    is now refused fail-closed at config load.

### Managed uploads (per-tenant container template)

- **`upload_containers` host-forced `{tenant}` template (Stage C).** An `upload_containers` allowlist
  entry may now carry the literal token **`{tenant}`** (e.g. `"assets-{tenant}"`). Before minting an
  S3 upload credential, the HOST substitutes **THIS invocation's resolved OWN tenant** (the
  `ScopeAxis::Tenant` fact the SQL scope injector uses — never guest-supplied) into `{tenant}` BEFORE
  the allowlist match AND the scope stamp. This authorizes an **unbounded per-tenant container family**
  (`assets-<tid>`, one per tenant) that a static exact list could never enumerate, while keeping a
  cross-tenant mint **structurally impossible**: the entry only ever expands to the guest's own
  tenant, so a compromised or buggy guest that asks for `assets-<other-tid>` fails the allowlist
  (`access-denied`) — isolation never rests on the guest computing its own suffix. The minted
  credential's prefix is the EXPANDED concrete own container
  (`hblob/{project-qualified-site}/assets-<own-tid>/…`), screened after expansion by
  `screen_upload_target`/`validate_resource_name`. Mirrors the `tenant_secret_names` (#493)
  resolved-own-tenant machinery: an `all`/anonymous/target/unscoped invocation has no tenant to expand
  a `{tenant}` entry, so a container that matches only a `{tenant}` entry there **fails closed**
  (host-native `no-resolved-tenant`, distinct from access-denied; surfaced to a guest as the existing
  `no-resolved-site` WIT signal — no guest binding / shim change). **Additive, non-breaking:** an entry
  WITHOUT `{tenant}` keeps exact-match, unchanged. Threaded into both binding-build paths (site
  handler `build_bindings` + standalone-function `build_function_bindings`) the same way
  `messaging-stats`/`tenant-secrets` thread the resolved tenant. Security-sensitive
  (tenant-isolation boundary) → shipped behind a mutation-verified CI gate
  (`BLOB-UPLOAD TENANT-TEMPLATE SCOPED OK`): neutering the host tenant-substitution lets a
  cross-tenant mint through and FAILS the gate.

- **Offline `check_import` recognizes the blob-upload grant.** The offline config validator now
  accepts **`blob-upload:write`** and **`blob-upload:multipart`** as handler/consumer imports (via a
  new `is_named_blob_upload_import`, mirroring `is_named_tenant_secrets_import`). Before, a manifest
  declaring `imports: ["blob-upload:write"]` failed to parse with *"unknown handler import"* even
  though the runtime honors the grant — so the exact-match blob-upload path could not actually be
  deployed via a manifest. Parse-time recognition ONLY: a bare `blob-upload`, a `blob-upload:*`
  wildcard, and any typo are still rejected, and the ABI/`requires` gate + the runtime grant allowlist
  still enforce host support + the grant at activation.

## [0.5.9] - 2026-09-27

S3-compatible external blob ingress (#497) — a large, additive, non-breaking feature. No public
HTTP/CLI/config break; existing guests and sites need no change. Companion shim rev
`716c640` (byte-faithful guest `blob-upload` WIT, off-by-default feature, pinned by rev).

A general platform primitive: let a client **outside** the wasm sandbox upload large binary objects
**into** a project's blob container — authenticated, resumable, at scale — such that the guest then reads
the object by key through the **existing** `wasi:blobstore` (`has`/`get`) with **zero guest change**.
Every object lands at `hblob/{project-qualified-site}/{container}/{key}`, the exact prefix the guest
already reads. The client speaks **one protocol — S3 — everywhere**; configure any S3 SDK (`aws-sdk-*`,
`boto3`, `rclone`, `minio-js`, `opendal`) or a browser `fetch()` with short-lived, scoped temporary
credentials and upload directly.

### Added

- **A local S3-compatible ingress face (M1–M2).** A **dedicated listener** (`[serve].s3_ingress_addr`,
  its own SigV4 auth boundary — never reaches the control-plane router or `serve_by_host`), **path-style**
  addressing, **write / multipart-only** (no external GET / LIST / DELETE — an ingress surface, not
  exfil). Implements `PutObject`, the multipart quartet (create / upload-part / complete / abort), and
  `HEAD`, wired to any `Arc<dyn Storage>` backend so an uploaded object is immediately guest-readable at
  `hblob/…`.
  - **Full SigV4 verification, built against the AWS SigV4 test-suite vectors + differential-fuzzed**:
    header-auth, presigned-query-auth, `UNSIGNED-PAYLOAD`, real-hash payloads, **and**
    `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` (aws-chunked, per-chunk signature chain + trailing checksum,
    never buffering the whole body). Constant-time secret compare; bounded clock skew; fail-closed
    **uniform `AccessDenied`** (no which-check oracle).
  - **Stateless STS-style credentials, restart- and cluster-uniform**: `secret_access_key =
    HKDF-SHA256(dedicated ingress root, domain-separated info, akid‖cti)` — a **dedicated,
    independently-rotatable** root (`[serve].s3_ingress_secret_file`), **never** the `[secrets]` KEK and
    **never** the COSE signing key. **Fail-closed multi-node startup guard**: the face refuses to enable
    on a cluster without an explicit, cluster-uniform ingress secret. The session token is a
    domain-separated `KIND_S3_SESSION` COSE_Sign1 carrying the host-stamped scope with a **mandatory
    `exp`**; opt-in `cti` revocation on the verify path for long-TTL bulk creds.
  - **Server-side multipart on fs/in-memory** with scope-bound `uploadId`s and staging under the reserved
    `.boatramp-uploads/{uploadId}/` namespace (a client key can never collide with or read it), GC'd on
    abort/expiry; **Complete is all-or-nothing** (no partial object at the final key). An object-store
    "local" brokers the store's **native** multipart instead of re-transiting bytes.
  - **Path-aware key normalization** at the S3-face key-composition choke point (percent-decode once;
    reject empty/`.`/`..`/control/NUL/`*`/leading-`/`; re-anchor under the host-forced prefix) — covers
    **cloud** backends too. **Content-addressing** (`require_sha256`): the key must equal `sha256(bytes)`,
    verified as-streamed — idempotent, dedupes, replay-inert.
  - Per-container **CORS allowlist** (the face answers `OPTIONS`, echoes only allowed origins, never `*`
    on a credentialed write endpoint), **DoS caps** (parts-per-upload, concurrent open uploads, total
    staged bytes, aggressive staging-GC TTL; reuses `UploadGuard`), and a **stable, greppable S3
    `<Code>` vocabulary** (`BoatrampScopeEscape`, `BoatrampCredExpired`, `BoatrampSha256Mismatch`,
    `BoatrampSizeExceeded`, `BoatrampContentTypeRejected`, `BoatrampOverwriteDenied`,
    `BoatrampQuotaExceeded`, `BoatrampMultipartInvalid`, `BoatrampOperationNotPermitted`, …).

- **Two mint surfaces (M3).**
  - A **guest capability** `boatramp:handlers/blob-upload` — a handler or function mints a scoped upload
    credential for one of its OWN project+site's containers. **Project AND site are host-forced** (the
    WIT surface has **no** project/site parameter); the TTL and `max_bytes` are **clamped** to the
    operator ceilings (a guest can only narrow). Two **independent** rights —
    **`blob-upload:write`** (single-shot) and **`blob-upload:multipart`** (bare `blob-upload` is not a
    grant; there is no `blob-upload:*`) — plus a per-component **`upload_containers`** allowlist
    (**empty ⇒ deny-all**), mirroring `tenant_secret_names`. **Deny-by-default**; fail-closed
    `no-resolved-site` on an `all`/anonymous/unscoped invocation, BEFORE any signing.
  - A **standalone top-level function** has no single host-routed site, so it names the site it mints for
    in its config, **`blob_upload_site`** — **host-forced, never guest-supplied** — and the host
    **validates that site belongs to the function's (host-forced) project** at bind time (a
    cluster-uniform KV site-pointer probe); unset / cross-project / non-existent ⇒ fail-closed (no
    binding). No new blob namespace: the credential still lands at
    `hblob/{project-qualified-site}/{container}/{key}`.
  - The mint returns a **self-describing variant**: **`presigned-put`** (a single ready-to-`fetch()` URL
    for the single-key / PUT-only / browser case — no SigV4 in JS) or **`temp-credentials`** (STS-style
    creds for the prefix / multipart / bulk case) — the client feeds it verbatim to its SDK. An explicit
    **`enforced` vs `advisory`** constraint contract; the clamped TTL is surfaced.
  - An **operator CLI** `boatramp blob mint-upload --site … --container … (--key … | --prefix …) [--perms
    put,multipart] [--ttl …] [--content-type …] [--max-bytes …] [--sha256] [--emit env|aws|rclone|json]`
    (default: a human table + an `env` block). Gated by an operator token holding the blob-upload right;
    the ingress itself is authorized by the temp credential, not the control-plane bearer.

- **Cloud credential brokering (M4).** When a container is backed by a cloud object store, the mint
  brokers a **native, scoped, short-lived cloud credential** so the client uploads DIRECTLY to the real
  store (**bytes never transit the node**) — behind the SAME `blob-upload` seam (guest WIT,
  `upload_containers`, rights, CLI, route unchanged from M3; the host still forces project+site and
  clamps before the minter runs, so a cloud minter can only *shape* the returned credential).
  - **AWS** — `sts:AssumeRole` (default) / `sts:GetFederationToken` (IAM-user) with an inline session
    policy **resource-scoped to the exact `hblob/{qualified-site}/{container}/…` prefix** and
    **action-scoped to `s3:PutObject` + the multipart quartet only** (no get / list / delete /
    bucket-level); a per-object **presigned PUT** for the single-key / browser shape.
  - **GCS** — a per-object **V4 signed PUT URL** via IAM `signBlob` (keyless; needs
    `roles/iam.serviceAccountTokenCreator`) for the single-key shape; a hand-rolled **STS
    Credential-Access-Boundary** token-exchange (`sts.googleapis.com/v1/token`) scoped with a CEL
    condition (`resource.name.startsWith(hblob-prefix)`) + `roles/storage.objectCreator` for a prefix
    credential.
  - **Azure** — a **user-delegation SAS** (AAD, no account key) — blob-scoped for a single key,
    directory-scoped for a prefix; a prefix credential requires the account declare a hierarchical
    namespace (`[serve.s3_ingress_cloud].azure_hns = true`, fail-closed otherwise), since a
    directory-scoped SAS only confines on an HNS/ADLS-Gen2 account.
  - **enforced vs advisory honesty**: a cloud minter labels a constraint it cannot cap in-policy (object
    size, and content-type on a broad prefix) **`advisory`**, never `enforced`; content-addressing is the
    mandatory strong cross-cloud enforcement and is always `enforced` where the store pins the hash.
  - New feature flags `blob-upload-{aws,gcs,azure,cloud}` (off in the lean/default build); a new
    `[serve.s3_ingress_cloud]` operator config (`aws_role_arn` / `aws_use_federation_token` /
    `gcs_client_email` / `azure_account` / `azure_service_url` / `azure_hns`) selecting + authenticating
    the cloud backend. `aws-sdk-sts` added as a direct dependency.

- **Authz.** A new **`Resource::BlobUpload`** (target `"<project>/<site>/<container>"`, in
  `Resource::ALL` so `admin` expands to it; **not** granted to default `publisher` / `deployer` /
  `project_*` roles). The operator mint route gets its **own prefix, gated ABOVE** any `/api/blobs/` +
  `/api/sql/` catch-all (repair/migrate-placement precedent) — no publisher escalation.

- **Documentation.** A new how-to, [Ingest large uploads over S3
  (blob-ingress)](docs/src/how-to/blob-ingress.md): the three canonical recipes (browser-UGC presigned
  PUT; bulk-agent prefix temp-credentials + multipart; content-addressed upload), the guest mint + CLI
  usage with client-SDK snippets, the per-cloud operator setup (AWS AssumeRole trust policy; GCS
  `serviceAccountTokenCreator` + object-creator; Azure `Storage Blob Delegator` + the `azure_hns`
  requirement for prefix mints), the `[serve.s3_ingress*]` config, the greppable `Boatramp*` error
  vocabulary, and the note that the Azurite live gate needs `azurite --skipApiVersionCheck` (the 1.x
  Azure SDK sends a newer `x-ms-version` than the emulator's default allowlist).

### Changed

- **The Azure blob backend was unified on the Azure 1.x GA SDK generation.** Delivering the
  user-delegation SAS broker on the new GA SDK (`azure_storage_blob` / `azure_storage_sas` /
  `azure_identity` 1.x) required rewriting `boatramp-storage`'s `azure.rs` onto the same generation; the
  1.x SDK dropped native Shared Key signing, so account-key / Azurite-emulator auth is preserved by a
  **hand-rolled Shared Key request-signing policy** (block-blob multipart parity via
  `stage_block`/`commit_block_list` intact). The reqwest 0.12/0.13 split and a single workspace rustls
  provider were resolved as part of the cloud-SDK bumps.

## [0.5.8] - 2026-09-26

A P0 security fix for the raw-SQL tenancy path, plus a new tenancy feature that lets a scoped route
write a genuinely-global table via the typed `orm` binding. No public HTTP/CLI/config break; guests
need no change.

### Added

- **A `scoped` route can now WRITE a genuinely-global table without co-widening its reads** (#503). A
  route scoped `read: "own", write: "own"` was refused when it wrote a table declared `unscoped`
  (global reference data) — deny-by-default, because a shared-data write is a cross-tenant blast. The
  only workaround, `write: "all"`, **co-widens reads** to every tenant and breaks isolation. There is
  now a middle ground for a *genuinely tenant-less* table (an OAuth CSRF `oauth_state`, a cross-tenant
  counter, a webhook idempotency-key table), via **two independent operator opt-ins** (OR):
  1. **write-global table kind** — declare the table `{ "kind": "unscoped", "writable": true }`; any
     non-target scoped route may then write it **unstamped** (the project-wide opt-in, for
     genuinely-global / many-writer tables); or
  2. **per-route allowlist** — keep the table plain `unscoped` and list it in the route's tenancy
     `unscoped_writes: ["<table>"]` (the least-privilege / recommended default, for
     sensitive / few-writer tables).

  **Reads are unaffected** by either opt-in (a writes-only flag — a write-global table stays
  globally-readable, never wider); a **target** route (another tenant's public subset) can never use
  either opt-in (a target write to a global is refused). **Global writes go through the typed `orm`
  binding only.** The raw `sql` binding has **no** write-global exemption: a raw-SQL write to a global
  table (write-global or plain) is **refused** by the same AST confinement introduced in the P0 fix
  below. This is deliberate — a raw-SQL statement is opaque text a parser must interpret, and a
  MySQL/MariaDB `/*! ... */` version-comment (executed by the engine but skipped by a parser) could
  redirect an apparently-global write to a tenant table; the `orm` binding names the table as a typed
  value (nothing to hide) and scopes `INSERT ... SELECT` sources, so it is the safe and only path for an
  unstamped global write. The ORM decision is evaluated **fresh per write** against the current schema,
  so a listed table re-declared as a tenant table is tenant-stamped as normal (it can never be written
  unstamped once it stops being global). Apply-time validation fails fast (422) on an `unscoped_writes`
  entry that is unknown or resolves to a tenant kind, and warns on an entry made redundant by
  `writable: true`. The deny-by-default posture is unchanged for every table that opts into neither
  mechanism (`countries` stays refused; worst case == today). **Back-compat:** a pre-#503
  `{ "kind": "unscoped" }` and a scoped route with no `unscoped_writes` serialize byte-identically (both
  new fields elide when false/empty). **Forward note:** a `writable: true` schema read by a pre-#503
  binary fails closed to deny-all (safe). See the how-to (`docs/src/how-to/tenant-isolation.md`) for the
  decision rule + three recipes + the operator-trust residual (the host cannot verify a declared-global
  table is truly tenant-less — a misdeclaration lets any granted route write across tenants).

### Security

- **Raw-SQL `own`/`session` tenant scoping is now AST-injected and can no longer be `OR`-escaped** (P0;
  pre-existing in 0.5.7 and earlier). The raw `sql` binding confined an `own`/`session`-scoped **read or
  write** by substituting a guest-placed `{scope}` marker (`tenant = ?`) into the guest's SQL *text* — which
  a hostile guest could neutralize with a top-level `OR` (`WHERE 1=1 OR {scope}`) or reposition, reading or
  writing **another tenant's rows**. Unbackstopped on libsql/SQLite, MySQL, and BYO/external Postgres
  (managed Postgres was covered only when the operator had enabled RLS *and* the app authored `WITH CHECK`
  policies). The typed `orm` binding was **never** affected (it injects the scope structurally), and the
  cross-tenant *target*-read path was already AST-confined — this closes the same gap for the own/session
  axis. The own/session read and write paths now use the same parse-and-inject confinement as the target
  path and the ORM: the tenant predicate is `AND`-ed onto the **parenthesized** guest query at the AST level
  on **every** table reference (root, joins, subqueries, CTEs, set-ops); an INSERT force-stamps the tenant
  column and confines `INSERT … SELECT`/VALUES/`RETURNING` sub-reads; and constructs that cannot be soundly
  confined (CTE-led writes, `UPDATE … FROM`, multi-table/`USING` DELETE, upserts, `REPLACE`/`INSERT OR
  REPLACE`, a positional INSERT with no column list, `DELETE … ORDER BY/LIMIT`) are **refused fail-closed**.
  The `{scope}` marker is now optional and inert. Backend-independent (applies on libsql/SQLite, Postgres,
  and MySQL regardless of database RLS). **Guests continue to work unchanged**; a global-table write now goes
  through the `orm` binding. Closed under a three-iteration Security-review loop; regression-locked by the
  mutation-verified gate `RAWSQL OWN-CONFINEMENT AST OK` (behavioral, on real libsql + Postgres + MySQL).

## [0.5.7] - 2026-09-26

Two production fixes for browser-facing federated-GraphQL sites plus two internal build-level changes: a
GraphiQL routing fix that unblocks browser-navigated guest routes, a control-plane fix for transient 502s
during multi-function deploys, the move to Rust edition 2024, and an internal refactor that eliminates
global-environment mutation. **MSRV is now Rust 1.91.** No public HTTP/CLI/config break; existing sites
need no reconfiguration.

### Fixed

- **GraphiQL no longer shadows sibling guest GET routes on a graphql site** (#500). On a graphql-enabled
  site the GraphQL edge — the query guard (depth / complexity / introspection), the federation /
  data-connector planner, and the built-in GraphiQL explorer — was applied to *every* matched route, so a
  browser `GET` (`Accept: text/html`) to any other declared guest route (an OIDC `/authorize`, `/jwks`, a
  social-login / SAML redirect start) was served the GraphiQL IDE, **shadowing the guest's own handler** —
  and because a browser always sends `Accept: text/html`, every browser-navigated guest `GET` on a site
  that also exposed `/graphql` was unusable. The edge is now a property of the graphql **endpoint route**:
  it applies only to a request whose **path matches** the configured graphql route (default `/graphql`), so
  every other declared guest route is served by its own handler regardless of `Accept`. Matching is on the
  request path (not the matched handler's route string), so a broader handler declared before the graphql
  route cannot disable the edge/guard on the endpoint.
- **No transient 502 during a multi-function deploy** (#499). A function deploy's subgraph-SDL introspection
  compiled the wasm component synchronously on a tokio worker; on a single-worker machine that starved the
  executor, so the next control-plane request (a healthz probe, the next deploy) could cross the edge
  timeout → 502, and an `apply` of many functions advanced only one-per-run. The deploy now warms the
  compile **off the async worker** (`block_in_place`, compile-concurrency gated) before serving
  introspection, so a deploy never stalls a concurrent request. `boatramp project apply` now drives the
  **async** deploy (`?wait=false`, polling deploy status) and **deferred supergraph compose**
  (`?compose=defer` + one final compose), making an N-function apply O(N) and off the request critical path.

### Changed

- **Rust edition 2024; MSRV raised to 1.91** (#498). Workspace-internal (no public API change); the
  published library crates now require Rust 1.91.
- **Internal: config-named environment reads go through an injectable source** (#498). The site/function
  `secrets` (`env:`/bare host refs), a webhook `secret_env`, a GraphQL `jwks_env`, and a database `url_env`
  now resolve host-env values through an injected `EnvSource` (the real process environment in production)
  instead of reading process globals directly — eliminating global-environment mutation in tests. No
  behavior change: the multi-tenant host-env-ref refusal, the `boatramp:` project-scoped store, and the
  sealed per-tenant secret paths are unchanged, and an unset source reads the real environment (fail-safe).

### Added

- **`[handlers.graphql].route`** (optional) — the route pattern of the graphql endpoint (default
  `/graphql`). **If the graphql endpoint lives at a non-default path you must set this**, or the edge
  (GraphiQL, APQ, and the query guard) will not engage there. Should be a single literal endpoint path, not
  a wildcard. Non-breaking for the `/graphql` convention, so no site on the default path needs
  reconfiguration.

## [0.5.6] - 2026-09-24

**Edge-visibility for federated GraphQL operations (`@edgeHidden`).** A federated subgraph root field can
now be marked *internal* — reachable via the internal paths (a first-party guest's `emit::invoke` and the
safelisted `graphql::run`) but **excluded from the anonymous external browser `/graphql` edge**. An
external operation that names an edge-hidden field fails to plan **exactly like an unknown field** (same
generic error, no existence oracle), and its resolver is never invoked — regardless of the field's authz
level. This separates the two axes that `authz(public)` conflated ("no bearer required" vs. "callable from
anywhere"), so a trust-boundary operation that must only be invoked server-to-server (e.g. a social-login
token exchange) can't become an escalation surface if it is ever wrongly marked `public`. Default is
edge-visible (opt-out only) — no existing operation changes.

### Added

- **`@edgeHidden` SDL directive** on a root Query/Mutation field (emitted by the guest shim's
  `#[edge_hidden]` attribute, sibling to `#[tenant]`/`#[authz]`; needs the companion shim rev). Honored
  at composition: an edge-hidden root is made structurally absent to the external planner. A `@edgeHidden`
  on a non-root field is a composition error (refuses the deploy), never a silent no-op.
- **Manifest opt-out** on `[handlers.graphql]`: `edge_hidden_operations = ["subgraph.field", …]` and
  `edge_hidden_subgraphs = ["subgraph", …]` — an operator-side, redeploy-free way to hide specific
  operations or a whole subgraph's root fields (e.g. to quarantine an unmarked/third-party op). Union of
  denials with the directive; a guest can never remove a manifest denial. Unknown entries are ignored with
  a warning. `edge_hidden_subgraphs` hides a subgraph's ROOT fields (an entity-field contribution reached
  via a shared type is governed by that resolver's own authz — defense-in-depth, not a field firewall).

### Security / correctness

- The hide is enforced at one planner choke point and, as a hardening dividend, closed three pre-existing
  fragment-handling gaps on the external edge via a shared cycle-guarded root-field expander: a
  fragment-wrapped `{ ... on Query { __schema } }` no longer bypasses the introspection-off gate; a
  fragment-wrapped target field can't evade the `target_eligible_fields` ceiling; and the plan cache is
  now visibility-keyed so an internally-planned operation can never be served to an external caller.
- Subscriptions on the federated edge: an edge-hidden (or unknown) subscription root is refused
  identically to a visible-but-unknown one (no oracle on the subscription axis).
- 3-role panel (Backend/UX/Security) + a Security convergence review of the implementation; a
  mutation-verified CI live gate (`EDGE VISIBILITY INTERNAL OK`) proves an edge-hidden op's resolver never
  runs on the anonymous edge (direct + fragment forms) while a visible sibling still resolves.

## [0.5.5] - 2026-09-24

**Incident fix — control-plane KV unbootable with `Data error: empty SSTable`.** After a crash — or a
crash-consistent block snapshot of a *live* store (e.g. a fly volume auto-snapshot) — the embedded
SlateDB control-plane KV (`<data>/kv`) could be left with a **zero-byte / never-durably-flushed tail WAL
object** (its rename metadata reached the device before its data blocks). On every subsequent cold open,
WAL replay tried to read that object, failed `EmptySSTable`, and **crash-looped on any boatramp version** —
even though the store had been serving fine (a running SlateDB keeps that state in memory). A restore from
a pre-crash snapshot failed identically, because the snapshot froze the same in-flight object.

The bug is in SlateDB's WAL replay, and **upstream already fixed it** (a zero-byte WAL object is treated as
a fence marker and replay continues past it). boatramp v0.5.4 pinned the pre-fix `slatedb 0.13.1`; **v0.5.5
upgrades to `slatedb 0.16.0`**, which carries the fix — so a control-plane store frozen mid-flush now
**boots automatically** on restart/upgrade, with zero committed-data loss.

### Changed

- **`slatedb` 0.13.1 → 0.16.0** (durable embedded KV). Verified backward-compatible: 0.16 opens a
  0.13.1-written store and reads every committed key (the on-disk SST format is unchanged; verified with
  a cross-version open test during the upgrade). No operator action or data migration is required.
- Adapted to two 0.16 API changes, behavior-preserving: the write path now returns a `WriteHandle` that
  is durable only after `await_durable()` — the control plane awaits it, so a manifest / current-pointer
  write is still durable before the call returns (`CONTROL_PLANE_FLUSH` = 5 ms keeps that fast); the
  messaging bus fast path stays relaxed (non-durable) as before. `object_store` 0.12 → 0.14.

### Recovery / operations

- **Recover an already-broken (pre-v0.5.5) store immediately, without waiting for the new image:** stop
  the node, and move aside the trailing zero-byte `*.sst` file(s) under `<data>/kv/wal/` (they hold no
  committed data — a write is acked only after its footer is written), then reboot. A full runbook
  (diagnose → quarantine) ships alongside this release. After upgrading to v0.5.5 a plain restart
  self-heals, so the manual step is no longer needed.
- **Backup guidance:** a block-level snapshot of a *live* SlateDB is not reliably restorable (it can
  freeze a half-flushed WAL object — this incident). Prefer **quiesce-then-snapshot** (stop the writer —
  boatramp flushes + closes SlateDB cleanly on `SIGTERM` — then snapshot) over relying on runtime volume
  auto-snapshots for the control-plane volume.

## [0.5.4] - 2026-09-24

**Per-tenant sealed-secret guest capability — `boatramp:handlers/tenant-secrets`.** A granted
wasm component can `get`/`set`/`delete`/`list` secrets sealed to the invocation's **host-resolved
tenant**, keyed `(project, tenant, name)`, using the same `[secrets]` envelope as the project store.
The guest names only the secret `name`; the host supplies the tenant (from the same own
`ScopeAxis::Tenant` fact the `sql`/`orm` bindings use), so a guest can never address another tenant's
secret. For a multi-tenant app where each tenant brings its own third-party credential (per-firm OAuth
`client_secret`, per-tenant API/SMTP keys) that must never live in the app's own DB.

### Added

- **Guest capability** (off-by-default `tenant-secrets` feature): `get(name) -> option<list<u8>>`
  (unset ⇒ `none`, not an error), `set(name, value) -> secret-meta`, `delete(name) -> bool`,
  `list() -> [secret-meta]` (names+metadata, never values). Two **independent** grants:
  `tenant-secrets:read` (get/list) and `tenant-secrets:admin` (set/delete), each separate from the
  deploy/publisher right; deny-by-default. A per-handler `tenant_secret_names` allowlist scopes WHICH
  names a component may address (empty ⇒ deny-all). A handler with no resolved tenant
  (`all`/anonymous/unscoped) gets `no-resolved-tenant` on every call.
- **Control-plane CRUD** `PUT/GET/DELETE /api/projects/{p}/tenant-secrets/{tenant}[/{name}]` gated
  **`Secrets·Admin`** (Read for the value-free GET), audited — for an operator/console to seal a
  tenant's secret server-side (value in the JSON body, never the path). `GET /{tenant}` lists that
  tenant's names+metadata only.
- **CLI** `boatramp project tenant-secrets set/ls/rm/rotate --tenant <t> <name>`.
- `TenantSecretStore` (`boatramp-core`) reuses the project store's seal/record/envelope, keyed per
  tenant; both the resolved tenant and the control-plane `{tenant}` path segment are screened by the
  canonical `validate_resource_name` **before** keying (single-segment, fail-closed) so guest reads
  and operator writes key byte-identical namespaces; `list` is per-`(project, tenant)` (never
  project-wide); 64 KiB value + 256 name-per-tenant caps.

### Notes

- A guest WIT addition ⇒ **shim rev**; `HOST_HANDLERS_VERSION` → `0.5.0`. Rebuild guests against the
  updated shim to import `tenant-secrets`.
- Distinct from the project `boatramp:<name>` env-injected secret store and the v0.5.3 per-site
  `[handlers].secrets` allowlist — this is a runtime, per-tenant, guest-called store.
- Scoped by the CI-hard, mutation-verified live gate `TENANT SECRETS SCOPED OK` (tenant A cannot read
  tenant B's secret; a `/`-bearing or no-resolved-tenant invocation is refused before store access).

**Opt-in per-guest secret allowlist over the per-site `[handlers].secrets` pool.** Previously
the whole site secret pool was injected into every site handler's (and consumer's) guest
environment — a handler that needed only one secret still saw all of them (a within-project
least-privilege gap; functions were already per-function isolated). A guest may now declare a
`secrets` allowlist to receive **only** the named subset.

### Added

- `HandlerConfig.secrets` and `ConsumerConfig.secrets` — an optional `Vec<String>` of secret
  env-var names (keys of the site `[handlers].secrets` pool) this guest is granted. **Empty (the
  default) ⇒ the whole pool is injected (unchanged, non-breaking); non-empty ⇒ only those keys.**
  Filtering happens at the single injection choke point (`resolve_env`) **before** resolution, so
  an ungranted secret's host-env/store referent is never even read for that guest. A cron inherits
  its matched handler's allowlist; functions/sessions use their own `FunctionConfig.secrets` and are
  unaffected.
- **Fail-closed validation at activation:** an allowlist entry that is not a key of the site pool
  (or a non-empty allowlist against an empty pool) refuses the deploy activation with a `422` naming
  the guest + the unknown secret — a typo/rotation can never silently broaden or silently drop.

### How to adopt (upgrade guide)

The change is **opt-in and non-breaking** — existing deploys behave exactly as before. To tighten a
handler to least-privilege, add the secret env-var names it actually uses:

```
[[handlers]]
route = "/auth/social"
component = "social-auth"
secrets = ["SOCIAL_CLIENT_SECRET"]   # this handler now sees ONLY this key, not the whole site pool
```

Handlers with no `secrets` line keep seeing the full pool. Scoped by a CI-hard gate
`SECRET ALLOWLIST SCOPED OK` (a handler with an allowlist provably cannot see a sibling's secret).

## [0.5.2] - 2026-09-23

**Generic provisioning drift-repair — `boatramp project repair`.** A new owner-gated
(`Project·Admin`, audited), idempotent, data-preserving operator verb that diffs a managed
SQL tenant's provisioning against the current expected model and converges the delta
(drift-detect → probe → converge → re-probe). Its first use is retrofitting tenants
provisioned by a pre-v0.4.25 boatramp (database owned by the runtime role, no `_owner`
role) so `boatramp project migrate` — which connects as the sealed owner role — can adopt
them; but it is shaped as the general reconcile primitive, not a version-specific cure.

### Added

- **CLI** `boatramp project repair --db <name> [--apply] [--dry-run] [--json]
  [--exit-nonzero-on-drift]` — **defaults to dry-run** (repair runs host-derived privileged
  DDL, so it previews by default; `--apply` converges). Per-check report (`ok` / `drift` /
  `repaired` / `error` / `skipped`) with a `backend`/`mode` header; exit 0 (no drift /
  repaired), 1 (a check errored), 2 (drift found, under `--exit-nonzero-on-drift`).
- **Control-plane** `POST /api/repair/{db}` + `/api/repair/{db}/dry-run` (+ project-scoped),
  gated `Project·Admin` (a dedicated route family, NOT under `/api/sql/`, so a ship-only
  `Project·Deploy` token can never invoke it), audited, with an in-handler Admin assertion.
- **All SQL backends**, each reconciled to its own provisioning model: **shared Postgres**
  (the full three-identity owner-model retrofit — create + seal the `_owner` role, re-own
  the database + objects incl. sequences/functions via `REASSIGN OWNED` / `ALTER … OWNER`,
  re-grant the runtime + owner-keyed default privileges, ensure + re-own the migrate ledger);
  **dedicated Postgres** (workload + sealed credential + ledger + connectivity); **MySQL**
  (runtime user + grants + the distinct `migration_url_env` DDL identity + ledger); **libsql/
  SQLite** (on-disk file + ledger); **external/BYO** (ledger + connectivity). Non-applicable
  checks report `skipped` with a reason (the run still exits 0), never an error.
- The `migrate` permission-denied error now points at `repair` (discoverability cure).

### Guarantees

- **Data-preserving:** only roles / ownership / grants / sealed credentials / ledger
  scaffolding — never `DROP`/`TRUNCATE`/`DELETE`/`UPDATE` of tenant rows. `REASSIGN OWNED`
  changes ownership, not data; the runtime role retains DML on its (re-owned) tables.
- **Idempotent + converging:** `repair` then `repair` again ⇒ a reported no-op.
- **Dry-run is side-effect-free:** read-only probes only — no DDL, no credential seal, no KV
  write. All names are host-DERIVED from `(project, binding)` — never operator input or a
  probe result; `REASSIGN OWNED`'s source is always the derived runtime role (never a
  superuser), run only against the tenant's own database (guarded by `current_database()`),
  and requires a superuser maintenance connection (fail-closed, never a role-membership
  workaround). CI-hard live gate `PROVISION REPAIR RECONCILE OK` (mutation-verified).

**`boatramp project migrate` backend parity — MySQL and embedded libsql/SQLite.** The
owner-gated schema-migration surface (previously Postgres-only) now runs on MySQL and
the embedded default (libsql/SQLite) too, each reconciled to that engine's honest model.

### Added

- **MySQL migration substrate.** DDL runs as a **distinct DDL identity** supplied via the
  binding's `migration_url_env` (MySQL has no owner/runtime role split — the runtime user
  is itself DDL-capable, so migrations require a separate admin login that must NOT equal
  the runtime `url_env`, enforced by URL and parsed-username distinctness). A compute-backed
  managed MySQL (no distinct login derivable yet) is refused fail-closed. MySQL DDL
  **implicitly commits** per statement, so a mid-step failure is reported honestly as
  `PARTIALLY APPLIED` (the inverse of the Postgres rollback guarantee); the `extension`
  step kind is refused (no `CREATE EXTENSION`). Live gate `MIGRATE MYSQL PARITY OK`.
- **Embedded libsql/SQLite migration substrate.** The site's own embedded database; a
  reserved-prefixed ledger table (SQLite has no schemas). SQLite has **transactional DDL**,
  so a failed multi-statement step **rolls back cleanly** (no partial schema, no ledger
  row) — the opposite of MySQL. No roles/RLS (the file is the boundary); the guest still
  never holds a DB handle (host-mediated owner-DDL seam). Live gate `MIGRATE LIBSQL PARITY OK`.

### Security

- **Migration guard hardening (comment-confusion evasions).** The owner-gated migration
  guards (S3 ledger-reference, S4 transaction-control, `CREATE EXTENSION`) tokenize a step's
  SQL to stay comment/quote/casing-immune. Three engine-specific lexer divergences that could
  hide a guarded keyword from the tokenizer while the **server executes it** are now closed
  (each verified against a real engine + mutation-tested):
  - **MySQL/MariaDB executable comments** `/*! … */` and `/*M! … */` (executed by the server,
    dropped by the tokenizer) — un-hidden and classified.
  - **MySQL non-nesting `/* */`** vs sqlparser's nesting: `/* a /* b */ <kw> -- */` executes a
    live keyword on the server but read as one nested comment by the tokenizer — closed via a
    MySQL-faithful non-nesting comment strip.
  - **SQLite non-nesting `/* */`** (the same class): the SQLite guard now strips comments
    non-nesting too (Postgres is left on the nesting tokenizer because real Postgres *does*
    nest, so the same text is inert to both — safe).

**BREAKING — uniform resource-identifier screening at every ingress + the default SQL
database binding is now named `default`.** A single canonical validator
(`boatramp_core::project::validate_resource_name`) that project/site/function/topic
names already passed is now enforced on **SQL db-binding names** at every point one
enters the system: config load, the control-plane `{db}` path params
(`/api/sql/{db}/…`, `/api/migrate/{db}/…`), the CLI `--db`, and the handler-side
lookup. A db name must be a safe URL path segment — non-empty, no `/` / `\` / `..` /
whitespace / control chars, ≤ 63 bytes — so it can never collapse a control-plane path
to `//`, smuggle a (percent-decoded) separator, or escape a store-key prefix.

The load-bearing consequence: the **default database binding is no longer keyed by the
empty string**. The reserved `DEFAULT` config token and the CLI `--db` default both now
resolve to the real name **`default`** (a valid path segment; the new shared const
`boatramp_core::project::DEFAULT_DB_NAME`). A guest still opens the default DB as
`sql.open("")` — the empty name is aliased to `default` at the backend-resolution
boundary — so **no guest change is required**; an operator now addresses it as
`--db default`.

### How to fix each finding (upgrade guide)

- **A rejected empty / `""` / legacy-`DEFAULT` db name.** The default binding is now
  named `default`.
  - *External binding* (bring-your-own `url_env`, or a managed compute-backed DB): the
    fix is automatic on upgrade. An external binding is a pure label over its
    connection params, so `BOATRAMP_HANDLERS_SQL_DB_DEFAULT_*` (or a file `databases`
    entry) now yields a binding **named `default` pointing at the SAME physical
    database** — data and the migration ledger are intact, and it is addressable as
    `--db default`. If you literally wrote an empty-string key in `boatramp.cfg`
    (`databases: { "": (…) }`), rename that key to `"default"`.
  - *Managed embedded (libsql) default DB*: **no action needed** — the fix is automatic,
    exactly like the external auto-cure. The default libsql database **keeps its existing
    on-disk file / sqld namespace** (`<site>.db` / `bramp-<site>`), and both spellings —
    the guest's `sql.open("")` and an operator's `--db default` — are folded to that one
    canonical location at the backend-resolution boundary. So the default is addressable
    as `--db default` with its data unmoved; nothing to hand-rename. To give a libsql
    binding a **real name** (or otherwise relocate one), use the new
    `boatramp sql move --db <from> --to <name>` — a data-preserving relocate that snapshots
    a consistent copy to the destination, verifies it, then removes the source. It is
    **local single-node only**; remote sqld namespace relocation is a follow-up (it needs
    an atomic sqld namespace-fork API, so a lossy app-level copy is refused rather than
    attempted).
- **A rejected non-path-segment db name** (`/`, `\`, `..`, whitespace, `*`, control
  chars, or > 63 bytes). Rename the binding at creation to a safe segment
  (`[A-Za-z0-9._-]`, non-empty). There is no automatic cure — the old name was never a
  valid URL path segment.

### Added / changed

- **One canonical validator, one rule set.** `validate_resource_name` gained a
  `"database"` kind (no special-casing — it rides the same accept/reject rule as
  project/site/function names) and a sharpened doc contract. `DEFAULT_DB_NAME` is the
  single source of the reserved default-DB name.
- **Config load fails closed** on any `handlers.bindings.sql.databases` name that is not
  a safe path segment (`ConfigError::InvalidDbName`, checked in both
  `ServerConfig::parse` and after the env merge), with a clear error naming the binding
  and its reason; the empty/legacy-default case points at the `default` cure.
- **Control-plane API** validates the `{db}` path param in the `sql` + `migrate`
  handlers before any lookup → `422` with the reason (a well-formed request carrying a
  semantically-invalid resource identifier, matching the other resource-name path-param
  rejections).
- **CLI** `--db` defaults to `default` (was `""`) for `boatramp sql {exec,query,ping}`
  and `boatramp project migrate {apply,dry-run,baseline,status}`, and validates `--db`
  **client-side** before building the request URL — so the path is always
  `/api/…/default/…` (no more `//`).
- **Operator-SQL / migration lookup** (`crates/boatramp-node/src/managed_sql.rs::connect_for`)
  re-runs the canonical validator before the databases-map lookup (defense-in-depth: the one
  lookup choke point for every operator-SQL / migration caller — it addresses the default
  explicitly as `default`). This is NOT the guest `sql.open(name)` path: a guest legitimately
  opens the default as `""`, which the canonical validator rejects, so that path is guarded
  separately — by the stricter `is_named_sql_import` (a `[A-Za-z0-9_-]` guest-grant allowlist,
  at grant time) and libsql's `validate_db_name` (at the storage boundary) — not by the
  canonical validator.
- **Cross-surface consistency guard** (CI): a property/oracle unit test asserts the
  validator accepts a value **iff** it is a safe URL path segment, plus an integration
  test that round-trips every accepted value through the CLI path construction and a
  **real axum route match** (`/api/sql/{db}/…`, `/api/migrate/{db}/…`) with no
  malformed (`//` / empty / truncated) segment — a real detector, gated in CI by the
  `DB-NAME SCREENING CROSS-SURFACE OK` marker.
- **Unified default libsql path (zero data movement).** The libsql backend folds both
  `""` and `default` to one canonical location — the **pre-existing** default file
  (`<site>.db`) / namespace (`bramp-<site>`) — at the resolution boundary (the cache key
  **and** the path/namespace derivation), so the two spellings share a single physical
  database and the raw `default` name no longer derives a second `<site>/default.db`
  file. Named bindings are unchanged. No migration, no data moved.
- **`boatramp sql move --db <from> --to <name>`** — a general, data-preserving libsql
  relocate (not special-cased to the default). Wired like the prune/scrub maintenance
  ops: a `system·admin`-gated `POST /api/sql-move` (`SqlBackends::move_database`).
  **Local single-node only**: it resolves source + destination (honouring the
  `""`/`default` fold), refuses an absent source or an existing non-empty destination,
  `VACUUM INTO`s a consistent snapshot, verifies it (`PRAGMA integrity_check`), then
  removes the source and its `-wal`/`-shm` sidecars. It is **not** crash-atomic across the
  whole op, but it is ordered to be **safe to re-run**: the **source remains authoritative
  until the destination passes `integrity_check`** — the source is never removed until the
  verified copy exists, so an interruption (or a re-run) at worst leaves the source intact
  and a discardable partial/verified copy at the destination, never data loss. A **remote/sqld**
  backend is refused with a typed error (an atomic namespace-fork API is a follow-up; a lossy
  app-level copy is never attempted). Both names are screened through the canonical validator.

## [0.4.29] - 2026-09-22

**Async-lane sharding (cluster)** — the async-lane function drain, crons, and blob watchers no longer
run only on the leader. On a clustered, CAS-capable backend they shard across nodes by a stable hash
over the applied Raft membership (the same assignment the messaging topic drainer uses), so the
scan/compute/watch work spreads across the fleet instead of funnelling through the leader.
**At-least-once is unchanged**: each invocation is claimed by a compare-and-set (the `Queued`→`Running`
transition, and any settle, win for at most one node), and an **unsharded safety-net** pass is the
backstop for the brief no-owner window of a membership change — so no double-execution and no
stranding across a node loss. Single-node behaviour is byte-for-byte unchanged; a backend without a
linearizable CAS stays leader-gated (fail-closed). Behind a Security-review-to-convergence + a 3-role
panel, an 8-gate battery, and a **true multi-node node-loss live gate** (a real 3-node cluster: kill
the owner mid-drain, assert exactly-once + no stranding).

### Added / changed

- **Cross-node async sharding**: crons + blob watchers fire on the owning node (not the leader); the
  async-lane drain claims only its HRW share on the fast path. The atomic claim **write** is still a
  single leader apply (`WriteOp::CompareAndSwap`) — sharding distributes the drain decision, queue
  scan, payload I/O, and guest compute, not the tiny claim write; don't read it as "the leader stops
  being a bottleneck" for the write path.
- **CAS invocation claim + settle** (`compare_and_swap` on the whole record): removing the
  single-writer leader-gate means two nodes can briefly both drain a function, so the claim and the
  settle are now conditional — at most one node runs a given invocation, and a stale owner that lost
  its lease to a reclaimer drops its outcome instead of clobbering the successor.
- **Change-triggered enqueues are idempotent**: a cron fires at most once per minute (create-if-absent
  on a minute-stamped id); a blob change coalesces into an in-flight run (a debounce) and re-fires
  after it settles — a re-observed change can never resurrect a claimed/settled invocation.
- **Observability**: an `async_shards` block on operator stats (`owning_node` + `queued` per drained
  function, and a `safetynet_only_drains` counter) answers "which node drains this function?" and
  distinguishes a shard gap from a slow drain. No new config knobs — the async safety-net reuses the
  existing delivery cadence.
- **Transparent rolling upgrade**: an old node behaves as owns-all (leader-gated); no function is
  unowned during the skew, and the CAS makes a new node's redundant drains safe.

## [0.4.28] - 2026-09-22

**CLI for schema migrations** — `boatramp project migrate`. The owner-gated schema-migration surface
shipped server-side in 0.4.25 (`/api/migrate/{db}/{apply,dry-run,baseline,status}`), but the only way
to drive it was raw HTTP. This adds a first-class client, nested under `project` (a schema migration
is a project-scoped `Project·Admin` operation, and the top-level `boatramp migrate` is the unrelated
pre-0.2.0 control-plane store re-key). No server change — the API, its authz gate, and its Security
review are unchanged from 0.4.25.

### Added

- `boatramp project migrate apply|dry-run|baseline|status --db <db> [--dir <dir> | --file <manifest>]
  [--up-to <id>] [--json]`. The mutating verbs assemble/serialize the step set, upload it as a
  content-addressed blob (reusing the existing blob endpoint), then trigger by hash; `status` reads
  the applied ledger. A human summary/table by default, the raw `MigrationReport` / `MigrationStatus`
  JSON under `--json`.
- **Migrations directory (`--dir`)** — the everyday authoring path: one file per step, `id` = file
  name minus its kind suffix, applied in lexicographic filename order. The suffix picks the kind —
  `NNNN_x.sql` (sql), `NNNN_x.notx.sql` (sql, `no_transaction`), `NNNN_x.ext` (extension name),
  `NNNN_x.fn.json` (`{ name, version?, args? }`). An unrecognized suffix or a duplicate id is a hard
  error (a mistyped migration is never silently dropped or reordered). `--file` still takes a
  pre-authored canonical `{ "steps": [ … ] }` bundle; the two forms hash-agree for the same steps.
- A step that **ran but failed** (HTTP `422`, whose body still carries the full report with `failed`
  set) is printed with the failing step and exits **non-zero**, so a deploy pipeline halts on it;
  bundle/ledger errors (`400`/`409`/`501`/`503`) surface verbatim. The mutating verbs need a
  `Project·Admin` token, `status` only `Project·Read` (documented in the command help + the how-to).

## [0.4.27] - 2026-09-22

**Event-driven message delivery + cross-node topic sharding** — delivery no longer scales with the
*total* number of topics. Message delivery was a 500 ms polling scheduler that walked every topic
twice a second (O(#topics), paid whether or not a topic had work); it is replaced by react-to-work,
and on a cluster the topic space is sharded across nodes so no single node scans everything. An idle
topic now costs ~0; 10 000 idle topics cost about the same as 10. **At-least-once is unchanged** — the
durable index + lease/claim remain the sole authority; the cross-mode conformance battery stays green
byte-for-byte. No guest-facing API change. Behind a Security-Engineer review to convergence (a High
prune-vs-publish stranding race + its rebuild-path sibling both fixed) and eight CI-hard gates.

### Added / changed

- **Durable ready-set** (`mqready/{topic}`) — the authority for *where* to look. A publish adds the
  topic in the SAME atomic batch/`WriteOp` as the index record (no extra round-trip); a nack re-adds
  it; a claim that drains a topic to empty prunes it (empty-only, under the publish commit-gate /
  one leader-serialized apply — race-free). On a non-atomic KV backend the fast path is disabled and
  delivery falls back to the full poll (never loses a message).
- **Lossy in-process wake** (latency only, fires after the durable commit) + a **coarse safety-net
  reconcile** with a per-message next-visible **due-heap** for lease-expiry redelivery (O(due), not
  O(topics)). The ready-set is rebuilt from the authoritative index on a long cadence (**add-only** —
  pruning is owned solely by the gated claim path); the due-heap is a rebuild-from-durable cache, never
  the authority.
- **Cross-node topic sharding** (cluster): a deterministic HRW/rendezvous assignment (stable FNV-1a)
  over the **applied** Raft membership (`StoredMembership`), so every node converges to the identical
  assignment and drains only its share. The safety-net/rebuild pass stays **unsharded** so a
  membership transition never leaves a topic owned by no node. The atomic lease-write is still
  leader-serialized (exactly-once); a transient double-owner during rebalance is at worst a redundant
  empty claim. Single-node = the trivial one-node assignment (owns all topics), same code path.
- **Observability:** an `OperatorStats.delivery` block (`ready_set_size`, `due_heap_depth`,
  `last_rebuild_age_ms`, `this_node`) + an `owning_node` on the per-consumer stat and `queue groups`,
  so "why is this topic backed up" is answerable from `stats`/`queue groups` with no logs.
- **Two `[handlers]` knobs** (`Option<u64>`, absent ⇒ default): `messaging_safetynet_interval_ms`
  (~2 s) and `messaging_readyset_rebuild_interval_ms` (~30 s). Crons, the async-lane function drain,
  blob watchers, and the retention sweep stay on the coarse maintenance timer.

## [0.4.26] - 2026-09-21

A read-only, **tenant-scoped `messaging-stats` guest capability**: a granted wasm component reads
the bus gauges boatramp already computes — per-topic dead-letter count, backlog, in-flight, and
per-consumer-group depth/lag — for observability (the "is this flow backed up or dead-lettering?"
view). Read-only; no claim/redrive/purge. Behind a Security-Engineer review to convergence + a
CI-hard tenant-isolation gate.

The security-sensitive part: per-topic counts are a cross-tenant activity oracle, so a guest may
**not** read another tenant's topic. A component declares a tenant-templated bus topic
(`bus:sync/{tenant}/import`); the guest names that template verbatim and the **host** substitutes
this invocation's resolved tenant into `{tenant}` — the guest never supplies the tenant, so it is
structurally unable to name another tenant's topic. The resolved tenant is validated to be a single
clean segment (no `/`, empty, or `..`), so a slash-bearing tenant claim can't reshape the topic to a
foreign tenant's. A plain (non-`bus:`) topic resolves under the component's own private namespace,
exactly as a publish. Deny-by-default: an ungranted component has no binding.

### Added

- **`boatramp:handlers/messaging-stats`** — `get(topic) -> { dead_letter_count, backlog, in_flight }`
  and `groups(topic) -> [{ group, in_flight, lag }]`, over the ALREADY-computed
  `dead_letter_count`/`backlog`/`in_flight_count`/`list_groups` substrate gauges (no new bookkeeping).
  Granted per component via a `messaging-stats` import + declared `stats_topics` templates; attached
  to functions, request handlers, and consumers with the invocation's host-resolved tenant.
- **Shim:** a `compat::messaging_stats` guest module (the authoring kit's off-by-default
  `messaging-stats` feature) — `messaging_stats::get` / `groups` — imported in the function + consumer
  worlds.

## [0.4.25] - 2026-09-21

An **owner-gated, in-app schema-migration surface** whose base primitive is **wasm
functions**: a migration is an ordered set of steps, and a step is a `function` (the
base — a project function that verifies data, syncs an external source, runs DML, **and
does DDL** via a host-mediated owner-role capability), a `sql` script (sugar), or an
allowlisted `extension` (sugar). boatramp owns the ordering, the durable ledger,
idempotency, and transactionality; you upload the step set as a content-addressed bundle
and trigger it with an admin token. The design cleared a 3-role panel (Backend + UX +
Security), then a Security-Engineer review to convergence (SHIP-WITH-FIXES → fixes
applied), and ships behind CI-hard live gates on real Postgres. Postgres only in this
release.

The load-bearing safety property (an owner constraint): DDL — whether from a `sql`
sugar-step or a function's owner-DDL capability — runs as a **dedicated per-project,
non-superuser owner role**, never the cluster superuser, so on a Shared multi-tenant
server Postgres itself denies `DROP DATABASE other`, `ALTER ROLE … SUPERUSER`,
`COPY … TO PROGRAM`, and untrusted `CREATE EXTENSION`, by privilege. A migration function
gets the owner-DDL capability **only** inside a `Project·Admin` migration run and is NOT
also handed its tenant-scoped `sql` binding (the binding-split), so it can never disable
RLS and then read cross-tenant. The runtime app role stays a non-owner, RLS-subject.

### Added

- **Owner-gated schema migrations (`/api/migrate/{db}/{apply,dry-run,baseline,status}`).**
  A migration step is one of:
  - **`function` (the base):** boatramp invokes a project function that does whatever the
    migration needs — data verification, external-source sync (`wasi:http`), DML, and DDL
    via a new host-mediated **`boatramp:handlers/migrate-ddl`** capability (`exec` /
    `exec-batch` / `query`). The host runs each statement on an orchestrator-owned
    owner-role connection — the guest never holds the credential. The capability is
    attached **only** for a migration-step invocation (a normal request/consumer/cron gets
    `not-a-migration`), and the function's tenant-`sql` binding is dropped for that run
    (the binding-split). A function step is at-least-once + author-idempotent: its ledger
    row is written only after a successful return, so a crash mid-function re-runs it.
  - **`sql` (sugar):** a DDL/DML script run as the owner role, committed atomically with
    its ledger row (a `no_transaction` opt-out covers DDL Postgres forbids in a
    transaction, e.g. `CREATE INDEX CONCURRENTLY`).
  - **`extension` (sugar):** an allowlist-gated, host-templated `CREATE EXTENSION`.

  Ordering is fixed by **prefix-consistency + content-hash immutability** — a reordered
  set, or a changed already-applied step, is refused fail-closed; a `function` step binds
  its **resolved component blob** into the recorded hash, so a redeploy under the same
  version tag is caught. A step that runs but fails comes back as a structured
  `failed { id, error }` (HTTP 422); a not-ready managed DB returns a retryable `503`.
  Reachable per project via `/api/projects/<proj>/migrate/…`, gated at **`Project·Admin`**
  for the mutating verbs (never the deploy-grade publisher right the sibling `/api/sql/*`
  path uses), `Project·Read` for `status`.
- **Upload-then-trigger input.** The ordered step set is a JSON bundle uploaded via the
  existing `PUT /api/blobs/{hash}` (content-addressed, verified); apply/dry-run/baseline
  reference it as `{ "bundle": "<hash>", "up_to"?: "<id>" }`. A hand-authored and a
  CLI-generated bundle hash-agree.
- **`baseline`** (`POST …/migrate/{db}/baseline`): record a prefix (through `up_to`) as
  already-applied **without running any step**, so a pre-existing/populated database
  (provisioned before this surface) adopts the migrator at its current state and a later
  `apply` runs only the genuinely-pending suffix. `Project·Admin`, audited,
  prefix-consistent (an empty ledger or a strict consistent extension; a divergence →
  `409`); recorded rows carry an `origin = baseline` marker.
- **Per-project non-superuser owner/DDL role** in managed-database provisioning (Postgres
  Shared): a three-identity model — the cluster superuser provisions the shells, a new
  per-project **owner role** (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) owns the
  schema and runs migrations, and the existing runtime login role stays a non-owner
  (RLS-subject). New tenants provision with the model automatically; existing tenants are
  migrated by a documented one-shot operator step (see the how-to).
- **Trusted-extension allowlist** (`[handlers.bindings.sql] migrate_trusted_extensions`):
  the only extensions a migration may enable. Neither a raw `sql` step nor a function's
  `migrate::exec` may `CREATE EXTENSION`; the sole path is an allowlist-gated,
  host-templated `extension` step.
- **Shim:** a `compat::migrate` guest module (the authoring kit's off-by-default
  `migrate` feature) so a migration function calls `migrate::exec(ddl)` / `migrate::query`
  ergonomically.
- How-to: `docs/src/how-to/in-app-migrations.md` (leads with function steps + the bundle
  format + baseline); `/api/migrate/*` API reference.

## [0.4.24] - 2026-09-20

The messaging **JetStream-parity** release: boatramp's bus is rebuilt for durable
throughput (measured against NATS JetStream on a real box) and gains a full
operator surface — reliable/inspectable DLQ, per-consumer tuning, flow control,
delivery modes, group lifecycle, and durable replay. Plus an **authorized inline
per-route tenancy exception** so one route can run cross-tenant on an otherwise
`own`-ceilinged site. Every piece shipped behind a Security-Engineer review to
convergence and a CI-hard gate; the messaging plan and the relaxed-durability knob
additionally passed a 3-role (Architect + UX + Security) panel.

Measured single-node, 256 B, vs `nats bench js pub` file-storage on the same host:
concurrent aggregate **~55k msg/s** and batched **~326k msg/s** (beating JetStream
async); a single sequential durable publish is flush-bound (~6 ms) — a *stronger*
guarantee than JetStream's default (crash+power durable). An opt-in relaxed mode
trades that for JetStream-class latency (below).

### Added

- **Durable-publish write-path redesign (P0).** A publish coalesces its index
  writes into one durable commit (A1); a per-node **group-commit** lets concurrent
  publishers share one fsync / one Raft batch entry — a **leader-only gate** so
  waiters never serialize through it (the shape that actually coalesces in steady
  state — 165→55k msg/s concurrent on the single node, 15.9× on the cluster path);
  small work-queue payloads ride **inline** in the index record (A3, ≤4 KiB, with a
  per-node aggregate-inline byte budget + object-store fallback, SA1); and a
  **batch/async** guest+host API (`publish_batch`) commits N messages in one flush.
- **Selective, inspectable dead-letter queue (P1).** `boatramp dlq ls|show|redrive|
  discard|purge` with `--id`/`--group`/`--older-than`/`--match`/`--limit` filters,
  `--dry-run`/`--yes`; a captured `last_error` (host-classified, sanitized);
  operator `GET/POST …/_boatramp/dlq`. Grouped/fan-out dead-letters are now
  counted, redrivable, and purgeable (they were previously invisible).
- **Live-queue inspection + per-consumer tuning (P1).** `boatramp queue peek`;
  inspection stats (in-flight, oldest-pending age, per-group lag); per-consumer
  `lease_ms` / `max_attempts` / `max_batch` / `max_ack_pending`, plus **`backoff_ms`**
  (a linear per-attempt redelivery backoff — a nacked message is held leased for
  `backoff_ms × attempts` before it is re-claimable, via a new `nack_after` on the
  coordinator) and **`retention_ms`** (per-consumer override of how long a grouped
  topic's retained history is kept before the sweep reclaims it, replacing the fixed
  default for that consumer's topic).
- **Flow control, delivery modes, group lifecycle, durable replay (P2).**
  `boatramp queue pause|resume`, `groups`, `group-reset`, `group-delete`, `replay`;
  delivery modes **delayed**, **TTL**, and **priority** publish; consumer-group
  list/reset/delete; non-destructive `replay` of a grouped topic's retained history
  from an offset. New guest producer WIT (`publish-batch`/`publish-delayed`/
  `publish-with-ttl`/`publish-with-priority`) with the shim revved to match.
- **Per-topic operator flow-control policy (`boatramp queue policy`).** An operator
  sets, per topic (site or `--bus`), a `--max-depth` (publish is rejected fail-closed
  once the backlog is at/above the cap — `DepthExceeded`), a `--max-rate`
  (messages/sec, a best-effort per-node token bucket — `RateExceeded`), and a
  `--max-unflushed` (a per-topic override of the node's relaxed-durability budget;
  `0` forces the strong path for that topic; single-node only, inert on a cluster).
  Stored per topic (replicated through Raft on the cluster, read from applied state
  per publish so a change is fleet-wide immediately). Every axis is opt-in — an
  omitted flag leaves that axis uncapped.
- **Project-bus operator surface + project-admin grade.** The shared **project bus**
  (`{project}/bus/{topic}`, the destination of a `bus:<topic>` publish, common to
  every site in a project) now has its own operator surface, mirroring the per-site
  one but namespaced to the project: `GET/POST /api/projects/<proj>/_boatramp/bus/{dlq,
  queue/peek,queue/replay,queue/groups,queue/group,queue/pause}`, reachable from the
  CLI with `boatramp queue --bus` / `boatramp dlq --bus`. Because the bus is a
  project-wide shared resource, the destructive ops (DLQ purge/redrive/discard, group
  reset/delete, pause) are gated at **`Project·Admin`** — stronger than the per-site
  `Site·Write` — while inspection (`ls`/`show`/`peek`/`replay`/`groups`) needs
  `Project·Read`. The request path's `<proj>` segment is the tenant boundary, so a
  token scoped to project P can inspect/manage only P's bus, never another project's.
- **Opt-in relaxed publish durability (`[handlers] messaging_max_unflushed_msgs`).**
  Default `0` = the strong durable path (unchanged). `N > 0` fast-acks publishes on
  the in-memory buffer (≈tens of µs vs ≈one flush interval), bounding the crash-loss
  window by **both** count (≤ N acked-but-unflushed messages) **and** time (the
  store flush interval, ~5 ms). Bus publish path only; control-plane, guest-kv, and
  consumer ack/redelivery durability are unaffected; operator-only, single-node, with
  a startup warning and a CI guard enforcing the sole-caller boundary. Honestly
  *weaker* than the strong default (and than JetStream's page-cache default) — not
  "JetStream parity", but faster.
- **Authorized inline per-route tenancy exception (task #470).** A site route may
  deliberately exceed its site's tenancy ceiling via `exceed_site_ceiling: true`,
  under a **three-key** model: the site opts in
  (`SiteConfig.handlers.allow_ceiling_exceptions`), the route carries the token, and
  the operator posture (`allow_cross_tenant_db`) still gates `all` at runtime. The
  exception can only widen a scoped read/write on the same tenant column — never
  remove scoping or switch the target axis. A deploy that widens without both
  deployer keys is refused with a speaking, key-aware error; `apply --dry-run` flags
  each exceeding route. Lets an `own`-ceilinged site host an unscoped `all` route
  (M2M `/token`, `/svc/*`) without a camouflaging function indirection.

### Changed

- Publish returns `Ok` only after a durable commit (at-least-once); a failed group
  commit fails every member. The bus keeps strong durability by default — see the
  new [Publish durability](./how-to/background-work.md) how-to.

### Fixed

- **Grouped/fan-out dead-letters are now visible and manageable.** They previously
  landed in a separate keyspace the DLQ operators didn't scan, so `dead_letters`
  reported 0 for a fan-out topic.
- **Group-commit steady-state coalescing.** Concurrent durable publishes serialized
  at the flush latency because every waiter acquired the commit gate; the leader-only
  gate fixes it on both the single-node and Raft backends (a benchmark caught it).
- **Inline-payload budget leak on dead-letter purge (C2).** A small work-queue
  payload that rides inline in the index record (A3/SA1) is charged to the per-node
  aggregate-inline budget; when it dead-lettered and was then `discard`ed/`purge`d,
  its bytes were never released, so a flood of small messages that all dead-lettered
  would permanently pin the budget and force every later publish onto the slower
  object-store path. `discard_dead_letters`/`purge_dead_letters` now classify each
  removed dead record and release its inline bytes back to the budget, on both
  backends.

## [0.4.23] - 2026-09-19

Fixes a v0.4.22 regression and generalizes how a declarative `apply` coexists with imperatively-written
domain runtime state. **Regression:** every `apply` after a host gained a tenant context tag returned a
spurious `409` (the domain-source storefront case v0.4.22's merge was built for). **Generalization:**
per-host tenant contexts move out of the declaratively-managed site config into their own store (so an
`apply` structurally cannot clobber them), and domain aliases are reconciled against the
ownership-verification store instead of blindly unioned. All host-side; no config-format or ABI change;
back-compatible (migrates on first write). Behind a Security-Engineer review (converged to ship on the
first pass) and CI-run reconciliation tests.

### Fixed
- **Cooperative `apply` 409 on a context-bearing host (v0.4.22 regression).** The hijack guard compared
  the stored domain-index owner — which carries a per-host tenant **context tag** — against a bare owner
  by full equality, so a host conflicted with *itself* the moment it gained a context: every subsequent
  whole-config PUT `409`ed and aborted the deploy. Ownership is `(project, site)`; the context tag is
  per-host metadata. The claim guard now compares ownership only (`DomainOwner::same_owner`); a genuine
  cross-site/cross-project claim of an owned host still `409`s.

### Changed
- **Per-host tenant contexts (`domains.contexts`) are now stored outside the site-config blob.** They are
  imperatively-written runtime state (a domain→tenant binding added/removed as tenants onboard/offboard),
  so a whole-config `apply` can no longer wipe a context it doesn't mention — the config blob is now
  purely declarative. A whole-config PUT unions its (non-empty) contexts into the store (incoming wins per
  host; never removes); reads merge them back (round-trip unchanged); the domain-routing index is
  projected from the store. Removal is explicit via `domain rm` (which now also unbinds the host's
  context). Migrates a pre-0.4.23 site's embedded contexts to the store on its next write. Resolves the
  `apply`-clobbers-contexts follow-up architecturally (a general "don't embed imperative
  runtime state in a declarative object" separation), not just for this one field.
- **Domain aliases reconcile against the verification store.** On a cooperative `apply`, an alias that is
  a **verified** (attached) domain survives even when the manifest omits it, while a merely-declared alias
  the manifest drops is pruned (manifest-authoritative). The verification record is the ownership oracle —
  `apply` owns declared aliases, the domain-attach lifecycle owns verified ones — so a host attached via
  `domain add` survives an `apply` that only declares the wildcard, and removal becomes explicit
  (`domain rm` drops the verification; a later `apply` prunes).

## [0.4.22] - 2026-09-18

Two changes. **Deploy resilience:** a many-function `apply` (e.g. one triggered by a shim bump that
changes every component hash) no longer times out at the edge — the compile storm, the redundant
re-introspect/recompose, and the O(N²) supergraph composition are all removed from the deploy hot
path, and an optional accept-then-validate mode lets a slow-but-valid deploy return immediately —
**without ever letting an unvalidated component serve**. **Cooperative apply:** a
declarative `apply` no longer wipes imperatively-written per-host `domains.contexts` / `domains.aliases`.
Behind a security-review loop (converged to ship after two Medium fixes — an atomic batch promote and a
stale-hash-skip clear — plus a Cloudflare-KV atomicity follow-up) and a new CI-hard live gate proving,
over a real engine, that a failed/non-composing deploy never activates nor serves.

### Added
- **Accept-then-validate async deploy (`?wait=false`).** `deploy_function` can now accept a deploy,
  append the new version **without** flipping the served `active`, return `202` with a status handle
  (`GET /api/functions/{name}/deploys/{version}`), and validate (compile → introspect → compose) in the
  background — flipping `active` **only** on full success (else recording `failed`). The default stays
  synchronous. A slow-but-valid deploy never trips the edge timeout; an invalid one never serves.
- **Batch supergraph compose (`?compose=defer` + `POST /api/graphql/compose`).** A deploy can **stage** a
  subgraph's introspected SDL without composing; a final `compose` validates the whole apply's subgraphs
  **once** and promotes them atomically with a single version bump — O(N) instead of `publish`'s
  per-deploy O(N²) recompose. Validate-before-promote: a batch that doesn't compose promotes nothing.
- **Precompile-at-upload + compile-concurrency cap.** A blob upload best-effort precompiles a wasm
  **component** off the critical path (no guest code runs), so the deploy-time compile is a cache hit;
  a new `[handlers] compile_concurrency` knob (default 1) bounds simultaneous cranelift compiles so a
  bulk apply can't spike RSS on a small host.
- **Skip re-introspect/compose on an unchanged component hash.** A redeploy of a component whose hash is
  already the published subgraph SDL skips the `{ _service { sdl } }` introspection + recompose entirely
  (a re-run of an already-applied deploy is a no-op for the registry).

### Changed
- **Cooperative `apply` for runtime-managed domain sub-fields.** `put_site_config` (used by `apply`, the
  operator API, and the guest `admin` `site-config-put`) now **merges** `domains.contexts` (union;
  incoming wins per host; omitted hosts preserved) and `domains.aliases` (union) with the stored config,
  while `domains.primary`/`wildcards`/`canonical_redirect` and all non-domain config stay
  manifest-authoritative (replace). So a declarative `apply` that doesn't mention a host's context/alias
  leaves it intact; removal stays explicit (`domain rm`). `domain add`/`rm`/attach remain authoritative
  writers. Resolves the `apply`-clobbers-contexts gap (the `domain-source` funnel rollout
  blocker). No config-format change.

### Fixed
- **Deploy-time edge timeouts (502s) on a multi-function apply.** Registering N subgraphs in one apply
  previously did a cold compile + instantiate-and-introspect + whole-supergraph recompose per function,
  building RSS and slowing each successive one until an edge proxy timed out. The four changes above
  remove that from the hot path; the server-completes-so-reruns-advance behavior is no longer needed.
- **Atomic batch promote on every KV backend.** `compose_batch`/`publish` now issue their live-key
  writes, hash-sidecar update, and version bump as one `write_batch`; the Cloudflare KV backend gained a
  bulk-endpoint `write_batch` override (it had silently inherited the non-atomic default loop) so a
  partial write can't leave the live supergraph half-promoted.

The read-side completion of v0.4.20's RLS session GUC: an `all`-scoped READ now drives the tenant
GUC too, so an app's cross-tenant reads (login memberships, a payments webhook, SSO config) work
under row-level security instead of failing closed. Opt-in, Postgres-only. Behind a security review
(converged to ship after one hardening pass) and the CI-hard live gate extended on a real
non-superuser FORCE-RLS role.

### Added
- **All-scope read marker (`tenant_all_marker`).** v0.4.20 set the RLS tenant GUC for `own`/`target`
  reads and `all` writes, but an `all`-scoped READ left it unset — so RLS keyed on it returned zero
  rows, breaking the legitimate cross-tenant reads the audited `all` twins perform (some pre-auth).
  Now, when an operator configures a reserved marker (e.g. `app.tenant_id` = `*`), an `all` read sets
  the tenant GUC to that marker so a table that opts in with
  `USING (tenant_id = current_setting(name,true) OR current_setting(name,true) = '<marker>')` opens
  cross-tenant — while every other table, and every write, stays strict.
  - **The marker can never be in effect for a write.** It is set only for an explicit `all` READ
    (never as a fallback for an unresolved `own` read — that stays fail-closed), and every write path
    force-resets the GUC off the marker (to the resolved tenant, or an empty deny value) *before* the
    write executes — so an operator's `WITH CHECK (… OR guc = marker)` can never become always-true.
    The reset propagates its error (an aborted transaction ⇒ the write fails closed), so the guarantee
    does not rely on best-effort cleanup or backend transaction semantics.
  - **Per-table opt-in, fail-closed.** Only a table whose policy adds the `OR … = marker` disjunct
    opens; a strict table, and an unset GUC (a dropped host resolution), open nothing. The guest can
    never set the marker — the tenant GUC namespace is already reserved against guest writes.
  - Configured on `ExternalDatabaseConfig` (`tenant_all_marker`, empty/whitespace ⇒ off) and via the
    matching `…_TENANT_ALL_MARKER` env knob. Postgres-only, and only when a `tenant_guc` is set.

## [0.4.20] - 2026-09-17

The host-resolved tenant is now exposed to an app's Postgres row-level security as a session GUC, so
RLS becomes a faithful defense-in-depth backstop that mirrors boatramp's injected tenancy predicate.
Opt-in, Postgres-only, off by default. Behind a security review (ship — no findings above
informational) and a CI-hard live gate on a real non-superuser FORCE-RLS role.

### Added
- **RLS session GUC (`tenant_guc` / `session_guc`).** When an operator names a GUC on an external
  Postgres binding (e.g. `app.tenant_id`), boatramp sets it transaction-locally to the same tenant it
  injects into the query predicate — via `SELECT set_config(?1, ?2, true)` with **both the name and
  the value bound** (never string-interpolated). An app's RLS policy that reads
  `current_setting('app.tenant_id', true)` then confines exactly what boatramp already confines, so a
  policy bug in either layer is caught by the other. The optional `session_guc` carries the anonymous
  session identity for the `tenant-or-session` scope.
  - **The value is host-resolved, never guest-set.** For `own`/`own_or_null`/`target`/`target_or_null`
    and `tenant-or-session` reads/writes the GUC is the resolved principal. For a posture-vetted
    cross-tenant (`all`) write — the provisioning path (e.g. `verifyEmail`) — the GUC is derived from
    the single tenant the statement itself declares: the typed `Insert`/`Update` AST
    (`uniform_scope_value`/`pinned_scope_value`) or, for a raw-SQL write, a parse of the statement
    (`extract_raw_write_scope_value`). A write that doesn't resolve to exactly one tenant leaves the
    GUC at its prior transaction value, which can only over-restrict — the DB's `WITH CHECK`/`USING`
    remains the final arbiter, so a mismatch is rejected there, never leaked.
  - **The guest can never set the GUC.** The reserved-write guard (`reject_reserved_session_writes`)
    now also blocks a guest `SET`/`set_config` of the operator-configured GUC namespace, alongside the
    existing `boatramp.*` / `@boatramp_*` reservations.
  - Configured on `ExternalDatabaseConfig` (`tenant_guc`, `session_guc`) and via the matching
    `…_TENANT_GUC` / `…_SESSION_GUC` env knobs. Non-Postgres backends ignore it (no session GUCs).

## [0.4.19] - 2026-09-17

A managed-dependency readiness gate — a component whose host-managed database is still starting now
gets a clear retryable `503`, not a confusing "not granted". Behind a security review (clean, ship)
and a CI-hard live gate. Plus a release-pipeline speed-up.

### Fixed
- **A component whose required host-managed database is still starting no longer runs into
  `sql database "" not granted`.** When a managed Postgres was mid-startup, the host logged and
  skipped the failed open, so the guest ran and hit the same error as a genuine missing grant — two
  very different causes ("wait" vs "fix your config") with one misleading message. Now a
  still-starting managed database is classified distinctly (`SqlError::Unavailable` — transient, vs
  a permanent `Other`) and the invocation is **gated with a retryable `503` + `Retry-After`** across
  the handler, function, and session serve lanes: the guest never runs without its database, and a
  migration / health probe waits instead of hitting a confusing error. A brief startup blip is
  absorbed by a short bounded readiness retry. An **external or local** database outage still logs +
  skips that one binding (per-DB resilience is unchanged — one broken secondary never gates an
  unrelated request), and the async-lane consumers redeliver until the database is up. A guest that
  does reach the condition (a backend that went unready mid-request) sees the "not ready" message,
  not "not granted". (A typed guest error variant is a follow-up — it needs a coordinated shim rev.)

### Changed
- **The release GHCR job substitutes both image tarballs concurrently.** Forensics on a slow run
  showed the "build + push" step was not recompiling (the images substituted from cache) but
  downloading two ~230 MiB image tarballs from the binary cache **serially** (~5 min + ~15 min). Both
  image closures are now realized in one `nix build` so the daemon fetches them concurrently;
  `--max-jobs 1` is kept as the cache-miss recompile guard (substitution isn't gated by it).

## [0.4.18] - 2026-09-17

Env-var parity for the guest-feature posture knobs, behind a security review (clean, ship) and
config-resolution guard tests.

### Fixed
- **Six guest-feature posture knobs are now settable via `BOATRAMP_SECURITY_*` env vars.** They could
  be set in a `boatramp.cfg` `[security.overrides]` block but had no env var, so an env-only
  (12-factor) fleet had no lever to opt them back on under the `multi-tenant` preset (which defaults
  them off). Most acutely, **`allow_guest_email`** — flipping a fleet to `multi-tenant` silently
  disabled guest SMTP delivery with no env override (the fallback is best-effort, so signup still
  returned `ok` while emails quietly stopped). Added `BOATRAMP_SECURITY_ALLOW_GUEST_EMAIL`,
  `…_ALLOW_GUEST_EGRESS_EXTRA_CA` (shipped config-only in v0.4.17 — the same gap class), and the four
  `…_ALLOW_GUEST_ADMIN_{DOMAINS,EMAIL,SITE,SECRETS}` self-config knobs. Pure env-source parity: the
  override field, `apply()`, `explain()`, and the resolved posture already existed for each; only the
  env→override mapping (and its `SECURITY_ENV_VARS` registration) was missing, so enforcement and the
  secondary gates (an SMTP profile + secrets envelope still gate actual email delivery) are unchanged.
  A new exhaustive guard test enumerates every `PostureOverrides` field and asserts each has an env
  mapping, so a future knob can't silently ship env-unsettable.

## [0.4.17] - 2026-09-16

Two independent async-lane / egress fixes, each behind one combined security review (clean, first
pass) and a CI-hard live gate. Plus a release-signing speed-up.

### Fixed
- **Site `consumers` now resolve each message's `signed_context` (the R1 async-lane producer stamp
  the consumer never read).** A background messaging worker declaring `sources: [signed_context]`
  is meant to resolve the *originator's* tenant from a host-sealed COSE envelope carried on the
  drained message. But the site-`consumers` dispatch built the consumer's bindings **once** per
  scheduler tick with no message context, so the seal was never inspected — every such worker
  failed closed (`no verified tenant source`) on its first scoped op. `dispatch_consumer_batch` now
  rebuilds the per-message `Bindings` from **that** message's `signed_context` (host-verified
  against the fleet anchor, guest-blind) for a signed-context consumer, symmetric to the durable
  function-drain `FnTenant::Durable` path. The resolved principal scopes the guest's SQL/ORM **and**
  propagates onto its `graphql::run`/`invoke` caller principal (the v0.4.6 mechanism), so a
  signed-context worker can drive an `own` supergraph write on the async lane. Per-message isolated
  (a fresh binding + producer-context cell per message); a non-signed-context consumer is unchanged
  (built-once binding, with the pre-existing Gap 3 cell reset). An unsealed, forged, or expired
  envelope resolves no principal and fails an own op closed — never cross-tenant, never unscoped.

### Added
- **A dev/single-tenant posture option to trust an operator-supplied extra CA for guest outbound
  TLS (`allow_guest_egress_extra_ca`).** wasmtime-wasi-http's send handler hardcodes the webpki
  Mozilla roots with no hook, so a hermetic test (or a private PKI) can't stand up an HTTPS endpoint
  a guest's `wasi:http` trusts. When this posture flag is on (**off and refused under
  `multi-tenant`**; on under `single-tenant`/`dev`) **and** the operator points
  `BOATRAMP_GUEST_EGRESS_EXTRA_CA_FILE` at a PEM, those certs are **added** to the webpki root set
  for the guest egress TLS client. This is the TLS-trust sibling of `allow_guest_private_egress`
  (IP-routability): it **widens** the accepted CA set, never bypasses verification — full
  server-certificate verification still runs against the (widened) roots, and public hosts keep
  verifying from the webpki roots regardless. A configured-but-unreadable / certificate-less file is
  a hard config error (fail closed), never a silent no-trust. Scoped strictly to the guest
  `wasi:http` send path (the gateway upstream client, cluster mTLS, and control-plane are
  untouched).

### Changed
- **The release image-signing step no longer re-pulls each image or re-evaluates nixpkgs per
  operation.** `cosign`/`syft` are resolved once and the SBOM is generated from the local
  `docker-archive` instead of `docker://<ref>` (which round-tripped every layer back over the
  network), cutting the sign step from ~7.6 min.
- **The nightly's serial `nix flake check` is fanned out across parallel runners.** It ran every
  heavy check (glibc clippy, musl clippy, the NixOS-service VM) plus the release-cache warm on one
  runner, one derivation at a time on 2 cores — ~1h43m. Each is now its own runner leg (so the
  critical path is the slowest single leg, not the sum), each alone on its box so it uses all 4
  cores, with a separate cheap flake-eval + pre-commit leg. No coverage lost — the same checks run,
  just concurrently; the crane dependency closure is shared through cachix.

## [0.4.16] - 2026-09-16

A per-table tenancy-schema scope (`TenantOrBase`), behind a security review and the CI-hard
plain-wasm live gate. Plus a release build-cache fix (nightly now warms the OCI images).

### Added
- **A per-table `TableScope::TenantOrBase`: a table whose `tenant_id IS NULL` rows are shared base,
  readable under any own/target read.** For a table declared `{"kind": "tenant_or_base"}`, a READ
  confines to `(tenant = <resolved own/target> OR tenant IS NULL)` (AND the public subset on the
  target axis) on **both** the own and target axes — the shared base is folded in regardless of the
  *field's* scope, so a mixed-table field can fold the base into only the tables that declare it
  (unlike the field-level `own_or_null`/`target_or_null`, which widen every table the field reads).
  A WRITE stamps the resolved tenant exactly like `Tenant` — a guest can never create or update a
  `NULL`-tenant base row (base rows are operator-seeded via a privileged path). This is the
  per-table analog of the field-level NULL-base modes and the base-partition sibling of
  `TenantOrSession` (whose NULL partition is anonymous-session rows). Unlike `Unscoped`, the
  per-tenant (non-`NULL`) rows keep the `tenant = <resolved>` boundary, so a tenant can never read
  another tenant's owned rows. Threaded through the ORM (`read_pred`/`tenant_pred`) and the raw-SQL
  target rewriter identically; `promote`/`attach_reference`/the SQL-GDC path refuse it fail-closed.

### Fixed
- **The release GHCR job no longer recompiles the whole musl workspace.** After the v0.4.15
  crane-split, the release container job's `.#container` derivation resolved its embedded binary to a
  different store path than the cached `.#boatramp-static` output, so it missed the cache and rebuilt
  everything (~36 min). The nightly now builds and caches `.#container`/`.#container-cloudflare`
  themselves (not just `.#boatramp-static`), so the release GHCR job substitutes the exact image
  closure it consumes.

## [0.4.15] - 2026-09-16

A target-write shape addition (own↔target parity), behind a security review and the CI-hard
plain-wasm target-write live gate.

### Added
- **A confined `ON CONFLICT … DO UPDATE` upsert is now a valid `via: [capability]` target write.**
  A target write previously refused every upsert (`INSERT … ON CONFLICT`), so an app that shared one
  latest-wins upsert helper across its own-scoped and capability-target paths (the natural, DRY
  design — e.g. a client re-submitting a project survey) hit an own↔target asymmetry. A
  capability-axis upsert is now admitted and confined from the pieces the target-write path already
  had: the INSERT arm force-stamps `tenant = B` + the public-visibility columns and accepts only the
  write-allowlisted cells; the `DO UPDATE SET` arm is confined to the same write allowlist (never the
  tenant or a visibility column) and is guarded to `tenant = B` at compile (the existing v0.4.9
  qualified conflict-guard, via the write stamp), so a conflict-row update can never touch another
  tenant's row. Two requirements keep it sound and are refused fail-closed otherwise: (1) the upsert
  is admitted **only on the capability axis** — an anonymous `domain`/`handle` source (or any
  `target_or_null`, whose shared `NULL`-base arm forces the subset) still refuses it, because the
  `tenant = B` DO-UPDATE guard carries no visibility subset and could otherwise touch `B`'s non-public
  row; (2) the `ON CONFLICT` target must include the tenant column (bare, not `t.col`), so a conflict
  is always the target tenant's own row — `B`'s INSERT still lands when another tenant holds the same
  tenant-agnostic natural key, with no cross-tenant no-op or existence oracle. Plain target
  INSERT/UPDATE/DELETE, the own-scoped upsert (v0.4.9), and MySQL's fail-closed refusal of a
  tenant-guarded upsert are all unchanged.

## [0.4.14] - 2026-09-16

A target-read confinement fix that completes ruling A (the `via: [capability]` visibility-subset
exemption), behind a security review and the CI-hard capability live gate.

### Fixed
- **A `via: [capability]` target read no longer applies a table's DECLARED public visibility subset.**
  Ruling A (v0.4.4) exempts a capability-authorized target read from the mandatory visibility subset —
  the host-verified, project-audience-bound, label-scoped capability plus the resolver's own in-guest
  per-`sub` filter is the authorization, so the host confines to `tenant = B` alone. That exemption
  was only half applied: it dropped an **undeclared** subset but still AND-ed on a **declared** one —
  even when that subset was authored for a *different* (anonymous domain/handle funnel) use of the
  same table. A capability read of a table whose funnel subset is, e.g., `client_id IS NULL` then
  collided with the resolver's own `client_id = <sub>` filter (`... AND client_id = 'x' AND client_id
  IS NULL`), emptying the result. Now, on the capability axis (`require_public == false`), **no**
  per-table visibility subset is applied — not even a declared one — while `tenant = B` (and the
  `TenantOrSession` tenant arm) stays mandatory on every base ref, join, subquery, derived table, and
  set-operation arm. Both read paths are fixed identically: the `orm` `PerTableTarget` path
  (`public_pred`) and the raw-SQL `rewrite_target_read` AST rewriter (`table_confinement`).
  `target_or_null` is unchanged: it forces the subset even under a capability (v0.4.8), because its
  shared `NULL`-base arm is a different trust partition than the capability-authorized `B`
  (`require_public` is forced `true` whenever `null_base`, so the exemption is plain `target` only).
  The **write** path is intentionally out of scope (a capability INSERT/UPDATE still force-stamps the
  declared subset — strictly safe, tracked as a follow-up), as is the SQL/GDC subgraph path (a
  capability read served by a SQL subgraph still applies the subset — over-confinement, never a leak).

## [0.4.13] - 2026-09-15

Two independent fixes, each behind a security review and a CI-hard gate: a target-read LEFT-JOIN
correctness fix and a dev-ergonomics decoupling of the guest-facing fleet signer.

### Fixed
- **A cross-tenant `target` read over a LEFT JOIN no longer drops the driving row.** The target-read
  confinement (both the `orm` `PerTableTarget` path and the raw-SQL `rewrite_target_read` AST
  rewriter) confined a LEFT-joined table by conjoining `tenant = B AND <public subset>` into the
  top-level `WHERE`, which silently collapses the LEFT JOIN to an INNER JOIN — so a routed tenant
  with a driving row but no matching (public, same-tenant) joined row was dropped entirely, and a
  SELECT-list `COALESCE(joined.col, driving.col)` fallback never fired. A LEFT-joined table is now
  confined in that join's own `ON` (`LEFT JOIN t ON (<guest ON>) AND t.tenant = B AND <public>`);
  the driving table and INNER joins stay in the WHERE. An unmatched / other-tenant / non-public
  joined row becomes `NULL` (never a cross-tenant bleed — the gate is AND-ed into the join condition
  and the guest `ON` is parenthesised so a top-level `OR` can't widen past it), and the fallback
  resolves to the confined driving value. RIGHT/FULL OUTER, semi/anti/apply/asof joins, and a LEFT
  OUTER with a `USING`/`NATURAL` constraint are refused fail-closed in a raw-SQL target read (the
  same read is expressible as a `LEFT … ON` join). *(This was investigated from a report of a
  suspected cross-tenant leak — verified NOT a leak: every table and expression-nested column
  reference was already confined to tenant `B`; the defect was the LEFT-JOIN correctness collapse.)*

### Changed
- **The guest-facing fleet signer is decoupled from control-plane admin auth on a dev/loopback
  node.** The fleet signer (host-issued anonymous session cookies + delegable capabilities) was only
  ever wired from the control-plane issuer, so a loopback node running the control plane
  unauthenticated had no signer — the capability mint/verify and anonymous-session surfaces were
  dormant, blocking local end-to-end testing of them. When no control-plane issuer is configured,
  the node now auto-provisions an **ephemeral in-memory Ed25519 fleet key** so those surfaces work
  without enabling control-plane auth — **strictly** on a loopback bind (`127.0.0.1`/`::1`) or an
  in-process embedder (no bind address), **never** on a public / wildcard / private-network bind
  (where an ephemeral key would silently invalidate live capabilities across a restart — such a node
  must supply a persistent key). The key is per-process and never persisted. Production is unchanged
  (a real deploy supplies a control-plane key, so the issuer is present and this fallback is never
  taken); control-plane auth and its public-bind guard are untouched.

## [0.4.12] - 2026-09-15

An ORM/value-model soundness fix behind an architecture review, a security review, and a CI-hard
live gate on real Postgres.

### Fixed
- **A `SqlValue::Json` value now binds as Postgres `jsonb`, so it type-unifies with a `jsonb` column
  in `COALESCE` / comparison / `||`, not only on `INSERT`.** The portable JSON-document value bound
  to Postgres as `json` (which assignment-casts into a `jsonb` column on write) but did not unify
  with a `jsonb` column elsewhere — `COALESCE(<jsonb col>, <json literal>)`, `WHERE <jsonb col> =
  <literal>`, and `<jsonb col> || <literal>` all errored (`COALESCE types jsonb and json cannot be
  matched`). It now binds as `jsonb` (the canonical, validated, operator- and index-capable
  document type — the natural target of the portable "JSON document" value, analogous to MySQL's
  binary `JSON` and SQLite's json1 text, both unchanged), so those unify and execute. Two
  consequences: (1) Postgres now **validates JSON on write** (malformed text is rejected rather than
  silently stored as raw `json`), a fail-closed improvement; (2) a genuine Postgres `json`-typed
  (not `jsonb`) column is outside the portable model — `COALESCE`/comparison against a portable JSON
  literal type-mismatches; use raw SQL with an explicit `::json` cast for it.

## [0.4.11] - 2026-09-15

A cutover-critical tenant-propagation fix behind a security review and a CI-hard live gate.

### Fixed
- **The federated `/graphql` gateway now propagates the caller's tenant to wasm subgraphs.** The
  external federated gateway dispatched every wasm subgraph fetch with an **empty** in-site
  principal, so a host-forced `own` read in a wasm subgraph (post-0.4.0 they no longer self-scope)
  **failed closed** (`no verified tenant source`) when reached through the gateway — i.e. every
  authenticated federated `own` read returned no rows. The gateway now resolves the caller's own
  principal from the `/graphql` route's `token` source + `token_claims` (the same resolution a normal
  handler runs, symmetric to the in-process `graphql::run` path) and propagates it to each fetch. A
  SQL subgraph is unaffected (its data-connector `row_filter` binds the forwarded bearer); a
  cross-tenant `target` field resolves its tenant per-fetch, independent of this. Fail-closed is
  preserved: an anonymous caller resolves no principal, so a wasm `own` fetch still refuses — the
  gateway never widens anonymous access. The same dropped-principal is fixed on the data connector's
  delegated-field path (a delegated `own`-scoped resolver likewise inherited an empty principal).

## [0.4.10] - 2026-09-14

A `boatramp sync` CLI fix.

### Fixed
- **`boatramp sync` now accepts the v0.4.x handler capabilities.** The client-side interface-policy
  pre-check (`handler_validate.rs`) mapped only the older `boatramp:handlers` interfaces to their
  declarable import tokens; the newer ones fell through to "component imports disallowed interface
  boatramp:handlers/<iface>", so a component that uses `@tenant` target fields (`target-context`),
  capability minting (`capability-types`/`capability-minter`), email (`email-types`/`email-sender`),
  sessions (`session-types`/`session`), or project self-config (`admin`/`admin-types`) could not be
  deployed via `sync` even when the deploy declared the right token. Each interface now maps to the
  same token the server gates it behind (`email` → `email`, `capability` → `capability`,
  `target-context`/`tenancy` → `tenancy`, `session` → `session`, `admin` → `admin` — the per-surface
  `admin:<surface>` grant satisfies it). The `None`-refusal for genuinely ungrantable interfaces
  (`wasi:filesystem`, `wasi:sockets`, any unknown `boatramp:handlers` interface) is unchanged, and the
  server remains the source of truth for the actual grant. `apply` was never affected (it does not run
  this validator). The advertised `boatramp:handlers` surface revision is bumped to `0.4.0`.

## [0.4.9] - 2026-09-14

A tenant-isolation bug fix behind a security review and a CI-hard live gate on real Postgres.

### Fixed
- **Tenant-scoped upserts now execute on Postgres.** The host-injected own-partition guard on a
  tenant-scoped `INSERT … ON CONFLICT … DO UPDATE` rendered the tenant column **unqualified**
  (`WHERE tenant_id = $x`), which is ambiguous inside a `DO UPDATE` clause on Postgres — the target
  table and the `excluded` pseudo-relation both expose the column — so the statement errored
  (`column reference "tenant_id" is ambiguous`) and **every** tenant-scoped upsert failed at
  execution on a Postgres backend. The guard column is now qualified with the target table
  (`WHERE <table>.<tenant_col> = $x`), for both the `= value` and the `IS NULL` (null-baseline)
  variants. The guard stays load-bearing — it is what stops a guest upsert from overwriting another
  tenant's row via a conflict on a non-tenant unique key — so it is **qualified, not dropped**.
  MySQL scoped upserts remain refused at compile (fail-closed). SQLite tolerated the bare form, so
  the bug only surfaced on Postgres; a live gate on a real Postgres engine now covers it.

## [0.4.8] - 2026-09-14

A small, focused tenancy addition behind a converged security review and a CI-hard live gate.

### Added
- **`scope: target_or_null` — the target-axis analog of `own_or_null`.** A cross-tenant target
  **read** can now include the shared `NULL`-tenant baseline alongside tenant `B`'s public rows:
  the confinement widens from `tenant = B AND <public subset>` to
  `(tenant = B OR tenant IS NULL) AND <public subset>`. Declared on a GraphQL field as
  `@tenant(scope: target_or_null, via: […], public: …)`; served on the external `/graphql` gateway's
  wasm subgraphs and on plain-wasm target routes. Use it when a customer's own public rows layer over
  a common base catalog / reference data. The public-subset filter still applies to **both** arms, so
  tenant `A` is never reachable.
  - **Read-only widening.** The write axis stays `own`/`none`; a target write still stamps
    `tenant = B` and can never land in the shared baseline.
  - **The public subset is mandatory even under a capability.** Unlike plain `target` (where a
    `via:[capability]` field is exempt from the visibility subset — the audience-bound capability
    naming `tid = B` *is* the authorization), `target_or_null` removes that exemption: the shared
    `NULL`-base rows are a distinct trust partition from the capability-authorized `B`, so the base
    arm must be visibility-gated. A subset-less table is refused deny-by-default.
  - **Plain-Column tables only.** The OR-null widening applies only to a straight tenant-column table
    (never a session-keyed or unscoped table). The SQL/GDC subgraph path (AND-only terms) fails closed
    rather than approximate the disjunction.

## [0.4.7] - 2026-09-13

Four first-adopter tenancy-cutover gaps, shipped as one release behind a converged security review
and CI-hard live gates.

### Added
- **The external `/graphql` gateway now serves target-tenant fields on WASM subgraphs (reads *and*
  writes)** — completing the D8 "the host binds the scope per fetch" promise for the wasm plane
  (v0.4.3 shipped SQL/GDC subgraphs only). The federation planner splits fetches by tenancy class;
  the gateway now resolves the target tenant `B` **per fetch** from that fetch's own
  `@tenant(via, public, write)` over the full source model (`domain` / `capability` / `handle`), and
  **forces** a host-built `tenant = B AND <public subset>` confinement onto the wasm subgraph's own
  `sql`/`orm` — identical confinement to a plain-wasm target route, now reachable over the federated
  supergraph. `B` and the confinement are always host-resolved (never guest input); the callee's own
  declared tenancy is bypassed (the composed SDL field's class is the authority); a `via:[capability]`
  field keeps the v0.4.4 `public_subset` exemption on the gateway. Fail-closed on every gap.
- **Per-component tenancy in `apply.cfg` / `project.cfg`.** A `tenancy` (+ `token_claims`) block can
  now be declared on a top-level function (`[[functions]]`), a route handler, and a bus consumer —
  not just at the project or site level. A per-handler decision must **narrow within** its site
  ceiling (a widening — e.g. removing scoping — is refused fail-closed at bind). One canonical
  fully-quoted RON spelling parses in `apply.cfg`/`project.cfg` *and* is byte-identical to the stored
  JSON (e.g. `tenancy: (mode: "scoped", column: "tenant_id", sources: [(kind: "token", claim: "tid")],
  read: "own", write: "own")`). *(This also fixes a latent bug: the internally-tagged `Tenancy` enum
  could not be parsed from RON at all — nested enum values collapsed — so any RON-sourced tenancy
  field silently failed; a `ron::Value` bridge now parses it losslessly.)*
- **Per-project security posture.** The four tenancy/capability posture sub-knobs
  (`require_tenancy_declaration`, `allow_cross_tenant_db`, `allow_guest_mint_capability`,
  `max_guest_capability_ttl_secs`) can now be overridden **per project** via
  `[security.projects.<project>]` in `boatramp.cfg`, so one serve process can host a strict-isolation
  project beside a looser one on a shared, multi-project machine. Only these in-project knobs are
  per-project; cross-project isolation stays structural (project = database), never a knob. The four
  knobs are also now `BOATRAMP_SECURITY_*` **env-settable** (previously file-only), and compose (strict
  declaration + opt-in `all` twins + guest capability minting simultaneously).
- **`boatramp:handlers/tenancy` — an in-guest-verified emitter can stamp the async-lane producer
  context (`present-token`).** `signed_context` resolves the async-lane own-tenant on the *consumer*,
  but only if the *producer* stamped a tenant — and the host stamps only a tenant it resolved (a
  request bearer / routed domain). An emitter whose authority is verified in-guest (an app JWT in a
  POST body, a portal cookie's bearer) left the host with no fact to stamp. `present-token` closes
  that gap **without handing tenancy authority to the guest**: the guest presents the credential, the
  **host** re-verifies it against the component's declared `token_claims` (JWKS / issuer / audience /
  expiry), extracts the tenant claim, and host-seals it onto the messages this invocation publishes.
  The guest never names a tenant — it can only cause a stamp for a tenant it holds a validly-signed
  token for (host-forced tenancy intact; the async-lane analog of the request-path `token` source).
  Deny-by-default; a new off-by-default guest import, admitted via the `requires` ABI gate so pinned
  older hosts refuse a requiring guest cleanly.

### Security
- Whole-surface Security Engineer review to convergence (Gaps 1/3/4a/2). One High finding fixed
  before release: the shared producer-context cell is now reset per message in a consumer batch, so a
  `present-token` on one message cannot leak onto another message's publishes. CI-hard live gates:
  the gateway wasm-plane target confinement over a real libsql engine (returns only tenant `B`'s
  *public* rows, never `B`'s private rows nor another tenant's; fail-closed with no resolved target),
  and the `present-token` verify → seal → resolve chain with fail-closed on a forged/wrong-issuer
  token + per-message batch isolation.

## [0.4.6] - 2026-09-12

### Added
- **`graphql::run` propagates the caller's resolved principal to federated sub-fetches — the async lane
  can now drive a tenant-scoped supergraph read/write with no request bearer.** Previously a guest's
  `graphql::run` forwarded only the caller's *bearer*; a federated sub-fetch to a function subgraph
  carried no in-site tenant, so an `own`-scoped resolver reached this way failed closed. It now carries
  the caller's host-resolved **principal** (the axis-tagged fact set), exactly as `emit::invoke` does —
  so a subgraph resolver reached over the supergraph inherits the caller's tenancy and runs `own`-scoped.
  This unblocks background components (message consumers, jobs, workflow steps) that resolve their own
  tenant via [`TenantSource::SignedContext`] and then delegate a tenant-scoped transition through a
  `public` GraphQL resolver — no bearer to carry. Axis-preserving (an inherited `Target`/`Session` fact
  keeps its axis), so it never widens a scope; the GraphQL data-connector's row policy still governs
  SQL-backed subgraphs, and the external `/graphql` gateway is unchanged. Security-reviewed to
  convergence + a CI-hard live gate proving the round-trip over a compiled subgraph on a real engine
  (a principal-carrying `graphql::run` reads only tenant B's rows; with no principal it fails closed).

### Fixed
- **Doc: `TenantSource::SignedContext` is not reserved — it has been wired since v0.4.3.** The variant's
  doc-comment still said "resolution is not yet wired … fails closed until it lands", which is stale: the
  producer host-stamps its verified own-tenant onto an outgoing message/job at publish, and a consumer
  declaring `sources: [signed_context]` resolves it (verified against the fleet anchor). Corrected so
  async-lane components aren't misled into thinking the source is unavailable.

## [0.4.5] - 2026-09-11

### Added
- **Delegable, attenuable capabilities — a guest can mint a fleet-signed target capability
  (`boatramp:handlers/capability`).** This completes boatramp's target-tenant axis into an
  object-capability primitive: a project **attenuates a bounded slice of its own authority** into a
  signed bearer it hands to a third party (an embed / share link / chain handoff), which redeems it on
  a `via: [capability]` route to read (or, with a grant, write) tenant `B`'s subset. The primitive
  stands on its own — share links, delegated agent-to-agent tokens, scoped third-party access all fall
  out of it. Security-sensitive; shipped behind a Security-Engineer review to convergence **and** a
  CI-hard live gate on a real engine.
  - **Mint (attenuation), deny-by-default.** A guest with the `capability` grant calls
    `mint-capability(target-tenant, public-subset, app-context, ttl)`; the host signs it with the fleet
    key. The audience is **host-forced to the guest's own project** (the guest never names it, so a
    token is never redeemable elsewhere), the TTL is **clamped to an operator ceiling**
    (`max_guest_capability_ttl_secs`), and minting is off unless the `allow_guest_mint_capability`
    posture is on (off under `multi-tenant`). The guest never sees the signing key.
  - **The attenuation ceiling is enforced at redeem, not mint.** `resolve_target_via` already binds
    `audience == project`, requires the capability's subset to equal an **operator-declared,
    target-eligible** route's `public`, and takes the write-allowlist from the **route** (the
    capability carries none) — so a minted token is inert anywhere the operator didn't open a matching
    route. A guest can never mint past the operator's declaration, for another project, or for more
    than the project already holds. `exp` is now a hard **verify-side** requirement for a capability (a
    capability that ever lacked an expiry would be an unexpiring cross-tenant bearer — refused).
  - **Opaque app-context + read-back (`boatramp:handlers/target-context`).** The capability carries an
    opaque, size-bounded app-authored context (e.g. a per-client `sub`) the host **never interprets**;
    at redeem the resolver reads it back via `target-context` to apply its own **within-tenant** filter
    (`client_id = sub`) in-guest. Only the app-authored context round-trips — the host-forced tenant
    `B` is never exposed, preserving guest-blindness for host facts. `sub` stays an in-guest filter,
    never a tenancy axis.
- The live gate proves the full round-trip on a real libsql engine: mint → cross-project-inert redeem →
  `sub` surfaced (never `B`) → the host confines the read to tenant `B` → the guest's `client_id = sub`
  filter narrows to the one client **within** `B` (never tenant `A`'s row that shares the same
  `client_id`) — the host-tenancy floor and the in-guest per-client authz compose.

### Changed
- **A target write to a `TenantOrSession` (anonymous-session-keyed) table is now refused
  (fail-closed).** A target principal carries only the target tenant `B` (no session fact), so such a
  write could only stamp `tenant = B` — silently claiming an anon/session-owned row for `B` and
  breaking the anon→promotion model. It is refused early and self-describingly across every target-write
  path (INSERT / UPDATE), with a backstop at the tenant-stamp chokepoint. Ruling: a resolver mixing a
  target-tenant write and anon-session writes must **split** — the session-keyed rows are written on the
  own/session path, never under a target scope.

## [0.4.4] - 2026-09-10

### Changed
- **Target axis: a `via: [capability]`-only field no longer requires a visibility `public_subset`.**
  The target-tenant model (v0.4.3) required every target field to declare a non-empty visibility
  predicate, confining reads/writes to `tenant = B AND <predicate>`. That fits the *anonymous* sources
  (`domain`/`handle`), where the predicate is the only guard against reading `B`'s private rows — but
  not the *authenticated* `capability` source, where the host-verified, audience-bound envelope (which
  names `tid = B` and the granted scope) IS the authorization and the data isn't world-public (e.g. an
  embed reading a specific client's own invoices within tenant `B`). A field whose source is exactly
  `via: [capability]` is now exempt: the host confines to `tenant = B` alone and the within-tenant,
  per-client filter stays in the guest's own query (it's within-tenant authz, not a tenancy axis). The
  anonymous sources are unchanged — a `domain`/`handle` field (or any field reachable by one) still
  requires the visibility subset (deny-by-default). Exactly one tenant `B`, never `all`; the exemption
  drops only the visibility conjunct, never the `tenant = B` confinement. Applies to the `orm` reads +
  writes (the SET-allowlist and DELETE-refusal are unchanged) and the raw-SQL AST-rewritten reads.

## [0.4.3] - 2026-09-09

### Added
- **Host-forced tenancy becomes a resolved *principal* — an axis-tagged fact set
  (`PLAN-tenancy-principal`).** v0.4.0 gave every guest `sql`/`orm` query one host-forced tenant
  scope (one column, one value, one request-time source). This release generalizes that scalar into
  a small, closed set of host-verified **scope facts** — `Tenant`, `Session`, `TargetTenant` —
  resolved per axis and applied against a **project-declared tenancy schema**, so several real
  app shapes stop having to fall back to `all`/`disabled` + hand-written predicates. The guest still
  names no own/session/private value, column, scope, or predicate; the host owns every fact, key, and
  predicate, and injects them fail-closed. Guest-blind, host-verified, deny-by-default throughout;
  each piece shipped behind a security-review-to-convergence loop **and** a CI-hard-gated live
  tenant-isolation test on a real engine.
  - **Project tenancy schema.** A per-project `TenancySchema` holds the tenant key(s) as a data-model
    fact instead of baking one column into each component: per-table `TableScope` (`Tenant`,
    `TenantKeyed { key }` for an identity table on its own PK, `TenantOrSession`, `Unscoped` global
    reference data), with an **absent table refused deny-by-default** (never silently global). An
    absent schema stays byte-identical to v0.4.0 (`tenant_id`, every table `Tenant`).
  - **Anonymous `Session` axis.** A host-issued, host-verified COSE-signed session cookie (reusing
    the fleet `Signer`; no app JWKS, no JS) gives anonymous-first flows (carts, onboarding drafts) a
    stable identity. A `TenantOrSession` table lowers to `Or([tenant = <own>, session = <sid>])` over
    two disjoint columns, so a cheap anon session is structurally confined to `tenant IS NULL` rows.
    A new deny-by-default **`promote`** verb claims a session's rows for a tenant on sign-up
    (idempotent, non-widening).
  - **Durable signed context (the async lane).** A host-signed context envelope stamps the
    producer's resolved tenant onto durable messages / cron materializations / async invokes, so a
    background consumer declaring `sources: [signed_context]` resolves a verified "own" tenant with no
    inbound request. Guest-blind (the host stamps it); forged/absent fails closed.
  - **Target-tenant axis — read (and, with a grant, write) *one other* tenant's PUBLIC subset.** A
    route/field can serve the caller's own data AND a second tenant `B`'s published subset (a public
    storefront / embed / share link), confined to `tenant = B AND <public subset>` and never `all`.
    The public-subset confinement composes across every join/subquery reference (ORM), across the
    federated GraphQL data connector, and — new — across **arbitrary raw SQL**, which the host now
    parses and rewrites at the AST level so every table reference is confined (a guest can't reposition
    or `OR`-escape it; CTEs and un-confinable constructs are refused). Target **writes** (INSERT +
    UPDATE with a SET-allowlist; DELETE refused) land only in `B`'s public subset and can't flip
    visibility or change ownership. The target tenant is resolved from a prioritized **`via`** source
    list — `domain` (the routed host), `capability` (a host-signed, audience- and subset-bound
    envelope), or a read-only public **`handle`** (an operator-published slug, admissible only on a
    `world_public` subset, no existence oracle). A host-mediated **`attach_reference`** verb creates a
    row whose tenant is derived from a parent reachable under the caller's scope (adds no authority; a
    no-op when unreachable). The target axis is opt-in per route via an operator-held
    `target_eligible_fields` allowlist; selecting the wrong scope is unrepresentable.

## [0.4.2] - 2026-09-07

### Added
- **Duplex, resumable sessions (`boatramp:handlers/session`, experimental).** A new capability for
  streaming agent UIs (AG-UI, chat, tool-call streams): a client opens an SSE stream to receive
  frames and `POST`s frames back on the same route, and the host **re-enters your guest once per
  inbound frame** rather than holding a long-lived instance. boatramp owns the ordering, buffering,
  at-least-once redelivery, resume-from-cursor, idle lifetime, and per-tenant isolation; every frame
  is **opaque bytes** (boatramp never parses your protocol). The guest exports a `session-handler`
  and drives the channel with `send` / `checkpoint` / `close` — rehydrating its state from the last
  checkpoint on each re-entry (no in-memory state survives), so a reconnect resumes seamlessly.
  - **Wire protocol:** `GET <route>?id=<id>` opens the SSE out (each frame a base64 `data:` with a
    monotonic cursor `id:`; `Last-Event-ID` resumes past a cursor; a terminal `event: close` ends
    it); `POST <route>?id=<id>` delivers one inbound frame (with `Idempotency-Key` for safe retries
    and `?ack=<cursor>` to release the outbound buffer).
  - **Security:** cross-tenant isolation is structural (the session record is keyed under the
    verified caller's project); the binding re-verifies the caller's tenant on every open/POST; any
    `sql`/`orm` a frame triggers runs under **host-forced tenancy** resolved once at open — never
    guest-spoofable, fail-closed. A session id is a *within-tenant* bearer capability, so use an
    unguessable id (the shim generates one).
  - **Bounds & lifetime:** per-frame (1 MiB), unacked-buffer (256, backpressured), inbound-dedup
    window (256), checkpoint (4 MiB), and idle-TTL (5 min) caps, a per-project live-session cap, and
    a background reaper; per-scope + per-IP connection admission on both the SSE and POST sides.
  - Off-by-default `session` cargo feature (in the batteries-included default build); a component
    declares `requires = ["session"]` so deploying it to a host build without the capability is
    refused cleanly. Ships with a live capability gate (`capability.yml` Tier I) driving the full
    duplex + checkpoint-resume + cursor-resume + idempotent-redelivery + guest-close contract
    against a real compiled guest, and a [how-to](https://docs.boatramp.dev/how-to/sessions.html).

## [0.4.1] - 2026-09-07

### Added
- **Typed `orm` builder: an own-vs-base preference for base-vs-override reads (`own_first()` /
  `is_own()`).** On an `own+null` read of a two-layer table — a shared base row (`tenant_id IS
  NULL`) plus an optional per-tenant override — an app often wants *the tenant's own row if present,
  else the base*. Under host-forced tenancy the guest can't name the (hidden, host-injected) tenant
  column, so `ORDER BY (tenant_id IS NOT NULL)` was inexpressible in the builder. `own_first()` now
  sorts own rows ahead of base ones without naming the column (the base-vs-override lookup is
  `db.query(t).filter(key_pred).own_first().limit(1)`), and `is_own()` is the underlying `0`/`1`
  expression (usable in `select`, or `is_own().eq(1)` to keep only overrides). The host lowers it,
  using the **same** resolved tenant it injects for the scope predicate, to `CASE WHEN (<col> IS NOT
  NULL AND <col> = <own>) THEN 1 ELSE 0 END` — so it only *labels/orders/narrows* within the
  already-scoped row set and can never widen access or name a tenant value; it **fails closed**
  without an own-tenant (`own`/`own+null`) read. New experimental capability `orm-own-pref` (always
  compiled — a pure AST lowering, no cargo feature); a guest declares `requires = ["orm-own-pref"]`.
  Cross-tenant isolation with the new ranking is proven live on libsql, Postgres, and MySQL, and a
  focused Security Engineer review of the feature returned a clean pass. Requested by a downstream
  app to move its last base-vs-override reads off raw SQL.

## [0.4.0] - 2026-09-07

### Added
- **Typed `orm` builder — full verb/clause surface (`boatramp:handlers/orm`).** The typed,
  injection-safe query builder gained the clauses that previously forced a drop to raw SQL:
  `DELETE` (with `RETURNING`), narrow scalar / `IN` **subqueries**, `DISTINCT ON`, `UNION`,
  `CASE` expressions, bound-key **JSON** extraction + `jsonb` concat, `INSERT … SELECT`, and —
  on Postgres — **pgvector** distance (`cosine_distance`/`l2_distance` + `vec_literal`) for
  nearest-neighbour search. Each is compiled host-side to the target engine's dialect with the
  query built as a validated AST (parameters always bound, never string-formatted). The
  correlated roll-up and narrow-subquery forms sit behind the new `orm-subquery` cargo feature
  (in the batteries-included default); the rest is always compiled. Import it from a guest with
  the shim's off-by-default `orm` cargo feature, so a component stays instantiable on an older
  pinned host.
- **In-site tenant isolation — host-forced row scoping.** A project already maps 1:1 to its own
  database (cross-project isolation is structural). New in 0.4.0: when **one** project's database
  holds many sub-tenants (a SaaS with per-customer storefronts, a multi-org portal), a
  function/site **declares** an in-site tenancy block and boatramp scopes every query to the
  caller's tenant — resolved **host-side from a verified source and never supplied by the
  guest**. Three independent decisions: (0) **opt in or out** — `scoped`, `disabled`, or
  undeclared, with the new `require_tenancy_declaration` posture (on under `multi-tenant`)
  refusing an undeclared `sql`/`orm` importer so running unscoped is always a reviewed choice;
  (1) the **tenant source** — a verified JWT `token` claim, the routed `domain`'s context tag
  (`domains.contexts`), a reserved `signed_context`, or `none`; (2) the **access mode** per
  read/write axis — `none`/`null`/`own`/`own_or_null`/`all`, cross-tenant (`all`) default-deny
  and gated by the new `allow_cross_tenant_db` posture (capped to `own` under `multi-tenant`).
  Both query surfaces are scoped identically: the `orm` builder folds the predicate in
  structurally (every `WHERE`/`HAVING`, joined table, `INSERT`/`INSERT … SELECT` source,
  `RETURNING`, `UNION` branch, and subquery), and raw `sql` uses a host-filled `{scope}` marker
  (a scoped statement that omits it is refused before the database). Invoke chains carry the
  caller's resolved tenant value host-side (a sibling applies its own modes, never a
  guest-injected value); background paths fail closed. Declared as a site ceiling
  (`SiteConfig.handlers.tenancy`) that a top-level function's own `tenancy` (+ `token_claims`)
  block narrows within. A live capability gate asserts two-tenant + shared-baseline isolation on
  a real database. See the new how-to: "Isolate tenants within a project".

### Changed
- **BREAKING: the guest-supplied query scope (`Database::scoped(column, value)`) is removed.**
  A handler no longer passes its own tenant value — in-site tenancy is host-forced and declared
  in config (above). Migrate by dropping `.scoped(col, value)` from `sql::open(...)` /
  `orm::open(...)` (query entry is now on the plain handle), declaring the tenancy block, and —
  for raw SQL — placing the `{scope}` marker where your `tenant_id = ?` predicate was. A
  single-tenant app declares `{ "mode": "disabled" }` (or runs under `single-tenant`/`dev`,
  where undeclared is treated as disabled). See "Isolate tenants within a project →
  Migrating from pre-0.4".

## [0.3.19] - 2026-09-06

### Added
- **Guest project self-configuration (`boatramp:handlers/admin`).** A function or handler
  can now reconfigure **its own project** from inside the sandbox — add a custom domain,
  set an SMTP profile, edit its site config, rotate a secret — **without holding a boatramp
  bearer token**. An app that self-configures (a SaaS attaching a customer's domain, a setup
  wizard writing its own email profile) previously needed a standing, over-broad,
  rotation-burdened `project_admin` token embedded in the app; this grant-based capability
  replaces it: the power is conferred at **deploy time** and is strictly **less** than a
  project-admin token — no cross-project reach, no critical/node ops, verb-scoped. Four
  independently-grantable surfaces — `admin:domains`, `admin:email`, `admin:site`,
  `admin:secrets` (a bare `admin` grants nothing; deny-by-default). The invariants that make
  it safe to hand config power to untrusted code: **project-scoped, host-stamped** (the
  controller is bound to the guest's own project at instantiation, never from guest input —
  cross-tenant configuration is *structurally impossible*, the project being the un-escapable
  KV key prefix); **domain ownership stays proven** (`domain-verify` runs the same real
  network probe as the normal flow, wildcards still need DNS-01, and there is no guest path to
  attach an unverified domain — directly or via a site-config write); **write-only
  credentials** (a guest may *set* an SMTP password or secret, but no verb ever returns a
  value — reads are redacted name lists); **rate-limited + audited** (a per-project token-
  bucket quota + a structured audit record per mutation on the `boatramp::audit` tracing
  target, never the rate-capped guest log stream). Project create/delete, tokens, authz,
  root anchors, cluster, blobs, cache purge, prune/scrub, daemon config, `compute exec`,
  `sql exec/query`, and all node-global compute are **never** guest-reachable — no verb, no
  binding. Governed per surface by the new `allow_guest_admin_domains|email|site|secrets`
  posture knobs — **all off under `multi-tenant`** (an untrusted tenant can't self-configure
  until the operator opts in), on under `single-tenant`/`dev`. New feature `admin` (in the
  batteries-included default). A live capability gate asserts the tenant invariants
  (cross-tenant isolation, site-string escape-blocking, write-only creds, multi-tenant
  lockdown, rate-limiting) on an ephemeral runner. See the how-to: "Let an app configure its
  own project".

### Changed
- **SMTP email profiles now update field-by-field (partial/merge semantics).** `boatramp
  email set <name>` on an existing profile previously required re-specifying every field —
  omitting `--password` silently wiped the stored credential. It now **merges**: only the
  fields you pass change, and the rest (including the sealed password) are kept. Rotate just
  the password (`--password-stdin`), change just the `From` or host, flip `--durable`, or drop
  auth with the new `--no-auth` — each without disturbing the others. Creating a fresh profile
  still requires the mandatory fields. Mirrored in the admin API (`PUT
  /api/projects/{p}/email/profiles/{name}`, all fields optional + `clear_auth`) and the guest
  `admin:email` surface.

## [0.3.18] - 2026-09-05

### Added
- **Per-project SMTP email for functions & handlers (`boatramp:handlers/email`).** A
  guest imports `email` and calls `send(message)` with a finished message; the host
  delivers it through one of the project's operator-configured SMTP profiles. boatramp
  is the **gateway**, not a templating engine — the guest renders its own HTML/plaintext
  (e.g. with the `mrml` MJML crate) and hands over a ready message. **Credentials are
  host-held and never reach the guest:** they're resolved server-side from a sealed
  per-project store and kept in the host binding — never injected into the guest
  environment, returned by the API, or written to the durable queue. Reading or
  reconfiguring a profile is a control-plane action (`boatramp email set|ls|show|rm`),
  gated by the same `Secrets` right as the internal secret store. A guest picks a
  profile by name (`default` if unset) and cannot spoof the `From` (it must match the
  profile's configured sender). `send` is **accepted-for-delivery**: it returns as soon
  as the message is spooled, so a slow relay never blocks a handler — delivery is
  asynchronous, **best-effort** (in-memory) by default or **durable** (persisted +
  retried + dead-lettered over the messaging fabric, surviving a restart) per-message or
  per-profile. Manage profiles with the new `boatramp email` subcommand; the admin API
  is `PUT/GET/DELETE /api/projects/{p}/email/profiles[/{name}]` (always redacted —
  the password is never returned). Off by default under the `multi-tenant` posture (the
  new `allow_guest_email` knob; on under `single-tenant`/`dev`); the SMTP relay host is
  held to the SSRF rule (a private/loopback relay is refused unless
  `allow_guest_private_egress`). Abuse-bounded: **≤ 100 recipients / ≤ 2 MiB** per
  message and a **per-project send-rate quota** (5 msg/s, burst 50) across both delivery
  paths. New feature `email` (in the batteries-included default; pulls the pure-rustls
  `lettre` SMTP client). See the how-to: "Send email from a function or handler".

### Changed
- **CI now caches Apple-Silicon (`aarch64-darwin`) build artifacts.** The flake advertises
  `boatramp.cachix.org`, but the cache-push job was Linux-only, so Apple-Silicon consumers
  recompiled the whole closure (wasmtime, sqlx, the `boatramp-console-trunk` wasm bundle)
  on every release. The push job is now a data-driven platform matrix that also builds and
  pushes the full `aarch64-darwin` `.#default` closure (console-trunk included) on a
  `macos-14` runner, reusing the existing cachix key; `x86_64-darwin` / `aarch64-linux` are
  one uncomment away.

## [0.3.17] - 2026-09-05

### Added
- **`boatramp logs --function <name>` — tail a function's captured guest stdout/stderr.**
  Standalone functions (GraphQL subgraphs, auth functions, workers) invoked via
  `emit::invoke` write `println!`/`eprintln!` from inside the guest, but that output was
  exposed nowhere — `logs --site` only covers a site's own handlers, not the functions
  they invoke — so operators were blind to all function-side logging. The output was
  already captured into the same log store as sites (under the function's
  project-qualified scope); this exposes it symmetrically. `--function` honors the same
  options as `--site` (`--stream`, `--limit`, `--follow`, `--project`, `--server`, and the
  same control-plane auth), takes precedence over the env/config-backed `--site`, and is
  served by a new `GET /api/functions/{name}/_boatramp/logs`. Project-owned + operator-
  gated (`Project·Read`, the existing `/api/functions/*` mapping — no new right), so a
  project token reaches only its own functions' logs. `--site` behavior and output format
  are unchanged.

## [0.3.16] - 2026-09-04

### Fixed
- **A `shared`-mode managed Postgres tenant can now write its own schema.** In `shared`
  isolation the schema is loaded as the server superuser (one connection has to reach
  every tenant's database), so the tables are superuser-owned — and Postgres's
  database-level `GRANT ALL PRIVILEGES ON DATABASE` confers only `CONNECT`/`CREATE`/
  `TEMP`, **not** table privileges. The tenant's non-superuser login role (kept
  non-superuser so the app's row-level security is actually enforced) therefore had no
  rights on those tables, and the first guest write failed with `permission denied for
  table …`. Provisioning now grants that role the everyday application privileges
  (`USAGE` on `public`; `SELECT/INSERT/UPDATE/DELETE` on tables; `USAGE/SELECT/UPDATE`
  on sequences; `EXECUTE` on functions) on its **own** database, plus `ALTER DEFAULT
  PRIVILEGES` so objects created by later migrations are covered too — handling either
  order of provision vs. schema-load. Idempotent, and the lazy per-resolve
  re-provisioning heals a tenant that a pre-0.3.16 server provisioned. Scoped to the
  tenant's own database, and the role stays non-superuser, so tenant isolation and RLS
  are unchanged. (`shared`+MySQL was unaffected — its `GRANT … ON <db>.*` already covers
  every table; `single` was unaffected — its migrations run as the owning role.)

## [0.3.15] - 2026-09-04

### Fixed
- **A managed database (or any container workload) under a long project name now starts
  instead of crash-looping.** The native container backend derives the container's
  hostname (and cgroup / veth / log stem) from `container_id` = `compute_instance_id`,
  which for a per-tenant `Single` database embeds the project name twice
  (`<project>-<compute>-<project>_<hash>-<replica>` — the tenant qualifier plus the
  project-derived tenant ident). For a long project this overran Linux's 64-byte UTS
  nodename limit, so `sethostname(2)` failed with `EINVAL` and container init aborted
  **before Postgres bound its port** — the reconcile loop then crash-looped it
  (`launched=1 stopped=1` every tick) while the resolver reported "running but none
  healthy". `container_id` is now clamped to 64 bytes: a short id is unchanged
  (byte-identical to every working deployment), and a longer one keeps a readable head
  plus a stable base-36 digest of the whole id (the same collision-resistant scheme the
  veth names use), so hostname, cgroup, veth, and log stem stay consistent and distinct
  long ids never collide. (Regression surfaced on a preview deployment with a 68-byte
  hostname; production, at 52 bytes, was unaffected.)

## [0.3.14] - 2026-09-03

### Added
- **Operator "maneuvering" surface for the compute reconcile plane** — diagnostic and
  maintenance subcommands that give a maintainer live X-ray vision and manual levers
  over co-located workloads/managed databases, so a bad reconcile-plane state can be
  *seen* and *worked around* without waiting for a binary patch. All are node-global
  operator tools gated at `system·admin` (`is_compute_maintenance_path` — never
  reachable by a project-scoped token, in either the direct or project-scoped path
  form); `sql ping` is project-owned like the rest of the `sql` family.
  - `compute status` — observed per-replica runtime state (stored health, lifecycle
    phase, assigned IP:port, age vs startup grace, backend). This is the record the
    endpoint resolver reads, so `HEALTHY=no` on a `running`, endpoint-bearing replica
    is the "reachable but not served" signature at a glance.
  - `compute reconcile` — force a convergence pass now (the "kick it" lever) instead of
    waiting for the periodic tick.
  - `compute restart <workload> <replica>` — stop a replica and let the reconcile loop
    relaunch a fresh one (re-running IP allocation) — the workaround for a wedged
    replica or a stale IP assignment.
  - `compute set-health <workload> <replica> --healthy <bool>` — force a replica's
    stored health flag; the escape hatch when a recovered replica is stuck
    `healthy=false` so the resolver won't serve it.
  - `compute ip ls` — the IP-assignment view, flagging duplicate-IP collisions.
  - `compute dns ls` / `compute dns resolve <workload>` — the internal service-discovery
    map (name → healthy replica IPs) a co-located guest resolves.
  - `compute netdiag <workload>` — an active node→replica TCP reachability probe per
    replica, alongside its stored state.
  - `sql ping` — an active per-replica reachability probe for a managed database that
    bypasses the stored-health gate `sql query` trips on, distinguishing "the DB is
    down" from "the DB is up but the resolver won't serve it".

## [0.3.13] - 2026-09-03

### Fixed
- **A managed database that becomes reachable after launch is now marked healthy, so
  it actually serves.** The reconcile's health refresh probes each replica and updated
  its `healthy` flag **in memory only**; a *running* replica that recovered needed no
  launch/stop action, so the recovery was never written back to the store. Because
  `launch_one` probes readiness *before* the guest binds its port (v0.3.12) and persists
  `healthy: false`, that pre-bind `false` stuck forever — and the endpoint resolver,
  which reads `healthy` from the store, reported **"no healthy replica"** for a
  perfectly reachable database (every `sql` call failed, indefinitely). The reconcile
  now persists a health transition, so a replica that comes up is seen as healthy on the
  next pass. A cross-platform fake-backend regression test
  (`health_recovery_is_persisted_so_the_resolver_sees_it`) locks it. (Regression
  introduced in v0.3.12 by the launch-time readiness probe.)

## [0.3.12] - 2026-09-02

A managed-database regression fix and compute-networking hardening release,
driven by a real per-tenant `Single` Postgres deployment that surfaced an
IP-collision class the CI (which only ever launched one container) never hit.

### Fixed
- **Two containers can no longer be handed the same bridge IP.** The container
  backend's in-memory IP pool was rebuilt **empty on every boot** and never
  reserved the addresses already held by persisted replicas, while `launch`
  allocated fresh and `stop` released by backend ref — so a boot reconcile could
  hand one `10.0.0.x` to two containers. On a real node with two managed-Postgres
  containers this left one unreachable (host ARP unresolved → *"no healthy
  replica"*) and, on v0.3.11, routed the host to the **wrong** Postgres →
  `password authentication failed`. Bridge IPs are now **node-unique and
  reboot-stable**: node startup reserves every live replica's IP from persisted
  state before any allocation (reserve-on-adoption), each `(project, workload,
  replica)` keeps a stable address that `launch` reclaims in place (or, if a stale
  record collided, reallocates to a fresh unique one), and `stop` releases an IP
  only when no other live replica still holds it (last-user rule). Regression
  tests reproduce the two-containers-one-IP collision and prove distinct, stable
  addresses and that adoption converges a pre-existing collision.
- **Cross-tenant compute-identity collision.** The backend derived a workload's
  `container_id`, cgroup, veth, hostname, and IPAM key from `(workload, replica)`
  with the **project stripped**, so two projects' same-named workloads collided
  onto one identity — one project's `compute rm`/stop could `cgroup.kill`
  *another* project's container. Compute identity is now scoped to
  `(project, workload, replica)`: the default project keeps its bare
  `<workload>-<replica>` on-disk identity **unchanged**, and a non-default project
  gets `<project>-<workload>-<replica>` from a single source of truth for
  id/cgroup/veth/hostname/log stems. Legacy replica records are backfilled with
  their project from the scoping KV key on read.
- **Compute HTTP-upstream resolution honors the project.** The serving path
  resolved a `compute:`-backed upstream against `ProjectRef::DEFAULT` even though
  it held the site's project, so a non-default project's workload was unreachable
  as an upstream. It now threads the site's project through endpoint / region /
  parked-replica / warm resolution.
- **The operator `sql` tool reaches the target project's database.** `sql` was
  missing from the project-scoped families and the CLI built the global
  `/api/sql/{db}/…` path, so `boatramp sql exec/query --project <p>` always hit
  the **default** project's managed DB (workload `pg`) — a per-tenant
  (`tenant_scope = project`) DB under a non-default project was unreachable by the
  operator tool (its very error named `pg`), so a tenant couldn't load its schema.
  `sql` is now project-scoped on both the server (`/api/projects/<p>/sql/<db>/…`
  rewrites to the DB handler under that project's context) and the CLI (`--project`
  is honored; bare `sql` still targets the default project).
- **A `Single` per-tenant managed database is now reachable and stably authenticated.**
  Two further bugs made a per-tenant `tenant = single` managed Postgres/MySQL unusable:
  - **The two-workload split.** Boot-time auto-registration was tenant-blind — it
    registered a bare `<compute>` (e.g. `pg`) workload under the `default` project (its
    own volume + credential) *in addition to* the tenant-aware `<compute>-<ident>`
    workload the resolver provisions under the tenant's project. Two containers were
    launched with two different `initdb` passwords, and the operator `sql exec/query`
    path was likewise tenant-blind, so the credential a container was initialised with no
    longer matched the one the server connected with after a restart
    (`password authentication failed`). The over-warm is now gone: for a `single` binding
    boot-time `auto_register` **no-ops** — the per-tenant workload is created lazily and
    durably by the resolver on first `sql` resolve and relaunched by the reconcile each
    boot, so a project that uses the DB stays warm while a project with no `sql` gets no
    spurious container (a static-only `default` no longer sprouts a `pg`). `shared` still
    registers its one shared server. The operator path derives the same per-tenant
    workload + credential.
  - **Killed mid-`initdb`.** A freshly launched replica is now health-probed instead of
    assumed healthy, but the reconcile stopped and relaunched any not-yet-ready replica
    with no grace — so a slow first `initdb` was killed on the next 30 s tick, into a
    crash loop. A launched replica within its **startup grace** is now treated as
    *starting* (never stopped or relaunched) until it comes up; only past the grace does
    an unhealthy replica get relaunched (which also self-heals a genuinely broken launch
    without needing a process restart).
- **Managed-DB health does a real readiness probe.** A managed-SQL pool (re)build now
  runs a `SELECT 1` (short timeout) so a broken-but-listening database is reported
  *not ready* rather than handed out; the cached fast path skips it (no per-query cost).
  A password-auth failure still carries the stale-managed-volume hint (reclaim with
  `compute rm` + `compute volume rm`). A *"no healthy replica"* now distinguishes a
  missing workload from a running-but-unreachable one and names the last probe target,
  and a container's TCP-connect failure is logged with its errno rather than discarded.
- **Per-tenant container networking is reliable.** The host/guest veth names are now
  derived from a hash of the full workload id instead of a 15-character truncation (long
  per-tenant workload names no longer collide onto one veth), and `ensure_bridge`
  re-asserts the bridge gateway address even on a pre-existing bridge (a stale bridge from
  a prior boot can no longer leave containers with an unreachable gateway).
- **IP-pool lifecycle hardening.** One shared **IP authority** is now injected into every
  backend on a bridge (container + embedded-VMM + `vmm-vz`), so two backends sharing
  `br-boatramp` can never hand out the same address. After each reconcile pass the pool is
  reconciled against live containers — an IP whose `(project, workload, replica)` has no
  live container is reclaimed (a scale-to-zero *parked* replica keeps its address) — and
  pool exhaustion is surfaced (a warning naming the subnet + in-use count, and at a 90 %
  high-water mark, with the fix: widen `compute.subnet`).

### Added
- **Internal name resolution — per-project service discovery on the compute bridge.**
  boatramp runs a small DNS responder on the compute bridge gateway
  (`<gateway>:53`) so a container / handler / function can reach a sibling
  workload — or its managed database — **by name within its own project**, instead
  of relying on a control-plane-injected numeric endpoint. A guest resolves
  `<workload>` (bare) or `<workload>.<project>.boatramp.internal` to that
  workload's live, healthy replica IP. Resolution is **source-IP-scoped**: the
  querying container's bridge IP maps to its `(project, workload)`, so a tenant can
  only ever be told an address in **its own** project — a cross-project FQDN lookup
  is `REFUSED`, and a query from an unknown source is forward-only (internal names
  never leak). External names, non-`A`/`AAAA` queries, and everything else forward
  to a configurable upstream. Every container now gets an `/etc/resolv.conf`
  pointing its single `nameserver` at the gateway with `search
  <project>.boatramp.internal` (so bare short names resolve), which also closes the
  container backend's previously missing resolv.conf (VMM parity). Configured by
  `compute.internal_dns` (default **on**), `compute.dns_upstream` (default
  `1.1.1.1:53`), and `compute.dns_domain` (default `boatramp.internal`) — all
  env-settable. See [Run a container or microVM](docs/src/how-to/compute.md).
- **Configurable compute startup grace — `ComputeSpec.startup_grace_secs`.** How long a
  freshly launched replica may take to become healthy before the reconcile treats it as a
  broken launch. Sensible per-target defaults — generic compute / micro-VM **30 s**,
  managed **Postgres 60 s**, managed **MySQL 120 s** — overridable with
  `compute set --startup-grace-secs <n>` (also on `compute build`) or, for a managed
  binding, `BOATRAMP_HANDLERS_SQL_DB_<NAME>_STARTUP_GRACE_SECS`. (Additive,
  schema-v1-compatible; older stored specs read the default.)

### Upgrade notes
- **Default single-tenant install:** no action. The default project's compute
  identity (bare `<workload>-<replica>`), its `"data"` volume, and its bridge IPs
  are unchanged, so nothing re-provisions and no data moves.
- **Per-tenant `Single` managed DB:** on upgrade the boot
  reconcile now brings up exactly one container per tenant at a distinct, stable IP
  with a matching credential — the `password authentication failed` / *"no healthy
  replica"* failure clears with no manual step. If a prior broken run left a
  stale managed volume whose baked superuser password no longer matches, the
  auth-failure hint points at reclaiming it (`compute rm <workload>` then
  `compute volume rm <workload>`); see the [0.3.11] volume-isolation note.
- **Internal DNS is on by default.** A container's staged `/etc/resolv.conf` is now
  overwritten at launch to point at the bridge gateway. If an image needs its own
  resolver configuration untouched, set `compute.internal_dns = false` (or
  `BOATRAMP_COMPUTE_INTERNAL_DNS=false`). This is Linux + container-backend only; it
  has no effect where there is no bridge.
- **Known constraints (unchanged, called out here for the first time):** compute
  and managed databases are currently **leader-node-only** — a workload's replicas
  do not yet span cluster nodes (its endpoints are node-local bridge IPs); and
  internal name resolution is **within a project** by design (there is no
  cross-project resolution — that is the isolation boundary).

## [0.3.11] - 2026-09-02

### Added
- **Operator volume management — `boatramp compute volume ls` / `rm <name>`.** A compute
  workload's persistent volume (backed at `<data_dir>/compute/volumes/<name>`) can now be
  listed and reclaimed from the CLI. `ls` reports each volume's size and whether a
  registered workload still references it; `rm` refuses (`409` / a clear CLI error) to
  pull a volume out from under a workload whose active spec still mounts it, unless
  `--force` — so the safe flow is `compute rm <workload>` then `compute volume rm <name>`.
  Backed by `GET /api/compute/volumes` + `DELETE /api/compute/volumes/{name}`
  (admin-scoped).
- **`project rm --force` cascades the teardown.** Deleting a project still refuses by
  default while it owns resources (the failsafe below), but `--force` now tears the
  project down in order: deprovision its managed databases, remove its compute workloads
  and their volumes, delete its functions and sites (releasing the sites' global domain
  claims), clear its secrets and GraphQL safelist, then remove the project itself.
  `--dry-run` prints exactly what would be destroyed and touches nothing; `--force`
  without `--yes` first shows that plan and requires you to type the project name to
  confirm (and refuses to run non-interactively without `--yes`).

### Fixed
- **Per-tenant `Single`-mode managed databases now get isolated data volumes.** Every
  managed DB workload was launched with the same fixed volume name (`"data"`), and the
  container backend backs a volume at `<data_dir>/compute/volumes/<name>` keyed by name
  alone — so each per-tenant `Single` container mounted the **same** PGDATA. A per-tenant
  container reused another tenant's (or a prior default / pre-per-tenant v0.3.9) data
  directory: Postgres skipped `initdb`, the role kept the old password, and the app
  failed `password authentication failed for user "…"` against its own freshly-minted
  per-tenant credential (operator `sql`, which connects via the superuser credential,
  kept working — the tell). It also meant two `Single` tenants on one node collided on a
  single volume. A non-default `Single` workload's volume is now keyed to its own
  workload, giving each tenant an isolated directory; a live capability gate proves a
  per-tenant container authenticates on its own fresh volume.
- **Deleting a function now unregisters it completely.** `delete_function` removed only
  the function's metadata pointer, orphaning its versions, aliases, triggers,
  invocations, and metering under `project/<proj>/functions/<name>/…` — so a project
  could still report itself non-empty after every function had been "deleted". It now
  sweeps the entire per-function subtree (and only that function's — a sibling whose name
  is a prefix is left alone).
- **A refused project delete now says what is left.** `DELETE /api/projects/{proj}`
  without `--force` still fails closed while the project owns resources, but the `409`
  now enumerates what remains — grouped by resource family, with names — instead of a
  bare "not empty", so you know what to delete first (or to reach for `--force`).

### Upgrade notes
- The default **single-tenant** managed DB keeps the `"data"` volume — **no change, no
  data loss** on upgrade.
- A **non-default** managed `Single` DB (one under a non-`default` project, e.g.
  `tenant_scope = project` with the app under its own project) **re-provisions on a fresh
  isolated volume** on v0.3.11; its old shared `"data"` directory is orphaned, not
  migrated (it was almost certainly failing auth on v0.3.10 anyway). If that directory
  holds data you need, before upgrading move it to the tenant's workload-keyed name —
  `mv <data_dir>/compute/volumes/data <data_dir>/compute/volumes/<workload>` (find
  `<workload>` via `boatramp compute ls`) — or dump/restore into the re-provisioned DB.
  Reclaiming a decommissioned tenant's orphaned volume is now `boatramp compute volume rm
  <workload>` (after `compute rm`-ing the workload), and `project rm --force` removes a
  project's volumes as part of its cascade.

## [0.3.10] - 2026-09-01

### Added
- **Per-tenant managed databases.** A managed `handlers.bindings.sql.databases` entry now
  isolates each tenant into its own database, configured by two knobs on the binding:
  `tenant: single | shared` (default `single`) × `tenant_scope: project | site` (default
  `project`). `shared` runs one server and gives each tenant its own database + login role
  (Postgres `REVOKE CONNECT … FROM PUBLIC` + a per-role grant; MySQL a per-schema grant);
  `single` runs a dedicated server (container) per tenant. Provisioning is
  lazy-idempotent on first resolve, and each tenant gets its **own** sealed credential —
  a tenant's role can never reach another tenant's database (proven by a live
  cross-tenant-denial capability gate). Tenant identifiers are derived injectively (an
  always-appended 128-bit SHA-256 suffix) so no two tenant names can ever collide onto one
  database/role. The default project keeps plain names (a single-tenant install is one
  ordinary database).
- **`rls_session` — inject the tenant into the SQL session for app-level RLS.** With
  `rls_session: true`, boatramp sets `boatramp.project` / `boatramp.site` (Postgres GUC) or
  `@boatramp_project` / `@boatramp_site` (MySQL) to the request's tenant at transaction
  start, so an app's own row-level-security policies can key on `current_setting(...)`. The
  guest `sql` binding **refuses** any statement that would write those reserved keys (via
  `SET`/`set_config`, a dollar-quoted `DO`/routine body, a MySQL comma-assignment or
  `SELECT … INTO @var`, `PREPARE`/`EXECUTE`, or `CREATE/ALTER FUNCTION|PROCEDURE`), so a
  hostile guest can't spoof its tenant — verified live on Postgres 16 and MySQL 8.0 and
  gated in CI.
- **Deprovision managed tenants on project/site delete.** Deleting a project or site now
  tears down its managed tenant. A **Shared + Postgres** tenant is *soft*-deleted (database
  renamed aside, role set `NOLOGIN`, a tombstone recorded) and hard-dropped by a
  leader-gated reaper after a grace window (`BOATRAMP_HANDLERS_SQL_DEPROVISION_GRACE_SECS`,
  default 7 days; `0` = immediate), with a recovery window in between; MySQL and every
  `single` tenant hard-drop immediately (they can't be safely renamed aside). Best-effort
  and guarded so the reserved `default` project is never reaped.
- **A project-scoped internal secret store + `boatramp secrets`.** Operator secrets are
  sealed with the `[secrets]` key envelope (the same one that wraps certificate keys and
  managed-DB credentials) and stored per project. `boatramp secrets set|rotate|ls|rm`
  manages them (`--stdin` / `--file` preferred; the value is sealed server-side, never
  echoed, and never readable back — `ls` returns names + metadata only). Backs
  `POST/GET/DELETE /api/projects/<proj>/secrets`, gated by a new project-scoped
  `Resource::Secrets` admin right (a project admin manages secrets; a publisher only
  references them).
- **Scheme-aware secret references** for a site handler's / a function's `secrets` map:
  `env:NAME` / bare `NAME` reads the serve process env, `boatramp:NAME` reads the internal
  store, and any other `scheme:` is reserved (refused, not misread as an env var). Function
  `secrets` maps are resolved server-side at instantiation and never persisted in the
  manifest — `apply` transmits only references.

### Security
- **Host-env secret references are gated to the single-tenant posture.** A bare / `env:`
  reference reads the *operator's* process environment, so under the **multi-tenant**
  posture (where the config author is an untrusted tenant) it is now **refused,
  fail-closed** — at deploy admission and again at instantiation, the host env is never
  read. Multi-tenant deployments use the project-scoped `boatramp:` store instead. New
  posture knob `allow_env_secret_refs` (env `BOATRAMP_SECURITY_ALLOW_ENV_SECRET_REFS`; off
  under multi-tenant, on under single-tenant/dev).
- The per-tenant-DB and secret surfaces went through an iterated adversarial security
  review; findings (an `rls_session` guard bypass class on both engines, a secret-value
  size bound, an error-string disclosure) were fixed and re-reviewed to a clean pass.

### Removed
- **The `${…}` manifest text-interpolation (`apply --var`) is dropped.** It was fragile
  pre-parse string substitution; per-environment values are handled by env-settable scalars
  today (and a future typed override is planned). Function secret-references — the other
  half of that change — are kept.

## [0.3.9] - 2026-08-31

### Added
- **A managed co-located database boots from its binding alone — the compute workload
  is auto-registered.** A `handlers.bindings.sql.databases` entry with `compute` set and
  no `password_env` used to require separately creating the compute workload (`compute
  set` / `apply`); without it the first query failed with "no healthy replica". The node
  now auto-registers that workload from the databases config when it's absent, so
  declaring the binding (e.g. purely from `[env]`) is enough to run a Postgres. The spec
  comes from a shared builder the container capability gate also exercises, so the shipped
  workload never diverges from the tested one. Non-clobbering (an operator-declared
  workload wins) and idempotent; new env-settable `IMAGE` / `VOLUME_SIZE_MIB` per database.
- **`boatramp sql exec` / `boatramp sql query` — operator SQL to a managed database.**
  The server connects using the database's sealed managed credential (resolved
  server-side — the credential never reaches the client) and runs the SQL: `exec` applies
  a migration **script** (multiple statements via the simple-query protocol, so `CREATE
  EXTENSION` + chained DDL/RLS work) from a file or stdin; `query` runs one statement and
  prints a table or JSON. Admin-scoped. Backs `POST /api/sql/{db}/{exec,query}`.
- **`boatramp compute exec <workload> -- <cmd>` — run a command inside a running
  workload** (docker-exec style), for migrations piped into `psql`, `pg_dump` backups,
  and debugging. The native `container` backend enters the running rootless-userns
  container via `setns` (user-first, pid-last double-fork; stdin/stdout/stderr piped);
  the remote `docker` backend uses the Engine exec API; VM / edge backends report
  unsupported. **Gated by a new `allow_compute_exec` security posture** (off in every
  profile but `dev`; env `BOATRAMP_SECURITY_ALLOW_COMPUTE_EXEC`) since it is arbitrary
  code execution in the workload. The container path is hard-gated in CI (a real
  `setns` command + stdin round-trip on an ephemeral Linux runner).
- **Wildcard DNS-01 TLS configures with no config file.** The listener TLS mode and the
  ACME issuance parameters — previously `serve` flags only — are now env-settable
  (`BOATRAMP_TLS`, `BOATRAMP_ACME_DOMAINS` incl. an explicit `*.example.com` issued via
  DNS-01, `BOATRAMP_ACME_DNS_PROVIDER`, and the rest), so a wildcard cert can be stood up
  purely from a platform's `[env]`. An exact host still wins over a wildcard in both host
  routing and SNI cert selection.

## [0.3.8] - 2026-08-31

### Added
- **Every `serve` config field is settable from the environment — `boatramp.cfg` is no longer
  required, even for a managed co-located database.** Earlier releases made the `compute`,
  `security`, and handler-SQL *scalars* env-settable; this completes the 12-factor story so the
  whole `ServerConfig` and its sub-configs can be configured with `BOATRAMP_*` variables alone,
  layered `env > file > default` (a set variable wins over the file; an unset one defers; a
  section absent from the file is materialised from its defaults when any of its variables is
  set). New coverage:
  - **`[compute]`** — `managed_db_privilege` (`rootless`/`caps`), `docker_endpoint`,
    `docker_volume_mode`, and the kernel trust anchors `kernel_signing_pubkeys` /
    `kernel_allowed_hashes` (comma-separated lists). The trust anchors are security-critical —
    they decide which kernels a `multi-tenant` node will boot — and are documented with the
    caveat that the environment is more visible than a file (it leaks through `/proc/<pid>/environ`).
  - **`handlers.bindings.sql.databases`** — the keyed bring-your-own / managed-compute database
    map, declared as `BOATRAMP_HANDLERS_SQL_DB_<NAME>_<FIELD>`. Member names are discovered from
    the environment (there is no file to enumerate them); the empty-string default database is
    addressed by the reserved `DEFAULT` token. An env-declared database merges over the file's by
    key, per field. This is the path that lets a managed co-located Postgres be configured purely
    from a platform's `[env]`.
  - **`[secrets]`** — the envelope backend, `kek_file` (a path, never key material), and the
    nested Vault config (`addr`/`key`/`token_env`); the Vault token stays indirected by reference.
  - **`[cluster]`** — the section's own fields (`listen`, `root_pubkeys`, `seeds`, `join_token`,
    `store_dir`, and `mesh.*`), distinct from the founding/joining *action* flags that already
    had their own `serve` env-args.

## [0.3.7] - 2026-08-31

### Fixed
- **Co-located compute is turnkey on a fresh host — boatramp creates its bridge itself.** The
  native container and embedded-VMM backends attach each container's veth (and each microVM's
  tap) to a shared bridge (`br-boatramp`), but nothing created it: on a stock image on fly, or a
  bare VM, the backend advertised itself as available and then failed every launch with
  `veth host setup: … No such device`, with no way for the operator to pre-create the bridge (the
  image ships no `ip`). boatramp now creates it at compute-node init when it holds `CAP_NET_ADMIN`
  (the same capability that creates the veths) — via the `SIOCBRADDBR` ioctl plus netlink for the
  gateway address — and **gates the container/VMM backends on it**, so a node that can't make the
  bridge reports those backends unavailable rather than advertising them and failing at launch.
  Also fixes link resolution: a name-filtered `RTM_GETLINK` for a missing link answers `ENODEV`
  (not an empty result), which is now treated as "not found" (previously it hard-errored).

## [0.3.6] - 2026-08-30

### Changed
- **Large and medium plaintext static files are served zero-copy with `sendfile`.** A static
  file over the serving threshold was memory-mapped and written out with `writev`, which — as a
  profile on an AMD EPYC box showed — spent ~43% of CPU in `clear_page_erms`: the kernel
  allocating and zeroing a fresh socket-buffer page for every chunk written (`tcp_sendmsg` →
  `sk_page_frag_refill`). `sendfile` avoids this entirely by queuing references to the file's
  page-cache pages — no send-buffer allocation and no copy, the way nginx/caddy serve static.
  The serving pipeline still decides *what* is served (headers, content-type, caching, security,
  conditional/range); only the body byte-movement changes, and it is byte-identical. On the EPYC
  benchmark box, `static/1m` throughput went from a clear third of the field to a tie at the top
  (parity with nginx and caddy), and medium bodies (≥ ~64 KiB) gained too. TLS, HTTP/2, remote
  storage backends, and small (cached) bodies are unchanged. The crossover threshold is tunable
  with `BOATRAMP_SENDFILE_MIN_KB` (default 64), and the whole path has a `BOATRAMP_SENDFILE=0`
  kill-switch. Linux only; other targets read + write as before.

### Added
- **`serve`'s compute, security, and handler-SQL settings are now environment-settable**, so a
  `boatramp.cfg` file is no longer required to configure them — convenient for 12-factor
  deployments (fly.io / Cloudflare / containers) where dropping a config file on disk is awkward.
  `BOATRAMP_COMPUTE_*`, `BOATRAMP_SECURITY_*` (the profile plus every posture-override knob), and
  `BOATRAMP_HANDLERS_SQL_*` layer over the loaded config with **env-overrides-file** precedence
  (matching the existing `serve` flags); a section absent from the file is materialised from
  defaults when any of its variables is set. The compute kernel trust anchors
  (`kernel_signing_pubkeys` / `kernel_allowed_hashes`) are deliberately kept file-only — they are
  a host-access-gated security boundary. See `docs/reference/env`.

## [0.3.5] - 2026-08-29

### Fixed
- **The native container backend can run a stock OCI image co-located as a managed
  service (e.g. Postgres), for real.** It could stage an image rootfs, but a stack of
  runtime gaps made a real stock image (`pgvector/pgvector:pg16`) fail after boot, so the
  co-located managed-DB path had never actually reached a serving state. The whole path is
  fixed:
  - **Rootless user-namespace ID mapping (default).** The guest's uids `0..65535` map to an
    unprivileged host range (`base..base+65535`, base `100000`); the extracted rootfs and
    each volume dir are ownership-shifted into that range so the guest's namespace-root owns
    the image's root-owned files and non-root image uids (`postgres` 999) map correctly, and
    the worker adopts the mapped namespace-root identity after `unshare` rather than staying
    the unmapped host-root that fails `EOVERFLOW` on the first inode it creates.
  - **Opt-in host-root convergence for single-tenant / trusted use.** `0 → host 0`, so
    in-container root is host root (a stock-Docker-like posture), with no ownership shift.
  - **`/dev` populated to Docker parity** — `null`/`zero`/`full`/`random`/`urandom`/`tty`
    devices, the `fd`/`stdin`/`stdout`/`stderr`/`ptmx`/`core` symlinks, and `shm`/`mqueue`/`pts`.
  - **seccomp allowlist widened** to the syscalls a stock Debian image needs but the
    default-deny filter was rejecting (`EPERM`): the bare `chmod`/`chown`/`lchown` family,
    SysV IPC, POSIX/interval timers, and `sync_file_range`/`msync` — Postgres `initdb` hit
    each in turn.

  Validated end to end on an ephemeral CI runner (not a developer box): a real `pgvector`
  image is pulled daemonless and run under the container backend in **both** id-mapping
  modes, each proving `initdb` + a TCP query + `create extension vector`. This runs as a
  hard gate on every nightly, so the co-located managed-DB path now has standing,
  machine-backed coverage instead of a manual run.

## [0.3.4] - 2026-08-28

### Changed
- **The reverse-proxy data plane no longer runs on hyper.** The upstream leg (the gateway
  upstream path and the absolute-URL proxy) dialed backends over hyper-util's pooled
  `legacy::Client` and streamed the response back as `hyper::body::Incoming`, which copied
  every body chunk through hyper's internal read buffer and drove the connection on a
  background task. It now runs on boatramp's own HTTP/1 client codec plus a native
  keep-alive connection pool: the response body streams straight from the pooled connection
  to the downstream writer with no connection task and no intermediate copy, and the
  connection returns to the pool once drained. Every prior property is preserved — the SSRF
  address pin (now enforced by dialing the verified address directly, with no resolver to
  steer), per-upstream TLS / connect + request timeouts / read-buffer cap, `TCP_NODELAY`,
  and idle reaping — plus a conservative idempotent-bodyless retry on a stale pooled
  connection. On a dedicated 32-core box, the reverse proxy leads the field
  (nginx/caddy/traefik/envoy) on every large-body `proxy` and `tls-proxy` cell (100 KB and
  1 MB). hyper now remains only on the cold WebSocket-upgrade and unix-socket paths, and the
  `hyper-rustls` dependency is dropped. Proxied bodies are byte-identical.

### Fixed
- **Large static files are memory-mapped instead of streamed through `tokio::fs`.** A
  static body over the small-blob cache threshold (256 KB) was streamed off disk with
  `tokio::fs::File`, whose async wrapper copies every chunk through an internal buffer — a
  profile of a 1 MB file showed ~15% of CPU in that copy alone, and the body went out
  chunked. The local-file backend now memory-maps the (immutable, content-addressed) blob
  and serves it as one borrowed, content-length body: no double-buffer copy, one large
  vectored write. Measured on a 1 MB plaintext static file, throughput rose **~3.5×** on
  the local-file serving path; remote backends (S3/GCS/Azure) and range requests are
  unchanged (they still stream). Byte-identical output. (Note: against the field, large
  plaintext static remains bounded by kernel `sendfile` zero-copy in nginx/caddy — this
  removes boatramp's userspace double-copy but not the userspace write itself.)
- **Reverse proxy: the streamed response body is no longer copied per chunk.** The
  HTTP/1.1 response writer framed each streamed body chunk by allocating a buffer and
  copying the chunk into it (`<hex-size>` + data + CRLF) before handing it to the
  transport — a second, body-sized copy on top of the one unavoidable copy into the TLS
  record buffer. It now writes the size line, the borrowed chunk, and the trailing CRLF as
  a single vectored write (byte-identical framing), removing the copy and the per-chunk
  allocation. A load profile of `tls-proxy` at 100 KB showed that per-chunk `memmove`
  rivaling the AES-GCM encryption itself; the fix measured **+8%** throughput on that cell,
  with small responses and the plaintext proxy path unchanged.

## [0.3.3] - 2026-08-27

### Added
- **First-class CLI for every site-config section.** Aspects that were only settable via
  `apply.cfg` or a raw `curl` to the admin API now have imperative subcommands:
  - `boatramp handlers` — the handler policy: `enable`/`disable` (the gate a
    handler-shipping deploy is checked against), `allow`/`deny` imports, `cache`, and
    `cookie-auth`.
  - `boatramp access waf` — user-agent rules + anomaly scoring.
  - `boatramp compression` — on/off + min-size.
  - `boatramp security-headers` — HTTPS redirect, HSTS, CSP, X-Frame-Options.
  - `boatramp graphql` — the GraphQL admin: `safelist` (persisted operations) and
    `subgraph` federation (SDL / SQL / function) + `supergraph`.
- **Console: a Handlers panel** in the site config editor (enable toggle, import
  allowlist, resource caps), alongside the existing domains / security / access / WAF /
  compression panels.

### Fixed
- **Docs: enabling handlers on a site is now documented.** The handler how-to and the
  first-handler tutorial declared a route and said `sync`, but never mentioned that a
  handler-shipping deployment is refused at activation until the site's `handlers.enabled`
  policy is set (which `sync` doesn't set) — following them hit a 422. Both now include an
  explicit "enable handlers on the site" step, and the GraphQL how-to uses the new
  `boatramp graphql` command instead of `curl`.

## [0.3.2] - 2026-08-27

### Added
- **`allow_guest_self_egress` security posture knob.** A tighter companion to
  `allow_guest_private_egress`: it lets a handler guest's outbound `wasi:http` reach **only
  this instance's own HTTP serve socket** (loopback on the serve port, or the bind address)
  even when private egress is off — so a guest can call its own front door over standard HTTP
  without opening the whole private range. The self-call re-enters the full pipeline (host
  routing, visitor auth, rate-limit, DV), so it reaches only what any anonymous client could,
  and a self-recursion is bounded by a process-nonce-stamped depth cap (a value an external
  client can't forge). **On by default** in every posture; `[security]`-overridable. For
  depth-capped, allowlisted function-to-function calls, the `invoke` binding remains the
  intended path and is unaffected by any egress knob.
- **`allow_guest_private_egress` security posture knob.** A handler guest's outbound
  `wasi:http` has its own SSRF gate, separate from the gateway-upstream gate that
  `allow_site_private_upstreams` controls. That guest gate was previously hardcoded to
  block every non-global address with no way to relax it; it is now governed by this knob
  — off under `multi-tenant` (guests reach only globally-routable hosts), on under
  `single-tenant`/`dev`, and `[security]`-overridable. Lets a trusted-posture deployment
  (or a test) allow guest egress to a private/loopback upstream. A guest calling its own
  site or a sibling function still uses the capability-gated, depth-capped `invoke`
  binding, which is unaffected.

### Changed
- **Site-serving hot-path bypass.** An eligible plain site `GET`/`HEAD` is now dispatched
  straight to the host-routing serve pipeline, skipping the router + middleware
  composition it would otherwise traverse — the router-level analog of the reverse-proxy
  splice fast-path. Active on every serving path: plaintext (behind a TLS-terminating
  edge) and direct-TLS alike (an `Alt-Svc` advertisement is preserved on the bypass when
  an HTTP/3 listener is paired). Measured +35% throughput on a 4-core plaintext static
  benchmark and +37% on H1-over-TLS. Every security check (rate-limit, visitor auth, host
  routing, preview auth, domain-verification gate) still runs, unchanged, inside the shared
  serve pipeline; the bypass is deny-by-default and never intercepts a control-plane,
  preview, `.well-known`, health, MCP, or console request. Purely internal — no
  configuration or behavior change.

## [0.3.1] - 2026-08-26

### Fixed
- **Large static-file serving no longer collapses.** Files above the small-blob cache
  threshold were streamed off disk in `ReaderStream`'s 8 KiB default chunks, and
  `tokio::fs::File` dispatches every read to the blocking thread pool — so a 1 MiB file
  meant ~128 blocking round-trips, and under concurrency that pool serialised and
  throughput cratered (measured ~40× behind nginx on plaintext 1 MiB). Reads now use a
  64 KiB chunk — the measured knee (~2× the throughput of 8 KiB for only ~+24 MB RSS;
  larger chunks add memory for no throughput). On TLS static (where nobody gets kernel
  `sendfile`) BoatRamp now leads nginx and Caddy. Tunable via `BOATRAMP_READ_CHUNK_KB`.
- **HTTP/2 per-stream backpressure hysteresis.** The resume (low-water) threshold is now
  derived as half the pause (high-water) threshold instead of being independent, so a
  hand-lowered high-water can no longer invert the hysteresis and stall a stream (a
  64 KiB high-water against the old fixed 128 KiB low-water collapsed 100 KiB h2
  throughput to ~210 rps).

### Added
- **Serving tuning knobs (env).** `BOATRAMP_READ_CHUNK_KB` (static read chunk) and
  `BOATRAMP_H2_HIGH_WATER_KB` (h2 per-stream send-buffer bound) for throughput-vs-memory
  tuning. Memory-constrained hosts can also cut the h2/TLS resident set ~60% by enabling
  aggressive allocator page-return with
  `_RJEM_MALLOC_CONF=background_thread:true,dirty_decay_ms:0,muzzy_decay_ms:0` (the
  default stays throughput-first; this trades some CPU for RSS).

## [0.3.0] - 2026-08-25

### Changed (BREAKING)
- **The `boatramp:handlers` capability contract is now unversioned, and `sql`/`orm` guests must
  rebuild.** The `sql-types.value` variant gained a `json` case (no-cast `jsonb` writes). Because
  `value` appears in a result position (`query-result`), adding a case is a structural (covariance)
  change: a component built against the old `value` no longer links (wasmtime reports "a matching
  implementation was not found in the linker"). Rebuild any handler/function that imports `sql` or
  `orm` against the 0.3.0 contract. Handlers using only `wasi:*` capabilities are unaffected.
- **Capability versioning is redesigned (`PLAN-capability-contract-versioning-v2`).** A short-lived
  attempt to version the WIT package (`boatramp:handlers@0.2.18`) is reverted: a WIT package version
  is a component-model *linking* identity, and pinning it broke every unversioned consumer guest
  (the export lookup became version-strict) and rejected unversioned imports at deploy. The contract
  is unversioned again and evolves append-only. Host↔guest capability **availability** now lives in a
  `requires` list in the guest's function-manifest (metadata), checked at deploy — never in the ABI.

### Added
- **Capability `requires` admission check.** A function's manifest may declare `requires =
  ["orm-subquery", "streaming", …]` (via `#[handler/function(requires = …)]` in the shim). The host
  advertises the capability features it implements (`boatramp capabilities`) and the activation
  pre-check fails loud, naming the missing feature, when a guest needs one this host build lacks —
  instead of an opaque runtime failure. The deploy pre-check also translates raw wasmtime linker
  errors ("matching implementation not found") into an actionable capability message.
- **A dedicated streaming lane for long-lived response handlers.** A handler that streams its
  response body (`#[handler(stream)]` via the shim — SSE, chunked, agent token streaming) is
  connection-bearing but long-lived, so on the sync request lane each stream would hold a
  fast-request slot for its whole life and be cut at the ~10s sync timeout. Mark such a route
  `streaming = true` in its handler config and the host serves it on a third engine lane with its
  own concurrency budget + a much larger wall-clock (defaults: 15 min, 64 concurrent) — isolated
  from both the fast request pool and the durable async drain, so a burst of streams starves
  neither. Sizable via `[handlers] streaming_max_{timeout_ms,concurrency,fuel}`; defaults to the
  sync ceiling until configured (back-compat). The activation pre-check warns when a streaming
  guest is deployed without `streaming = true`, so the lane isn't silently missed.
- **ORM correlated roll-ups.** A new `related-aggregate` expression renders a filtered aggregate
  over one named table — `(SELECT agg(col) FROM table WHERE <predicate>)` — the correct shape for
  several counts per row (a `LEFT JOIN … GROUP BY` rewrite fans out; multiple `count(DISTINCT …)`
  are unrepresentable). It is the *only* subquery form: a closed aggregate, an identifier-validated
  table + column-or-`*`, and a bound-parameter predicate — no arbitrary nested `FROM`, so nothing
  free-form reaches SQL and it stays mechanically scopable. The cross-arena reference (the roll-up
  is an expr whose filter indexes the predicate arena, whose comparisons index the expr arena) is
  kept acyclic by an expr upper-bound: a roll-up's filter — and everything it transitively reaches —
  must sit strictly below the roll-up, so a guest can never build a cycle that would hang the host.
  Gated behind an off-by-default `orm-subquery` cargo feature (it is a guest-declared nested-`FROM`
  access path, so an operator can build a host that refuses it); the shipped binary enables it.
- **ORM pgvector distance (Postgres).** `Expr::Distance` (cosine `<=>` / L2 `<->`) and
  `Expr::VectorLiteral` (a validated bracketed float list, bound and rendered `?N::vector`) support
  nearest-neighbour search in a select list or `ORDER BY`. The metric operators are compiler
  constants and the vector binds as a parameter, so nothing is interpolated. Postgres-only — SQLite
  and MySQL fail closed with a clear error, since there is no correct portable fallback.
- **A `json` SQL value.** `SqlValue::Json` lets a handler (raw `sql` or the ORM) bind a JSON
  document straight into a `jsonb`/`json` column with no `::jsonb` cast — the host binds it with the
  right column type per engine; reads come back as text.
- **Capability-contract model.** The `boatramp:handlers` WIT package is deliberately **unversioned**:
  a component-model version is a *structural linking identity*, not a capability advertisement, so
  conflating the two (an earlier `@0.2.18` attempt) broke unversioned guests without buying safety.
  Capability *availability* instead lives in the guest's manifest `requires` (metadata), checked at
  deploy (see the admission entry above). Evolution within the contract is **append-only**, enforced
  by a drift guard on the shared `sql-types.value` variant and by a guard that freezes the package
  as unversioned (the host consumes one guest export, `messaging-handler`, via a version-strict
  lookup — versioning it would break every deployed consumer, so it stays unversioned until a
  version-window resolver exists). `boatramp capabilities` (human or `--json`) prints the host's
  surface: declarable capability imports and the capability **features** a guest may `require`, each
  tagged **stable** or **experimental** (a present-tense honesty signal — e.g. `orm-subquery` and
  `orm-vector` are experimental — and the seam a future deprecation clock extends). `boatramp
  capabilities check <component.wasm>` is the shift-left form: it scans a component's `requires` and
  exits non-zero if this build can't satisfy them, so a guest author can gate CI on "my function
  still fits the boatramp version I target." The `orm` and `graphql` capabilities are first-class in
  the import allow-list, so a handler can declare (and be gated on) them.

### Fixed
- **Postgres `NULL` into a non-text column.** A bound `NULL` on the external-Postgres (`sqlx`) path
  was typed as text, so `INSERT`ing `NULL` into a non-text column (int, bool, `jsonb`, …) could be
  rejected by the server's type check. `NULL` now binds as an unspecified type (OID 0), so the
  column's own type applies. The managed libsql path was already untyped and unaffected.
- **Deploy errors name the offending route.** A handler validation failure now reports the route
  (method + path) that failed, not just the component, so a multi-route deploy points at the
  problem.

## [0.2.17] - 2026-08-23

### Added
- **Typed ORM query interface for handlers (`boatramp:handlers/orm`).** A handler that is
  granted `sql` can build queries as a typed tree instead of writing SQL strings — and via the
  shim, as a fluent chain (`db.query(t).select([...]).filter(and([col("x").eq(v), or([...])]))
  .group_by([...]).having(..).order_by_desc(..).limit(n).run()`). The surface covers
  **nested `AND`/`OR`/`NOT`** predicates, scalar **expressions** (arithmetic via `+ - * / %`, a
  portable function set — `lower`/`upper`/`length`/`trim`/`abs`/`round`/`coalesce`/`now`, and
  aggregates over expressions), **joins with aliases** and predicate `ON` conditions,
  `GROUP BY`/`HAVING`, `BETWEEN`/`IN`/`NOT IN`/`LIKE`/case-insensitive `LIKE`/`IS NULL`,
  `RETURNING`, upserts, and **JSON key-path extraction** rendered per-engine (`json_extract` on
  SQLite/MySQL, `#>>` on Postgres). The host compiles it to parameterised SQL (every identifier
  validated, every value bound as a placeholder, function names a closed enum — there is no
  string interpolation, so a guest cannot construct an injection), for the target backend's
  dialect, on the same per-invocation transaction as the raw `sql` binding. An optional row-
  `scope` is folded into every `WHERE`/`INSERT` for in-project sub-tenant isolation, and an
  unbounded `update` (empty filter, no scope) is refused. Database-per-project isolation is
  unchanged — `open(name)` still selects one of the site's granted databases. The recursive
  tree crosses the WIT boundary as a validated index-arena (a malformed/cyclic arena from the
  guest is rejected, not trusted). The compiler lives in `boatramp-core` (`orm`) — reused
  rather than re-deriving the GraphQL data-connector's SQL builder, which is GraphQL-AST coupled
  and layered above handlers. Subqueries/CTEs/window functions remain on the raw `sql` escape
  hatch.

## [0.2.16] - 2026-08-22

### Removed
- **The kernel `splice()`/kTLS zero-copy reverse-proxy body path is removed** — after
  building a first-party, musl-safe implementation and benchmarking it in **both** HTTP/2
  and HTTP/1.1, it earns nothing and is retired. On `tls-proxy-h2-100k` the userspace
  multiplexed driver runs ~56–63k req/s (beating Envoy) while the h2 kTLS+splice path
  *collapses* under concurrency (splice serializes what the mux batches into copy-free
  vectored writes). On `tls-proxy-h1-100k` — kTLS's *most favorable* case (one contiguous
  body, no multiplexing) — kTLS+splice was the **slowest** contestant (~42–58k), below both
  the userspace path (~57–69k, which itself **beats nginx** by ~20–25%) and nginx, because
  userspace rustls (aws-lc-rs, AES-NI) encrypts faster than kernel kTLS and splice's
  syscall + pipe-hop overhead exceeds a cache-friendly copy. This matches Envoy's own
  rejection of kTLS. Gone with it: the first-party kTLS handoff, the `Wire::Socket` splice
  socket, the `Body::Splice` variant, and the kTLS/splice examples. **`boatramp-http` is now
  platform-uniform** — no kTLS, no `splice`, no target-gated dependencies — so it builds and
  behaves identically on glibc and musl (production TLS serving was always the userspace
  multiplexed driver; nothing user-visible changes).

## [0.2.15] - 2026-08-21

### Changed
- **The HTTP serving path is now boatramp's own stack (`boatramp-http`); hyper leaves the
  serving side.** Every listener — plaintext, TLS, cluster, ACME `acme-tls/1` — now serves each
  accepted connection through `boatramp_http::serve_connection`, a unified dispatcher that sniffs
  the connection preface and routes it to a hand-rolled **HTTP/1.1 codec** or a concurrent,
  multiplexed **HTTP/2 driver** (reader + per-stream handler + writer tasks, two-tier flow
  control). HTTP/1.1 `Upgrade` (including WebSocket) and HTTP/2 are handled natively; hyper is no
  longer in the accept path. It stays as the reverse-proxy **client**, the wasi outbound client,
  and the local function-invoke server. The motivation is control the framework hid — vectored
  writes to rustls, a kernel-`splice()` body seam, and per-request allocation — not a rewrite for
  its own sake, and the cutover is behaviour-preserving: the same routing, TLS (ALPN-based
  h2/h1 selection), and control-plane surface as before.
- **Conformance is a hard gate, not a hope.** The HTTP/2 driver is built red→green against
  **h2spec** (RFC 7540 + RFC 7541), a **differential oracle** (identical request streams replayed
  through this server and a reference `hyper`/`h2` server, asserting byte-identical responses), and
  **`cargo-fuzz`** on the frame + HPACK parsers (panic-free, hang-free, no desync). The production
  (mux) driver runs h2spec at **144 passed / 1 skipped / 0 failed** — the lone skip (driving a
  stream's flow-control window negative via SETTINGS) is a case h2spec declines to run against a
  server that completes responses promptly. Building this surfaced and fixed real bugs: a graceful
  connection close (clean `FIN`, never a `RST` that h2spec §3.5/§3.8 rejects), advertising and
  enforcing the 256 `SETTINGS_MAX_CONCURRENT_STREAMS` cap, dropping connection-specific response
  headers at the codec (§8.1.2.2), and CONTINUATION-flood / Rapid-Reset mitigations.
- **On the fair 5-way benchmark the own-stack proxy matches or beats Envoy on HTTP/2-over-TLS.**
  Core-pinned on the Linux rig, the 100 KB TLS reverse-proxy cell (`tls-proxy-h2-100k`) runs at
  **~47k req/s c64, ~43k c128, ~37k c256 — level with Envoy at c64, ahead at c128, level at c256**,
  with byte-identical response bodies (md5-checked against the upstream). A regression found during
  the cutover — `Rewind` broke vectored writes on the TLS path, costing ~25–30% — was fixed by
  routing TLS by ALPN and bypassing the sniff.

### Added
- **`boatramp-http` is now a published workspace crate with its own first-party HPACK codec
  (RFC 7541).** The HTTP serving stack ships as a real crate on crates.io rather than an internal
  path dependency. Its HPACK implementation — static + dynamic tables, Huffman coding,
  integer/string coding, fail-closed decoding (any malformed field is a connection
  `COMPRESSION_ERROR`) — is boatramp's own code with **no external HPACK dependency and no
  `[patch]`**, replacing the earlier forked `fluke-hpack`. The performance property that motivated
  the fork is preserved directly: the Huffman decode table is a flat trie built **once** via
  `OnceLock` and shared process-wide, instead of rebuilt per header string; the owned codec holds
  the ~9% HPACK throughput win to within benchmark noise.
- **First-party kTLS handoff (Linux), replacing the `ktls` crate.** The kernel-TLS setup for the
  zero-copy `splice()` reverse-proxy body path is now boatramp's own code (`h2::ktls`): drain the
  rustls handshake at a record boundary, extract the negotiated traffic secrets, and `setsockopt`
  the kernel TLS ULP (TX+RX) for the AES-GCM / ChaCha20-Poly1305 suites. The `ktls` crate could not
  build for the musl static images (it constructs `cmsghdr`/`msghdr` with struct literals that omit
  musl's private fields); the first-party handoff is plain `#[repr(C)]` structs + `setsockopt` and
  compiles identically on glibc and musl — and needs no control-message read path, since boatramp
  reads kTLS records with a plain `recv()`. Production TLS serving continues to use the userspace
  multiplexed driver (which leads Envoy on the benchmark); kTLS+`splice` is retained as a validated,
  owned primitive whose most favorable case (HTTP/1.1 large-body TLS proxying) is future work.

## [0.2.14] - 2026-08-20

### Added
- **Kernel `splice()` fast-path for plaintext HTTP/1.1 reverse-proxy responses (Linux).** When both
  legs are plaintext HTTP/1.1 and the response is passed through unchanged, the proxy now moves the
  body **kernel-to-kernel** (socket → pipe → socket) with no userspace copy — the technique
  nginx/HAProxy use for the large-body proxy path. On the fair 5-way benchmark this takes the 100 KB
  plaintext reverse-proxy cell from ~61k to **~85k req/s at concurrency 256 — ahead of both Envoy
  (~68k) and nginx (~71k)**, i.e. 1st in the field. It is **on by default and transparent**: each new
  connection is peeked (non-consuming) and only intercepted when the normal serving pipeline would
  reverse-proxy it to a single plaintext-HTTP gateway upstream — the decision reuses the pipeline's
  own routing functions, so it can't diverge. Anything else (TLS, HTTP/2, redirects, handlers, SSE,
  static files, control-plane/API routes, sites with access rules or trusted proxies, multi-backend /
  compute / HTTPS upstreams, non-GET/HEAD, request bodies) is served by the unchanged path, and a
  keep-alive connection that later carries a non-spliceable request hands off cleanly (nothing is
  dropped). Upstream faults fail safe: a truncated body or reset closes the client connection instead
  of hanging (regression-tested under network fault injection), and the SSRF address pin still applies.

### Changed
- **Reverse-proxy per-request overhead cut sharply — small-response proxy throughput now leads Envoy.**
  Profiling the proxy hot path under load (256-concurrency, core-pinned, on a real Linux release
  build) found four per-request costs a bare proxy does not pay, and eliminated each:
  - Resolving the request `Host` to a site walked the KV domain index on **every request**, and the
    negative lookups — a `Host` with no custom domain that falls through to the default site, the
    common case — were never cached, so each request re-read the LSM store up the whole label chain
    (~14 % of on-CPU time under proxy load). `Host`→site resolution is now memoized (hits *and*
    misses) behind a generation the domain index bumps on any change, so a re-pointed or removed host
    is never served from a stale entry (the host-hijack guard stays exact).
  - Each gateway-proxied request re-parsed the upstream URL and re-resolved its address. The parsed
    URL and pinned address are now cached per upstream target (15 s re-resolution TTL); the SSRF
    address gate still re-checks the pinned address on every request, so caching never relaxes it.
  - The per-request store handle (`State<DeployStore>`) cloned one atomic refcount per field; it is
    now a single `Arc`.
  - The router layered every request extension on the whole app, so the serving route axum clones on
    each request carried all of them; the control-plane-only extensions now sit on the API sub-router
    and stay off the hot serving route, shortening that per-request clone.

  Together, on the fair 5-way benchmark (vs nginx / Caddy / Traefik / Envoy, core-pinned, musl +
  jemalloc build) these lift small-response reverse-proxy throughput **~33–47 %** and put BoatRamp
  **ahead of Envoy on every 1 KB proxy cell** at concurrency 256 — HTTP/1.1 107k→157k req/s (Envoy
  153k), HTTPS/1.1 99k→139k (Envoy 131k), HTTP/2-over-TLS 88k→117k (Envoy 111k) — behind only nginx.
  Large-response (100 KB) cells, bounded by body copying rather than per-request overhead, improve
  ~6–16 % and trail Envoy by under ~10 %. No behaviour change.

## [0.2.13] - 2026-08-19

### Changed
- **The reverse-proxy data plane is rebuilt on raw hyper (`hyper-util`) instead of reqwest.** This
  exposes tuning reqwest hides and streams the upstream response straight through with no intermediate
  copy: large-response proxying is **2–3× faster**, and proxy-path memory drops sharply. Capping the
  per-connection upstream read buffer — the dominant proxy-path allocation, profiled at ~500 MB on a
  256-concurrency 100 KB HTTP/2-over-TLS proxy — to 32 KiB took that cell from **~429 MB to ~177 MB
  resident (2.4×) with throughput unchanged**. Behaviour is preserved (connect/request timeouts,
  `tls_insecure` opt-in, and all forwarded-header handling); the proxy no longer follows upstream
  redirects (see Security).
- **Static and hot-path serving allocate far less per request.** The parsed `SiteConfig` and small
  static blob bodies are now served from immutable content-hash caches instead of being re-parsed and
  re-streamed off disk on every request, and the access-log middleware skips its per-request string
  formatting and body-counting when the access log is filtered out. Small-object static throughput
  rose ~90 %.

### Added
- **Per-upstream `read_buffer_bytes` gateway override** (`gateway upstream add --read-buffer-bytes`).
  Tunes the upstream read buffer's memory-versus-throughput tradeoff per upstream (default 32 KiB):
  raise it for large responses at low concurrency, lower it for high fan-out on a memory-tight node.

### Security
- **The reverse proxy no longer follows upstream redirects.** The previous reqwest-based client
  followed up to 10 redirects by default, and a redirect to a different host was resolved *without*
  the SSRF checks that validate and address-pin the initial target — so an upstream could redirect the
  proxy to an internal address. The proxy now hands the upstream's 3xx back to the client unchanged,
  and the pinned connector can only ever dial the pre-verified address.

## [0.2.12] - 2026-08-18

### Fixed
- **~40 ms of latency removed from every small keep-alive response (`TCP_NODELAY`).** The server
  never disabled Nagle's algorithm, so on keep-alive connections — essentially all real traffic —
  small HTTP responses stalled on a fixed ~40 ms delayed-ACK each. This is the production hot path:
  on Fly and Cloudflare the platform terminates TLS and forwards **plaintext** HTTP to the app over
  persistent connections. Setting `TCP_NODELAY` on accepted connections (at both the main server and
  the compute SQL shim) cut small-response latency from p50 41 ms to 2.4 ms and raised throughput
  ~15× in a loopback benchmark (4.9k → 72k rps).

### Changed
- **The container images are now a fully-static musl binary with jemalloc** — ~49 MB compressed
  (down from ~71 MB), with **zero** dynamic dependencies (no glibc, no loader closure — the image is
  just the binary and CA certs). musl's own allocator scales poorly under concurrency (benchmarked
  ~14× slower than jemalloc for a concurrent server), so the image build enables jemalloc; the result
  matches or beats the glibc build's throughput and tail latency. The bare-host release binaries and
  `packages.default` stay glibc.

### Added
- Opt-in, mutually-exclusive **`jemalloc` / `mimalloc` build features** that install the corresponding
  global allocator (non-default — the default build keeps the system allocator). The static musl
  image build uses `jemalloc`; on glibc the effect is small (~+5–6 % throughput at ~2× RSS).

## [0.2.11] - 2026-08-17

### Changed
- **Container images are ~4× smaller.** The stripped release binary retained a dead store-path
  reference to the Rust toolchain, which pinned the *entire* toolchain closure (rustc, the Rust docs,
  gcc, and the std libraries — ~1.6 GiB) into every published image even though nothing there ever
  runs it. Scrubbing the dead reference at build time drops the toolchain from the runtime closure,
  cutting the base and Cloudflare container images from ~640 MB to ~150 MB (compressed) — faster pulls
  and cold starts. The shipped binary is unchanged.

## [0.2.10] - 2026-08-17

### Added
- **Message-queue fabric — a project topic bus with durable consumer groups.** Internal function
  flows can now be connected through a message queue instead of only direct invocation. A shared,
  **project-scoped topic bus** (the `bus:<topic>` selector) carries events between a project's sites,
  functions, and handlers. A consumer subscribes as either the competing-consumer **work queue** (the
  default group — one of the site's consumers processes each message, with lease/redelivery and a
  dead-letter after `max_attempts`) or a named **durable consumer group** (fan-out — every group
  receives *every* message on the topic independently, with its own cursor, retry, and dead-letter).
  Groups are declared from a consumer/trigger in config (`group` + `start`). A **verified inbound
  webhook** (`POST /_webhooks/<name>`, HMAC-SHA256 over a host-held secret) is an external edge: a
  verified request publishes its body onto the bus (`webhook_publish`) with no component run, or
  invokes the function — wired through the CLI + `boatramp apply`. Consumer components are validated
  against the `messaging-handler` world at activation (fail-closed). The fan-out is a single **offset
  log** with compact per-group state (bounded range-scan claim), and it runs on both single-node
  (`LogMessaging`) and the cluster (`RaftMessaging`, applied through the Raft state machine).
- **Native Cloudflare Containers deploy** (`boatramp cloudflare`). Deploys boatramp to Cloudflare
  over the CF REST API directly — no wrangler, nothing generated for the operator to run (the same
  one-token, env-provided model as the S3/GCS/Azure backends): it ensures the R2 bucket + D1 database,
  uploads a self-contained edge Worker (a `BoatrampNode` container Durable Object that starts the
  container and proxies to boatramp's HTTP port, plus a cache coordinator), and creates the container
  application. Validated end-to-end live: `/healthz` and an authenticated control-plane read+write
  round-trip through the edge → DO → container → `boatramp serve`. `--dry-run` previews the plan;
  `--emit-artifacts` writes reference files. Control-plane auth is required on the container (a root
  key is generated + printed once if `--auth-root-private-key` / `BOATRAMP_AUTH_ROOT_PRIVATE_KEY`
  isn't set); `--container-env KEY=VALUE` passes extra env (e.g. a handler's webhook secret) to the
  container.
- **Durable Cloudflare state in R2.** The Cloudflare container keeps all durable state in R2 — blobs
  over the S3-compatible API, and the control-plane metadata as a SlateDB store on the same bucket —
  so a scale-to-zero instance keeps its state across a stop (the image's `/data` now holds only
  ephemeral caches). The R2 S3 credentials are derived from the account API token (access-key-id =
  token id, secret = SHA-256 of the token value), so there's no separate R2 token to provision, the
  container never holds the raw Cloudflare token, and the token needs only its existing R2 scope (no
  Workers KV scope).
- **SlateDB control-plane KV on an S3/R2 object store** (`--kv-s3` / `BOATRAMP_KV_S3`, prefix via
  `--kv-s3-prefix` / `BOATRAMP_KV_S3_PREFIX`). Runs the durable control-plane KV on the `--blobs s3`
  bucket instead of local disk — strongly consistent (SlateDB single-writer manifest fencing), for a
  container with no persistent volume. `--blobs` and `--kv` are now env-configurable (`BOATRAMP_BLOBS`
  / `BOATRAMP_KV`).

### Changed
- **Cloudflare runs a single durable instance, not a multi-node cluster.** A multi-node Raft quorum
  can't run on Cloudflare Containers (they scale to zero and have no container-to-container
  networking, so a majority of voting peers can't stay simultaneously running and exchange low-latency
  RPCs); `boatramp cloudflare` deploys `--quorum 1` only, and the durable single-writer (state in R2)
  is the Cloudflare architecture. Multi-node Raft remains the self-hosted / VM / orchestrator story.

## [0.2.9] - 2026-08-16

### Added
- **Long-running background jobs get their own timeout + concurrency lane.** The wasm handler
  engine had a single wall-clock ceiling (10s) that clamped *every* invocation, so a function or
  route that declared a longer `timeout_ms` for a legitimately long durable job — an LLM
  generation, a batch transform run via `--async`, a workflow step, a cron/queue/blob trigger, a
  messaging consumer — was silently clamped back to 10s, with no way to run longer. The engine now
  keeps **two** ceilings: a tight **sync** ceiling for connection-bearing requests (a site handler
  or synchronous invoke — a client, proxy, and the shared request pool block while it runs;
  `handlers.sync_max_timeout_ms`, default 10s) and a much larger **async** ceiling for the durable
  drain (`handlers.async_max_timeout_ms`, default 15 min) on its **own concurrency budget**
  (`handlers.async_max_concurrency`, default 8), so a long background job runs to completion — its
  declared `timeout_ms` honored up to the async ceiling — without ever starving live site traffic.
  New knobs `handlers.async_max_fuel` (a CPU bound to pair with the larger wall-clock window) and
  `handlers.outbound_timeout_ms` (bound a hung upstream `wasi:http` call on its own terms). Defaults
  preserve prior behavior byte-for-byte for anything that didn't declare a longer timeout.

### Changed
- **The async invocation drain runs off the scheduler tick and is crash-safe.** It previously ran
  each queued invocation inline on the 500ms tick, so a single long job stalled all crons, other
  drains, and workflow progress. The drain now **claims** an invocation (persisting a lease) and
  **spawns** the run, bounded by the async concurrency budget. A claim carries a lease sized to the
  async ceiling: if the node dies mid-run, a later drain (this node after restart, or a new leader)
  reclaims the invocation once the lease elapses and retries it — a background job is never silently
  lost. Work that needs longer than one async ceiling should be a workflow (one bounded invocation
  per step).

## [0.2.8] - 2026-08-14

### Added
- **Per-site guest-log capture opt-out** (`handlers.disable_log_capture`). Capture stays on by
  default (served via the logs endpoint + SSE tail, mirrored to `serve.log`); set it `true` to
  discard a site's guest `stdout`/`stderr` + `wasi:logging` — e.g. when output may carry
  secrets/PII.
- **Named SQL bindings for least-privilege tenant isolation.** A handler (or function) could open
  only the single default (`""`) database, so a multi-tenant app had to run its product queries
  and its privileged cross-tenant reads over **one** connection — a broad role that defeats
  Postgres `FORCE ROW LEVEL SECURITY`. A deploy can now grant **named** databases: `sql:<name>`
  grants a specific database and `sql:*` grants every named database the site exposes, each its
  own connection + credential (so `product` can be an RLS-enforced role and `privileged` a
  separate role). The site's `allow_imports` enumerates the names it exposes and is the hard
  ceiling; a handler is granted a name only if it requests it (explicitly or via `sql:*`) **and**
  the site exposes it — so a least-privilege handler that asks only for `sql:product` never
  receives the `privileged` backend, and a name a handler wasn't granted fails closed. The bare
  `sql` (the default database) is unchanged. Named previews route through the provider's
  `preview_database` (honoring `allow_preview`), and one broken database no longer fails a request
  that doesn't touch it.

### Performance
- **The federation gateway memoizes the composed supergraph + query plans per project.** It
  re-listed the registry, re-parsed every subgraph's SDL, and re-planned the operation on every
  request (the edge `/graphql` and every in-process `graphql::run`) — an agent turn of N tool
  calls paid N× that for a graph that only changes on deploy. Both paths now serve a cached,
  composed supergraph + plan keyed on a per-project composition version (bumped on every registry
  mutation), so a repeated operation costs a single version check.

### Fixed
- **Guest logs are now discoverable in `serve.log` and correlate with their request.** Guest
  stdout/stderr were captured to a per-site store but never reached `serve.log`, and structured
  `wasi:logging` was advertised as importable yet had no host implementation (a guest importing it
  failed to instantiate). Captured lines now also emit to the `boatramp::guest` tracing target;
  `wasi:logging/logging` is implemented (level-preserving); and each captured line + the
  `boatramp::access` line share a request id (an inbound `X-Request-Id` is honored).
- **The federation gateway no longer silently discards subgraph errors.** `graphql_gateway::execute`
  assembled only `data` and dropped every fetch's `errors`, so a subgraph returning a spec-correct
  `{ "data": null, "errors": [...] }` (a denied field, a failed non-null field, a backend error)
  reached the client as a bare `{ "data": null }` — the real message ("FORBIDDEN", validation
  detail, etc.) lost, and denied vs. error vs. legitimately-null indistinguishable. The gateway now
  accumulates the `errors` array from every fetch (root and `_entities`), prefixes each error's
  `path` with the fetch's response path, and returns `{ data, errors }` (a fully-successful query is
  unchanged — no `errors` key). A partial failure now returns the healthy subgraphs' data plus the
  failing one's error instead of a total wipe; an error-only infra response is no longer merged into
  `data`. Per GraphQL error propagation, a query that fully errors (nothing resolves) returns
  `data: null` rather than an empty `{}` — a fully-errored non-nullable root field nulls `data`.
- **`boatramp operator crds` / `operator manifests` emitted invalid CRD YAML for numeric
  defaults.** A transitive dependency enables serde_json's `arbitrary_precision` feature, under
  which a `serde_json::Value::Number` (a CRD schema `default`, e.g. `BoatRampCluster.replicas`'s
  `3`) serialized through serde_yaml as an internal `$serde_json::private::Number` newtype instead
  of a plain scalar — so a generated CRD carried `default: {$serde_json::private::Number: '3'}`,
  which Kubernetes rejects. The emitter now round-trips object → JSON → YAML (JSON is a YAML
  subset), recovering clean scalars. A new test also guards the Helm chart's checked-in CRDs
  (`charts/boatramp-operator/crds/`) against drift from the Rust CRD types.
- **Cookie session auth no longer CSRF-rejects a site's own same-origin browser requests.** The
  origin check now treats a request whose `Origin`/`Referer` authority equals its own `Host` as
  same-origin and always allows it (definitionally CSRF-safe — a cross-site attacker's browser
  sends *their* origin, never the target's `Host`). `handlers.cookie_auth.allowed_origins` is now
  purely the **additional cross-origin** allowlist, so an empty list means **same-origin only**
  rather than "reject every browser `fetch`". Previously an SPA calling its own `/graphql` (which
  the browser sends with an `Origin` header) got a `403` unless its exact origin was listed. No
  configuration change is needed for the common single-origin case.

## [0.2.7]

### Changed
- **GraphQL parsing moved to `async-graphql-parser`; the unmaintained `graphql-parser` 0.4 is
  gone.** Every GraphQL parse site — the edge query-guard, subscription detection, federation
  composition + query planning, and the GraphQL→SQL data connector — now uses the same parser
  async-graphql itself uses, so boatramp parses exactly what a real subgraph emits. This
  natively accepts the federation-v2 `extend schema @link(...)` SDL that the old parser
  rejected, so the schema-preamble workaround shipped in 0.2.5 is removed. Behavior-preserving
  (a `handlers`-feature internal change); no configuration or API change.

## [0.2.6]

### Fixed
- **Federated GraphQL mutations now execute (and carry their arguments).** A mutation sent
  through the federation gateway (or run in-process via the guest `graphql` capability) was
  dispatched to its subgraph as an **anonymous query** — so the subgraph parsed `{ field(…) }`,
  couldn't find the field (which lives on `Mutation`), and the resolver never ran (`data: null`).
  The planner also rebuilt each fetch from the field **name only**, dropping every argument, and
  the executor forwarded no variables. A Mutation root fetch is now a `mutation`; field arguments
  are serialized (variable references, enums, lists, and input objects included); each fetch
  declares exactly the variables it uses; and the operation's variables are forwarded to the
  subgraph (merged with `representations` for `_entities` fetches). Queries were unaffected (and
  stayed green because the tests used argument-less fields). Affected every federated mutation —
  login/token exchange, writes, and agent tool calls.

## [0.2.5]

### Added
- **GraphQL from your database (`[handlers.graphql.data]`).** A site can serve a GraphQL API
  generated from its managed database — **no resolver code**. boatramp introspects the schema,
  generates the object types plus a read surface (`<table>`, `<table>_by_pk`,
  `where`/`order_by`/`limit`/`offset`, and foreign-key **relationship** fields), and answers
  each query by compiling it to **one parameterized SQL statement** — relationships become
  correlated JSON subqueries, so a nested query is one round-trip with no N+1. It stays a
  *compiler*, not an execution engine: a query it can't lower is rejected, never run partially;
  the database executes. Exposure is **deny-by-default** and **fail-closed** — only the tables
  and columns the policy names are visible, and a per-table row filter bound to the
  host-asserted `project` claim isolates tenants at **every depth** (including inside a
  relationship), a missing claim denying rather than widening. A `row_filter` can also bind a
  claim from a **verified application bearer token** (`claims_from_token` — the app's own IdP
  by issuer + JWKS, verified sig/`iss`/`exp`/`kid` with the algorithm pinned to the key), which
  unlocks **multi-tenant-within-one-project** SaaS (many tenants as rows, isolated by an app
  claim like `tid`); a missing/invalid token contributes no claim (so the filter denies), and a
  token can never override the host-asserted `project`. Every value is a bound parameter
  (injection-safe) and every identifier comes only from the introspected, exposed schema.
  **Mutations** (`insert`/`update`/`delete`) are opt-in (`mutations: true`), run in a
  transaction, force the row filter onto every write, and refuse an unbounded update/delete.
  A field can also be **resolved by a wasm function** instead of a column (a per-field resolver
  map), filled by one batched invoke — GraphQL→SQL and GraphQL→Wasi blended at field grain. And
  a SQL source can be a **federation subgraph** — registered with
  `PUT /api/projects/{proj}/graphql/subgraphs/{name}/sql` (boatramp introspects the database and
  generates the `@key` SDL; no hand-written SDL), composing with wasm subgraphs in one supergraph
  where the gateway routes each fetch to its backend and the SQL subgraph resolves both root and
  `_entities` fetches. Composes *beneath* the existing GraphQL edge (guard, persisted queries,
  cache) and beside the wasm-resolver model. Off by default; libsql today. Validated end-to-end
  against real libsql (reads, nested relationships with depth isolation, delegation, SQL+wasm
  federation with subgraph registration, mutations, and app-token tenant isolation at the root,
  through a relationship, and on a write).
- **Edge response cache for handlers (`[handlers.cache]`).** A site can opt into a
  host-level cache that serves a cacheable `GET`/`HEAD` response **without
  re-instantiating the handler** — the execution analogue of the existing compile cache.
  A response is stored only when it explicitly opts in via `Cache-Control: max-age`/
  `s-maxage` and its size is known (`Content-Length`) and within `max_entry_bytes`;
  it is **never** cached when private (`no-store`/`private`/`no-cache`, a `Set-Cookie`,
  `Vary: *`, or an `Authorization` request without `public`/`s-maxage`). Entries are
  keyed by the request's project-qualified scope (so two tenants never collide), honor
  `Vary`, and expire by TTL (clamped to `max_ttl_secs`, lazily evicted on read). Backed
  by the site's KV store; disabled by default. Foundation for GraphQL persisted-query
  caching.
- **`wss`/`https` WebSocket upstreams for the gateway.** The gateway's WebSocket /
  HTTP-upgrade tunnelling now completes a TLS handshake to `https`/`wss` upstreams —
  previously only `http`/`ws`/`unix:` were wired. So a private service reached over TLS
  (e.g. a compute-workload GraphQL server that speaks `graphql-ws`) can be proxied through
  the edge. Server-auth uses the platform's webpki roots against the resolved upstream
  host, pinned to the posture-validated address (the same SSRF guard as the plaintext
  path); the `ring` crypto provider is pinned explicitly.
- **`boatramp compose`: fuse WebAssembly components into one handler.** Author resolvers
  or middleware as separate, WIT-typed components and link them into a single component
  **in-process** — no network hop, checked at compile time — then deploy the one fused
  `.wasm` through the normal content-addressed path. The fused component's exports are
  unchanged (still e.g. `wasi:http/incoming-handler`); only the imports a plugin provides
  are satisfied internally, while host imports (`wasi:http`, `sql`, `kv`, …) stay imported
  for the runtime to supply. Composition runs in-process, so it needs no external
  toolchain and never runs on the serving node — it is a build step that emits one
  component (`compose --edge a.wasm --plugin b.wasm -o fused.wasm`).
- **Streaming function-to-function invoke.** A handler can now call a sibling function
  and consume its response as a **stream** — status and headers up front, the body pulled
  incrementally through a new `incoming-response` resource — so a large or
  incrementally-produced result is never buffered whole in host memory. The buffered
  `invoke` stays the simple default; the streaming variant is the opt-in for big or
  incremental (`@defer`-style) responses. It keeps the same in-process path (no network
  hop), target allowlist, and call-depth cap; streamed responses are metered at hand-off
  (bytes-out from a declared `Content-Length` when present).
- **GraphQL edge query-guard (`[handlers.graphql]`).** A site can opt into parsing
  incoming GraphQL operations at the edge and **rejecting them before the handler runs**
  when they exceed a depth or complexity limit, or (unless allowed) are
  schema-introspection queries — defense-in-depth over the per-request fuel cap against
  the deep/wide-query denial-of-service class it can't fully catch. Fragments are expanded
  so nesting can't hide behind them, and cyclic fragments terminate. Every query-bearing
  POST is inspected: the body is buffered up to a 1 MiB cap **regardless of its declared
  length** (so a chunked or oversized request can't bypass the guard by omitting or
  misstating `Content-Length`), and a query body over the cap is refused with a
  GraphQL-shaped `413` rather than passed through; an upload/form POST
  (`multipart/form-data`, `x-www-form-urlencoded`) — which carries no query the edge
  parses — passes through untouched. A rejection is a GraphQL-shaped `400`. Off by
  default. The first step toward GraphQL-native serving.
- **GraphQL persisted queries + safelist (`[handlers.graphql]`).** Clients may send a
  small query hash (`extensions.persistedQuery.sha256Hash`) instead of the full query; the
  edge resolves the hash to the stored query and hands the full query to the handler —
  registering it (hash-verified) on a first miss, or returning `PersistedQueryNotFound` so
  the client re-sends it. In **safelist** mode only pre-registered hashes run and the edge
  never registers a new one, turning persisted queries into a query allowlist (a security
  control). Backed by the site's KV store, keyed per project-qualified scope so tenants
  never collide. Off by default; composes with the query-guard.
- **GraphQL subgraph schema registry.** A project publishes a subgraph's SDL to
  `PUT /api/projects/{proj}/graphql/subgraphs/{name}` (body = SDL); the control plane
  composes all the project's subgraphs into a supergraph, validates it (rejecting a
  co-owned field without `@shareable`, or an SDL that doesn't parse), and persists the
  subgraph **only if composition succeeds** — a bad publish never corrupts the registry.
  `GET /api/projects/{proj}/graphql/supergraph` returns the composed model (subgraphs,
  `@key` entities + their resolving subgraphs, root fields). Core federation
  (`@key`/`@external`/`@shareable`), per-project isolated — the foundation for the
  federation gateway.
- **GraphQL federation gateway (`[handlers.graphql] federated`).** A site can be a
  supergraph gateway: an incoming query is **planned** against the project's registered
  subgraphs (root fields grouped by owning subgraph; a field owned by another subgraph
  becomes a dependent `_entities` fetch joined on the entity `@key`) and **executed** by
  dispatching each fetch to its subgraph function over the in-process invoke path (no
  network hop, no SSRF surface), stitching the results by key — instead of running a
  single handler component. Core federation (`@key` entities, root + entity fetches). It is
  validated **live end-to-end** through the real serving path — two `wasi:http` wasm
  subgraph functions (`accounts` + `reviews`), a `{ users { name reviews { body } } }` query
  planned, dispatched over the in-process invoke path, and stitched so each user is joined to
  its own reviews by key — as well as at the unit level (including a list-valued cross-subgraph
  join through a runner that honors the real `_entities` contract). The registry SDL and the
  deployed subgraph function are decoupled: a query routed to a registered-but-undeployed
  subgraph fails with an explicit
  `subgraph … is registered but no function … is deployed` error rather than a
  silently-wrong result.
- **GraphQL subscriptions over graphql-sse.** A subscription operation sent to a
  graphql-enabled site is served as a [graphql-sse] event stream ("distinct connections"
  mode): the subscription's root field names a messaging topic, and each message a producer
  (a mutation, a function) publishes to that topic is delivered as a graphql-sse `next`
  event — so a standard GraphQL client (Apollo Client, urql, `graphql-sse`) consumes it
  directly — with `Last-Event-ID` resume, a heartbeat, and the site's stream connection
  caps. The host fans out but does not execute the subscription; publish the **execution
  result** (`{"data": …}`) for each event.

[graphql-sse]: https://github.com/enisdenjo/graphql-sse/blob/master/PROTOCOL.md
- **Baked GraphiQL explorer (`[handlers.graphql] graphiql`).** A browser `GET` (an
  `Accept: text/html` request) to a graphiql-enabled GraphQL endpoint gets the GraphiQL
  IDE, which posts queries back to the same URL. A developer convenience — off by default;
  pair with `introspection` for schema docs.
- **Function subgraphs register themselves — zero-touch on deploy.** A wasm function that
  self-declares a federation subgraph — a `"subgraph": true` entry in its
  `boatramp:function-manifest` custom section — is **auto-registered when it deploys**: before
  the new version activates, boatramp introspects the pending component's federation
  `_service { sdl }` field over the in-process invoke path and publishes the SDL to the
  project's registry (recomposed + validated like any subgraph). It **refreshes on every later
  deploy** and **refuses the deploy** (`400`) if the new schema no longer composes with the
  rest of the supergraph, so a deploy can never leave the composed graph stale or broken; an
  ordinary function (no marker, no registry entry) deploys untouched, and
  `?register_subgraph=false` opts a deploy out (the coordinated-migration escape hatch).
  A subgraph can also be registered explicitly by introspection —
  `PUT /api/projects/{proj}/graphql/subgraphs/{name}/function` invokes the already-deployed
  function's `_service { sdl }` and publishes it — or by hand
  (`PUT .../subgraphs/{name}` with the SDL body) for a subgraph managed out of band.
- **Caller identity forwarded across the federation gateway.** When a supergraph query is
  planned into per-subgraph fetches, the caller's verified application bearer is forwarded
  as `Authorization` to each function subgraph (re-verified per subgraph — no escalation) and
  bound to each SQL subgraph's claim-based `row_filter`, so every subgraph resolves against
  the **same principal** the edge authenticated. A subgraph therefore enforces its own
  per-field authorization and row isolation on the real caller rather than an anonymous
  gateway identity; an anonymous query forwards no token, and each subgraph decides whether to
  answer or refuse.
- **In-process supergraph runs from a handler (guest `graphql` capability).** A managed
  handler can run a GraphQL operation against its project's composed supergraph **in-process**
  — the same planner + executor an external `/graphql` request uses, no network hop — via a
  guest `graphql::run` (full query) / `graphql::run-persisted` (operation hash) capability.
  Guest runs are **deny-by-default**: only operations pre-registered in the project's
  **safelist** execute (`run` hashes the supplied query and checks the same allowlist), which
  the operator administers with `POST /api/projects/{proj}/graphql/safelist` (register, returns
  the hash), `GET …/safelist` (list), and `DELETE …/safelist/{hash}` (remove). Sub-fetches
  dispatch at the guest's own call depth (so a run → subgraph-fetch → run chain can't loop) and
  the guest's own bearer is forwarded and re-verified per subgraph, so a handler cannot escalate
  by running the supergraph.
- **Browser cookie session auth for handlers (`[handlers.cookie_auth]`).** A site can name a
  session cookie whose value boatramp treats as the application bearer when a request carries
  the cookie but **no** `Authorization` header — so a browser app authenticates its GraphQL /
  handler / data-connector / function-invoke calls from an `HttpOnly` cookie the app's own auth
  handler issues, without shipping a token to JavaScript. boatramp **only reads** the cookie
  (the app sets, refreshes, and verifies it — the value is an opaque app bearer, exactly like a
  header bearer); the `Authorization` header always wins, so API clients are unaffected. A
  cookie-authenticated request is CSRF-checked against a configured `allowed_origins` allowlist
  (`Origin`/`Referer`), the browser half of the defense pairing with an app-set
  `SameSite=Lax; __Host-` cookie; keep cookie-auth `GET`/`HEAD` handlers side-effect-free so a
  same-origin top-level navigation passes the gate. Off unless configured.

## [0.2.4]

### Added
- **Tunable privileges for shared-kernel workloads, so a stock DB image can init.** The
  docker + native-container backends drop every Linux capability by default, which stops
  a stock `postgres`/`mysql` entrypoint (it `chown`s its data dir and `gosu`-drops to its
  user). Three composable ways to fix it, cleanest first: `ComputeSpec.user`
  (`compute set --user uid[:gid]`) runs the image **rootless** against a volume boatramp
  pre-`chown`s for that uid — no capabilities, honored under any posture; `cap_add`
  (`--cap-add CHOWN …`) grants specific capabilities back on top of the dropped-`ALL`
  default, **single-tenant only** (the multi-tenant guard strips it, like
  `writable_root`; on the native-container backend the caps are user-namespace-bounded);
  and `[compute].managed_db_privilege` (`rootless` default | `caps`) makes a **managed
  database** (a handler `sql` binding sourced from a DB boatramp runs) apply the right
  strategy automatically, so it initializes with zero extra operator config. The stored,
  content-addressed `ComputeSpec` is never mutated — the managed-DB strategy is applied
  to the launch spec only, and never overrides an operator-set `user`/`cap_add`.
  `no-new-privileges` stays on in every path. See
  [Run a container or microVM](docs/src/how-to/compute.md).
- **Embed the compute backends in-process: `NodeInput::worker_exe`.** The
  container + microVM backends re-exec a per-workload worker (`__sandbox` /
  `__vmm-run` / `__vz-run`); they now re-exec `NodeInput.worker_exe` (default:
  `current_exe()`, which is what `boatramp serve` wants). An **embedding harness**
  whose own binary doesn't implement those subcommands can point `worker_exe` at a
  built `boatramp` binary and drive the real container/microVM backends in-process —
  the serving/tenancy plane stays embedded via `assemble`, only each workload's worker
  is a re-exec. (The docker backend needs no re-exec at all — it talks to a daemon — so
  docker-backed compute, e.g. Postgres-as-OCI, embeds through `assemble` today.) See
  [Embed the node](docs/src/how-to/embed.md).

### Fixed
- **A non-root docker workload can create its own runtime dir (`/run/...`), so a managed
  DB inits with zero operator config.** The hardened docker `HostConfig` mounts a small
  tmpfs at `/run`; Docker special-cases a bare `/run` tmpfs to `0755 root:root`, which a
  workload running as a non-root user cannot write. A stock `postgres` entrypoint does
  `mkdir -p /var/run/postgresql` (its unix-socket dir) as its own uid and, when that
  silently fails, never starts its init server — so `CREATE DATABASE` never runs and the
  managed DB comes up missing its database. The `/tmp` + `/run` tmpfs mounts are now
  `mode=1777` (world-writable + sticky, matching a real `/tmp`/`/run`), so the entrypoint
  creates and owns its runtime dir exactly as it expects. General, not image-specific
  (MySQL's `/run/mysqld`, nginx's `/run/nginx`, … all rely on the same); `noexec`/`nosuid`
  keep the mount hardened. Reproduced and fixed live, rootless under the exact hardened
  flags, against both **`postgres:16`** (`mkdir -p /var/run/postgresql`, silent under
  `|| :`) and **`mysql:8.0`** (`mkdir -p /var/run/mysqld`, a hard `set -e` abort:
  `mkdir: cannot create directory '/var/run/mysqld': Permission denied`) — each then
  initializes its database with zero operator config.
- **Untagged docker image references default to `:latest`.** `compute set/build --image
  <name>` with no tag (e.g. `--image alpine`) no longer pulls *every* tag of the repo
  (slow, and a hard failure on any repo that still carries an ancient v1-manifest tag) —
  the docker backend now splits the reference into `fromImage` + `tag`, defaulting an
  untagged one to `latest` (a registry `host:port` is not mistaken for a tag; a digest
  pin is passed through), and records the fully-qualified reference it pulled.

### Changed
- **The compute reconcile tick is configurable** via `BOATRAMP_COMPUTE_RECONCILE_TICK_MS`
  (milliseconds; default 30s). Compute-backed tests can set it low so a workload's
  launch/scale reconcile converges in a fraction of a second instead of waiting a full
  30s tick.

## [0.2.3]

### Added
- **Scale-to-zero for the native `container` backend (CRIU).** An idle container
  workload is now parked to disk and later woken with its **in-RAM state intact** —
  the container analog of the microVM backends' snapshot/restore, using CRIU
  (Checkpoint/Restore In Userspace, the same mechanism runc/Podman `checkpoint`
  use). `snapshot` dumps the container's process tree (freeing all its resources,
  holding its IP); `restore` checkpoints it back and re-attaches its veth/`eth0`, so
  a woken container resumes exactly where it left off (validated end-to-end: a
  per-process nonce served over HTTP survives the park/wake round-trip). It is
  **capability-detected** — advertised only when a usable `criu` is present on the
  node (`criu check` passes), so a `scale_to_zero` workload is never placed on a node
  that couldn't wake it (the scheduler routes it to a capable backend otherwise).
  This brings scale-to-zero to the shared-kernel/trusted-tier path (dense, fast,
  no VM) alongside the strong-isolation microVM backends (`vmm-embedded`, `vmm`,
  `vmm-vz`). **Also fixes four latent bugs on the container launch path** (which had
  never been exercised live): the userns id-maps are now written by the privileged
  launcher (a just-`unshare`d worker can't self-write a range map); `/proc`/`/sys`
  are mounted before the old root is detached (userns `mount_too_revealing`); the
  seccomp allow-list adds `fork`/`vfork` (musl-static workloads use the raw syscall);
  and the container init `setsid`s to lead its own session. Needs `criu` on the node
  (Linux; `CONFIG_CHECKPOINT_RESTORE` + `CAP_CHECKPOINT_RESTORE`/`CAP_SYS_ADMIN`).
- **macOS-native microVM compute backend (`vmm-vz`).** On Apple silicon + macOS 15+,
  boatramp runs each compute replica as a lightweight Linux VM via Apple's
  Virtualization.framework — the macOS analog of the Linux/KVM `vmm-embedded`
  backend, with **strong per-VM isolation** (`IsolationClass::VmKvm`) and an
  **identical user surface** (same `ComputeSpec`, `boatramp compute` CLI, and
  `/api/compute` — the environment difference lives entirely behind the backend
  seam). It stays a **single binary**: each VM runs in a re-exec'd `__vz-run`
  worker (mirroring the KVM `__vmm-run`), driven in-process through
  `objc2-virtualization`. Capability-detected and registered only on a capable
  host; off macOS the crate compiles to its pure orchestration layer (the objc2
  deps are `target_os="macos"`-gated), so Linux builds are unaffected. **Validated
  end-to-end on Apple silicon** under the free self-signable
  `com.apple.security.virtualization` entitlement: a real Linux userspace boots
  from an `ext4` rootfs, gets a static vmnet IP, and **runs PostgreSQL 16 with its
  data directory on a persistent virtio-block volume** — the port is reachable from
  the macOS host over vmnet, and the data survives a full VM restart. macOS 26 is
  recommended (macOS 15's vmnet lacks container-to-container networking).
  **`compute build` produces arm64 images on macOS**: the guest `vminit` is now
  arch-portable (x86_64 + aarch64), the `boatramp-firecracker` build cross-compiles
  the aarch64 init via `zig` on macOS, and the OCI pull + kernel trust are
  arch-scoped to the guest arch — validated end-to-end (a Docker Hub image built to
  an arm64 rootfs on macOS boots under `vmm-vz` and serves). A **signed first-party
  arm64 kernel is shipped**: `boatramp-vmlinux` v0.2.3 publishes an ES256-signed
  `boatramp-vmlinux-aarch64` (a raw arm64 `Image`) whose hash is on the arch-scoped
  allow-list, so strict-posture `vmm-vz` on Apple silicon verifies it out of the box
  (as the x86_64 kernel does on Linux) — the allow-list pins the published signed
  asset (the aarch64 build is not currently bit-reproducible across build hosts, so
  verify against the release `.sha256`/`.sig`, not a local rebuild). This kernel
  **enables the generic
  PCIe host + virtio-pci**: Virtualization.framework presents its virtio disk/net/
  console over a PCIe host bridge (not the cmdline virtio-mmio the Firecracker config
  targets), so the earlier `CONFIG_PCI`-off build never booted under VZ; the PCI build
  boots, mounts its root over virtio-blk, and gets its static IP via kernel `ip=`
  autoconfig over virtio-net. The **released macOS binaries are code-signed** with the
  `com.apple.security.virtualization` entitlement (ad-hoc, the last build step, with a
  survive-assert per podman #21843) so the shipped binary can boot VMs.
- **Scale-to-zero on `vmm-vz`** (`scale_to_zero: true`). An idle `vmm-vz` replica is
  now parked to disk and later woken, the macOS analog of the KVM embedded VMM's
  scale-to-zero: `snapshot` pauses the VM, writes its state with
  `saveMachineStateToURL:`, and stops it; `restore` recreates the VM and
  `restoreMachineStateFromURL:` + resumes it. The key is a **stable
  `VZGenericMachineIdentifier`** threaded from launch through park to wake (via a
  `VZGenericPlatformConfiguration`): Virtualization.framework rejects a restore whose
  identifier differs from the saved VM's, so the backend mints one per replica and
  persists it with the snapshot. **Validated end-to-end on Apple silicon** — a parked
  guest wakes with its exact in-RAM state intact (init does not re-run), gated by
  `tests/vz_live.rs::vz_live_snapshot_restore_roundtrip`. See
  [`compute`](docs/src/reference/boatramp-cfg.md#compute) and
  [The kernel and its trust](docs/src/how-to/compute.md).
- **Managed SQL on a database boatramp runs.** A handler `sql` database can now be
  sourced from a Postgres/MySQL **compute workload boatramp runs** instead of a
  hand-mapped connection URL: set `compute: "<workload>"` (with `database`/`user`)
  on the entry instead of `url_env`. boatramp resolves the workload's live endpoint
  on demand and builds the connection, so the binding **follows the database across
  restarts** with no config change. Omit `password_env` and boatramp **fully manages
  the credential** — it generates a strong password once, seals it with the
  `[secrets]` envelope, injects it into the DB workload's server-init env
  (`POSTGRES_*` / `MYSQL_*`) at launch, and connects the handler with the same sealed
  password, so the operator sets no DB secret at all. A managed database **requires a
  `[secrets]` envelope** (it fails closed rather than store a credential it cannot
  seal) and a **persistent volume** on the DB workload (so the initialized password
  survives a restart — pairs with the 0.2.2 docker volumes). Needs the `sql-postgres`
  / `sql-mysql` build feature. See *Managed SQL on a database boatramp runs* in
  [Use handler bindings](docs/src/how-to/handler-bindings.md).

## [0.2.2]

### Added
- **Docker / native-container workloads: writable root + external persistent volumes.**
  A docker workload now honors a spec's `volumes` (previously ignored, silently
  running storage-less). Back the volume with the new `[compute].docker_volume_mode`
  knob: `named` (default) attaches a daemon-managed `docker volume` by name (portable
  across daemons and Docker Desktop / macOS), `bind` bind-mounts a host directory
  under `<data_dir>/compute/volumes/<name>` (local daemon only). Volumes are
  node-local — outside the blob-snapshot durability the microVM backend's volumes get.
- **`compute set` / `compute build --writable-root`.** Opt into a writable root
  filesystem for a container workload instead of the hardened read-only-root default.
  Honored **only under the single-tenant security posture** (the multi-tenant guard
  forces the read-only root back on); every other hardening — dropped capabilities,
  `no-new-privileges`, the PID cap — stays. A persistent volume remains the idiomatic
  path for app writes.
- **`boatramp_node::assemble` — the serve-node assembly as a library.** The wiring
  `boatramp serve` runs (store → handler runtime → deploy store → compute +
  domain-verify reconcile loops → a router-ready node) is now a published library
  call, so an embedder — or an in-process fidelity test — builds the exact same graph
  the binary runs. Both the single-node and cluster serve paths share it. See the
  updated *Embed boatramp as a library* guide.

### Fixed
- **Scheduler: a workload requiring persistent volumes or scale-to-zero is no longer
  placed on a backend that can't provide it.** Such a spec could previously be
  scheduled onto an incapable backend and run storage-less (silent data loss) or
  always-on (a silently missed cost optimization). Placement now treats the missing
  capability as ineligible and returns "insufficient capacity" instead of running
  wrong.
- **Cluster image: the filesystem blob backend is compiled in.** After `build_blobs`
  moved into `boatramp-node` (whose `fs` arm is feature-gated), the slim cluster build
  (`--no-default-features --features operator,cluster,tls`) no longer pulled `fs`, so a
  cluster pod serving the zero-config default `--blobs fs` crashed with "no filesystem
  blob support". The `cluster` feature now requires `fs`.

## [0.2.1]

### Added
- **Compute bindings: the managed `sql` for opaque compute workloads.** A docker or
  native-container workload can now declare a managed dependency with
  `compute set <name> --bind sql` and reach the **same per-tenant-scoped `SqlBackend`
  a WASI handler gets** — over libsql's hrana-over-HTTP `/v2/pipeline` wire protocol
  served by a per-node, token-multiplexed sql-shim — instead of hand-gluing a
  connection string. The reconcile mints an instance-lifetime bearer token and injects
  `BOATRAMP_SQL_URL` + `_AUTH_TOKEN`; no long-lived DB secret ever enters the guest, and
  the wire has no "open database" verb, so a workload is structurally scoped to its
  project's namespace. Opt-in via `[compute].sql_shim_url`.
- **`[compute].docker_endpoint`.** Publish a docker/podman workload's port to the host
  (`127.0.0.1:<ephemeral>`) by default, so the sql-shim and health checks reach it under
  rootless podman and remote daemons where the container-bridge IP is not host-routable.
- **Declarative functions in `apply.cfg`.** A function may now declare its `imports`,
  `env`, `invoke_targets`, and resource `limits` in the project manifest.

### Fixed
- **Firecracker: a workload's runtime `env` reaches the guest (the "env drop").** Env set
  at launch was silently dropped (only `compute build`-time env reached the guest). It is
  now delivered over a launch-time kernel-cmdline channel (`boatramp.env=<hex>`) the guest
  init decodes, placing runtime entries first so they override the baked image env.
- **Firecracker/embedded VMM: the microVM now boots its virtio-block root.** The signed
  `boatramp-vmlinux` is built with `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y`, so the in-process
  embedded VMM's virtio-MMIO cmdline device transport is discovered; previously the guest
  never saw `/dev/vda` and root mount failed. (Additive; the firecracker-binary ACPI path
  is unaffected.)
- **Projects: imperative writes honor `--project`.** `sync`, `compute set`, and function
  deploy now route to the selected project instead of a project-unaware path; a write to a
  missing project is rejected (the existence check runs after authz, so it is not an
  existence oracle); the reserved `default` project is materialized so it is always
  visible; a site's config is applied before activation, not after.

### Changed
- **Kernel trust: the CMDLINE_DEVICES kernel is allow-listed.** `kernel_allowed_hashes`
  adds the new signed `boatramp-vmlinux` hash alongside the prior release (the previous
  kernel stays trusted so current operators are not broken), and the kernel how-to reads
  the hash and signature from the downloaded release artifacts rather than hardcoding them.

## [0.2.0]

### Security
- **Project tenant isolation of the guest data plane.** A managed handler's / function's
  `wasi:keyvalue`, `wasi:blobstore`, `sql`, and `wasi:messaging` namespaces are now
  scoped to the owning project, so two projects that each own a same-named site or
  function no longer share one data namespace. The reserved `default` project keeps the
  pre-project (unprefixed) keys, so an existing single-project store is byte-identical and
  needs no data migration. (Side effect: function `sql` databases, previously ungranted
  due to a name-validation bug, now open correctly and are per-project isolated.)
- **Resource-name validation.** Project / site / function / compute / workflow names are
  rejected at the write boundary if they contain a path separator, `*`, whitespace, or a
  control character (or are `.`/`..`), closing store-key integrity and authz-target
  edge cases.

### Added
- **First-class Projects — the multi-site owning + tenant boundary.** A **project**
  (a *Workspace*) owns many sites plus their functions and compute, and is the
  tenant boundary a managed handler's row-level scope resolves to. New `boatramp
  project {create,ls,show,rm}` and a `/api/projects` + `/api/projects/<proj>/…` control
  surface; a global `--project` flag (falling back to `[publish].project` →
  `BOATRAMP_PROJECT` → the reserved `default` project) targets the site-scoped commands.
  A site's name is now unique only *within* its project, so two projects can each own a
  `blog`, and their sites, crons, consumers, async invocations, and workflow runs are
  scheduled independently. Cedar gains a `Project` resource with `project_admin`/
  `project_publisher`/`project_viewer` roles; a project-admin token cannot touch a
  sibling project.
- **`boatramp apply` — declarative project reconcile.** One RON manifest (`apply.cfg`)
  declares a whole project — its member sites (each a content dir + optional build +
  routing + site config), top-level functions, and compute workloads — and `apply`
  reconciles it in a single pass: sites reuse the content-addressed deploy flow (upload
  only the missing blobs, then activate), functions and compute are create-or-replace.
  It is **pure upsert and never prunes**, so declarative and imperative (CLI/API)
  management coexist. `--dry-run` prints the plan and mutates nothing.
- **Kubernetes `Site`/`Function` CRDs gain an optional `project`** — a k8s-managed site
  reconciles to its project's control-plane API (empty ⇒ `default`).
- **Function-to-function invoke for site handlers (mesh orchestrator).** A site
  handler (a `routing.handlers` route) reached over HTTP with the end user's bearer
  can now call sibling functions **in-process** via the `invoke` capability, exactly
  like a top-level function. `HandlerConfig` gains `invoke_targets` (the same
  deny-by-default, `*`-wildcard allowlist as `FunctionConfig.invoke_targets`), and
  `invoke` is a recognized handler import — gated by the site's `allow_imports`, the
  handler's `imports`, and a non-empty `invoke_targets`. The callee is quota-admitted
  and depth-capped as on the top-level path, and the caller's `Authorization` is
  forwarded to the callee unchanged.

### Changed
- **BREAKING (data model): every resource is owned by a project; the store is
  re-keyed under `project/<proj>/…`.** Sites, functions, compute, workflows,
  invocations, metering, aliases, and domain verifications are now stored per project
  (content-addressed bodies — manifests, blobs, site/compute config — stay global and
  deduped; the domain-routing index stays a global key whose value carries the owning
  `(project, site)`). Pre-existing resources belong to the reserved `default` project,
  so a single-site user's URLs and behaviour are unchanged (`/api/sites/<name>` and an
  omitted `--project` are byte-identical to before). Garbage collection now unions
  reachability across *all* projects, so a blob shared between two projects is never
  collected while either still references it.
  **Migration required.** An existing (pre-0.2.0) store must be migrated to the
  project-scoped layout before it will serve: run `boatramp migrate` (supports
  `--dry-run`, a `--stage` copy-then-soak, and `--finalize`), or start the server with
  `serve --auto-migrate`. The migration is online, idempotent, and resumable
  (copy-before-delete with a `schema/version` cursor); no content-addressed body ever
  moves — only the mutable per-name pointers re-key and the domain index values are
  rewritten to `{project: "default", site}`. `serve` refuses an unmigrated store unless
  `--auto-migrate` is set. The store migration is now a **versioned migration
  mechanism** — an ordered registry of forward-only migrations the engine walks by a
  monotonic `schema/version`, composed of reusable copy/verify/rewrite steps — so future
  breaking store changes are additive registry entries, not one-off codemods.
- **BREAKING (compute): the root-filesystem source is a typed `RootSource`.**
  `ComputeSpec.rootfs` was one overloaded string that meant a different thing per
  backend — an OCI image reference (docker/cloudflare), a tar rootfs archive (native
  container), or a rootfs filesystem image (firecracker micro-VM). It is now
  `root: RootSource { Image | Tar | Rootfs }`, one variant per artifact form, matched
  1:1 to the backends that accept it (a mismatch is a typed error, not a silent
  runtime failure). `boatramp compute set` now takes exactly one of `--image`,
  `--tar`, or `--rootfs` (previously a file-only `--rootfs` that could not carry an
  image reference and hard-coded ext4).
  **Migration:** re-declare compute workloads with the source flag that matches the
  target substrate — `--image <ref>` for docker/cloudflare, `--tar <artifact>` for the
  native container runtime, `--rootfs <artifact>` for the micro-VM. Stored
  `ComputeSpec` JSON changes shape (`"rootfs": "…"` → `"root": {"image"|"tar"|"rootfs": "…"}`).

[0.2.0]: https://github.com/BoatRamp/BoatRamp/releases/tag/v0.2.0

## [0.1.2]

### Changed
- **BREAKING (external SQL): one placeholder syntax everywhere.** The handler
  `sql` binding's contract is now **numbered `?N` placeholders** (`?1`, `?2`, …)
  on *every* backend. The external Postgres/MySQL backends previously passed
  statements through to the driver, so they required the engine's *native* syntax
  (Postgres `$1`, MySQL `?`); they now take the same `?N` as the managed libsql
  default and the host rewrites to the native form. Statements are validated
  fail-closed — native `$N`, bare `?`, `:name`/`@name`, out-of-range indices, and
  placeholder/parameter miscounts are **rejected** rather than silently bound to
  the wrong value (closing a cross-tenant wrong-parameter hazard at the `sql`
  scoping boundary).
  **Migration:** in guest SQL that targets an external Postgres/MySQL database,
  change native placeholders to `?N` (mechanical: `$1`→`?1`; a bare `?` →
  `?1`/`?2`/… in order). Casts move onto the placeholder: `$1::int` → `?1::int`.
  SQL against the managed libsql default is unaffected. Adds a `sqlparser`
  dependency (dialect-aware tokenizer) behind the `sql*` features.

[0.1.2]: https://github.com/BoatRamp/BoatRamp/releases/tag/v0.1.2

## [0.1.1]

### Added
- **Function-to-function invoke.** A function can call a sibling **in-process** via
  the new `invoke` capability (a `boatramp:handlers/invoke` WIT interface), instead
  of a network round-trip. Calls are gated by a per-function wildcard target
  allowlist (`invoke_targets`), capped at a maximum call depth to stop invocation
  loops, and the callee is quota-admitted and metered exactly like an external
  invoke. New `examples/handlers/invoke-caller` guest and a `just build-fixtures`
  recipe to rebuild the example test fixtures.

### Changed
- **crates.io metadata.** Every published crate now carries the project README,
  `homepage`/`documentation` (https://boatramp.dev), `keywords`, and `categories`,
  and the package authors are set to Uranion — so the crate pages are complete.
- Updated the vendored `spin` lockfile entries off the yanked 0.9.8/0.10.0.

[0.1.1]: https://github.com/BoatRamp/BoatRamp/releases/tag/v0.1.1

## [0.1.0]

The first public release: boatramp is a self-hosted, streaming-first alternative to
Vercel — one binary that is both the server and the CLI.

### Publishing & serving
- Atomic, immutable, content-addressed deployments with instant rollback, named
  aliases (staging/previews), and virtualhost routing.
- Custom domains with ownership verification (HTTP + DNS-01), automatic TLS
  (ACME, ACME-DNS wildcard, operator certs, and a pinned raw-public-key control
  channel), and managed DNS across many providers.
- Visitor access control (basic auth, IP rules, rate limiting), caching, and
  optional on-the-fly compression.

### Compute
- WebAssembly handlers and functions: sync/async/scheduled invocation, metering and
  quotas, signed webhooks, queue/blob-change triggers, and declarative workflows;
  bindings for kv, sql, blobstore, and messaging; Rust/JS/Python developer flows.
- Containers and Firecracker microVMs (an embedded rust-vmm VMM), scale-to-zero, and
  a reverse-proxy gateway with health-checked load balancing.

### Storage
- Blob backends: filesystem, S3, GCS, Azure (with their change-notification
  providers). KV backends: SlateDB, in-memory, Cloudflare KV. External bring-your-own
  PostgreSQL/MySQL for the `sql` binding.

### Control plane & security
- COSE/CWT tokens with Cedar RBAC, per-request DPoP proof-of-possession, offline
  delegation, external signers (KMS/HSM/Vault/PKCS#11), and OIDC.
- A curated security-posture model and hardened defaults.

### Fleet
- A self-hosted Raft cluster with dynamic join over a raw-public-key mutual-TLS mesh,
  an in-binary Kubernetes operator, and a Cloudflare Containers deployment target.
- Dynamic daemon configuration (no-restart operational knobs) and Prometheus metrics.

### Interfaces
- An embedded web management console.
- A Model Context Protocol (MCP) server to drive one or more instances from an AI
  agent, over stdio or an HTTP `/mcp` endpoint.

[0.1.0]: https://github.com/BoatRamp/BoatRamp/releases/tag/v0.1.0
