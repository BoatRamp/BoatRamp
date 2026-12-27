# Upgrade boatramp to a new version

**For: operators**

boatramp is a single binary — server and CLI in one — so upgrading is replacing
that binary (or container image) and restarting. There is **no self-update
command**: you fetch the new release the same way you first installed it. This
guide covers the general flow, rolling a cluster, the store migrations some
releases require, reading the release notes, and rolling back.

> **boatramp is pre-1.0 — there is no cross-version compatibility guarantee.**
> Config formats, CLI flags, and the KV keyspace may change between releases
> (see [Maturity, validation & support](../explanation/maturity.md)). Always
> **read the release notes, pin a version, and back up before upgrading.**

## Before you start

- A recent **backup** you can restore from — this is your only rollback (see
  [Rollback](#rollback) and [Back up & restore](./backup.md)).
- The **release notes** for every version between the one you run and the one you
  are moving to. Read the repository
  [`CHANGELOG.md`](https://github.com/BoatRamp/BoatRamp/blob/main/CHANGELOG.md)
  and the [GitHub releases](https://github.com/BoatRamp/BoatRamp/releases), and
  note anything flagged **breaking** or any **store/schema migration** (below).
- Know what you run now. `boatramp version` reports this binary's version;
  `boatramp version --server <url>` (or `--remote` for the configured server)
  reports a **running daemon's**, so you can confirm what is actually live before
  and after.

## 1. The general upgrade flow

1. **Read the release notes** for the span you are crossing, and back up.
2. **Fetch the new binary or image** the way you installed boatramp — the
   install script, `cargo install boatramp@<version> --locked`, a release archive
   from the [releases page](https://github.com/BoatRamp/BoatRamp/releases), or the
   `ghcr.io/boatramp/boatramp:<tag>` container image. See
   [Install boatramp](./install.md). **Pin an explicit version** rather than
   tracking `latest`, so a restart never silently crosses a release boundary.
3. **Run any required store migration** (below) if the release notes call for one.
4. **Restart `serve`** on the new binary. On a single node this is one restart; on
   a cluster, roll it node by node (below).
5. **Verify** with `boatramp version --server <url>` and a live request, exactly
   as you verify a fresh install.

The binary and the CLI are the same artifact, so upgrade the control-plane CLI you
run from a workstation at the same time — a newer CLI against an older daemon (or
the reverse) is subject to the same no-guarantee caveat as everything else pre-1.0.

## 2. Between-release store / schema migrations

boatramp records a `schema/version` marker in its control-plane store. Most
releases read an existing store unchanged. When a release **re-keys the store**,
`serve` **refuses to start on the un-migrated store** and tells you to migrate —
it never silently rewrites your data on startup. The canonical example is the
0.2.0 project-scoping re-key, run with the top-level `boatramp migrate` command:

```bash
boatramp migrate --dry-run   # scan + print what would change, write nothing
boatramp migrate             # copy → verify → delete, recording schema/version
```

The migration is online, idempotent, and resumable, and **no content-addressed
body ever moves**. For the full procedure — including the staged
`--stage` / `--finalize` soak window and the `--auto-migrate` startup option — see
[Upgrade a store to project scoping](./upgrade-store-to-projects.md). That guide is
specific to the 0.2.0 re-key; treat it as the **pattern** a future store migration
would follow (a release that needs one will say so in its notes and `serve` will
refuse the old store until you run it).

Two adjacent, separate migrations — don't confuse them with the store re-key:

- **`apply` manifests** carry their own `version:` and migrate forward on the
  client with `boatramp config migrate <file>` (purely client-side; it never
  contacts a server). See the
  [`config migrate` reference](../reference/cli.md#config-migrate).
- **Your application's own database schema** is a different concern entirely —
  evolve it with [owner-gated schema migrations](./in-app-migrations.md), not with
  a boatramp version upgrade.

## Breaking config-file changes

Separately from the store re-keys above, a pre-1.0 release may change the
**format of a field in your `serve` config file**. Unlike a store migration,
`serve` will not refuse-and-instruct here — a config it cannot parse simply
**fails to start**, so edit the file *before* you restart on the new binary.
Every such change is flagged **breaking** in the
[`CHANGELOG.md`](https://github.com/BoatRamp/BoatRamp/blob/main/CHANGELOG.md)
for the version that introduced it; read the flags for the whole span you are
crossing.

- **`serve.on_demand_tls.challenge` — unquoted enum → quoted string (changed in
  v0.59.0; affects the v0.57 → v0.63 span).** The on-demand TLS challenge
  selector now (de)serializes as a **quoted string** in both RON and JSON,
  instead of a bare enum token. Migrate an explicit value:

  ```ron
  // old — bare token
  ( serve: ( on_demand_tls: ( enabled: true, challenge: dns01 ) ) )
  // new — quoted string (canonical kebab token)
  ( serve: ( on_demand_tls: ( enabled: true, challenge: "dns-01" ) ) )
  ```

  The canonical tokens are `"tls-alpn-01"` (the default — a config that never
  set `challenge` needs no change) and `"dns-01"`. Parsing is lenient and
  case-insensitive, so the old spelling `challenge: "dns01"` is still accepted
  (as are `"dns"` / `"dns_01"`), but the value is written back out in canonical
  form. The same applies to the `BOATRAMP_ON_DEMAND_TLS_CHALLENGE` environment
  variable.

## Upgrading 0.80.x → 0.81.x

### Containers left running by deleted workloads are stopped

Every earlier release left a deleted workload's replicas running: `compute rm` and
`project rm --force` removed the record, never the container or microVM. 0.81 retires them:

- **Records still there** (`compute rm`, or a project deleted without `--force`): the first
  reconcile pass after the upgrade stops each replica and forgets its record.
- **Records gone** (`project rm --force` purged them): a backstop sweep stops an instance no record
  or workload claims, once it has been unclaimed for 5 minutes, but only when the node can prove it
  launched it — a native container with its owner marker, or a docker container carrying the
  `boatramp.owner` label 0.81 adds. A docker container launched by 0.79 (no labels) or 0.80 (no
  owner) is **reported, not removed**: the `unclaimed_instances` alert names each one as
  `docker:<project>/<workload>/<replica>`. Check them (`docker ps -a --filter name=boatramp-`) and
  remove them by hand (`docker rm -f boatramp-…`), or set `compute.reap_unclaimed_legacy = true`
  to let the sweep remove them. An unlabelled container is only ever matched by its exact name
  (`boatramp-<project>-<workload>-<n>`, or `boatramp-<workload>-<n>` in `default`) on that
  project's boatramp network, never by a similar-looking name.

  **Before turning `reap_unclaimed_legacy` on**, check the alert's list: name and labels are all
  it goes by, so a container you created yourself with a boatramp-style name on a boatramp
  project network — or, on a docker daemon shared by several boatramp installations, another
  installation's 0.79 / 0.80 replica — is removed too. Turn it on for the cleanup, then off again
  (the node logs a warning at start while it is on).
- **Several installations on one docker daemon:** each 0.81 node labels its containers with its
  own random id (kept in `<data_dir>/compute/docker-owner-id`, with the host's machine id), so none
  ever removes another's; each lists the others' containers it sees, for information only (node
  health's `foreign_instances`, the `boatramp_compute_foreign_instances` gauge — never a warning),
  so a leak there is visible. A data directory copied to another host
  is noticed at start by its machine id: the node logs a warning and takes a fresh id (the old
  file is kept as `docker-owner-id.copied-<time>`). A host with no `/etc/machine-id` is identified
  by its hostname, which may change across restarts: a different hostname is only warned about.
- **Export/import one-shots:** a stopped one-shot is removed only by the node that started it;
  one started by 0.80 (whose owner label cannot tell installations apart) is left in place and
  logged — remove it by hand (`docker ps -a --filter label=boatramp.ephemeral`).

A docker project network is removed with its last container, so a project re-created under the
same name gets a fresh network.

### Docker replicas launched by 0.79 reach shared databases again

0.80 recognised a docker guest of the database relay only by the labels it puts on new containers,
so a replica 0.79 launched (and 0.80 kept running) could not reach a shared managed database until it
was relaunched. 0.81 recognises it by its exact container name while its replica record says it
runs on that node.

### Clusters: wire protocol 2

The leader raises the cluster wire protocol to `2` once every node runs 0.81
(`boatramp cluster status` shows `protocol: active 2`). During the rolling upgrade, ephemeral
publishes reach only the publishing node's subscribers, and durable live copies are relayed exactly
as 0.80 relays them. **To roll back to 0.80**, run `boatramp cluster protocol pin 1` against the
leader first, then roll the nodes back; protocol 2 adds no log entries, so no
`cluster protocol compact` is needed. See
[Protocol 2](./deploy-cluster.md#protocol-2-081-ephemeral-publishes-across-nodes). A single node
needs nothing.

### Messaging: ephemeral publish, and the shim's `429`

- **Guests:** the published WIT is `boatramp:handlers@0.18.0`, which adds one interface,
  `messaging-ephemeral`. Already-deployed guests are unaffected, and a producer rebuilt with the
  0.81 SDKs that does not call `publish_ephemeral` / `publishEphemeral` imports exactly what it did
  before, so it still runs on older hosts. A guest that does call it requires the host's
  `messaging-ephemeral` feature: an older host refuses that deploy cleanly.
- **Ephemeral publishes are rate- and size-limited by default** (64 KiB per payload; 100 per
  second per topic without a topic policy, 1000 per project and 5000 per node). Tune them with the
  `[handlers]` keys `messaging_ephemeral_max_payload_bytes`, `messaging_ephemeral_topic_rate_per_sec`,
  `messaging_ephemeral_project_rate_per_sec` and `messaging_ephemeral_node_rate_per_sec`
  ([reference](../reference/boatramp-cfg.md#handlers)). Durable publishes are unchanged.
- **Compute workers:** a messaging-shim `POST /publish/{topic}` over the topic's `max_rate_per_sec`
  now answers `429 Too Many Requests` with `Retry-After`, instead of `502`. A worker that retried
  any `502` keeps working; one that treated every non-`2xx` as fatal should back off on `429`.
- **`streams[].publish_ephemeral`** is accepted only on a `websocket: true` stream with a
  `publish_topic`; a site config that sets it anywhere else is refused.

### `project rm --force` is single-flight

A force-delete now keeps running on the server after the client gives up, and only one runs per
project at a time: a second one, or creating, importing, cloning or syncing into the name while it
runs, answers `409`. Scripts that re-run `project rm --force` until it succeeds keep working (a
finished cascade answers `404`); one that immediately re-creates the project should retry its
create on `409`.

### Coming from 0.79.x

Upgrading straight from 0.79 to 0.81 is supported; read the
[0.79.x → 0.80.x notes](#upgrading-079x--080x) as well (the database relay, its ports, user and
firewall). The orphan cleanup above covers containers 0.79 launched without labels.

## Upgrading 0.79.x → 0.80.x

### Shared managed databases go through the database relay

Compute containers in every project now reach a `tenant: shared` managed database through the
node's [database relay](./compute.md#the-database-relay-shared-managed-databases) (on by
default, `compute.db_relay`). What to check:

- **Firewall.** Allow the relay port range (`compute.db_relay_ports`, default `15432-15531`)
  from the compute bridges to the host. The NixOS module opens it.
- **Running the relay.** By default the node runs it as a detached child process. To run it under
  your init system instead, see the compute guide; the NixOS module does this
  (`boatramp-db-relay` unit).
- **Existing containers.** A shared server started by 0.79 is not restarted for the upgrade, and
  consumers already running keep the DSN they were launched with. From 0.80 a replica whose
  rendered env changes is relaunched on its own, but a replica started by 0.79 has no record of
  what it was launched with, so it is not. Restart a shared database's consumers
  (`boatramp compute restart <workload> <replica>`, one replica at a time) to move them to the
  relay DSN before the server itself restarts: at its next restart the server moves to its own
  network, which an old-DSN consumer cannot reach.
- **Postgres `sslmode=require`.** A client that insists on TLS fails through the relay (as it does
  against the plaintext managed server directly); use the default `prefer`, or `disable`.
- **Hand-composed DSNs.** A DSN you template yourself must use `{{sql.port}}`: through the relay
  the port is the server's relay port, not `5432` / `3306`.
- **Which nodes run it.** The relay runs where guests can reach it on this host: the native
  `container` backend, embedded microVMs (`vmm-embedded`), or a local docker daemon. A remote
  docker daemon, rootless docker or Docker Desktop gets no relay, so its containers do not reach a
  shared server outside `default`. `transport: unix` works on container backends with a local
  daemon only.
- **`compute.db_relay_ports` is validated at load.** A value that is not `"<first>-<last>"` with
  `0 < first <= last` stops `serve` from starting; run `boatramp config check` first if you set it.

### The relay's own user

A node running as root starts the relay as a dedicated, unprivileged uid with only `CAP_NET_RAW`
and `CAP_NET_BIND_SERVICE`.

- **NixOS:** the module creates a `boatramp-relay` system user and group, runs the
  `boatramp-db-relay` unit as that user, and gives the server's unit the group
  (`SupplementaryGroups`). `<dataDir>/compute/dbsock` becomes the server's, setgid to
  `boatramp-relay` (`2711`), and the server moves each project's socket directory into that group
  (`0775`) as it next prepares it. Nothing to do unless you override `User=` for these units. The
  module sets this up on every compute host: `compute = true`, a local Docker daemon
  (`virtualisation.docker.enable`, a docker-only node included) or shim URLs; on any other node it
  tells the server the relay is off.
- **`shared` is a reserved project name from 0.80.** The relay names shared databases
  `<server>.shared.<domain>`, which would take over the internal names `<workload>.shared.<domain>`
  of a project called `shared`, so creating, importing, cloning or syncing into one is refused.
  If you have one, the node raises the `reserved_project_name` health alert at start: move it to another name (`boatramp project clone`, or export + import
  into a new project) and delete it.
- **Packages and other init systems:** create the account when installing:
  `useradd --system --no-create-home --shell /usr/sbin/nologin --user-group boatramp-relay`.
  Without it, the node allocates a uid for the relay once (59200–59999), records it in
  `<data_dir>/compute/db-relay/relay-ids`, and checks it at every relay start. If an account has
  since been given that uid, the relay is not started and the critical `db_relay_uid` alert fires.

### Running replicas are relaunched when their rendered env changes

From 0.80, when what a running replica's bindings render changes (a rotated credential or secret,
a database that moved, a DSN that now goes through the relay), the reconcile relaunches that
replica so it picks up the new values. It acts only on a change seen on two consecutive passes and
only when the new render is complete. It relaunches one replica of a workload at a time, once the
others are ready, so a single-replica workload restarts as on a redeploy. Expect such restarts
after a credential rotation. Replicas started by 0.79 adopt their current render and are not
relaunched for the upgrade itself; managed database servers are never relaunched this way.

### A binding port boatramp cannot hold fails closed

If another process holds a binding shim's port (or a shared database's relay port), boatramp no
longer hands that endpoint to workloads: a workload bound to it is not launched, `compute status`
shows why, and the critical `port_unavailable` alert names the owner and the port. A shim retries
its port every couple of seconds and starts serving once it frees. Before 0.80 a shim that could not bind its
port was switched off, and its consumers launched without that binding's env. Check
`compute status` after the upgrade restart if a shim shared its port with something else.

### The TypeScript SDK is on npm from 0.80.0

The v0.79.0 release did not publish `@boatramp/sdk` to npm (its publish step failed). It is
published from 0.80.0, version-locked to boatramp. A JS project scaffolded by
`boatramp function init --lang js` on 0.79 names `@boatramp/sdk` `0.79.0`, which is not on npm:
pin `0.80.0` (or use a checkout, `--sdk-path`). The Rust SDK has been on crates.io since 0.79.0.

## Upgrading 0.78.x → 0.79.x

### Compute bindings: shim-bound replicas are relaunched once after the upgrade restart

A replica with `kv`, `sql`, `blob` or `messaging` bindings holds a token its node derived from a
key. On 0.78 that key changed at every node restart, so the tokens 0.78 handed out can't be
reproduced. After the upgrade restart the node sees that each such replica carries no key
fingerprint and relaunches it once: one replica per reconcile pass, and only while the rest of
its workload is ready. This happens with or without `[secrets]`. To get it over with sooner,
relaunch them yourself (`boatramp compute restart <workload> <replica>` for each replica). With
`[secrets]` configured, later restarts keep running replicas' tokens and relaunch nothing.

In a cluster mid-upgrade, a 0.78 node that rewrites a replica's state drops its key fingerprint,
so a 0.79 node may relaunch that replica once more. That is bounded and harmless.

### Clusters: the wire protocol flips after the last node is upgraded

0.79 adds a cluster **wire protocol** (see
[The cluster wire protocol](./deploy-cluster.md#the-cluster-wire-protocol)). A rolling upgrade
from 0.78 is safe: the cluster stays on protocol 0 until every node runs 0.79. Meanwhile,
conditional writes use the older path, which is not atomic. Each node logs one `WARN` about it.
Once the last node runs 0.79, the leader raises the protocol to `1` within a few seconds, and
`boatramp cluster status` shows `protocol: active 1`.

From then on, **a 0.78 node can't join or rejoin**: a join is refused with `409` (the token is not
spent). Rolling a node back to 0.78 needs the drain in
[Downgrading after the protocol was raised](./deploy-cluster.md#downgrading-after-the-protocol-was-raised)
first. Without it, the 0.78 node stops at startup with a log-decode error. It does not apply
anything wrongly.

### Docker under `multi-tenant` needs nftables on the docker host

Docker keeps projects' networks apart with its own firewall rules, and a firewall reload or
`nft flush ruleset` removes them until dockerd restarts. boatramp now installs its own guard
table (`inet boatramp_dkr_guard`) on the docker host and re-applies it every reconcile tick.
Under the `multi-tenant` posture with a local docker daemon, a launch is refused while the
guard cannot be installed, so the node needs `nft` on its path and `CAP_NET_ADMIN` (as the
native backend already does; on NixOS `compute = true` provides both). A daemon whose bridges are
not visible on this host (a remote daemon, rootless Docker, Docker Desktop) cannot get the guard:
under `multi-tenant` its launches are refused unless you set
`compute.docker_network_guard = "remote-acknowledged"` (only once that host's firewall cannot
flush Docker's rules). `single-tenant` only warns. Watch
`boatramp_docker_network_guard_active{state="required-failing"}`.

### Shared managed databases from compute containers

A `tenant: shared` managed database stays reachable from compute containers only in the
`default` project; handlers in any project reach their own tenant database as before. A
container in another project gets a DSN it cannot reach, on both backends. Use
`tenant: single` for a compute-bound managed database outside `default`. (From 0.80 containers
in every project reach it through the node's database relay.)

### Native compute: projects are isolated from each other

Every guest on the native compute bridge (containers and embedded-VMM guests) now sits behind a
per-project nftables table (`boatramp_iso`). Traffic between two projects' guests that used to get
through by IP is dropped; publish a service another project needs through a gateway route. From
the bridge, a guest reaches on the host only the internal DNS, ping on the gateway, the configured
binding-shim ports and the node's public edge ports. The table follows the anti-spoof posture:
wherever nftables is usable it is enforced and a launch whose rules cannot be installed is
refused; a `single-tenant` node without nftables runs without it, with a warning.

A new compute workload whose replica ids would equal another workload's is refused with `409` (for
example project `acme-prod` workload `web` next to project `acme` workload `prod-web`), and
workload ids starting with `bramp-db-` are reserved outside the `default` project. Existing
workloads are not touched, but a collision an older release allowed is reported every reconcile
tick: rename one of the two.

### `require_auth` on managed Postgres DSNs is opt-in

Managed Postgres DSNs handed to compute containers are unchanged unless a `sql` binding sets
`require_auth: true`, which appends `?require_auth=scram-sha-256`. Several drivers reject that
parameter, so check the driver table in the [compute guide](./compute.md) before you turn it on.
The managed servers already accept only SCRAM on network connections.

### `apply`: content paths, kept config and token scope

- A site's `path` and `build.output` resolve against the **manifest file's directory** (an absolute
  path is kept), a site build runs there, and there is no implicit `.`. Run from the manifest's
  directory, a site that sets `path` behaves as before. A site that relied on the implicit `.` now
  publishes nothing (only its `config` is applied): set `path` explicitly. A site that declares
  `routing`, or a `build` without `output`, but no `path` is refused.
- `apply` keeps the `gateway`, `gateway_caps` and `domains` a manifest's `config` leaves unset,
  instead of wiping them. To clear one, write it: `domains: ()` detaches every domain,
  `gateway: None` removes the gateway.
- `apply` reads the site config before it writes it (conditionally, with `If-Match`), so the token
  it runs with needs read as well as write.

### Functions and handlers

- **Rename any operator trigger whose id starts with `decl-`** before upgrading: the prefix is
  reserved for deploy-managed (declared) triggers, and a `PUT` or `DELETE` of such a trigger is
  refused (`400`).
- **A site route's component that declares triggers is refused at activation.** Build it without
  `triggers`, or deploy it as a top-level function.
- **Roles are issuer-bound.** Under multi-issuer `issuer_trust`, a bare `role(x)` no longer
  matches; name the issuers the app accepts roles from with `role_issuers`. Single-issuer trust is
  unchanged.
- **A SQL-writing `wasi:http` handler is answered only after its transaction commits.** A failed
  commit, or a guest that traps after responding, is now a `500`; a guest that never finishes is
  answered `504`. Expect slightly later first bytes for such handlers; streaming handlers and
  bodies over 4 MiB pass through as before.
- **A function webhook whose secret resolves to an empty value is refused at deploy (`400`)**, and
  `boatramp secrets set` refuses an empty value. Set a real secret before upgrading.

### MySQL binlog delta exports from 0.78 cannot be imported

0.79 verifies a MySQL binlog delta on import against the transaction count its export recorded.
A delta exported by 0.78 records none, so importing a chain that contains one is refused with a
request to re-export. Full exports and base dumps from 0.78 still import. After upgrading, take
a fresh base export before the next delta.

## Upgrading 0.77.x → 0.78.x

0.78 needs no store migration. It does tighten several checks, so some configs,
requests and data that 0.77 accepted now behave differently. Check each item below
before you roll.

### Step 1: check your `boatramp.cfg` with the 0.78 binary

**0.78 refuses unknown config keys.** 0.77 silently ignored a key it did not know
in most sections, so a misspelled or stale key in your `boatramp.cfg` (say
`control_lisen`, or a key from an old release) never took effect. On 0.78 that same
file fails to load, and `serve` does not start.

Run the **0.78** binary's offline check against your config **before** you upgrade:

```sh
boatramp config check --config /etc/boatramp/boatramp.cfg
```

It lists every unknown key with its section and a did-you-mean, then exits non-zero.
For example:

```text
/etc/boatramp/boatramp.cfg: REFUSED
  - unknown key "control_lisen" in [serve] (did you mean "control_listen"?)
  - unknown key "serve_concurrensy" in [handlers] (did you mean "serve_concurrency"?)
```

Fix or delete each key it lists. A deleted key changes nothing in how the node runs,
because 0.77 was already ignoring it. Repeat until the check prints `OK`.

### Config that `boatramp apply` now refuses

- **`token_persona_claim` under multi-issuer trust needs `persona_issuer`.** If a
  `token_claims` block trusts several issuers (an `issuer_trust` allow-list of more
  than one, or a `suffix` family) and sets `token_persona_claim`, `apply` now
  refuses it. Name the one issuer that personas may come from. It must be an exact
  `allow` entry, never a suffix match:

  ```json
  "token_claims": {
    "issuer_trust": { "allow": ["https://idp.example.com", "https://partner.example.org"] },
    "jwks": { "discover": "oidc" },
    "token_persona_claim": "role",
    "persona_issuer": "https://idp.example.com"
  }
  ```

  A config already active from 0.77 keeps serving, but until you add
  `persona_issuer` the host seals **no** persona for it. Tokens still seal their
  tenant. Under single-issuer trust nothing changes; `persona_issuer` is optional
  there and must equal that issuer. See
  [issuer-bound personas](./visitor-access.md#the-caller-on-the-other-lanes).
- **A cron `route` must be a canonical path.** `sync` refuses a cron route with a
  `.` or `..` segment (including `%2e`) or a backslash, and the scheduler never
  fires one.

### Requests and deploys that are now refused

- **Tenancy blocks refuse unknown keys.** A handler route's or site's `tenancy` (including each
  `sources` entry) and the project tenancy schema (`boatramp tenancy` / `PUT /api/tenancy`) now
  reject a key they do not know. A deploy, site config or schema with a stale or misspelled tenancy
  key fails with `422` naming the key, and nothing changes. Before 0.78 such a key was silently
  dropped, so the tenancy you deployed could be weaker than the one you wrote. Run
  `boatramp validate` on each `project.cfg` with the 0.78 binary, and fix the keys it names.

- **Non-canonical handler paths get `400`.** A request to a handler route whose
  path has a `.` or `..` segment (including `%2e`) or a backslash is refused
  before any guest runs. Static files, redirects and rewrites still see the
  normalized path. A client that sent such paths to a handler must send the
  canonical path.
- **`requires` is checked on every path that makes a component reachable.**
  `PUT /api/functions/{name}`, function rollback and alias, and site alias now
  refuse with `422` and change nothing when the component's manifest `requires` a
  capability this host lacks. Before, only a site route's activation checked it.
  Run `boatramp capabilities --check <component.wasm>` in CI to catch this before
  deploy.
- **Tenant IDs with leading or trailing whitespace no longer resolve.** A token,
  header or session that carries `" acme"` or `"acme "` as its tenant (own or
  target) is refused instead of resolving a principal.
- **Reserved `x-boatramp-*` headers are stripped.** A client, another guest, or
  an `invoke` caller can no longer set any host-authority header
  (`x-boatramp-verified-claims`, `x-boatramp-verified-issuer-trust`,
  `x-boatramp-stream-principal`, `x-boatramp-trigger`, `x-boatramp-egress-depth`).
  The host removes them before any guest runs and before any proxied upstream sees
  the request. An integration that set one of these headers on purpose, for
  example to test a guest, must go through the real host path instead.
- **A function webhook's host-env secret is refused under the multi-tenant posture.** A webhook's
  `secret_env` is now a secret reference with the same rules as a function's `secrets`: a host env
  var (bare / `env:VAR`) reads the operator's environment and is honoured only when
  `allow_env_secret_refs` allows it. Under the multi-tenant posture the deploy gets `400` (and a
  stored one is refused at delivery). Before upgrading such a node, move each webhook secret into
  the project: `printf '%s' "$SECRET" | boatramp secrets set <name> --stdin`, then redeploy the
  function with `--webhook-secret-env boatramp:<name>`. A webhook whose secret is unset now
  answers `401` (it was `503`).

### MySQL tenancy is byte-exact

Every host-injected tenant comparison on MySQL now compares bytes
(`tenant = CAST(? AS BINARY)`) instead of using the column's collation.

- **Rows can disappear.** Tenants that differ only by case, accent or trailing
  space (`acme`, `ACME`, `acmé`, `acme `) are now distinct. If your data relied
  on collation folding, so that a token saying `ACME` read rows stored as
  `acme`, those rows stop matching after the upgrade. Before you roll, normalize
  the stored tenant values to exactly what your tokens carry. Use a `VARCHAR` or
  `VARBINARY` tenant column, not `CHAR(n)`.
- **Tenant-scoped upserts have conditions.** A scoped ORM upsert on MySQL is
  admitted only when one of these holds:
  - every unique key includes the tenant column (an omitted `AUTO_INCREMENT`
    key is fine);
  - the account holds `TRIGGER` on the table and the table has no `UPDATE`
    trigger. A global `TRIGGER` grant counts only while `partial_revokes` is off.

  Upserts through a view are refused. Otherwise the ORM refuses with
  `OrmError::UnsafeMysqlUpsert`, which names both fixes. ORM upserts and
  `RETURNING` on MySQL failed outright in 0.77, so this does not take away a
  working path. It does define what now works.

### Managed databases: ownership is bound to the project, not its name

**Security fix.** In 0.77 and earlier, a project that was deleted and then created again with the
same name could take over the earlier project's managed database. The database and role names are
derived from the project name, and the only ownership check was whether a sealed credential
existed for the name. That check could be bypassed:

- **Soft delete (the default).** A deleted Shared-Postgres tenant is renamed aside for a 7-day
  grace window. Its credential was kept, so a re-created project re-enabled the old roles, which
  still reach the renamed data.
- **A teardown that failed** left the database, the roles and the credential behind.
- **A container `{{sql.dsn}}`** minted a credential without provisioning, and a later provision
  then skipped the check.
- **`project import --force`** could plant a credential.

0.78 gives every project an **incarnation**: a random id minted when the project is created,
never reused, and deleted with the project.

- Every managed-database credential has a sealed **ownership marker** naming the incarnation that
  minted it. A credential with no marker, or one naming a different incarnation, is never used.
- Only provisioning mints a credential. Serving and `{{sql.dsn}}` only read one, and they
  provision first through the guarded path.
- A soft-deleted database and a teardown that failed are **leftover records**, bound to the
  deleted incarnation. The tenant's credentials move into the record.
- A project **cannot be created** under a name that still has leftovers.
- Only the incarnation that deleted a soft-deleted database can recover it.
- `project import` never writes a credential. The target provisions its own.
- A Single (dedicated) tenant of a project created on 0.78 names its data volume after the
  incarnation, so it can never mount a volume an earlier project left behind.

**What happens on upgrade.** Existing projects are *pre-incarnation*: their incarnation is derived
from their creation time (`legacy-<created_at>`). On first use, 0.78 writes a marker for each
existing credential. This keeps every existing tenant working without operator action. The one
exception is a credential that a soft-delete tombstone kept for an earlier tenant of the same
name: it is moved into that tombstone's leftover record instead, and it is never adopted.
Tombstones written by 0.77 are migrated into leftover records automatically.

**What this cannot detect.** 0.77 recorded nothing about who minted a credential. Suppose a
0.77 teardown failed without leaving a tombstone, and the project was then re-created on 0.77.
That leftover looks exactly like a live tenant, so 0.78 adopts it like any other pre-incarnation
credential. Check for this case with the audit below.

**Rolling upgrade and rollback: do not create or delete projects through a 0.77 node.** The
credential format is unchanged, so 0.77 nodes keep serving every tenant during the rollout. But a
0.77 node knows nothing about incarnations:

- A credential it mints for a project **created on 0.78** has no ownership marker, so the 0.78 nodes
  refuse it (that project has no pre-incarnation fallback).
- A project it **updates** keeps its incarnation: the incarnation is bound to the project record's
  name and `created_at`, which an update keeps.
- A project it **deletes** keeps its incarnation record, and a project it then **creates** under the
  same name runs no leftover check. The 0.78 nodes detect this: the stored incarnation was bound to a
  different `created_at`, so the name's incarnation reads **stale**. Every managed database of the
  name, and every credential bound to the name's incarnation (role grants, S3 sessions, target
  capabilities, shim tokens), is then refused, and an `undecodable_records` alert
  (`stale-incarnation/<name>`) fires. (A delete and re-create by a 0.77 node within the same second
  keeps `created_at` and is not detected.)
- It also does not purge the name's data plane (below).

So, until every node runs 0.78 (and after any rollback to 0.77), route every project create and
delete through a 0.78 node, or make none. A stale name shows in `boatramp db leftovers ls` as
`projectinc/<name>`. Resolve it with `boatramp db leftovers reap projectinc/<name> -y`. This MOVES
every live managed-database credential under the name, with its ownership marker, into a `detached`
leftover record bound to the stale incarnation (none of it can be attributed to the project that
holds the name now, but nothing is deleted), and binds a fresh incarnation to the current record.
Then decide what the detached record stands for:

- **The current project is the same owner** (for example, the name was only re-created by
  mistake): `boatramp db leftovers recover <key>` puts the credentials back under the current
  incarnation with fresh markers.
- **It is not:** `boatramp db leftovers reap <key>` (or `forget`) drops the record. The databases
  and roles are untouched either way. The next provision probes for them and refuses to adopt
  them; clear them with `boatramp db drop database <binding> -y --orphan`, or keep them, before the
  project provisions afresh.

Tokens and other credentials minted for the project after the resolution are bound to the fresh
incarnation; mint them again.

**The ownership-marker master is never re-minted silently.** Markers are MACs under a key derived
from one master secret (`managed-sql-mac/master`, sealed with the `[secrets]` envelope). If that
record is lost while markers exist — a store restored without it, an operator delete — every managed
database is refused and an `undecodable_records` alert (`managed-sql-mac-master`) fires, rather
than a new master quietly turning every credential "foreign". `boatramp db leftovers ls` lists it
as `managed-sql-mac/master`. Once you have checked that every live credential belongs to the
project that holds its name, `boatramp db leftovers reap managed-sql-mac/master -y`
(System·Admin, audited) mints a new master and re-marks each credential under its project's
current incarnation. A name with no live incarnation is skipped and stays refused.

A project's first credential is minted with a put-if-absent. Two nodes provisioning the same new
tenant at once therefore converge on one password: the loser waits for the winner and uses its
credential, never a second one.

#### Audit an existing deployment for orphaned databases (do this once, after upgrading)

1. **List the leftovers** (System·Admin):

   ```sh
   boatramp db leftovers ls
   ```

   This shows every soft-deleted database (with the aside name and when the reaper drops it), every
   failed teardown (with its last error), and every record from 0.77 not yet migrated. The listing
   is node-global. `boatramp project doctor` reports the same items as findings.

2. **Reap or recover each one.**
   - `boatramp db leftovers recover <key>` restores a soft-deleted database. This works only for
     the project incarnation that deleted it.
   - `boatramp db leftovers reap <key> -y` drops a leftover now. This is irreversible.
   - `boatramp db leftovers forget <key> -y` removes only the record. Use it for a record you have
     dealt with by hand.

   A project of the same name can be created once its leftovers are gone.

3. **Compare each shared server's databases against the live projects.**
   - Per-tenant databases are named `<database>_<tenant>…`.
   - An aside left by a soft delete or an import is named `<database>_<tenant>…__deleted_<unix-time>`
     or `…__old_<unix-time>`.
   - List them on the shared server, connected as its superuser:

     ```sh
     psql "$SHARED_SERVER_SUPERUSER_URL" \
       -c "SELECT datname, pg_get_userbyid(datdba) FROM pg_database ORDER BY 1"
     ```

   A per-tenant database whose project no longer exists, or an aside with no leftover record, is
   an orphan. If the project still exists, clear it from inside that project with
   `boatramp db drop database <binding> -y --orphan`. Otherwise drop it by hand as the superuser,
   once you have kept any data you need.
4. **Check that each live project really owns its database.** This is the case 0.78 cannot detect
   on its own: a project deleted and re-created on 0.77. For any project you know was re-created
   on 0.77, confirm that the data in its database is that project's own. If it is not, drop the
   database (and its roles) and let the project provision a fresh one.

### A deleted project's name no longer carries anything to the next owner

**Security fix.** A project's data and credentials were keyed by its NAME, and a project delete
left most of them behind. So a project later created under the same name by a different owner
inherited a lot from the earlier one:

- **Role tokens:** every role token scoped to it (`project_admin@acme`, site grants).
- **Handler data:** its handler KV (`hkv/`), blob objects (`hblob/`) and per-site SQL databases.
- **Messaging:** its pending messages, dead letters and consumer-group offsets.
- **Sessions and runs:** its persisted sessions and run streams.
- **GraphQL:** its GraphQL subgraphs and persisted-query safelist (after a plain delete).
- **Compute shim tokens:** these were re-issued byte-for-byte to a same-named workload.

0.78 changes this in four ways:

- **Everything under the name goes with the delete.** A project delete, plain or `--force`, now
  purges all of it, including the messaging payload objects in the blob store.
- **Every project-bound credential is bound to the project's incarnation.** A credential minted for
  one incarnation never works for another, so a project created again under the name honours none
  of the earlier one's. No clock is involved.
  - **Role tokens** carry, for every project their scoped grants target, the incarnation they were
    minted for (the `br_pinc` claim). A grant holds only while its project still has that
    incarnation; delegated, PoP/DPoP-bound and MCP tokens inherit it from their root, and an OIDC
    exchange binds to the incarnation current at the exchange.
  - **S3-ingress sessions and target capabilities** carry the incarnation they were minted under.
  - **Compute shims** admit a token only while its project still has the incarnation the token was
    minted under, so a replica of the deleted project that is still running reaches nothing of a
    project re-created meanwhile.
- **Writes are decided on a fresh read.** A control-plane WRITE reads the project's incarnation
  linearizably, so a node whose view still lags a delete + re-create never lets the earlier
  owner's token mutate the new project.
- **Re-creating the name is refused while leftovers remain.** This covers data written by an
  in-flight request after the delete, or data a 0.77 node did not purge. The refusal names what
  remains; purge it with `boatramp project rm --force <name>`, which also works on a name with no
  project record. The data goes first and the project record last, so a delete whose data purge
  fails keeps the project (an error, never a silent success) and can simply be retried.

#### Retire pre-0.78 tokens (after the upgrade)

A project-scoped credential minted by 0.77 or earlier — a role token, an S3-ingress session, a
target capability — carries no incarnation. With `[security] honour_unbound_tokens = true` (the
0.78 default) it keeps working on a project created before 0.78, and on no project created (or
re-created) by 0.78. It cannot tell a pre-0.78 project from one a 0.77 node re-created under the
same name during the rollout, so retire them:

1. **Re-mint** every project-scoped token that is still in use with the 0.78 CLI or API
   (`boatramp token create`, or the OIDC exchange). A role on a project that does not exist is
   refused (`409`): create the project first. For an offline `boatramp token mint`, pass
   `--incarnation <project>=<id>` for each project a scoped role targets; `boatramp project show
   <project>` prints the id.
2. **Watch** `boatramp_unbound_token_uses_total{outcome="honoured"}` on `/api/metrics` (every node).
   Each use of a pre-0.78 token is also logged under `boatramp::audit` with the token id, so you can
   find who still presents one.
3. **When it stays at zero**, set `honour_unbound_tokens = false` in the `[security]` overrides of
   every node's `boatramp.cfg` (or `BOATRAMP_SECURITY_HONOUR_UNBOUND_TOKENS=false`) and restart.
   From then on a pre-0.78 credential's project-scoped grants are void everywhere; its global and
   `default`-project grants are kept. A later release defaults the switch off.

#### Known limits

- **Remote sqld per-site databases** (the cluster `sqld` libsql mode) are not dropped
  automatically. Each site's namespace is derived from its name, and a project's namespaces cannot
  be listed from the name alone, so drop them per site.
- **Credential expiry:** cloud-native blob-upload credentials (AWS, GCS, Azure) are enforced by the
  cloud provider on the `hblob/<project>/…` prefix, so they stay valid until their own short,
  clamped expiry. Run attach tokens name one server-minted run whose state is purged with the
  project, so they reach nothing of a re-created one.
- **OIDC mappings name projects:** an OIDC exchange binds a role to the incarnation the project has
  AT the exchange. An identity provider whose claim mapping still grants `…:<name>` after the
  project was deleted and the name re-created by someone else hands that role to the new project —
  update the mapping when you delete a project.
- **Coherence window:** a READ authorization may see a project's previous incarnation for the same
  short window (a Raft follower's apply lag, the shared-mode cache fence) that already applies to
  the RBAC policy itself; writes never do (above).
- **First-mint race:** two nodes provisioning the same new tenant at once converge on one
  credential — the loser waits (up to 15 s) for the winner's. A 0.77 node in the mix writes no
  ownership marker, so a credential it minted for a project created on 0.78 is refused (see the
  rolling-upgrade caveat above) rather than shared.
- **A same-second re-create by a 0.77 node** keeps `created_at`, so it is not detected as stale.

### Finish the default-scope migration before naming a project like a default-project site

Until the default-scope migration is finished — the store is un-migrated, or migration 2 is in its
dual soak — the default project's guest data (KV, messaging, blobs, per-site SQL files) lives at
the bare `<family>/<site>/…` spelling. That is exactly the name-keyed scope of a project named like
the site. So, while the migration is unfinished:

- a project named like a `default`-project site or compute workload is not created, deleted, purged
  or counted for leftovers (`409`, naming the site), since anything under the name may be the
  default project's data. The same holds for the reserved scopes — `fn` (where the default
  project's functions live), `bus`, `_compute` — and for any name whose stored KV, messaging, blob
  or per-site SQL data has an item the project of that name does not own (its sites and compute
  workloads): the check reads the data itself, not only the configuration. So, for instance, a
  project whose sites were deleted but left data behind cannot be deleted until the migration is
  finished;
- the `default` project gets no new site or compute workload named like an existing project;
- a project that may be deleted is purged NARROWLY: only the second-level segments it owned when the
  delete was checked (its sites, compute workloads, `fn`/`bus`/`_compute`), never the whole
  `<family>/<name>/` prefix — so data written under any other segment in the meantime (it may be the
  default project's) is never wiped.

Finish the migration first — `boatramp migrate`, `boatramp blob rehome --finalize`, then
`boatramp migrate --finalize` — or rename the default-project resource. A fresh store, or one
already finalized, is unaffected.

### New config keys and rolling upgrades

0.78 adds four optional keys. Each defaults to the 0.77 behaviour:

| Key | Where | Default |
| --- | --- | --- |
| `control_listen` | `[serve]` | unset: `/api`, the console and `/mcp` stay on `serve.addr` |
| `s3_ingress_containers` | `[serve]` | empty: no per-container CORS or caps |
| `serve_compile_concurrency` | `[handlers]` | the built-in node-wide cap |
| `persona_issuer` | `token_claims` | unset (required only as above) |

A 0.78 node refuses any key it does not know. An older node does **not** refuse every
new key. Its behaviour differs by key:

- **`persona_issuer`:** a 0.77 node and the 0.77 `apply` refuse it as an unknown
  field.
- **`control_listen`, `s3_ingress_containers`, `serve_compile_concurrency`:** a
  0.77 `serve` **silently ignores** these keys. A 0.77 node given a
  `control_listen` config still serves `/api`, the console and `/mcp` on its
  public `serve.addr`.

So, on a cluster, finish rolling every node to 0.78 first
([below](#3-roll-a-cluster-node-by-node)), then add the keys. If you
[roll back](#rollback) to 0.77 after adding `control_listen`, keep the public
listener firewalled the way your control surface needs, because 0.77 merges the
control surface back onto it.

## 3. Roll a cluster node by node

A cluster is the same binary and the same commands as a single node. Upgrade it
**one node at a time**, keeping the cluster above quorum throughout:

1. Fetch the new binary/image on one node.
2. Restart that node's `serve`. A node that already has durable Raft state
   **resumes** from it on restart — it never re-founds and never re-joins — so a
   plain restart on the new binary rejoins the existing cluster. (A node whose
   Raft volume was wiped must rejoin via a seed; see
   [Deploy a self-hosted cluster](./deploy-cluster.md#restart--resume).)
3. Wait for it to report `ready` in `boatramp cluster status` before moving to the
   next node, so you never take two voters down at once.
4. Repeat for each node.

**Leader-aware ordering.** Restarting the **current leader** triggers a
sub-second Raft re-election (a brief write pause; there is no explicit
leadership-transfer call today). To minimise elections, roll the **followers
first and the leader last** — `cluster status` marks which node is `leader`.

**Certificates need no per-node work.** In a cluster the leader owns TLS issuance
and every node serves the **replicated** certificate, hot-swapping on renewal, so
a rolling restart does not re-issue or move certs. See
[Manage certificates in a cluster](./cluster-certs.md).

**On Kubernetes this is automated.** The in-binary operator drives a
**quorum-aware** rolling upgrade when you bump `spec.image` — it pauses the
StatefulSet rollout whenever the cluster lacks a spare ready voter, so the upgrade
never drops below quorum. See [Rolling upgrades](./kubernetes.md#rolling-upgrades).

> **Mixed versions are a transient, not a supported steady state.** A rolling
> upgrade briefly runs two versions at once. Pre-1.0 there is no cross-version
> compatibility guarantee, so this window is only safe when the release notes
> flag **no** store/keyspace/Raft-log change across the span. A release that
> **does** require a `boatramp migrate` is **not** a drop-in rolling upgrade —
> plan a coordinated maintenance window, run the migration once (against the
> leader, which replicates it to every follower), and expect the old binary to
> refuse the migrated store.

## Rollback

A cluster on 0.79 or later must drain the newer wire-protocol entries before any node runs an
older binary. See
[Downgrading after the protocol was raised](./deploy-cluster.md#downgrading-after-the-protocol-was-raised).

Otherwise there is **no in-place downgrade**. An older binary may refuse a store a newer
release has migrated forward, and pre-1.0 the keyspace can change between
versions — so rolling back is **restore-from-backup**, not a version flag:

1. Stop `serve`.
2. Restore the pre-upgrade backup — blob store, then KV store, then the KEK if you
   use `secrets: local` (and, in a cluster, each node's own Raft store). See
   [Back up & restore](./backup.md#restore).
3. Start the **previous** binary against the restored store.

If a release's store migration supports the staged `--stage` → soak →
`--finalize` flow, the soak window (before `--finalize`) is your low-risk
rollback point: the server dual-reads the new and old layouts, so you can revert
to the previous binary without a restore until you finalize. Once finalized, the
old-layout keys are gone and the backup is the only way back.

> **Not the same as `boatramp rollback`.** The [`rollback`](../reference/cli.md#boatramp-rollback)
> command (and `function rollback`) rolls back a **site's or function's
> deployment** to an earlier version of *your* content — it does **not** downgrade
> the boatramp server itself.

## See also

- [Install boatramp](./install.md) — how to fetch the binary/image.
- [Back up & restore](./backup.md) — your rollback.
- [Upgrade a store to project scoping](./upgrade-store-to-projects.md) — the store-migration pattern.
- [Deploy a self-hosted cluster](./deploy-cluster.md) · [Manage certificates in a cluster](./cluster-certs.md).
- [Maturity, validation & support](../explanation/maturity.md) — the pre-1.0 support stance.
