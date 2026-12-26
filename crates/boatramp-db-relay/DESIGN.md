# The database relay — design

How compute guests reach a `tenant: shared` managed database server without the server joining a
tenant's network, and without trusting anything a tenant controls.

## Shape

- **One relay process per node** (`boatramp __db-relay`), separate from the server process so a
  node restart keeps every session. The node pushes the whole `Policy` over a `0600` control
  socket every tick (2 s) with a 20 s lease; a stale policy admits nothing. A newer relay version
  takes over the TCP ports while the older one drains — on the very sockets the node holds (see
  below), or, when the node holds none (it restarted), by binding beside the old one
  (`SO_REUSEPORT`); draining relays keep
  receiving policies, so a revocation still reaches the sessions they carry.
- **Who runs it.** By default the node starts it as a detached child (its own process group) and
  adopts it after a restart when protocol and version match; otherwise it starts a new one and
  drains the old. Under an init system the relay is its own service and the node only pushes to
  its socket (`compute.db_relay_socket`); the NixOS module does this (`boatramp-db-relay`,
  `restartIfChanged = false`, `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` only, hardened sandbox) —
  see *The NixOS unit* below.
  A node running as root starts its detached relay unprivileged (see `privdrop`): in the forked
  child, before `exec`, it opens the relay's two directories as descriptors, reduces the bounding
  set, becomes its own dedicated uid (the `boatramp-relay` account if it exists, else one
  allocated once from 59200–59999 with no account or group, recorded by the node; never root,
  never the shared `nobody`). That range lies inside the default `useradd` range (1000–60000; it
  allocates from the bottom, so a collision needs ~58 000 accounts first), so the recorded uid is
  re-checked against the accounts and groups at **every** relay start: once one owns it, the relay
  is not started and the critical `db_relay_uid` alert names the uid and the fix (create the
  `boatramp-relay` system account — the packaging step: `useradd --system --no-create-home
  --shell /usr/sbin/nologin --user-group boatramp-relay`). It then closes every other inherited descriptor (`close_range`, from fd 5),
  and raises only those two capabilities into the ambient set (`no_new_privs` set). The relay
  owns only what it writes: its control-socket directory (`db-relay/ctl`) and each project's
  socket directory, given to it by the node through descriptors opened without following a
  symlink. The node's state directory (`db-relay/`: the `current` record, the log, the uid record)
  and the socket root stay root's; the log is opened by the node and passed as stderr. The node
  reaches control sockets without following a symlink (`O_PATH | O_NOFOLLOW`, checked to be a
  socket, connected through its descriptor), so nothing the relay plants is ever followed by root.
  Leftovers of an earlier layout in the state directory (a symlink, a directory, a hard link or a
  foreign-owned file at `current`, `relay.log` or `relay-ids`; a symlink in place of the directory
  itself) are unlinked — never followed — before the node writes its own files.
- **Draining has a deadline.** A relay handed over from keeps carrying its open sessions for at
  most `DRAIN_DEADLINE` (1 h, timed by the node's own clock from when it told the relay to drain,
  or from when it found it draining); after that the node ends it. **Nothing a relay reports is
  trusted for this** — not its pid, not its draining state:
  - the node kills only through a pidfd it pinned itself: at spawn (`pidfd_open` on its own
    child, before it can be reaped), or, for a relay a previous process of this node started,
    found in this node's own control directory, from the kernel's record of who listens on its
    socket (`SO_PEERCRED`), checked to run as the relay's uid (every uid in `/proc/<pid>/status`)
    and not to be the node itself;
  - at the kill, `SO_PEERCRED` must still name that pinned pid with the relay's uid, and
    `/proc/<pid>/status` must show the relay's uid;
  - an external relay (an init-system unit, the NixOS module's) is never killed.
  A compromised relay can therefore at most get processes of its own uid ended. Long-lived pooled connections
  would otherwise keep an old relay (and its code) running forever; clients reconnect through the
  new one. The node reaps every relay it started, so none lingers as a zombie.
- **The node holds the relay's listening sockets.** Each answer to a push attaches (`SCM_RIGHTS`)
  the sockets of listeners the node does not hold yet; the node keeps them and gives them to every
  relay it has not given them to (a restarted, respawned or newly external relay, recognised by
  its pid) before pushing: that relay listens on them instead of binding. A relay crash, restart
  or handover therefore never frees a port — clients queue on the held socket, and no other
  process can bind it in the gap. A descriptor is held, handed on or listened on only if it is a
  listening TCP socket bound exactly as its key says (address, port, interface) in the node's own
  network namespace (`SO_NETNS_COOKIE`, or `SIOCGSKNS` on kernels before 5.14): a relay is not
  trusted to hand the node anything else. The NixOS unit also forbids the relay any namespace of
  its own (`RestrictNamespaces=true`).
- **The relay holds its whole port range** (`Policy.reserve_ports`) on every listener address
  from its first policy; a port with no server refuses. Each answer reports the servers' ports it
  does not hold (`unbound`); the node routes no consumer to those (no DSN is rendered, so the
  consumer waits) and raises the `port_unavailable` alert. This is what defeats a local
  process squatting a relay port to collect logins (Postgres cleartext / MySQL clear-password
  requests). A range below 1024 additionally keeps unprivileged processes off it. The binding
  shims' ports follow the same rule through the same mechanism (`compute::port_claims` records
  what an owner does not hold and raises the alert; the owner's resolver reports its bindings
  `unavailable`, and the reconcile launches no replica whose bindings are unavailable).
- **The policy is leader-built.** Only the leader node computes and pushes it (from the deploy
  store's replica states, the verified tenancy records and the backends' guest registries), so a
  follower never pushes a divergent view.
- **One stable port per shared server** from `compute.db_relay_ports`, persisted (compare-and-
  swap) and never reassigned: running consumers carry it in their environment.
- **The guest-facing name is `<alias>.shared.<domain>`** (`compute::shared_db_host`), answered
  with the relay's address (the native internal DNS answers it with the bridge gateway; docker
  maps it to `host-gateway`, also for IPv6 lookups to a discard-only address, so it never reaches
  DNS). A workload name has no dot, so it never collides with a consumer's own `<workload>`; and
  `shared` is a **reserved project name** (refused by the one gate every route that brings a
  project into being goes through — create, import, clone, a `project sync` write;
  `project::RESERVED_DNS_LABELS`), so no project's `<workload>.<project>.<domain>` can be taken
  over by it. A project named `shared` from before the reservation (an entity, or records only) is
  raised at node start as the `reserved_project_name` health alert (move it to another name). Reserving the label was preferred over a label that cannot be a project name
  (one with `_` or another non-hostname character): such names are refused or mangled by hostname
  validators in clients and drivers, and `shared` keeps the DSN readable.
- **The server runs on its own network** (docker: `boatramp-srv-<alias>`, publishing no host port,
  reached at its own address; native: a `default` guest the per-project isolation tables wall
  off). No tenant container is ever attached to it. A server an older release left on the default
  project's network is not force-relaunched: it moves at its next restart, and the node warns.

## The per-connection decision

In order, each step refusing (and counting the reason) on failure:

1. **Fresh policy** — pushed within its lease (`stale-policy`).
2. **Trustworthy identity** — see below; for TCP, the isolation that makes source addresses
   trustworthy must be in force, as confirmed within its own short lease (three ticks, so a
   wipe stops admissions within seconds even if pushes stall) (`isolation-not-in-force`,
   `unknown-source`).
3. **A server behind the port** (`no-server`) and **the project a tenant of it**
   (`not-a-tenant`).
4. **Session cap** per project and server (`session-cap`).
5. **The login is the tenant's own** (`foreign-login`), read from the first bytes before any byte
   reaches the server. Postgres: the startup `user` and `database` against the tenant's role
   names (runtime, owner, per-replica dynamic roles; for the default tenant the server's user and
   the `rls_session` app role) and database — read before the server is even dialled; MySQL: the
   handshake `user`. An empty allowed set refuses everything.
6. **Cancel requests** — at most 20 per project per second (`cancel-rate`): a cancel carries a
   32-bit backend secret, which this keeps from being brute-forced.
7. **Splice** (`upstream-unreachable` if the server cannot be dialled). Authentication (SCRAM)
   stays between client and server; the relay never sees a password.

A Postgres `SSLRequest` / GSS request is answered `N` by the relay itself (managed servers serve
plaintext on their private network), so the startup packet is always readable; a client that
insists on TLS (`sslmode=require`) fails, as it would against the server directly.

**Revocation.** Every push recomputes the tenancies; an open session whose project lost its
tenancy is reset (TCP RST) within one tick, also on a draining relay.

**Observability.** Per `(project, server)`: accepted, refused by reason, revoked, open sessions,
bytes, uninspected (MySQL TLS); exported as `boatramp_db_relay_*` metrics. Every accept, refusal
and revocation is an audit event (tracing target `boatramp::db_relay::audit`), bounded between
pushes with a dropped-event count.

## Who a connection is

- **TCP:** the source address, matched against the node's view of its guests.
  - **docker:** a container boatramp launched (its `boatramp.*` labels) *on its own project's
    network*, arriving on that network's bridge. Each listener is bound to one bridge
    (`SO_BINDTODEVICE`), with strict reverse-path filtering where the kernel allows. Labels alone
    never place a container in a project (an image can carry any label), and a one-shot is never a
    guest.
  - **native:** the address the node allocated to that replica, arriving on the bridge the
    listener is bound to, made trustworthy by the per-port anti-spoof rules. "In force" means the
    isolation tables AND every present guest port's `brl2-<port>` table are installed; it is
    re-checked live when the policy is built, not only at the next apply. An address claimed by
    more than one replica (a stale record next to a new one) is dropped from the guest set.
  - **remote, rootless or Desktop docker:** its bridges are not visible here, so there is no
    relay for it at all.
- **Unix (`transport: unix`):** the socket the connection arrived on.
  - Each project has its own directory `<data_dir>/compute/dbsock/<project>`; the relay serves
    `.s.PGSQL.<port>` / `.s.MYSQL.<port>` in it only for the servers the project is a tenant of,
    and removes a socket when the tenancy goes.
  - The directory is mounted read-only at `/run/boatramp/db` into that project's containers only.
    The backend derives the mount source from the launch's own project (the reconcile's key),
    never from the spec, and a project name cannot contain a path separator.
  - Permissions: the root holding the projects' directories is `0711` (it cannot be listed;
    `0700` is not possible because the native backend's user-namespaced worker must pass through
    it); each project directory `0755` (owned by the dropped relay's uid; under the NixOS module
    the root is setgid `2711` to the relay's group and project directories are `0775` in it, see
    *The NixOS unit*); sockets `0666`. A container can connect but cannot create, remove or
    replace anything there: the mount is read-only even for a host-root container. The NixOS
    module's data directory above it is `0750`.
  - No shared volume can alias it (volumes live under `compute/volumes/`). The relay never follows
    a symlink when it replaces a stale socket (`symlink_metadata`, sockets only) and only removes
    a file whose device and inode are the ones it bound.
  - Peer credentials are not used: under user namespaces they say nothing reliable about the
    project; the path does.

## Export/import one-shots: direct, not through the relay

The original plan routed boatramp's own export/import clients (`pg_dump`, `pg_restore`, `psql`,
`mysqldump`, `mysqlbinlog`, `mysql`) through the relay as an operator principal. They instead
join the shared server's network directly, for their run only:

- The relay could add only an identity check for them. It could not check the database: the
  maintenance side legitimately connects to several (the maintenance database, the shadow, the
  live one). Identity is already structural for a one-shot: only boatramp creates it.
- Routing through the relay would need a grant pushed synchronously to the relay before every
  one-shot (the tick is too late for a client that connects at once), for no added check.
- The native backend already gives one-shots exactly this (a target grant: the one-shot reaches
  the one database it works on).

What makes the direct join safe:

1. **The client is boatramp's.** Its image is chosen by boatramp from the server's reported
   version (`pgvector/pgvector:pg<major>`, `mysql:<maj.min>`, bounded parses), or the operator's
   `pg_client_image` / `mysql_client_image` override — never tenant input; its argv is built by
   boatramp. The container is created from the image ID resolved right after the pull, so a tag
   that moves in between cannot swap what runs. (An operator who wants a fixed client pins the
   override by digest.)
2. **It joins that one network alone.** For a server-network target the one-shot's only network
   is the server's (`network_mode`), with no default-bridge attachment. The node asks for the
   network the replica actually runs on (`ComputeBackend::replica_network`), never a name built
   from tenant input.
3. **Every exit path removes it.** `auto_remove` on a normal exit; a forced removal on every
   create/attach/start/guard failure; the run's backstop timeout removes it; and the docker
   backend's per-tick sweep removes any one-shot (label `boatramp.ephemeral`) that is not running
   and not in flight in this process — the case of a node that died between create and start.
4. **Bundle content cannot turn the client into a pivot.** Every `mysql` fed input runs with
   `--binary-mode` (no client commands; input carrying a NUL is refused first) and
   `--local-infile=0` (no client-side file reads); the driver refuses to feed input to a `mysql`
   without both, also when wrapped in `sh -c`. Untrusted Postgres dumps are applied by
   `pg_restore` (which has no client commands); the WAL-delta replay feeds `psql` a script
   boatramp renders itself, with every value a quoted literal under
   `standard_conforming_strings` and NUL-bearing values refused, so no decoded value can start a
   `\!` or `\copy … program` line. The apply role is a fresh non-superuser confined to the shadow.

## Env records and shim tokens

The env-change relaunch keeps, per replica, an HMAC-SHA256 of its rendered env under a cluster key
(`cluster-secrets/env-digest-key`: created once by compare-and-swap, sealed path-bound with the
`[secrets]` envelope when one is configured, in a global family no storage migration, export or
import touches; a key at the pre-release location `compute/env-digest-key` is deleted at node
start), never the values, so the record is no offline oracle for a weak secret. The records are node-runtime state (`compute_env`, never exported or imported; a
test checks that every `project/<p>/<family>` the code writes has an import class). The binding
shims' token key is persisted per node (`node-secrets/<node>/shim-token-key`, sealed path-bound
with the `[secrets]` envelope), so a node restart neither invalidates running replicas' tokens nor
changes their rendered env; without an envelope a replica whose tokens were lost is relaunched
once. The env-change check never renders such a replica (rendering would register a fresh token
for it and mask the loss); it is left to that relaunch.

## Consumers, upgrades and env changes

- A consumer is launched only once its DSN renders (its tenancy exists); until then it waits, with
  the reason on the replica.
- A running replica whose rendered binding env changes (a credential rotation, a server that
  moved, a DSN that now goes through the relay) is relaunched by the reconcile, one replica of a
  workload at a time and only once the others are ready (see `compute::EnvRecord`). Replicas
  started by a release without that record adopt their current render; after an upgrade from
  0.79, operators restart a shared database's existing consumers once (upgrade notes).

## Fail-closed cases

The relay down (no other path exists), a policy past its lease, the native isolation tables
wiped, a docker daemon whose bridges this node cannot see (no relay at all), a microVM or a remote
docker daemon asking for `transport: unix` (refused at launch).

## The NixOS unit

The module runs the relay as its own system user and group, `boatramp-relay` (never the server's
user): a compromised relay holds none of the server's files, keys or credentials.

- **Control socket.** `/run/boatramp-db-relay` (`RuntimeDirectory`, `0750 boatramp-relay`) holds
  `control.sock`, which the relay creates `0660` (`__db-relay --group-access`). The server's unit
  carries the relay's group (`SupplementaryGroups`), so the server, and only processes in that
  group, can push to it.
- **Project socket directories — group ownership, not descriptor handover.** The server is not
  root under the module, so it cannot give the relay a directory by `chown`; and handing the
  relay a directory descriptor over the control socket grants nothing — creating a socket in a
  directory needs write permission on it whatever path reaches it. So the root is shared through
  the group, the simplest arrangement that keeps the server in control:
  - `compute/dbsock` is the server's, mode `2711`, group `boatramp-relay`. The setgid bit makes
    each project directory the server creates join the relay's group; the server makes it `0775`
    (`ensure_db_socket_dir` keeps the bit, and fixes the group of a directory made before). The
    relay creates its sockets there.
  - The root is never group-writable: only the server can create, rename or replace a project
    directory — which is what a container mounts — so the relay cannot redirect a mount. What the
    relay can do inside a project directory (create or remove entries) is what it does anyway:
    serve that project's sockets.
- **It sees nothing else of the data directory.** The unit mounts an empty read-only tmpfs over
  the data directory and binds only `compute/dbsock` back into it (`TemporaryFileSystem` +
  `BindPaths`); the data directory stays `0750` for the server.
- **Tested** by the `nixos-service` VM check: the relay's uid is `boatramp-relay`'s (not root,
  not `nobody`, not the server's); the socket and directory modes; the relay's view of the data
  directory; the server's user without the group, and a stranger, cannot reach the socket; with
  the group it pushes a policy, and a tenant's login reaches its database through the relay while
  another login is refused.

## Residual risks (accepted)

- **MySQL logins are mostly not inspected.** The stock `mysql` image serves TLS, and clients use it
  when offered; any handshake with `CLIENT_SSL` (also a full-length one carrying a decoy user)
  is treated as hiding its login. For MySQL the relay therefore enforces source identity and
  tenancy, and the server enforces the login (password, grants); a session can also change user
  after login (`COM_CHANGE_USER`), under the same server checks. Such sessions are counted
  (`uninspected`). Stripping TLS from the greeting was rejected: without TLS, MySQL 8's default
  `caching_sha2_password` needs an RSA key exchange many clients refuse.
- **Postgres cancel requests** are forwarded without a login check (they carry no login); acting
  on another session needs its 32-bit backend secret, and they are rate-limited per project.
- **Unix sockets on a host without the NixOS module's `0750` data directory**: a local user who can
  traverse the data directory and knows a project name can reach that project's sockets; the
  login and the database grants still apply.

## Tests

- `tests/relay.rs`: admission, logins, caps, revocation, handover, drain, the control socket, the
  unix socket's identity and revocation (loopback, no root).
- `boatramp-node` `db_relay_docker_live` (docker-in-docker): tenants through the relay, foreign
  logins and non-tenants refused and metered, the shared name never leaving the host, an export
  one-shot on the server network alone leaving no member behind, sessions across a node restart
  and a relay handover, revocation within a tick, a unix tenant on a read-only socket, the server
  never initiating (also after a ruleset flush) and relaunching after one.
- `native_db_relay_live` (native bridge, root): the same on the native backend, plus admissions
  stopping while the isolation tables are wiped, no consumer ever relaunched for a changed env, the
  relay's dedicated uid and file ownership, its descriptors, ports held across a relay crash, no
  planted symlink followed, and a relay past its drain deadline ended (session and all).
- `nixos-service` (NixOS VM): the relay unit as its own user, its group-accessible socket, its view
  of the data directory, and a tenant served through it.
