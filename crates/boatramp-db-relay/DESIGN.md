# The database relay — design

How compute guests reach a `tenant: shared` managed database server without the server joining a
tenant's network, and without trusting anything a tenant controls.

## Shape

- **One relay process per node** (`boatramp __db-relay`), separate from the server process so a
  node restart keeps every session. The node pushes the whole `Policy` over a 0600 control socket
  every tick (2 s) with a 20 s lease; a stale policy admits nothing. A newer relay version takes
  over the TCP ports (`SO_REUSEPORT`) while the older one drains; draining relays keep receiving
  policies, so a revocation still reaches the sessions they carry.
- **One stable port per shared server** from `compute.db_relay_ports`, persisted (compare-and-
  swap) and never reassigned: running consumers carry it in their environment.
- **The server runs on its own network** (docker: `boatramp-srv-<alias>`; native: a `default`
  guest the per-project isolation tables wall off). No tenant container is ever attached to it.

## Who a connection is

- **TCP:** the source address, matched against the node's view of its guests: on docker, a
  container boatramp launched (labels) on the bridge the connection arrived on (each listener is
  bound to one bridge with `SO_BINDTODEVICE`; strict reverse-path filtering where the kernel
  allows); on the native backend, the address the node allocated to that replica, made
  trustworthy by the per-port anti-spoof rules. While the native isolation tables are not in
  force, nothing is admitted.
- **Unix (`transport: unix`):** the socket the connection arrived on. Each project has its own
  directory `<data_dir>/compute/dbsock/<project>`; the relay serves `.s.PGSQL.<port>` /
  `.s.MYSQL.<port>` in it only for the servers the project is a tenant of. The directory is
  mounted read-only at `/run/boatramp/db` into that project's containers only (the root holding
  the projects' directories is `0711`, so it cannot be listed; the data directory above it is
  `0750` on the NixOS module): the backend derives
  the mount source from the launch's own project (the reconcile's key), never from the spec, and a
  project name cannot contain a path separator. The directory is root-owned `0755`, the sockets
  `0666`: a container's mapped uid can connect but cannot create, remove or replace anything in
  it (the mount is read-only even for a host-root container). There is no shared volume that can
  alias it (volumes live under `compute/volumes/`), and the relay never follows a symlink when it
  replaces a stale socket (`symlink_metadata`, sockets only) and only ever removes a file whose
  device and inode are the ones it bound. Peer credentials are not used: under user namespaces
  they say nothing reliable about the project, the path does.
- Either way the **login** is checked before a byte reaches the server: Postgres startup `user`
  (when the policy names users) and `database`, MySQL handshake `user`. A MySQL client that starts
  TLS hides its login; it is checked for identity and tenancy only and counted as uninspected.
  Postgres `SSLRequest` is answered `N` by the relay itself (managed servers serve plaintext on
  their private network), so the startup packet is always readable.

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
   is the server's (`network_mode`), with no default-bridge attachment.
3. **Every exit path removes it.** `auto_remove` on a normal exit; a forced removal on every
   create/attach/start/guard failure; the run's backstop timeout removes it; and the docker
   backend's per-tick sweep removes any one-shot (label `boatramp.ephemeral`) that is not running
   and not in flight in this process — the case of a node that died between create and start. A
   live gate checks that a failed one-shot leaves no member on the server network.
4. **Bundle content cannot turn the client into a pivot.** Every `mysql` fed input runs with
   `--binary-mode` (no client commands; input carrying a NUL is refused first) and
   `--local-infile=0` (no client-side file reads); the driver refuses to feed input to a `mysql`
   without both. Untrusted Postgres dumps are applied by `pg_restore` (which has no client
   commands); the WAL-delta replay feeds `psql` a script boatramp renders itself, with every value
   a quoted literal under `standard_conforming_strings` and NUL-bearing values refused, so no
   decoded value can start a `\!` or `\copy … program` line. The apply role is a fresh
   non-superuser confined to the shadow.

## Fail-closed cases

The relay down (no other path exists), a policy past its lease, the native isolation tables
wiped, a docker daemon whose bridges this node cannot see (remote, rootless, Docker Desktop: no
relay at all), a microVM or a remote docker daemon asking for `transport: unix` (refused at
launch).
