# Declare a managed database

**For: operators & app developers**

A project handler that opens a `sql` / `orm` binding needs a database behind it.
boatramp can **provision and fully manage** that database for you — mint its
credential, seal it, follow the workload across restarts — driven entirely from
the `apply` manifest. You declare *what* you want (a Postgres 16, medium-sized,
shared-tenant, with `pgcrypto`); boatramp provisions it, wires the `sql` binding,
and **never puts the credential in your manifest**.

This is the declarative front door onto the daemon-level managed-database stack.
Before v0.6.0 an operator had to hand-edit `boatramp.cfg`; now a project author
adds a `databases:` entry and runs `boatramp apply`.

## Before you start

- A boatramp server and a token with **`Project·Admin`** — declaring a database
  mints owner-role identities (it is the same owner-grade gate as schema
  migrations and repair). A publisher/deployer token cannot declare one. See
  [Bootstrap authentication & mint tokens](./auth-bootstrap.md).
- An `apply` manifest for the project. See
  [Declare a project with `apply`](./apply.md).

## 1. Declare the database in the manifest

Add a `databases: [ … ]` block to the manifest. Each entry is a typed, **safe**
projection of the internal database config — it carries only the fields a project
author may safely set:

```ron
(
    project: "acme",

    databases: [
        ( name: "app", kind: postgres, version: 16, size: medium,
          tenant: shared, tenant_scope: project,
          extensions: ["pgcrypto"],
          rls_session: true, tenant_guc: "app.tenant_id" ),
    ],

    sites: [
        // a site whose handler opens sql.open("app") — bound to the DB above
        ( name: "www", path: "www/dist" ),
    ],
)
```

Databases are reconciled **before** sites, functions, and compute, so a handler
shipped in the same `apply` binds an already-provisioned database. The block is
additive — an absent `databases:` still parses (no version bump, no migration).

### Fields you can declare

| Field | Meaning |
| --- | --- |
| `name` | The binding name — what a handler opens (`sql.open("app")`). |
| `kind` | `postgres` or `mysql`. |
| `version` | The engine major version (e.g. `16`). |
| `size` | A `small` / `medium` / `large` **preset** → bounded vcpus/mem/volume (not raw VM knobs). |
| `extensions` | Postgres extensions to enable (subject to the operator's trusted-extension allowlist). |
| `tenant` | `single` (dedicated) or `shared` (one server, per-tenant isolation). |
| `tenant_scope` | `project` or `site` — the granularity a shared server isolates by. |
| `read_only` | Provision a read-only binding. |
| `rls_session` / `tenant_guc` / `session_guc` / `tenant_all_marker` | Row-level-security / session knobs for tenant isolation. On a **superuser-owned cell** (a `tenant: single` Postgres binding, or the reserved `Shared` + default tenant), `rls_session: true` also opts into serving the runtime as a **non-superuser app role** (instead of the bootstrap superuser, which bypasses RLS) — see [the SQL binding how-to](./handler-binding-sql.md#non-superuser-rls-on-a-superuser-owned-cell--rls_session-on-tenant-single-or-shared--default). |
| `pool_max` / `connect_timeout_secs` / `startup_grace_secs` | Connection knobs — each **capped** to an operator ceiling. |
| `delta_capture` | Opt a **dedicated** Postgres/MySQL database into true **row-delta export** (logical WAL / binlog). Default `false`. Flips a start-only server setting, so it takes effect only after a restart (below). See [Incremental & true-delta export](./delta-export.md). |
| `restart_policy` | How a restart-requiring config change (e.g. flipping `delta_capture`) is applied: `manual` (default — stage it, mark the DB **pending restart**) or `auto` (apply + restart on the next `apply`). |

See the [`databases:` schema](../reference/project-cfg.md#managed-databases-databases) for the full
field reference.

### Fields you cannot declare — the security contract

These are deliberately **not** manifest fields; a manifest that names one **fails
to parse**:

- `image` — a manifest can't name an arbitrary OCI image (RCE).
- `password_env` / `url_env` / `read_url_env` / `migration_url_env` — no
  BYO-secret / SSRF / arbitrary-host references. **Omitting `password_env` is
  exactly what makes a declared database the fully-managed path**: boatramp mints
  and seals the credential, so the manifest never carries or references a secret.
- `path` — no host-filesystem traversal.
- `compute` — the per-project server workload is **derived**, never author-named.

## 2. Apply

```console
$ boatramp apply -f apply.cfg
```

`apply` persists the declaration, then eagerly triggers the idempotent provision,
so the database exists by the time `apply` returns. The credential is **minted
and sealed server-side** and the `sql` binding is wired — nothing about the
secret ever crosses the wire in the manifest.

Re-applying is safe and converges: a same-name re-apply consumes no fresh
resource. A re-apply that **changes an identity field** (`kind` / `tenant` /
`tenant_scope`) of an existing declared database is **refused** — a silent
data-loss / orphan guard. **Removing** a `databases:` entry never drops the
database, its volume, or the credential; teardown stays an explicit imperative
verb (removal is decoupled from the manifest so an accidental deletion can't
destroy data).

## 3. Inspect & operator-provision

The `boatramp db` command inspects and operator-provisions the project's declared
databases. There is deliberately **no `db create`**: the manifest is the sole
authoring surface (a create verb would compete as a second source of truth). The
read verbs (`ls`/`get`/`status`) are `Project·Read`; the provisioning verbs
(`ensure database`, `ensure user`, `drop user`) re-run an idempotent action against
an **already-declared** database and gate at `Project·Admin`.

```console
$ boatramp db ls
NAME                      KIND        TENANT    SCOPE     SIZE
app                       postgres    shared    project   Medium

$ boatramp db get app                  # the full declaration
$ boatramp db status app               # declaration + live readiness
database `app`
  readiness:       provisioned
  declared:        yes
```

Add the global `--output-format json` to any of them for the raw structured view.

### Readiness (runner vs ready)

`db status` reports a **readiness** that is distinct from bare TCP health: a managed
workload is `starting` → `service-ready` (the server answers) → `provisioned` (its
post-launch provisioning has also run — e.g. the default-project `CREATE DATABASE`,
so the database the binding needs actually exists), or `provision-failed`. Bindings,
routing, and migrations each wait for a configurable readiness level, defaulting to
`provisioned` (so a migration never runs against a server that is answering but not
yet set up). An operator can relax a given gate to `service-ready` with the external
database config's `readiness_gate` (`answerability` / `routing` / `migration`).

A script or migration tool that would rather poll a plain HTTP endpoint than shell out
to the CLI can use `GET /api/sql/:db/status` instead — the same readiness vocabulary
(`pending`/`starting`/`service_ready`/`provisioned`/`provision_failed`/`launch_failed`),
covering either a declared (`db declare`) or node-static binding from one place, with a
`retry_after_secs` hint on any not-yet-usable state. See [Managed SQL
(operator)](../reference/api.md#managed-sql-operator).

### Data-dir ownership (why a managed DB is stuck `starting`)

A managed database runs rootless inside its container (Postgres/MySQL as uid `999`), so
its launch pre-chowns the volume's data directory to that owner. If the data directory
instead carries **foreign-owned** files — a volume restored or cloned from an
env-export, carried over from a different user-namespace base, or a custom image whose
real uid differs — the database process gets `EPERM` reading its own cluster files, never
answers, and the replica sits at `starting`, which on its own looks just like a slow init.

When that is the cause, `db status` surfaces a **`data-dir`** signal naming the fault — the
volume, how many foreign-owned files, and a sample offending path with its actual owner:

```console
$ boatramp db status app
database `app`
  readiness:       starting
  data-dir:        FOREIGN-OWNED (12 file(s) under volume `data` not owned by the database process)
                   e.g. `global/pg_filenode.map` is owned by 0:0, expected 100999:100999
                   the database cannot read its own cluster files; relaunch re-chowns the
                   volume, or correct the volume/image uid. `/api/repair` does not fix
                   filesystem permissions.
```

This is deliberately the one blind spot `boatramp project repair` / `/api/repair` leaves:
repair reconciles in-pg provisioning drift (roles, ownership, grants), **never** the
filesystem permissions of the data directory. The signal is read-only — it reports, it
never chowns; the repair paths are the launch-time pre-chown (a relaunch) or correcting
the volume/image uid. It is omitted entirely once the database answers (it can read its
data directory, so ownership is fine).

Force the provisioning to run now (rather than on the first binding) with:

```console
$ boatramp db ensure database app      # idempotent (re-)provision of a declared DB
```

### Login roles (operator-provisioned users)

Provision a login role on a managed database — for a tool or a human that connects
with its own credential rather than the binding's:

```console
$ boatramp db ensure user app analytics                 # host mints + seals the password
$ boatramp db ensure user app analytics --password-secret analytics_pw   # bring-your-own
$ boatramp db drop user app analytics                   # idempotent teardown
```

By default the host mints and seals the role's password; `--password-secret` binds a
**bring-your-own** password from a sealed secret instead. On a **shared** cluster the
role name is per-tenant-qualified, so the same `<user>` in two tenants can't collide.
These are `Project·Admin`.

To declare, change, or tear down a database itself, edit the manifest and `apply` (or
use the imperative teardown verb `boatramp db drop database <name> -y`, with `--orphan`
for an undeclared orphan left by a prior failed sync/`rm`) — not this command.

Dropping a **dedicated (`tenant: single`)** database — the explicit `db drop database`,
and the project/site delete that tears a tenant down — also **reclaims its data volume**
along with the sealed credential (a restart/reconcile/heal never does — those re-attach the
same volume). So a later same-name re-provision mints a fresh credential and initializes a
clean volume rather than silently re-attaching the dropped database's stale,
old-credential data (which would fail authentication).

### Restart a managed database (and apply a pending config change)

Some config changes only take effect when the database **starts** — most notably flipping
`delta_capture` (it enables `wal_level = logical` / binary logging in the launch argv). Such a
change is **staged as pending** until the database is restarted; the `restart_policy` field
(`manual` default, or `auto`) chooses whether a restart happens automatically on `apply`.

Restart a dedicated, project-scoped managed database explicitly — stopping its replica so the
reconcile loop relaunches it fresh **on the same data volume**, adopting any staged config:

```console
$ boatramp db restart --db app
restarted database `app` (workload `bramp-db-app`)
  pending config change applied
  replicas stopped: 1 (the reconcile loop will relaunch)
```

`--db` defaults to `default`. A **pending restart** is surfaced by `db status` / `db get`, so a
staged change is never silently un-applied:

```console
$ boatramp db status app
database `app`
  readiness:       provisioned
  declared:        yes
  pending restart: yes — a staged config change has not been applied; run `boatramp db restart --db app`
```

Restart is for a **dedicated (`tenant: single`), project-scoped** managed database — a
shared-tenant server (it hosts other tenants) or a site-scoped binding (no single workload) is
out of scope and refused with a clear message, and a bring-your-own-URL database is not
boatramp's to restart. The restart API is `POST /api/databases/{name}/restart`, `Project·Admin`.

### Adopt `rls_session` on a database that already exists

Turning `rls_session` **on** for a managed Postgres that was **already provisioned without it**
(a database first created under an earlier manifest, then re-`apply`d with `rls_session: true`)
is adopted **automatically on the next reconcile** — no restart, and no manual step. Unlike
`delta_capture`, flipping `rls_session` does not change how the container starts, so the database
is **never relaunched**: the reconcile instead detects that the non-superuser app role the opt-in
requires (see [the SQL binding how-to](./handler-binding-sql.md#non-superuser-rls-on-a-superuser-owned-cell--rls_session-on-tenant-single-or-shared--default))
has not been created yet and **creates it in place** on the existing database — connecting as the
bootstrap superuser, on the **same data volume**, touching neither your data nor the base
credential. Serving switches to that app role once it exists (until then the binding **fails
closed** rather than silently serving as the RLS-bypassing superuser). You do **not** need
`boatramp db restart` for an `rls_session` flip; just `apply` and let the DB reconcile. (Turning
`rls_session` **off** again similarly needs no restart — the binding simply resolves back to the
superuser identity; the app role is left in place, harmless.)

## How the declaration merges with node config

A declared database is persisted to a project-scoped, cluster-replicated
control-plane store (under the `project/<proj>/` prefix, so a project teardown
reaps it). At serve time, boatramp merges this per-project store with the
node-static `[handlers].bindings.sql.databases` map at **one** merge point, where
**the node-operator's static config wins, fail-closed, on a same-name conflict**.
A project manifest can never shadow, override, or downgrade an operator's
bring-your-own binding — the refusal is enforced at the merge point, so even a
node reloading config with both present refuses (not merely the `apply` CLI).

## Limits

Two operator-configurable **per-project ceilings** guard against a `Project·Admin`
declaring an unbounded number of databases (each eagerly provisioning a
multi-GiB volume), enforced fail-closed at declare (a `422` before any provision):

- `handlers.bindings.sql.max_declared_databases` — a count (default 16).
- `handlers.bindings.sql.max_declared_volume_mib` — an aggregate volume cap
  (default 512 GiB).

The provisioning is bound to the caller's project — a manifest can only ever
provision onto its **own** project's server.

## Use it from a compute workload (a real DSN)

A wasm handler reaches the database through `sql.open("app")`. A plain **compute
workload** (container / micro-VM) reaches the *same* per-tenant database by binding
it — and, because it is a managed co-located Postgres/MySQL, boatramp injects a real
`postgres://` / `mysql://` **DSN** into the workload's env (not a boatramp shim/token),
so an off-the-shelf app, ORM, or migration tool Just Works:

```ron
compute: [
  ( name: "simertec",
    spec: ( root: image("ghcr.io/acme/simertec:1"), vcpus: 1, mem_mib: 512, port: 8080,
            bindings: [ ( kind: sql, name: "app" ) ] ),
    replicas: 1 ),
]
```

The default injects `BOATRAMP_SQL_URL` (runtime); the migration/DDL DSN is injected
only when the binding names a `migration_url_env`. The operator can instead template the
exact env vars the workload wants from `{{sql.host}}` / `{{sql.user}}` / `{{sql.password}}` /
… (+ sealed secrets).

From a compute container in **any** project, a `tenant: shared` database is reached through the
node's [database relay](./compute.md#the-database-relay-shared-managed-databases) (on by default):
its server runs on its own network, which no tenant container joins, and the DSN names
`<server>.shared.<internal domain>` and the server's relay port. The relay checks each connection's
container identity, its project's tenancy and its login, so a container can reach only its own
tenant database. Template the port (`{{sql.port}}`) if you compose your own DSN, and leave
`sslmode` at `prefer` (the servers serve plaintext on their private network). With the relay off
(`compute.db_relay = false`), only containers in the `default` project reach a shared server.
Handlers in every project reach their own tenant database either way.

`tenant` cannot be changed on an existing declaration (above). To move a `tenant: single`
database onto a shared server, declare a new database with `tenant: shared` under another name,
copy the data across (for example `pg_dump` from the old DSN piped into `pg_restore` against the
new one, from a one-off container bound to both), point the binding at the new name, then remove the old
declaration and tear the old database down. See
[Use a managed Postgres/MySQL from a compute workload](./compute.md#use-a-managed-postgresmysql-from-a-compute-workload-a-real-dsn).

## See also

- [`databases:` schema](../reference/project-cfg.md#managed-databases-databases)
- [Declare a project with `apply`](./apply.md)
- [`boatramp db` CLI](../reference/cli.md#boatramp-db)
- [Isolate tenants within a project](./tenant-isolation.md)
- [Use kv / sql / blobstore / messaging](./handler-bindings.md)
