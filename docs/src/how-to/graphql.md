# Serve a GraphQL API

**For: app developers**

A GraphQL API on boatramp is a normal Wasm handler that speaks GraphQL (for
example built with [async-graphql]). Point boatramp at it, turn on
`[handlers.graphql]`, and the platform treats GraphQL as a protocol it
understands — guarding it, resolving persisted queries, and (optionally)
federating several subgraphs into one supergraph. boatramp stays GraphQL-*aware*,
not a GraphQL *engine*: it parses a query only as far as the guard, persisted
queries, and the federation planner need; your schema and resolver logic stay in
your handler.

Everything below is **opt-in per site** and off by default.

## What you can turn on

GraphQL support is a set of independent, composable features — reach for the ones
you need:

| Feature | What it does |
| --- | --- |
| [Query-guard](#the-query-guard) | Reject over-deep/complex or introspection queries at the edge. |
| [Persisted queries + safelist](#persisted-queries--safelist) | Send a query hash instead of the full query; or lock serving to a pre-registered allowlist. |
| [GraphiQL explorer](#the-graphiql-explorer) | Serve the in-browser IDE to a browser `GET`. |
| [Data connector](#graphql-from-your-database-no-resolver-code) | Serve a GraphQL API generated from a managed database — no resolver code. |
| [Subscriptions](#subscriptions) | Serve a subscription as a graphql-sse event stream off a messaging topic. |
| [Federation](#federation) | Compose several subgraph handlers into one supergraph gateway. |
| [Guest supergraph runs](#run-the-supergraph-from-a-guest) | Let a handler run a supergraph operation in-process. |
| [Cookie session auth](#browser-session-auth-httponly-cookie) | Authenticate a browser app from an `HttpOnly` session cookie. |

## Turn it on

```ron
// SiteConfig (the site-scoped config in the KV, not boatramp.cfg) — its `handlers` section
handlers: (
    enabled: true,
    graphql: (
        enabled: true,
        max_depth: Some(12),
        max_complexity: Some(500),
        introspection: Some(false),
    ),
)
```

## The GraphiQL explorer

```ron
graphql: ( enabled: true, graphiql: true, introspection: Some(true) )
```

With `graphiql` on, opening the endpoint in a **browser** (any `Accept: text/html`
request) serves the GraphiQL IDE, which posts queries back to the same URL. Pair it with
`introspection: Some(true)` so the explorer can load your schema. It's a developer
convenience — leave it (and introspection) off in production.

## GraphQL from your database (no resolver code)

boatramp already runs your site's database as a managed workload, so it can also expose
it as a GraphQL API directly — **no handler, no resolvers**. Turn on the data connector
and name what to expose:

```ron
graphql: (
    enabled: true,
    data: (
        enabled: true,
        tables: {
            "users": (
                columns: ["id", "name"],
                // Row-level isolation: only rows whose `tenant` equals the request's
                // host-asserted `project` claim are visible.
                row_filter: [( column: "tenant", claim: "project" )],
            ),
        },
    ),
)
```

boatramp introspects the database, generates the schema (an object type per table plus
`users`, `users_by_pk`, and `where`/`order_by`/`limit`/`offset` arguments), and answers
each query by **compiling it to one parameterized SQL statement**. It is a *compiler*, not
an execution engine: a query it can't lower is rejected, never run partially — the database
does the executing.

Two guarantees make this safe to point at real data:

- **Deny-by-default.** Only the tables and columns you list are exposed; everything else is
  invisible and unqueryable. Selecting an unexposed column is an error, not a leak.
- **Fail-closed row isolation.** A table's `row_filter` is applied to *every* access, its
  value bound from a verified claim (e.g. `project`). If the claim is absent the request
  is denied — a missing claim never widens access.

Every value is a bound parameter (injection-safe), and every identifier comes only from the
introspected, exposed schema. It's off by default; managed libsql is supported today.

### Multi-tenant SaaS: isolate by a claim from your own app token

By default a `row_filter` binds the host-asserted `project` claim — good for a project-per-tenant
model. For a SaaS that keeps many tenants as **rows inside one project** (the Shopify shape),
isolate by a claim from **your app's own bearer token** instead. Point the connector at your
IdP's issuer + JWKS, and bind the tenant claim your tokens carry:

```ron
data: (
    enabled: true,
    // Verify the caller's `Authorization: Bearer` against your IdP; its claims become
    // bindable. Map the app's public JWKS into a host env var (like a secret), or give a URL.
    claims_from_token: ( issuer: "https://console.acme.com", jwks_env: "APP_JWKS" ),
    tables: {
        "portfolio_item": (
            columns:   ["id", "title", "tenant_id"],
            row_filter: [( column: "tenant_id", claim: "tid" )],   // `tid` from the verified token
        ),
    },
)
```

The claim value is used **only from a fully verified token** — signature (RSA / EC / Ed25519,
pinned to the JWKS key, never the token's `alg`), `iss`, `exp`/`nbf`, and a resolvable `kid`.
A missing, expired, forged, or wrong-issuer token contributes no claim, so the filter denies
(never "all rows"). The host-asserted `project` still applies and **a token can never override
it**, so app-token isolation nests *inside* the project boundary. The same claim isolates at
every depth (through relationships) and on every write (an insert is forced to carry the
tenant), so there is nothing to miss. This is exactly what makes it safe to expose one shared
database to many tenants with no resolver code.

### Browser session auth (httpOnly cookie)

A browser SPA can authenticate with the app token entirely **out of JavaScript** — the token
stays in an `HttpOnly` cookie the JS can't read (XSS-safe). Opt the site in with `cookie_auth`
and boatramp treats the named cookie as the bearer wherever the bearer already flows, including
the data connector's `claims_from_token` check above: a verified cookie isolates a SaaS tenant
by its token claim exactly as a header bearer would, with no token ever exposed to JavaScript.

This is a **general handler auth method**, not GraphQL-specific — see
[Authenticate a browser with a session cookie](./handler-bindings.md#authenticate-a-browser-with-a-session-cookie)
for the config, the cookie attributes it requires (`HttpOnly; Secure; SameSite=Lax; __Host-`),
and the CSRF model.

**Relationships.** Foreign keys become relationship fields — a to-one field for each outgoing
FK and a to-many field for the rows that reference this one. A nested query resolves in **one
SQL statement** (relationships compile to correlated JSON subqueries), so there is no N+1, and
the row filter applies **inside** each relationship too — a nested row a tenant shouldn't see
stays hidden.

**Mutations** are opt-in:

```ron
graphql: ( enabled: true, data: ( enabled: true, mutations: true, tables: { … } ) )
```

You get `insert_<table>`, `update_<table>`, and `delete_<table>`, each returning
`{ affected_rows }`. Writes run in a transaction, use only exposed columns, and the row
filter is enforced on every write: an inserted row is forced to belong to the tenant, and an
update/delete only touches the tenant's rows. An unbounded update/delete (no `where`) is
refused.

**A wasm-resolved field.** A field can be served by a wasm function instead of a column,
listed per table:

```ron
"users": ( columns: ["id", "name"], resolvers: { "recommendations": "recommender" } )
```

The connector resolves the row's columns from SQL, then fills the delegated field with a
single batched invoke to the function (a local `_entities` fetch, joined by key — no N+1).
The map is also the allowlist: only these fields delegate, only to these functions. This is
GraphQL→SQL and GraphQL→Wasi blended at field grain; the coarser form is a SQL source acting
as a **federation subgraph** composed with wasm subgraphs (see [Federation](#federation)).

## The query-guard

With the guard on, an incoming GraphQL operation is parsed **at the edge and
rejected before your handler runs** when it:

- exceeds `max_depth` (deepest selection nesting, with fragments expanded so a
  query can't hide depth behind a fragment), or
- exceeds `max_complexity` (total field count — a schema-free cost proxy), or
- is a schema-introspection query (`__schema`/`__type`) and `introspection` is
  not allowed.

This is defense-in-depth over the per-handler fuel cap against the deep/wide
query denial-of-service class the fuel cap can't fully catch. A rejection is a
GraphQL-shaped `400`.

Every query-bearing POST is inspected — the body is buffered up to a 1 MiB edge
cap **regardless of its declared length**, so a chunked or oversized request can't
slip past the guard by omitting or misstating `Content-Length`. A GraphQL request
is small; a query body over the cap is refused with a GraphQL-shaped `413` rather
than passed through. Only an upload/form POST (`multipart/form-data`,
`application/x-www-form-urlencoded`), which carries no query the edge parses, passes
through untouched.

## Persisted queries + safelist

```ron
graphql: ( enabled: true, persisted_queries: true )   // or: enforce_safelist: true
```

With `persisted_queries`, a client may send a query **hash**
(`extensions.persistedQuery.sha256Hash`) instead of the full query. The edge
resolves the hash to the stored query and hands the full query to your handler.
On a first miss it returns `PersistedQueryNotFound`; the client re-sends the
query alongside the hash and the edge registers it (after verifying the hash).

`enforce_safelist` mode is stronger: only **pre-registered** hashes run and the
edge never registers a new one — persisted queries become a **query allowlist**, a
real security control. (This switch was named `safelist` before v0.6.0.)

### The safelist (managing the allowlist)

Curate the project's trusted operations with `boatramp graphql safelist`.
Registering an operation returns its hash (validated for parse + depth/complexity
first, so a bad operation is rejected here, not at run time):

```sh
# Register a trusted operation (returns its hash). `--project` selects the project;
# give the query inline or with `--file query.graphql`.
boatramp graphql safelist add '{ me { name } }' --project acme

boatramp graphql safelist list --project acme          # list registered operations
boatramp graphql safelist rm <hash> --project acme     # remove one by hash
```

You can also declare the trusted operations **in the manifest** and register them
at `apply` time — inline via `safelisted_ops`, or from a file via
`safelisted_ops_path` (read client-side, resolved relative to the manifest dir; the
two are mutually exclusive). This is **register-only (union)**: applying only ever
ADDS operations — it never prunes — so removal stays the explicit `safelist rm`.

```ron
graphql: (
  enabled: true,
  enforce_safelist: true,
  safelisted_ops: [ "{ me { name } }", "query Feed { posts { id title } }" ],
  // or, from a file (a JSON array of operation strings, or a single-operation file):
  // safelisted_ops_path: "graphql/persisted-ops.json",
)
```

## Run the supergraph from a guest

A function may **run a GraphQL operation against the project's composed supergraph
in-process** (cross-subgraph planning, no network hop) through the host's `graphql`
capability — a WIT interface a guest imports, exposing `run(query, variables)` (the full
operation) and `run-persisted(hash, variables)` (by safelist hash). It is how a guest
operates the unified API without a network round-trip. Guest runs are **deny-by-default:
only safelisted operations run** (register them above — `run` hashes the supplied query and
checks the same allowlist), the function forwards its own bearer (re-verified by each
subgraph — no escalation), and the run dispatches at the guest's own call depth against the
shared in-process cap (so a run → subgraph-fetch → run chain can't loop). Grant it by
importing `graphql` (and allowing it in the site's `allow_imports`). With the
[handler SDK](./author-with-the-sdk.md#send-email-call-functions-query-the-supergraph):
`graphql::Query::new(..).run()` in Rust, `graphql.run(..)` in TypeScript.

## Subscriptions

A GraphQL **subscription** operation sent to a graphql-enabled site is served as a
[graphql-sse] event stream (the "distinct connections" mode). The subscription's
single root field names a messaging **topic**; a producer — a mutation handler, a
function, a consumer — publishes each event to that topic (via the `messaging`
binding), and each is delivered to the client as a graphql-sse `next` event, with
`Last-Event-ID` resume and a heartbeat, bounded by the site's stream connection caps.

```graphql
subscription { messageAdded { id body } }   # streams the "messageAdded" topic
```

Because the frames are standard graphql-sse, a normal GraphQL client (Apollo Client,
urql, or the `graphql-sse` library) consumes the subscription directly.

The host only fans out — it does **not** execute the subscription. The payload your
producer publishes to the topic is delivered verbatim as the `next` event's data, so
publish the **execution result** for each event — the JSON your resolver would return,
e.g. `{"data": {"messageAdded": {"id": "1", "body": "hi"}}}`. No handler component
runs per event.

[graphql-sse]: https://github.com/enisdenjo/graphql-sse/blob/master/PROTOCOL.md

## Federation

For a multi-team schema, run several **subgraph** handlers and let boatramp
compose them into one supergraph.

### Register subgraphs

Publish each subgraph's SDL to the project registry with
`boatramp graphql subgraph put`:

```sh
boatramp graphql subgraph put accounts --sdl accounts.graphql --project acme
boatramp graphql subgraph put reviews  --sdl reviews.graphql  --project acme
```

Each publish recomposes the whole supergraph and **rejects the change if it
does not compose** (a field co-owned without `@shareable`, or SDL that does not
parse) — a bad publish never corrupts the registry. Read the composed
supergraph with `boatramp graphql supergraph --project acme`.

A **function subgraph** registers itself — no hand-written SDL, and often **no separate call
at all**:

- **Zero-touch.** A component that self-declares a subgraph — a `"subgraph": true` entry in
  its `boatramp:function-manifest` custom section, which the SDK writes for
  `#[handler(…, subgraph)]` / `handler({ …, subgraph: true })` (any guest toolchain that emits
  the marker qualifies) — is **auto-registered on deploy**: boatramp reads the marker from the uploaded
  component, introspects the pending version's `_service { sdl }`, and publishes it. Just
  `boatramp deploy` (or `PUT /api/functions/accounts`) — the subgraph joins the supergraph
  automatically.
- **Explicit.** For a hand-written subgraph (or to register out-of-band), call it directly —
  boatramp introspects the *deployed* function and publishes:

  ```sh
  boatramp graphql subgraph function accounts --project acme
  ```

boatramp invokes the function with no caller identity, publishes the returned SDL
(recomposed + validated like any subgraph), and records it as a function backend. If the
function is not deployed yet the explicit call is a `409`; if it does not answer
`{ _service { sdl } }` (not a federation subgraph) it is a `422`; a schema that does not
compose is a `400`. Every host fetch of `_service` — the explicit call, auto-registration and
the redeploy refresh below — carries the host-only `x-boatramp-trigger: subgraph-introspection`
marker, which the SDK lets read `_service`, so an SDK subgraph that guards `_service`
(`require_caller()`, or a rule on `Query`) registers either way. A client cannot forge the
marker: the host strips it from every inbound request.

Once a function is a registered subgraph, **each later redeploy refreshes its registered
SDL automatically** — boatramp introspects the *pending* version before it goes live and
**refuses the deploy (`400`) if the new schema no longer composes** with the rest of the
supergraph, so the composed graph is never left stale or broken. An ordinary, non-subgraph
function deploy is unaffected (no marker, no registry entry → no-op).

For a **coordinated migration** across several subgraphs (an entity-key change, moving a
field's ownership) where an intermediate step can't compose, use the escape hatches:
deploy the new version *without* touching the registry with
`PUT /api/functions/accounts?register_subgraph=false`, or unregister the subgraph first
with `boatramp graphql subgraph rm accounts --project acme`, then re-register when the set
composes again.

A subgraph can also be **SQL-backed** — the [data connector](#graphql-from-your-database-no-resolver-code)
acting as a federation subgraph. Register it by naming a site's managed database and
what to expose; boatramp introspects the database and generates the `@key` SDL for you
(no hand-written SDL):

```sh
# accounts-sql.json:
#   {"site": "accounts",
#    "config": {"enabled": true, "tables": {"users": {"columns": ["id", "name"]}}}}
boatramp graphql subgraph sql accounts --file accounts-sql.json --project acme
```

The gateway then resolves that subgraph's fetches by compiling to SQL — both its root
fields and its `_entities` fetches (a keyed `SELECT`), so a SQL source is a full
federation citizen, composable with wasm subgraphs.

### The gateway

Mark a site as the gateway:

```ron
graphql: ( enabled: true, federated: true )
```

A query to that site is **planned** against the registered subgraphs — root
fields are grouped by their owning subgraph, and a field owned by another
subgraph on a `@key` entity becomes a dependent `_entities` fetch joined on the
entity key — and **executed** by dispatching each fetch to its subgraph
function over the in-process invoke path (no network hop), stitching the results
by key. A subgraph named `accounts` is invoked as the function named `accounts`.

The registry (the SDL) and the deployed subgraph function are separate: if you
register a subgraph's SDL but never deploy a function of that name, a query that
routes to it fails with an explicit `subgraph \`accounts\` is registered but no
function named \`accounts\` is deployed` error rather than a silently-wrong result.
Deploy each registered subgraph as a function of the same name.

### The subgraph contract

A boatramp subgraph is just a function whose handler is a **federation
subgraph** — it must expose the standard federation contract:

- `Query._service { sdl }` returning its SDL, and
- `Query._entities(representations: [_Any!]!): [_Entity]!` resolving entities by
  their `@key`.

You do not write these by hand. With the handler SDK, declare the route as a subgraph and give
`Subgraph` your SDL and resolvers — it answers `_service` and `_entities`, executes the root
fields, and applies field-level `authorize` through your Policy
([Serve a GraphQL subgraph](./author-with-the-sdk.md#serve-a-graphql-subgraph)); the `subgraph`
marker it writes also makes a deploy register the subgraph. Any other GraphQL library with
federation support works too (with [async-graphql], derive your entity types and mark their key
with `#[graphql(entity)]` resolvers). boatramp's gateway then speaks exactly this contract to your
subgraph — the schema semantics stay in your code.

> **Scope.** Core federation — `@key` entities, `@external`/`@shareable`, root
> and entity fetches — is supported. The exotic Federation v2 corners
> (`@interfaceObject`, progressive `@override`, deep `@requires` chains) are not
> yet planned; a query that needs them will not compose or plan.

### Per-host GraphQL surfaces (`subgraphs`)

A project can host several **sites** (distinct hosts — `admin.<base>`, `console.<base>`,
`portal.<base>`), each with its own `graphql` config. By default every site's gateway serves the
**same** composed supergraph (all registered subgraphs). To give a host a *different* API — as a
schema-level fact, not a filter bolted on top — set the site's **subgraph include list**:

```ron
// admin.<base> — composes the tenant subgraphs AND the platform-owner subgraph
graphql: ( enabled: true, federated: true, subgraphs: Some(["accounts", "catalog", "platform"]) )
```

```ron
// console.<base> — composes only the tenant subgraphs; `platform` is ABSENT here
graphql: ( enabled: true, federated: true, subgraphs: Some(["accounts", "catalog"]) )
```

Each site composes a **genuinely distinct supergraph** from exactly its named subgraphs: planning,
execution, **and introspection** reflect only that set. A subgraph a site omits is **not part of
that host's schema** — invisible to `__schema`/`__type`, unplannable, uncallable — not merely
blocked. So `console` can run with introspection *on* and still never reveal the `platform`
operations, because they genuinely are not in its schema.

- **Include, not exclude.** The list is an allow-list because the headline use case is a
  security/visibility boundary and include is fail-safe: a newly-registered subgraph does **not**
  auto-appear on a locked-down host. A site that wants *everything* omits the field (the default).
- **Absent ⇒ all registered subgraphs** — fully backward-compatible; every existing project composes
  one supergraph for every site, byte-for-byte as before.
- **Fail-closed at apply.** An unknown include name, an empty list, or a set that is not a valid
  Federation subset (an included subgraph references an entity whose base-owning subgraph is
  excluded) is a **`400` at apply** with a precise reason — never silently ignored (which would
  over- or under-expose a host). A project authored for a newer host but applied to one that predates
  `subgraphs` also fails loudly (unknown config field), never silently composing everything.
- **Internal calls stay full-project.** Guest `graphql::run` and `emit::invoke` compose the **whole**
  project supergraph regardless of any site's `subgraphs` — server-side orchestration across all
  subgraphs keeps working; only each site's *external* `/graphql` edge is partitioned.
- **Safelisted ops** declared on a site validate against **that site's** composed subset: an op that
  selects a root the subset does not contain is a fail-closed apply error.

#### Composition selection vs. edge reachability

`subgraphs` is the **schema-level** boundary; it composes cleanly with the reachability-level
overrides (`edge_hidden_operations` / `edge_hidden_subgraphs`, and the `@edgeHidden` SDL directive):

| | `subgraphs` (composition selection) | `edge_hidden_*` (edge reachability) |
| --- | --- | --- |
| **Decides** | *which subgraphs exist* on the host | *which present roots are reachable* at the edge |
| **Scope** | a whole subgraph (its types + roots) | individual root `Query`/`Mutation` fields |
| **Introspection** | an excluded subgraph is **absent** from `__schema` | a hidden root is **absent** from `__schema` too (no oracle), but its subgraph is still composed |
| **Use it for** | "this host has a different API" (admin vs tenant) | "this host composes the subgraph but must not expose *this one* root" |

Use `subgraphs` to draw the API boundary between hosts; use `edge_hidden_*` to hide a specific root
*within* a host that still composes its subgraph (e.g. expose a subgraph for reads but keep one
mutation off that edge). Both remain valid; an `edge_hidden_*` entry naming a subgraph the site does
not compose is a harmless, logged no-op.

## Cross-tenant target fields

A root Query/Mutation field can serve **another** tenant `B`'s *public* subset — a
storefront funnel, an embed, a share/handoff link — while every other field keeps serving
the caller's own tenant. You declare it with the `@tenant` field directive; the host resolves
`B` and forces the confinement **before your resolver runs**, so the field can never reach
`B`'s private rows (or a third tenant). This is the GraphQL face of the **target** axis — see
[Isolate tenants](./tenant-isolation.md) for the access-mode model it sits beside.

```graphql
type Query {
  # B's published products, resolved from the routed storefront domain
  publicProducts: [Product!]!
    @tenant(scope: target, via: [domain, handle], public: "storefront")
}
```

The directive's arguments (parsed at composition — a malformed one **refuses the publish**):

| Argument | Values | Meaning |
| --- | --- | --- |
| `scope` | `own` (default) \| `target` \| `target_or_null` | `own` = the caller's own tenant (today's behavior). `target` = read `B`'s public subset. `target_or_null` = `B`'s public rows **plus** the shared `NULL`-tenant baseline (below). |
| `via` | a non-empty list of `domain` \| `capability` \| `handle` | How the host resolves `B` per fetch, first-resolves-wins (below). |
| `public` | a subset name (string) | Names the host-held visibility subset the read/write confines to. Mandatory for anonymous sources; a `via: [capability]`-only field is exempt (below). |
| `write` | a list of column names (default empty) | The SET-allowlist for a target **write**; empty ⇒ read-only. `handle` may never appear in `via` of a write field (a public slug carries no write authorization). |

**`scope: target` confines to exactly `B`.** The host binds `tenant = B AND <public subset>`
onto the field's `sql`/`orm` — one tenant, never `all`. A target **write** (non-empty `write`)
force-stamps `tenant = B` and the visibility columns, confines an `UPDATE`'s `WHERE`, and refuses
a `DELETE` or a raw-SQL write.

**The `via` source model — how `B` is resolved per fetch:**

- **`domain`** — the terminating request domain's context tag (a storefront served on the
  tenant's own host). Anonymous, so `public` is mandatory.
- **`handle`** — a public slug from a third-party origin (embed / aggregator). **Read-only**, and
  admissible only on a subset the operator flagged `world_public`; the slug resolves `B` only from
  the operator's `handles` registry (deny-by-default). `public` is mandatory.
- **`capability`** — a host-verified, audience-bound capability token that names `tid = B` and the
  granted subset. The token **is** the authorization, so a `via: [capability]`-only field is
  **exempt** from the mandatory `public` subset: the host confines to `tenant = B` alone and the
  within-tenant per-client filter stays in your resolver (this is the v0.4.4 ruling). To mint one,
  see [Mint a delegated capability](./delegated-capabilities.md).

**The external `/graphql` gateway serves these on wasm subgraphs (since v0.4.7).** The federation
planner splits fetches by tenancy class; the gateway resolves `B` **per fetch** from that fetch's
own `via`/`public`/`write` and forces the `tenant = B AND <public subset>` confinement onto the
wasm subgraph's own `sql`/`orm` — reads **and** writes, identical to a plain-wasm target route. `B`
and the confinement are always host-resolved, never guest input; the callee's own declared tenancy
is bypassed (the composed SDL field's class is the authority).

### Include the shared baseline: `scope: target_or_null`

`scope: target_or_null` (v0.4.8) widens a target **read** to
`(tenant = B OR tenant IS NULL) AND <public subset>` — `B`'s public rows plus the shared
`NULL`-tenant baseline (a common base catalog, reference data, seeded rows every tenant shares).
Use it when a customer's own public rows layer over a shared base.

```graphql
baseProducts: [Product!]!
  @tenant(scope: target_or_null, via: [domain], public: "products")
```

- **Read-only.** The write axis stays `own`/`none`; a target write still stamps `tenant = B` and
  never lands in the shared baseline.
- **The public subset is mandatory on BOTH arms even under a capability.** Unlike plain `target`, a
  `via: [capability]` field is **not** exempt here: the `NULL`-base rows are a different trust
  partition than the capability-authorized `B`, so the base arm must be visibility-gated. A
  `target_or_null` field over a table with no declared public subset is refused deny-by-default.
- **Plain-Column tables only.** The `OR NULL` widening applies only to a straight tenant-column
  table — never a session-keyed or unscoped table. The SQL/GDC subgraph path (AND-only terms) fails
  closed rather than approximate the disjunction.

[async-graphql]: https://github.com/async-graphql/async-graphql
