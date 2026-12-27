# Write handlers with the SDK

**For: app developers**

The boatramp SDK is the first-party way to write a handler in Rust. It gives you
routing, a verified caller, typed database queries and raw SQL, migrations, key/value and blob
storage, messaging (publish and consumers), outbound HTTP, email, function calls, GraphQL,
sessions, raw TCP, durable runs, DNS, tenant secrets, sealed state, capabilities, upload
credentials, project administration, runtime egress, Connect RPC serving and GraphQL federation
subgraphs on top of boatramp's native capabilities, and it works out which capabilities your component needs from
what your code actually uses — you never declare `requires` by hand. (A
TypeScript SDK, `@boatramp/sdk`, follows the same design.)

This page covers the Rust crate, `boatramp-sdk`, with the TypeScript (`@boatramp/sdk`) form of
each capability module beside it. For the raw interfaces underneath them, see
[Use handler bindings](./handler-bindings.md).

## Set up a project

The quickest start is `boatramp function init <name>` (`--lang js` for TypeScript), which
scaffolds an SDK project with two routes (see
[Write your first handler](../tutorials/first-handler.md)). By hand: a handler is a `cdylib`
crate built for `wasm32-wasip2` that depends on the SDK. Use the SDK release that matches your
boatramp version (they are versioned together):

```sh
cargo new --lib orders && cd orders
cargo add boatramp-sdk
cargo add serde --features derive
```

```toml
[lib]
crate-type = ["cdylib"]

[profile.release]
opt-level = "s"
strip = true
lto = true
```

You need no WIT files and no `wit-bindgen` call: the SDK carries the host's
interfaces and implements the `wasi:http` export for you.

## Declare handlers

Put `#[handler]` on each function that serves a route. Handlers register
themselves — there is no list to keep in sync:

```rust
use boatramp_sdk::{handler, Ctx, Request, Response, Result};

#[handler(route = "GET /orders/:id", authorize = "public")]
fn get_order(_ctx: Ctx, req: Request) -> Result<Response> {
    let id = req.param("id").unwrap_or_default();
    Ok(Response::text(format!("order {id}\n")))
}

#[handler(route = "POST /orders", authorize = "authenticated", caller = required)]
fn create_order(ctx: Ctx, req: Request) -> Result<Response> {
    let owner = ctx.require_caller()?.sub().unwrap_or_default().to_owned();
    // …
    Ok(Response::new(201))
}
```

- `authorize` is **required on every route**: the criterion checked before the body
  (see [below](#know-the-caller-and-authorize)), or `"public"` for an open route. A
  route is never public by omission — leaving it out is a compile error (Rust) or a
  `function build` error (TypeScript), as for Connect services.
- `route` uses boatramp's route patterns — `:name` captures one segment
  (`req.param("name")`), `*` matches within a segment, `**` matches the rest
  (`req.splat()`). Prefix a method (`"POST /orders"`) or list several with
  `methods = ["GET", "HEAD"]`. When several routes match, the most specific wins;
  a path that matches with the wrong method gets `405` (with `allow`), no match
  `404`. Two routes that are equally specific and can answer the same request
  (`/orders/:id` and `/orders/*`, or `/a/:x` and `/:y/b`) fail `function build`;
  should such a pair still reach a request, it gets `500` rather than an arbitrary
  pick.
- Routing reads the raw request path. A path longer than 8 KiB gets `414`. A path
  with a `.` or `..` segment (also written `%2e`), or a backslash, gets `400` —
  from the host before your component runs (on a site route; an `invoke` call
  or a stream authorizer with such a path fails instead), and from the SDK as
  well.
- The context comes first. A handler takes `(ctx: Ctx)` or `(ctx: Ctx, req:
  Request)` and returns anything that converts into a response: `Response`,
  `String`, `(status, body)`, or a `Result` of those. An `Error::Http` keeps its
  status and message; any other error becomes `500 internal error` (the detail goes
  to your logs, never to the client).
- `Response` headers are appended, never replaced, so several `set-cookie` headers
  survive.

The host still decides which URLs reach your component: map them in `project.cfg`
(for example one `route: "/orders/**"` entry, or one entry per route when they
need different settings such as `verify_caller` or `streaming`). The SDK then
routes inside the component.

For a component with a single entry point, use `#[http]` instead: that function
receives every request, with no routing.

### Stream a response

Add `stream` and take a `&mut ResponseStream`; every write is flushed to the
client. Configure the host route with `streaming = true` so it runs on the
streaming lane:

```rust
#[handler(route = "GET /orders/:id/events", authorize = "public", stream)]
fn events(_ctx: Ctx, req: Request, out: &mut ResponseStream) -> Result<()> {
    out.append_header("content-type", "text/event-stream");
    out.send_event(Some("status"), "open")?;
    Ok(())
}
```

## Know the caller and authorize

Declare [`verify_caller`](./visitor-access.md#verify-the-caller-of-a-handler-verify_caller)
on the route and the host verifies the bearer before your component runs.
`ctx.caller()` is then the verified caller (`sub()`, `tenant()`, `claim(..)`,
`has_role(..)`); it is `None` on a route without `verify_caller`.

Two arguments run **before** your handler body:

- `caller = required` — no verified caller ⇒ `401`.
- `authorize = "<criterion>"` (required) — the component's policy decides; denied ⇒
  `401` (no caller) or `403`. The built-in policy understands `public`,
  `authenticated` and `role(<name>)` (from the `role` / `roles` claim). **Any other
  criterion is denied.** (`trigger` / `trigger(<kind>)` are decided by the SDK's dispatch,
  not the policy: see [Receive scheduled and event triggers](#receive-scheduled-and-event-triggers).)

A role is honoured only from an issuer the policy can trust. With `verify_caller`
trusting a single issuer, `role(x)` works as written. Under multi-issuer trust it
is denied unless you name the issuers roles come from, with
`DefaultPolicy::new().role_issuers(&[…])` in Rust or
`new DefaultPolicy({ roleIssuers: […] })` in TypeScript. See
[Reading the caller in the handler](./visitor-access.md#reading-the-caller-in-the-handler).

Inside a handler, `ctx.can("role(staff)")` asks the same policy. To use your own
rules, implement `Policy` and register it once with
`boatramp_sdk::register_policy!` in the component's own crate; it must deny what it
does not understand. `function build` fails if a registered policy did not make it
into the build (authorization would otherwise fall back to the default policy). If your
app verifies its own tokens, implement `Authenticator` (returning
`Caller::from_authenticator(claims)` / `Caller.fromAuthenticator(claims)`) and call
`ctx.authenticate(..)`: a credential it verifies replaces the caller for that
request, no credential keeps the host-verified caller, and an invalid one is `401`. A caller
your authenticator verified is always on the `guest` lane: only the host's lanes yield a
host-verified tenant (`verified_tenant()` is `None` for it), and app code cannot build a
host-lane caller.

## Query the database

The `orm` module builds queries the host compiles to injection-safe SQL for your
database's engine. Derive `Table` for typed columns — comparing a column with a
value of the wrong type does not compile — and `FromRow` to decode rows by column
name:

```rust
use boatramp_sdk::orm::{self, Table, col, related_count};
use boatramp_sdk::FromRow;

#[derive(Table, FromRow, serde::Serialize)]
#[table(name = "orders")]
struct Order {
    #[column(generated)] // not written on insert
    id: i64,
    customer: String,
    total: f64,
    status: String,
}

let db = orm::open_default()?;
let open: Vec<Order> = Order::select()
    .filter(Order::STATUS.eq("open"))
    .order_by_desc(Order::TOTAL)
    .limit(20)
    .fetch(&db)?;
Order::update().set(Order::STATUS, "paid").filter(Order::ID.eq(7)).execute(&db)?;
```

The untyped builder (`orm::select("orders").columns([col("id")]).filter(col("total").gt(100))`)
covers the same ground plus joins, grouping, `CASE`, JSON paths, one-level
`UNION`, upserts (`on_conflict_update` with `excluded("col")`), `INSERT … SELECT`,
and correlated roll-ups such as `related_count(..)`. `update` and `delete` require
a filter. You never pass the tenant scope: the host injects it. `own_first()`
ranks the caller's own rows ahead of shared base rows on a tenancy-scoped route —
see [Use the sql & orm bindings](./handler-binding-sql.md).

The same query compiles for SQLite, Postgres and MySQL, except for what MySQL
cannot run safely. The host refuses those queries instead of rewriting them, and
the SDK reports the refusal as `SqlError::Unsupported` (TypeScript: a `SqlError`
whose `kind` is `"unsupported"`). The message names the fix. Retrying the same
query never succeeds. Two queries are refused on MySQL:

- `returning(..)` on an insert, update or delete. MySQL has no `RETURNING`, so
  read the written rows back with a `select`.
- A tenant-scoped upsert (`on_conflict_update` or `on_conflict_do_nothing`) when
  the host cannot rule out a cross-tenant match. MySQL's `ON DUPLICATE KEY UPDATE`
  matches any unique key, so it could reach another tenant's row. Add the tenant
  column to every unique key of the table, or grant the database account `TRIGGER`
  on the table so the host can confirm it has no UPDATE trigger. See
  [Tenant isolation](./tenant-isolation.md).

For raw SQL, use the `sql` module with numbered placeholders, which the host
adapts to every engine:

```rust
use boatramp_sdk::{params, sql};

let db = sql::open("")?;
db.execute("INSERT INTO hits (path) VALUES (?1)", params![req.path()])?;
let (n,): (i64,) = db.query_one("SELECT count(*) FROM hits", params![])?;
```

Rows decode into tuples by position or `#[derive(FromRow)]` structs by name.
Times use [jiff](https://docs.rs/jiff) (`jiff::Timestamp`, `jiff::civil::Date`).
`orm` and `sql` share the invocation's transaction.

## Run migration steps

A [function migration step](./in-app-migrations.md#a-function-migration-step) uses the `migrate`
module: owner-role DDL that the host runs only while the component is a step of a migration run
(anywhere else every call is a typed `not-a-migration` refusal).

```rust
use boatramp_sdk::migrate;

migrate::exec("ALTER TABLE orders ADD COLUMN note TEXT")?;
let (n,): (i64,) = migrate::query_one("SELECT count(*) FROM orders")?;
```

```ts
import * as migrate from "@boatramp/sdk/migrate";

migrate.exec("ALTER TABLE orders ADD COLUMN note TEXT");
const n = migrate.query("SELECT count(*) AS n FROM orders").first()?.int("n");
```

## Store keys and blobs

`kv` is the site's key/value store (`wasi:keyvalue`), `blob` its object storage
(`wasi:blobstore`); the host scopes both to the calling site (and tenant).

```rust
use boatramp_sdk::{blob, kv};

let bucket = kv::open_default()?;
let hits = bucket.increment("hits", 1)?;
bucket.set_json("last", &serde_json::json!({ "hits": hits }))?;

let photos = blob::container("photos")?;
photos.put("cat.jpg", &bytes)?;
let page = photos.list_page(Some("thumbs/"), None, 100)?; // nested keys, resumable cursor
```

```ts
import * as blob from "@boatramp/sdk/blob";
import * as kv from "@boatramp/sdk/kv";

const bucket = kv.open();
const hits = kv.increment(bucket, "hits");
bucket.setJson("last", { hits });

blob.container("photos").put("cat.jpg", bytes);
const page = blob.listPage("photos", { prefix: "thumbs/", limit: 100 });
```

In TypeScript the atomic counter, the batch operations (`getMany`, `setMany`, `deleteMany`) and
`listPage` are functions of the module rather than methods, so a component that never calls them
does not import their interfaces (`listPage` is its own `blob-list` feature). See
[the kv binding](./handler-binding-kv.md) and [the blob binding](./handler-binding-blob.md).

## Publish and consume messages

`messaging` publishes to topics — `publish`, a `Message` with one delivery option (`delay`, `ttl`
or `priority`), an all-or-nothing `batch`, and `publish_ephemeral` / `publishEphemeral` for
presence-style data that goes only to live stream subscribers and is never stored — and reads
topic gauges (`messaging::stats`).
A **consumer** is declared like a handler and registers itself; the host calls it once per
delivered message, and an error redelivers it:

```rust
use boatramp_sdk::{consumer, messaging::{self, Delivered}, Result};

#[consumer(topic = "orders.*")]
fn on_order(msg: Delivered) -> Result<()> {
    let order: Order = msg.json()?;
    messaging::publish_json("invoices.due", &order)?;
    Ok(())
}
```

```ts
import { consumer } from "@boatramp/sdk";
import * as messaging from "@boatramp/sdk/messaging";

consumer({ topic: "orders.*" }, (msg) => {
  messaging.publishJson("invoices.due", msg.json());
});
```

A TypeScript consumer is synchronous. Topic patterns, ordering and the delivery modes are in
[the messaging binding](./handler-binding-messaging.md#publish-and-consume-with-the-sdk).

## Call out over HTTP

`http` fetches a URL over the component's own outbound HTTP, which the host limits to the
operator's per-handler egress allowlist. `http::dynamic` reaches a host only known at run time
(a tenant's webhook) through the host-mediated, HTTPS-only [`http-egress`](../reference/routing.md#dynamic_egress_hosts)
verb, gated by the component's `dynamic_egress_hosts`; it never follows a redirect — a 3xx comes
back as-is.

```rust
use boatramp_sdk::http::{self, dynamic};

let rates: Rates = http::get("https://api.example.com/rates")?.json()?;
let hook = dynamic::Request::post("/hooks/order").json(&event)?.send(&tenant_host)?;
if let Some(next) = hook.redirect() { /* your decision, re-gated if you call it */ }
```

```ts
import * as http from "@boatramp/sdk/http";

const rates = await (await http.get("https://api.example.com/rates")).json();
const hook = http.dynamic.request(tenantHost, { method: "POST", path: "/hooks/order", json: event });
```

The TypeScript `fetch` is the runtime's web `fetch` (asynchronous, for HTTP handlers);
`http.dynamic` is synchronous.

## Send email, call functions, query the supergraph

```rust
use boatramp_sdk::{email::Email, graphql::Query, invoke};

Email::new().to("ada@example.com").subject("Shipped").text("On its way.").send()?;
let greeting = invoke::get("greeter", "/hello")?;
let me: Me = Query::new("{ me { name } }")
    .authorization(req.header("authorization"))
    .run()?
    .data()?;
```

```ts
import * as email from "@boatramp/sdk/email";
import * as graphql from "@boatramp/sdk/graphql";
import * as invoke from "@boatramp/sdk/invoke";

email.send({ to: ["ada@example.com"], subject: "Shipped", text: "On its way." });
const greeting = invoke.get("greeter", "/hello").text();
const me = graphql.run("{ me { name } }", { authorization: req.headers.get("authorization") }).data();
```

Every module reports a failed host call as its own error type that keeps every case the host
reports (`KvError`, `MigrateError`, `InvokeError`, … — in TypeScript a `CapabilityError`
subclass with a typed `kind`). Returned from a handler, any of them is a sanitized `500`.

## Serve sessions and TCP

A **session** handler serves a duplex, resumable channel (SSE out + POST in, or a TCP listener
connection) that the host re-enters with each batch of inbound frames; state that must survive goes
in a checkpoint. A **TCP connection** handler is called once per connection accepted on an
operator-declared listener, with the connection's two byte streams. A component has at most one of
each, and they are synchronous.

```rust
use boatramp_sdk::session::{self, SessionInput};
use boatramp_sdk::tcp::TcpConnection;

#[boatramp_sdk::session]
fn agent(input: SessionInput) -> boatramp_sdk::Result<()> {
    let mut n: u32 = input.resume_json()?.unwrap_or(0);
    for frame in input.frames() {
        n += 1;
        session::send(frame)?;
    }
    session::checkpoint_json(&n)?;
    Ok(())
}

#[boatramp_sdk::tcp_connection]
fn echo(mut conn: TcpConnection) -> boatramp_sdk::Result<()> {
    std::io::copy(&mut conn.input, &mut conn.output)?;
    Ok(())
}
```

```ts
import { session, tcpConnection } from "@boatramp/sdk";
import * as s from "@boatramp/sdk/session";

session((input) => {
  let n = s.resumeJson<number>(input) ?? 0;
  for (const frame of input.frames) {
    n += 1;
    s.send(frame);
  }
  s.checkpointJson(n);
});

tcpConnection((conn) => {
  for (const chunk of conn.input) conn.output.write(chunk);
});
```

The session functions act on the current session only — there is no session id to pass. A
listener session that has authenticated its client can `session::promote` / `s.promote` the
connection to a persistent splice with an upstream (gated like a TCP dial). To dial out yourself,
`tcp::connect_tls` / `tcp.connectTls` gets a connection the host terminates TLS on (always strict
verification), and `connect_plaintext` / `connectPlaintext` returns a plaintext connection whose
only upgrade is `start_tls` / `startTls`, once. The byte streams are the `io` module's
`InputStream` / `OutputStream` (`Read` / `Write` in Rust; `read()` / iteration / `write()` in
TypeScript); the host's `wasi:io` pollables stay internal. See [Sessions](./sessions.md) and
[`serve.listeners`](../reference/boatramp-cfg.md#servelisteners).

## Durable runs

`run` is a durable, resumable event stream: an emitter creates a run and reports progress and a
terminal result; any number of watchers attach and read events in order, resuming after the last
`seq` they saw. The host fences a run to its creator's tenant and project, so a foreign id is
`not-found` — but within that tenant and project the id is the only key: **any** component there
holding the id can attach to, emit on, or cancel the run. Treat a run id as a capability: hand it
only to whoever may watch and cancel, and authorize your own routes that take one. When a run was cancelled or already concluded, an emit fails with a **stop signal**
(`RunError::is_stop()` / `e.isStop`) — the emitter's cue to stop work, not an error to retry.

```rust
use boatramp_sdk::run;

let r = run::create()?;
r.progress(&serde_json::json!({ "step": 1 }))?;
r.result(&serde_json::json!({ "ok": true }))?;
for event in run::attach(r.id(), None)? {
    let event = event?;
    println!("{} {:?}", event.seq, event.kind);
}
```

```ts
import * as run from "@boatramp/sdk/run";

const r = run.create();
r.progress({ step: 1 });
r.result({ ok: true });
for (const e of run.attach(r.id)) console.log(e.seq, e.kind);
```

`seq` is a `u64` in Rust and a `bigint` in TypeScript. `examples/handlers/run-emitter` (and
`run-emitter-js`) is a complete emitter and watcher over HTTP.

**When a run call is denied.** Every `run` call — `create`, `emit`, `attach` and `cancel`, not only
attaching to a stream — needs the node posture `[security] allow_guest_run_streaming = true`, the
`run` import in the site's `allow_imports`, and (on a multi-tenant site) a resolved tenant. A denied
call returns `access-denied`; the node logs why, once per project, site, route and reason every
10 minutes, under the `boatramp::run` target. The log line carries the route, the lane (`route`,
`consumer`, `cron`, `callee`), the request id and one of these reasons:

| Reason | Meaning |
|---|---|
| `posture_disabled` | `allow_guest_run_streaming` is off on this node. |
| `not_granted` | The site's `allow_imports` doesn't include `run`. |
| `wrong_lane` | The call came from a function callee, a federated subgraph or a data connector, which never carry `run`. |
| `no_substrate` | The node has no messaging substrate (the run event log lives there). |
| `no_tenant_fact` | No tenant resolved for the request on a multi-tenant site. |
| `tenant_failed_key_screen:<rule>` | A tenant resolved, but it isn't a valid key segment (the rule is named, never the tenant). |

Nothing is logged for a request that never calls `run`. And `boatramp deploy` warns when a route or
consumer imports `run` on a node whose posture has it off, so you find out at deploy time.

## Resolve and publish DNS

`dns` resolves MX, address and TXT records through the host (gated by the node posture; address
lookups drop non-public addresses). `dns::publish` writes records through a provider credential the
host holds: every write is checked against the component's writable zones, a record guardrail (no
apex `NS`, well-formed data) and a per-invocation budget.

```rust
use boatramp_sdk::dns::{self, publish::{self, Record}};

let mx = dns::resolve_mx("example.com")?; // most preferred first
publish::upsert(&Record::mx("app.example.com", 10, "mx.example.net").ttl(300))?;
publish::delete(&Record::txt("_acme.app.example.com", "token"))?;
```

```ts
import * as dns from "@boatramp/sdk/dns";

const mx = dns.resolveMx("example.com");
dns.publish.upsert(dns.publish.mx("app.example.com", 10, "mx.example.net"));
dns.publish.delete(dns.publish.txt("_acme.app.example.com", "token"));
```

A tenant can register its own provider credential for its zone with
`publish::register_zone_credential` / `dns.publish.registerZoneCredential`; the host seals it to
the invocation's own project and tenant and never returns it.

## Secrets, tenants and capabilities

These modules handle credentials and tenant identity, so their API shapes are deliberately narrow:

- **Secret values never print.** A secret comes back as `SecretBytes` / `SecretString` in Rust
  (redacted `Debug`, no `Display`, no `==` — compare with the constant-time `.ct_eq(..)` —
  zeroed on drop; `.expose()` to read it) and as a `Secret` in
  TypeScript (prints as `[redacted]` through `String`, `JSON.stringify` and `console.log`;
  `.expose()` / `.exposeText()` to read it, `.wipe()` to zero it). Error messages never carry one.
- **The tenant is the host's, not a parameter.** `secrets` (per-tenant sealed secrets) and
  `sealed_state` act on the invocation's host-resolved tenant; there is no tenant argument, and a
  handler with no single resolved tenant gets `no-resolved-tenant`.
- **Where a tenant is a parameter, it is a `Tenant`.** `capability::mint` takes a `Tenant`, which
  records where the id came from: `caller.verified_tenant()` / `caller.verifiedTenant()` (verified
  by a host lane — never by an in-guest authenticator), `tenancy::current_principal()` on the async
  lane, or an explicit `Tenant::chosen_by_app(..)` / `Tenant.chosenByApp(..)` when the application
  itself decided. A plain string is not accepted, and in TypeScript a look-alike object is
  refused at run time too.

```rust
use boatramp_sdk::{capability::{self, Grant}, secrets, sealed_state::{self, StateRequest}};

let api_key = secrets::get("stripe")?.ok_or(Error::bad_request("not configured"))?;
let state = sealed_state::mint(StateRequest::new().pkce(verifier).ttl_seconds(600))?;
let tenant = caller.verified_tenant().ok_or(Error::http(403, "no tenant"))?;
let share = capability::mint(Grant::new(&tenant, "orders").context("sub", "client-7"))?;
```

```ts
import * as capability from "@boatramp/sdk/capability";
import * as sealedState from "@boatramp/sdk/sealed-state";
import * as secrets from "@boatramp/sdk/secrets";

const apiKey = secrets.get("stripe");
const state = sealedState.mint({ pkce: verifier, ttlSeconds: 600 });
const tenant = caller.verifiedTenant();
if (!tenant) throw new HttpError(403, "no tenant");
const share = capability.mint({ tenant, publicSubset: "orders", context: { sub: "client-7" } });
```

A redeeming route reads the app context the capability carried with `target_context::get()` /
`targetContext.get()`. `tenancy::present_token` / `tenancy.presentToken` hands a tenant credential to
the host to re-verify (it then stamps that tenant on this invocation's publishes).

## Upload credentials, project administration and egress

```rust
use boatramp_sdk::{admin, blob_upload::{self, Credentials, Upload}, egress};

match blob_upload::mint(Upload::key("photos", "cat.jpg").max_bytes(5 << 20))? {
    Credentials::PresignedPut(put) => { /* hand put.url.expose() to the client */ }
    Credentials::Temporary(t) => { /* configure an S3 client */ }
    _ => {}
}
let challenge = admin::domains::add("www", "shop.example.com", admin::ChallengeMethod::Dns)?;
egress::set(&["api.partner.example:443"])?;
```

```ts
import * as admin from "@boatramp/sdk/admin";
import * as blobUpload from "@boatramp/sdk/blob-upload";
import * as egress from "@boatramp/sdk/egress";

const cred = blobUpload.mint({ container: "photos", key: "cat.jpg", maxBytes: 5 << 20 });
const challenge = admin.domains.add("www", "shop.example.com", "dns");
egress.set(["api.partner.example:443"]);
```

`blob_upload` credentials (the presigned URL, the secret key, the session token) are secrets. The
`admin` module's grants are per surface (`admin:domains`, `:email`, `:site`, `:secrets`); project
secrets are write-only and SMTP passwords are sealed host-side — no call returns either. `egress::set`
replaces this workload's own runtime egress list (validated as a whole, applied from the next
invocation).

## Receive scheduled and event triggers

Declare the triggers a component expects on the handler that receives them — the
host delivers each as `POST /`. The component registers nothing: a
`boatramp function deploy` registers each declared trigger **only** when its config
grants it (`--grant-trigger`), and refuses the deploy otherwise.

A webhook is verified by the host before your handler runs (see
[Signed webhooks](./functions.md#signed-webhooks) for the signature, the secret
reference and replay protection). Name its secret by its project secret
(`boatramp:<name>`, set with `boatramp secrets set`) — a host environment variable
is admitted only on a single-tenant node. `tolerance_secs` (TypeScript
`toleranceSecs`) makes replay protection a requirement of the handler: the sender
signs `"<timestamp>.<body>"` with an `X-Boatramp-Timestamp` header, and the deploy
must set `--webhook-timestamp-tolerance-secs` to at most that window or it is
refused. Even inside the window a captured delivery can be re-sent, so make the
handler idempotent (key the work on an event id from the body).

```rust
use boatramp_sdk::caller::host_trigger;

#[boatramp_sdk::handler(route = "POST /", authorize = "trigger", triggers = [
    cron("*/5 * * * *"),                   // a 5-field UTC schedule
    queue("jobs"),                         // the function's own queue
    queue("bus:orders", group = "billing"),// the shared project bus, a fan-out group
    blob("uploads/"),                      // changes under a prefix of its blob namespace
    webhook("boatramp:stripe-secret", tolerance_secs = 300), // POST /_webhooks/<function>
])]
fn on_event(_ctx: Ctx, req: Request) -> Result<Response> {
    match host_trigger(&req) {             // "cron" | "queue" | "blob" | "webhook"
        Some("blob") => { /* the body is {"key": …, "kind": …} */ }
        _ => {}
    }
    Ok(Response::new(204))
}
```

```ts
import { handler, hostTrigger, trigger } from "@boatramp/sdk";

handler({
  route: "POST /",
  authorize: "trigger",
  triggers: [
    trigger.cron("*/5 * * * *"), trigger.queue("jobs"), trigger.blob("uploads/"),
    trigger.webhook("boatramp:stripe-secret", { toleranceSecs: 300 }),
  ],
}, (_ctx, req) => { const kind = hostTrigger(req); /* … */ return new Response(null, { status: 204 }); });
```

`authorize = "trigger"` admits only a request the host fired for one of its
triggers; `"trigger(cron)"` (or `queue` / `blob` / `webhook`) admits only that kind.
The host marks each delivery in a host-only header no client, `invoke` caller or
guest can set, so such a handler is never reachable any other way. Declaring
`triggers` therefore requires `authorize = "trigger"` or `"trigger(<kind>)"`: any
other `authorize` would leave the trigger route callable by ordinary requests too.
A `"trigger(<kind>)"` must cover every kind the handler declares (with a cron and a
queue trigger, `"trigger(cron)"` would refuse the queue deliveries), so use plain
`"trigger"` or split the kinds across handlers.
That, a trigger on any route other than `POST /`, an unknown kind, or a malformed
schedule / topic / secret reference is a compile error (Rust) or a registration error
(TypeScript).

`trigger(queue)` proves the **host** delivered the message, not who produced it:
anything allowed to publish to that queue or bus topic chooses the body. Treat a
queue-trigger payload as untrusted input and validate it like a request body.
`function build` prints the declared triggers and the exact `--grant-trigger`
arguments; see [Declared triggers](./functions.md#declared-triggers-deploy-granted)
for the deploy side (removal, rollback, `function routes --function`).

## Serve Connect RPCs

`connect` serves [Connect](https://connectrpc.com/) / gRPC-web RPCs — unary and server-streaming —
from handlers: one route per RPC, `POST /<package>.<Service>/<Method>`, answering every wire a
Connect or gRPC-web client speaks (Connect unary, Connect streaming, gRPC-web; binary protobuf or
proto3 JSON). The service code is generated from your `.proto`:

- **Rust:** add `boatramp-sdk-build` as a build dependency and compile your `.proto` files in
  `build.rs`. It emits the `prost` messages with their proto3-JSON serde impls, a service trait,
  and a `serve_<package>_<service>!(impl, authorize = "…")` macro that declares one handler per
  RPC. It is pure Rust: no `protoc` to install (see `examples/handlers/connect-greeter-build`; the
  repo's own vendored services in `examples/connect-services` are generated by the same crate).

  ```sh
  cargo add boatramp-sdk prost@0.14 serde serde_json
  cargo add --build boatramp-sdk-build
  # and pbjson@0.9 if a message has a numeric or `bytes` field (the generated serde code uses it
  # only then); pbjson-types@0.9 for google.protobuf well-known types
  ```

  The generated code carries its own `#[allow(...)]` for every lint group, so it never fails
  your crate's `clippy -D warnings` (or a stricter lint set), on any toolchain.

  ```rust
  // build.rs
  fn main() -> Result<(), boatramp_sdk_build::Error> {
      boatramp_sdk_build::Builder::new()
          .include("proto")
          .proto("proto/connect/greeter/v1/greeter.proto")
          .compile()?;
      Ok(())
  }
  ```

  Include each generated package at its proto package's module path, marked `#[macro_use]`,
  and invoke the serve macro by name after it:

  ```rust
  #[macro_use]
  mod connect {
      #[macro_use]
      pub mod greeter {
          #[macro_use]
          pub mod v1 {
              include!(concat!(env!("OUT_DIR"), "/connect.greeter.v1.rs"));
              include!(concat!(env!("OUT_DIR"), "/connect.greeter.v1.serde.rs"));
          }
      }
  }
  ```
- **TypeScript:** `protoc-gen-es` (protobuf-es v2, a peer dependency) generates the message
  types and service descriptors; `connect.service(Descriptor, impl)` is typed from them.

```rust
use connect::greeter::v1::{Greeter, SayHelloRequest, SayHelloResponse};
use boatramp_sdk::{Ctx, connect::Status};

struct Hello;
impl Greeter for Hello {
    fn say_hello(&self, _ctx: &Ctx, req: SayHelloRequest) -> Result<SayHelloResponse, Status> {
        Ok(SayHelloResponse { greeting: format!("hello, {}!", req.name) })
    }
}
serve_connect_greeter_v1_greeter!(Hello, authorize = "public");
```

```ts
import * as connect from "@boatramp/sdk/connect";
import { Greeter } from "./gen/connect/greeter/v1/greeter_pb.js";

connect.service(Greeter, {
  sayHello: (_ctx, req) => ({ greeting: `hello, ${req.name}!` }),
}, { authorize: "public" });
```

A server-streaming method gets a sender (`out.send(&msg)?` in Rust, which blocks until the bytes
are flushed; `await out.send(msg)` in TypeScript, which resolves when the client is ready for more)
and is declared as a `stream` route — configure the host route `streaming = true`. A request
carries exactly one message (client and bidirectional streaming are not served). **`authorize` is
required** and applies to every RPC — `"public"` for an open service, so a service is never public
by omission: `serve_…!(impl, authorize = "role(staff)", caller = required)` in Rust (a missing
`authorize` is a compile error), `connect.service(svc, impl, { authorize: "role(staff)", caller:
"required" })` in TypeScript (it throws at registration). A method returns (or throws) a
`Status`: its code and message reach the client as written. Any other error becomes `internal`
with no detail (it is logged), compressed requests are refused (`unimplemented`), and responses are
never compressed. Without codegen, call `connect::unary` / `connect::server_stream` (TS:
`connect.unary` / `connect.serverStream`) from a handler yourself. To call a service, see
[Generate a Connect / gRPC-web client](./connect-clients.md).

## Serve a GraphQL subgraph

A federation **subgraph** handler answers the queries boatramp's gateway plans for it. Mark the
route `subgraph` — the manifest marker makes a deploy introspect `{ _service { sdl } }` and
register the subgraph — and serve it with `Subgraph`: your SDL plus resolvers that return JSON.

```rust
use boatramp_sdk::{Ctx, Request, Response, subgraph::Subgraph};
use serde_json::json;

const SDL: &str = r#"type Query { users: [User] } type User @key(fields: "id") { id: ID! name: String email: String }"#;

#[boatramp_sdk::handler(route = "POST /", authorize = "public", subgraph)]
fn graphql(ctx: Ctx, req: Request) -> Response {
    Subgraph::new(SDL)
        .query("users", |_ctx, _args| Ok(json!([{ "id": "1", "name": "Alice" }])))
        .entity("User", |_ctx, repr| Ok(json!({ "id": repr["id"], "name": "Alice" })))
        .authorize("User.email", "role(staff)")
        .serve(&ctx, &req)
}
```

```ts
import { handler } from "@boatramp/sdk";
import { Subgraph } from "@boatramp/sdk/subgraph";

const sg = new Subgraph(SDL)
  .query("users", () => [{ id: "1", name: "Alice" }])
  .entity("User", (_ctx, repr) => ({ id: repr.id, name: "Alice" }))
  .authorize("User.email", "role(staff)");
handler({ route: "POST /", authorize: "public", subgraph: true }, (ctx, req) => sg.serve(ctx, req));
```

`Subgraph` answers `_service` and `_entities`, executes the root fields, and projects nested
selections from the JSON your resolvers return (aliases, fragments, `@skip` / `@include`,
variables, GraphQL null propagation); `field("Type", "field", …)` computes a field instead of reading
it. Only what the query selects and the SDL declares is returned: a field of an object type must
have a selection, a scalar field returns a scalar, and keys your resolver returns that the SDL does
not declare never reach the client. An interface or union value picks its concrete type with
`__typename`, which must name one of its possible types. In TypeScript a resolver may be `async`.

**Who can reach it.** A subgraph's route is an ordinary handler route: besides the gateway, anyone
who can reach the site (or `invoke` the function) can POST a query to it directly, and a field with
no rule is public. Guard what is not public: `authorize(..)` rules, or `require_caller()` /
`requireCaller()` to require a host-verified caller for everything, `_service` included.
Auto-registration still works for a guarded subgraph: the host's own deploy-time
`{ _service { sdl } }` fetch carries a host-only provenance marker (`x-boatramp-trigger:
subgraph-introspection`, which no client or guest can set), and the SDK lets exactly that request
read `_service` — nothing else. A subgraph that lets anyone resolve an entity type through
`_entities` logs a warning once.

**Authorization:** `authorize(target, criterion)` is decided by your component's Policy against the
caller the host verified — declare `verify_caller` on the subgraph's function (the gateway forwards
the caller's bearer on every fetch). The target is a field (`"User.email"`, `"Query.users"`,
`"Query._entities"`) or a whole type (`"User"`: every `User` object and its entity resolver;
`"Query"` / `"Mutation"`: every root field of that operation type, `_entities` included); an
interface's rules apply to its implementations, and a fragment on an interface or union applies to
its members. A denied field or object is `null` with an
`UNAUTHENTICATED` or `FORBIDDEN` error at its path, and its resolver never runs. A target the SDL
does not declare (a typo) makes every request fail rather than leaving the data unprotected.

**Limits:** a request is `Content-Type: application/json`; a query nests at most 64 levels,
expands to at most 10 000 fields (fragments counted at every use) and may not contain a fragment
cycle; an `_entities` fetch carries at most 1 000 representations. See
[Federation](./graphql.md#federation).

## Entry points follow use

A component exposes only the entry points its code declares: the `wasi:http` handler export when
it has a `#[handler]` / `#[http]` (`handler(...)` / `http(...)`), the messaging-consumer export
when it has a `#[consumer]` (`consumer(...)`), the session export for a `#[session]`
(`session(...)`), and the TCP-connection export for a `#[tcp_connection]` (`tcpConnection(...)`).
A Connect service or a GraphQL subgraph is an HTTP handler like any other.
A consumer-only component is not an HTTP handler, and an HTTP-only component is not a consumer. `boatramp function routes` prints the component's
entry points with its route table.

## Build, check, and deploy

Build with the CLI:

```sh
boatramp function build
```

```text
built target/wasm32-wasip2/release/boatramp_example_orders.wasm
  handlers: 7 registered (all declared handlers present)
  requires: orm-own-pref, orm-subquery, streaming
  imports: sql — list these in the component's `imports` (sync refuses an entry that does not)
  deploy: boatramp function deploy <name> --component target/wasm32-wasip2/release/boatramp_example_orders.wasm
```

Besides compiling, `function build` does three things:

- **It works out what the component needs.** It reads the built component's
  imports and the SDK's usage markers (a correlated roll-up needs `orm-subquery`,
  `own_first` needs `orm-own-pref`, a streamed route needs `streaming`, …) and
  records them as the component's `requires`. A server that lacks one of those
  features refuses the deploy with a message naming it, instead of failing on the
  first request. Nothing you do not use is required.
- **It checks every handler made it in.** Each `#[handler]` must be registered in
  the built component; one that is declared but was not linked (for example a
  handler in a dependency crate the linker dropped) fails the build, naming the
  handler and its source line.
- **It names the grants the component needs.** The `imports:` line is the set of deploy
  `imports` tokens its imported capabilities map to — what its `routing.handlers` (or consumer)
  entry in `project.cfg` must list. `boatramp sync` refuses an entry that grants less, naming the
  route; `boatramp function routes` prints the same list for any built component.

`boatramp function deploy` does the same stamping for a component built some other
way (a bare `cargo build`). To see what a component serves:

```sh
boatramp function routes
```

```text
component: target/wasm32-wasip2/release/boatramp_example_orders.wasm
entry points: wasi:http/incoming-handler
  ROUTE               METHODS  HANDLER                                            CALLER    AUTHORIZE    STREAM  REGISTERED
  /orders             POST     boatramp_example_orders::create  src/lib.rs:101    required  public       -       ✓
  /orders             GET      boatramp_example_orders::list  src/lib.rs:76       optional  public       -       ✓
  /orders/:id         GET      boatramp_example_orders::get  src/lib.rs:121       optional  public       -       ✓
  /orders/:id/events  GET      boatramp_example_orders::events  src/lib.rs:162    optional  public       stream  ✓
  /orders/:id/lines   POST     boatramp_example_orders::add_line  src/lib.rs:134  optional  public       -       ✓
  /orders/:id/pay     POST     boatramp_example_orders::pay  src/lib.rs:148       required  role(staff)  -       ✓
  /settings           GET      boatramp_example_orders::settings  src/lib.rs:183  optional  public       -       ✓
✓ every declared handler is registered (7/7)
imports to grant: sql
triggers declared: (none)
requires (derived): orm-own-pref, orm-subquery, streaming
requires (stamped): orm-own-pref, orm-subquery, streaming
```

The table is for review, not enforcement: what is enforced is the SDK's dispatch,
which runs the `caller` / `authorize` checks before every handler body. The SDK
serves the routes registered while the component loaded — normally exactly your
`#[handler]` / `handler(...)` declarations, though any code linked into the
component could register one — and none can be added or changed after that.

The format of what gets stamped is in the
[function manifest reference](../reference/function-manifest.md).

**`function build` executes your project's code on the build machine**, like any build: for
Rust, cargo runs your crate's (and its dependencies') build scripts and procedural macros; for a
TypeScript project, `function build` bundles your code and then **runs it in
Node** to see which handlers register (the probe behind the completeness check), so
your modules' top-level code executes on the build machine — trust it as you would
a `build.rs`. The `BOATRAMP_JCO_WIZER_BIN` variable that build honours points jco
at a local `wizer` binary; it is a build-machine setting only, and a boatramp
server never reads it.

## Test handlers off-host

`boatramp_sdk::testing::call` runs a request through your component's real router
in a normal `cargo test` — routing, the caller/authorization checks and error
mapping included. Host calls (databases and so on) return `Error::OffHost` there;
test those on a node. A test request is one your code built, so its identity headers verify
nothing — exactly as on a node, where only the request the host delivered carries a verified
caller. Wrap it in `testing::host(..)` to simulate the host's verified claims; the `testing`
module is not compiled for `wasm32`, so this cannot reach a built component.

```rust
#[test]
fn staff_only() {
    use boatramp_sdk::caller::{VERIFIED_CLAIMS_HEADER, VERIFIED_ISSUER_TRUST_HEADER};
    use boatramp_sdk::{Request, testing::{call, host}};
    let user = r#"{"sub":"u1","role":"user"}"#;
    let r = call(host(Request::new("POST", "/orders/1/pay").with_header(VERIFIED_CLAIMS_HEADER, user)));
    assert_eq!(r.status(), 403);
    // A staff caller passes only under single-issuer trust, which the host signals beside
    // the claims (it reaches the handler, which then needs the host: 500 off-host).
    let staff = r#"{"sub":"u2","role":"staff"}"#;
    let r = call(host(
        Request::new("POST", "/orders/1/pay")
            .with_header(VERIFIED_CLAIMS_HEADER, staff)
            .with_header(VERIFIED_ISSUER_TRUST_HEADER, "single"),
    ));
    assert_eq!(r.status(), 500);
}
```

In TypeScript, `@boatramp/sdk/testing` does the same under vitest: `call(req)` dispatches, and
`host(req)` simulates the host's delivery. `function build` refuses a component that bundles
this module.

```ts
import { call, host } from "@boatramp/sdk/testing";

const headers = { [VERIFIED_CLAIMS_HEADER]: '{"sub":"u1","role":"user"}' };
expect((await call(host(new Request("http://x/orders/1/pay", { method: "POST", headers })))).status).toBe(403);
expect((await call(new Request("http://x/orders/1/pay", { method: "POST", headers }))).status).toBe(401);
```

A complete example lives in `examples/handlers/orders` in the boatramp repository.
