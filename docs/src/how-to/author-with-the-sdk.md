# Write handlers with the SDK

**For: app developers**

The boatramp SDK is the first-party way to write a handler in Rust. It gives you
routing, a verified caller, typed database queries and raw SQL on top of boatramp's
native capabilities, and it works out which capabilities your component needs from
what your code actually uses — you never declare `requires` by hand. (A
TypeScript SDK, `@boatramp/sdk`, follows the same design.)

This page covers the Rust crate, `boatramp-sdk`. For the raw interfaces underneath
it, see [Use handler bindings](./handler-bindings.md).

## Set up a project

A handler is a `cdylib` crate built for `wasm32-wasip2` that depends on the SDK.
Use the SDK release that matches your boatramp version (they are versioned
together):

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

#[handler(route = "GET /orders/:id")]
fn get_order(_ctx: Ctx, req: Request) -> Result<Response> {
    let id = req.param("id").unwrap_or_default();
    Ok(Response::text(format!("order {id}\n")))
}

#[handler(route = "POST /orders", caller = required)]
fn create_order(ctx: Ctx, req: Request) -> Result<Response> {
    let owner = ctx.require_caller()?.sub().unwrap_or_default().to_owned();
    // …
    Ok(Response::new(201))
}
```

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
#[handler(route = "GET /orders/:id/events", stream)]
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
- `authorize = "<criterion>"` — the component's policy decides; denied ⇒ `401` (no
  caller) or `403`. The built-in policy understands `public`, `authenticated` and
  `role(<name>)` (from the `role` / `roles` claim). **Any other criterion is
  denied.**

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
app verifies its own tokens, implement `Authenticator` and call
`ctx.authenticate(..)`: a credential it verifies replaces the caller for that
request, no credential keeps the host-verified caller, and an invalid one is `401`.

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

## Build, check, and deploy

Build with the CLI:

```sh
boatramp function build
```

```text
built target/wasm32-wasip2/release/boatramp_example_orders.wasm
  handlers: 7 registered (all declared handlers present)
  requires: orm-own-pref, orm-subquery, streaming
  deploy: boatramp function deploy <name> --component target/wasm32-wasip2/release/boatramp_example_orders.wasm
```

Besides compiling, `function build` does two things:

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

`boatramp function deploy` does the same stamping for a component built some other
way (a bare `cargo build`). To see what a component serves:

```sh
boatramp function routes
```

```text
component: target/wasm32-wasip2/release/boatramp_example_orders.wasm
  ROUTE               METHODS  HANDLER                                            CALLER    AUTHORIZE    STREAM  REGISTERED
  /orders             POST     boatramp_example_orders::create  src/lib.rs:101    required  -            -       ✓
  /orders             GET      boatramp_example_orders::list  src/lib.rs:76       optional  -            -       ✓
  /orders/:id         GET      boatramp_example_orders::get  src/lib.rs:121       optional  -            -       ✓
  /orders/:id/events  GET      boatramp_example_orders::events  src/lib.rs:162    optional  -            stream  ✓
  /orders/:id/lines   POST     boatramp_example_orders::add_line  src/lib.rs:134  optional  -            -       ✓
  /orders/:id/pay     POST     boatramp_example_orders::pay  src/lib.rs:148       required  role(staff)  -       ✓
  /settings           GET      boatramp_example_orders::settings  src/lib.rs:183  optional  -            -       ✓
✓ every declared handler is registered (7/7)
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

For a TypeScript project, `function build` bundles your code and then **runs it in
Node** to see which handlers register (the probe behind the completeness check), so
your modules' top-level code executes on the build machine — trust it as you would
a `build.rs`. The `BOATRAMP_JCO_WIZER_BIN` variable that build honours points jco
at a local `wizer` binary; it is a build-machine setting only, and a boatramp
server never reads it.

## Test handlers off-host

`boatramp_sdk::testing::call` runs a request through your component's real router
in a normal `cargo test` — routing, the caller/authorization checks and error
mapping included. Host calls (databases and so on) return `Error::OffHost` there;
test those on a node.

```rust
#[test]
fn staff_only() {
    use boatramp_sdk::caller::{VERIFIED_CLAIMS_HEADER, VERIFIED_ISSUER_TRUST_HEADER};
    use boatramp_sdk::{Request, testing::call};
    let user = r#"{"sub":"u1","role":"user"}"#;
    let r = call(Request::new("POST", "/orders/1/pay").with_header(VERIFIED_CLAIMS_HEADER, user));
    assert_eq!(r.status(), 403);
    // A staff caller passes only under single-issuer trust, which the host signals beside
    // the claims (it reaches the handler, which then needs the host: 500 off-host).
    let staff = r#"{"sub":"u2","role":"staff"}"#;
    let r = call(
        Request::new("POST", "/orders/1/pay")
            .with_header(VERIFIED_CLAIMS_HEADER, staff)
            .with_header(VERIFIED_ISSUER_TRUST_HEADER, "single"),
    );
    assert_eq!(r.status(), 500);
}
```

A complete example lives in `examples/handlers/orders` in the boatramp repository.
