# boatramp-sdk

The boatramp handler-authoring SDK for Rust: ergonomic bindings for the native
`boatramp:handlers` capabilities, for components built for `wasm32-wasip2`.

```rust
use boatramp_sdk::orm::{self, Table};
use boatramp_sdk::{Ctx, FromRow, Request, Response, Result, handler};

#[derive(Table, FromRow, serde::Serialize)]
#[table(name = "orders")]
struct Order {
    #[column(generated)]
    id: i64,
    customer: String,
    total: f64,
    status: String,
}

#[handler(route = "GET /orders/:id")]
fn get(_ctx: Ctx, req: Request) -> Result<Response> {
    let id: i64 = req.param("id").unwrap_or("").parse().map_err(|_| boatramp_sdk::Error::not_found())?;
    let order = Order::select().filter(Order::ID.eq(id)).fetch_one(&orm::open_default()?)?;
    Ok(Response::json(&order))
}

#[handler(route = "POST /orders/:id/pay", caller = required, authorize = "role(staff)")]
fn pay(_ctx: Ctx, req: Request) -> Result<Response> { /* … */ }
```

- **Handlers** register themselves (`#[handler]`, or `#[http]` for a single-function
  component); the SDK owns the `wasi:http` export, routes with boatramp's route globs, and runs
  the caller/authorization prologue before the handler body.
- **Caller identity is verified by the host** (`verify_caller` on the route); `Ctx::caller()`
  reads it, and a `Policy` decides `authorize` criteria (unknown criteria fail closed; a
  `role(x)` counts only from an unambiguous issuer — single-issuer trust, or
  `DefaultPolicy::role_issuers`).
- **`orm`**: an untyped and a typed (`#[derive(Table)]`) query builder lowered to the host's
  arena; **`sql`**: raw SQL with `params![…]`; rows decode by column name (`#[derive(FromRow)]`,
  jiff for time values).
- **`requires` is derived from what you use**: `boatramp function build` reads the built
  component's imports and the SDK's usage markers and stamps the manifest — there are no
  capability feature flags. It also checks that every `#[handler]` is registered, and
  `boatramp function routes` prints the route table.

The crate carries the exact host WIT of its boatramp release under `wit/`, plus its own worlds
under `sdk-wit/`.

Licensed under either of Apache License 2.0 or MIT, at your option.
