//! A multi-route order service on the boatramp SDK.
//!
//! | Route | Handler | Notes |
//! |---|---|---|
//! | `GET /orders` | [`list`] | typed select + a correlated `related_count` roll-up (`orm-subquery`) |
//! | `POST /orders` | [`create`] | `caller = required`: the host-verified caller owns the order |
//! | `GET /orders/:id` | [`get`] | `404` when absent |
//! | `POST /orders/:id/lines` | [`add_line`] | add a line to an order |
//! | `POST /orders/:id/pay` | [`pay`] | `caller = required` + `authorize = "role(staff)"` |
//! | `GET /orders/:id/events` | [`events`] | a streamed (server-sent events) response |
//! | `GET /settings` | [`settings`] | base-vs-override read: the caller's own rows first (`own_first`) |
//!
//! Host configuration (see the `boatramp-server` conformance test `sdk_orders_*`): every route maps
//! to this one component with the `sql` grant; `POST /orders` and `POST /orders/:id/pay` declare
//! `verify_caller`; `GET /orders/:id/events` is `streaming = true`; `GET /settings` declares an
//! in-site tenancy (`column = "tenant_id"`, a token source) so `own_first` has a scope to rank by.

use boatramp_sdk::orm::{self, Table, col, related_count};
use boatramp_sdk::{Ctx, Error, FromRow, Request, Response, ResponseStream, Result, handler, sql};
use serde::{Deserialize, Serialize};

/// An order.
#[derive(Debug, Serialize, Table, FromRow)]
#[table(name = "orders")]
pub struct Order {
    #[column(generated)]
    pub id: i64,
    pub customer: String,
    pub total: f64,
    pub status: String,
}

/// An order plus its line count (the `lines` roll-up column).
#[derive(Debug, Serialize, FromRow)]
pub struct OrderSummary {
    pub id: i64,
    pub customer: String,
    pub total: f64,
    pub status: String,
    pub lines: i64,
}

/// A configuration row: shared base rows (`tenant_id IS NULL`) and per-tenant overrides.
#[derive(Debug, Serialize, Table, FromRow)]
#[table(name = "settings")]
pub struct Setting {
    pub key: String,
    pub value: String,
}

/// Open the default database, creating the schema on first use (raw `sql` and `orm` share the
/// invocation's transaction).
fn db() -> Result<orm::Database> {
    let raw = sql::open_default()?;
    raw.execute(
        "CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY AUTOINCREMENT, \
         customer TEXT NOT NULL, total REAL NOT NULL, status TEXT NOT NULL)",
        boatramp_sdk::params![],
    )?;
    raw.execute(
        "CREATE TABLE IF NOT EXISTS order_lines (id INTEGER PRIMARY KEY AUTOINCREMENT, \
         order_id INTEGER NOT NULL, sku TEXT NOT NULL)",
        boatramp_sdk::params![],
    )?;
    orm::open_default()
}

fn id_param(req: &Request) -> Result<i64> {
    req.param("id")
        .and_then(|s| s.parse().ok())
        .ok_or_else(Error::not_found)
}

/// `GET /orders[?status=…]` — every order with its line count, newest first.
#[handler(route = "GET /orders", authorize = "public")]
pub fn list(_ctx: Ctx, req: Request) -> Result<Response> {
    let db = db()?;
    let mut q = Order::select()
        .column_as(
            related_count(
                "order_lines",
                col("order_lines.order_id").eq(col("orders.id")),
            ),
            "lines",
        )
        .order_by_desc(Order::ID);
    if let Some(status) = req.query_param("status") {
        q = q.filter(Order::STATUS.eq(status));
    }
    let rows: Vec<OrderSummary> = q.into_typed::<OrderSummary>().fetch(&db)?;
    Ok(Response::json(&rows))
}

#[derive(Deserialize)]
struct NewOrder {
    total: f64,
}

/// `POST /orders` `{"total": 12.5}` — a new open order owned by the verified caller.
#[handler(route = "POST /orders", authorize = "public", caller = required)]
pub fn create(ctx: Ctx, req: Request) -> Result<Response> {
    let caller = ctx.require_caller()?;
    let body: NewOrder = req.json()?;
    let db = db()?;
    Order::insert(&Order {
        id: 0,
        customer: caller.sub().unwrap_or("unknown").to_owned(),
        total: body.total,
        status: "open".into(),
    })
    .execute(&db)?;
    let order = Order::select()
        .order_by_desc(Order::ID)
        .limit(1)
        .fetch_one(&db)?;
    Ok(Response::json(&order).with_status(201))
}

/// `GET /orders/:id`.
#[handler(route = "GET /orders/:id", authorize = "public")]
pub fn get(_ctx: Ctx, req: Request) -> Result<Response> {
    let id = id_param(&req)?;
    let order = Order::select().filter(Order::ID.eq(id)).fetch_one(&db()?)?;
    Ok(Response::json(&order))
}

#[derive(Deserialize)]
struct NewLine {
    sku: String,
}

/// `POST /orders/:id/lines` `{"sku": "…"}`.
#[handler(route = "POST /orders/:id/lines", authorize = "public")]
pub fn add_line(_ctx: Ctx, req: Request) -> Result<Response> {
    let id = id_param(&req)?;
    let line: NewLine = req.json()?;
    let db = db()?;
    Order::select().filter(Order::ID.eq(id)).fetch_one(&db)?;
    orm::insert("order_lines")
        .value("order_id", id)
        .value("sku", line.sku)
        .execute(&db)?;
    Ok(Response::new(204))
}

/// `POST /orders/:id/pay` — staff only (checked before this body runs).
#[handler(route = "POST /orders/:id/pay", caller = required, authorize = "role(staff)")]
pub fn pay(_ctx: Ctx, req: Request) -> Result<Response> {
    let id = id_param(&req)?;
    let updated = Order::update()
        .set(Order::STATUS, "paid")
        .filter(Order::ID.eq(id))
        .execute(&db()?)?;
    if updated == 0 {
        return Err(Error::not_found());
    }
    Ok(Response::text(format!("order {id} paid\n")))
}

/// `GET /orders/:id/events` — the order's state as server-sent events.
#[handler(route = "GET /orders/:id/events", authorize = "public", stream)]
pub fn events(_ctx: Ctx, req: Request, out: &mut ResponseStream) -> Result<()> {
    let id = id_param(&req)?;
    let db = db()?;
    let order = Order::select().filter(Order::ID.eq(id)).fetch_one(&db)?;
    out.append_header("content-type", "text/event-stream");
    out.send_event(Some("status"), &order.status)?;
    let lines = orm::select("order_lines")
        .columns([col("sku")])
        .filter(col("order_id").eq(id))
        .order_by(col("id"))
        .fetch_as::<(String,)>(&db)?;
    for (sku,) in lines {
        out.send_event(Some("line"), &sku)?;
    }
    out.send_event(Some("end"), "")
}

/// `GET /settings` — the effective settings: the caller's own override of a key wins over the
/// shared base row. The route runs under in-site tenancy, where the host confines every statement
/// (and refuses raw DDL), so the `settings (tenant_id, key, value)` table comes from a migration.
#[handler(route = "GET /settings", authorize = "public")]
pub fn settings(_ctx: Ctx, _req: Request) -> Result<Response> {
    let rows = Setting::select()
        .own_first()
        .order_by(Setting::KEY)
        .fetch(&orm::open_default()?)?;
    // Own rows come first: keep the first row per key.
    let mut effective: Vec<Setting> = Vec::new();
    for s in rows {
        if !effective.iter().any(|e| e.key == s.key) {
            effective.push(s);
        }
    }
    effective.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(Response::json(&effective))
}

#[cfg(test)]
mod tests {
    use boatramp_sdk::Request;
    use boatramp_sdk::caller::{VERIFIED_CLAIMS_HEADER, VERIFIED_ISSUER_TRUST_HEADER};
    use boatramp_sdk::testing::{call, host};

    // The router and prologue run off-host through the real dispatch (host calls fail OffHost, so
    // these exercise routing + authorization only — the live behaviour is the conformance test).
    #[test]
    fn routing_and_authorization_before_any_host_call() {
        assert_eq!(call(Request::new("GET", "/nope")).status(), 404);
        assert_eq!(call(Request::new("DELETE", "/orders")).status(), 405);
        assert_eq!(call(Request::new("POST", "/orders")).status(), 401);
        let user = r#"{"sub":"u1","role":"user"}"#;
        let r = call(host(
            Request::new("POST", "/orders/1/pay").with_header(VERIFIED_CLAIMS_HEADER, user),
        ));
        assert_eq!(r.status(), 403);
        // Roles are issuer-bound: a staff claim from a verifier the host did NOT mark as
        // single-issuer (no trust verdict, or `multi`) is refused — `role(staff)` alone cannot tell
        // which issuer minted it.
        let staff = r#"{"sub":"u2","role":"staff"}"#;
        let r = call(host(
            Request::new("POST", "/orders/1/pay").with_header(VERIFIED_CLAIMS_HEADER, staff),
        ));
        assert_eq!(r.status(), 403);
        let r = call(host(
            Request::new("POST", "/orders/1/pay")
                .with_header(VERIFIED_CLAIMS_HEADER, staff)
                .with_header(VERIFIED_ISSUER_TRUST_HEADER, "multi"),
        ));
        assert_eq!(r.status(), 403);
        // Under single-issuer trust the staff caller passes the prologue and reaches the handler
        // (which then needs the host, so it fails off-host).
        let r = call(host(
            Request::new("POST", "/orders/1/pay")
                .with_header(VERIFIED_CLAIMS_HEADER, staff)
                .with_header(VERIFIED_ISSUER_TRUST_HEADER, "single"),
        ));
        assert_eq!(r.status(), 500);
        // The same identity headers on a request the app built (not the host's) verify nothing.
        let forged = Request::new("POST", "/orders/1/pay")
            .with_header(VERIFIED_CLAIMS_HEADER, staff)
            .with_header(VERIFIED_ISSUER_TRUST_HEADER, "single");
        assert_eq!(call(forged).status(), 401);
        assert_eq!(call(Request::new("GET", "/orders/x")).status(), 404);
    }
}
