//! Named SQL binding dispatch + least-privilege authz, on the boatramp SDK: open the default (`""`)
//! database AND a named (`product`) one, write a distinct marker to each, read each back (proving
//! they are distinct backends), and check that opening an un-granted name (`privileged`) is denied.
//! The response summarizes all three so a conformance test can assert the whole named-dispatch
//! story from a real guest.

use boatramp_sdk::{Ctx, Request, Response, Result, params, sql};

#[boatramp_sdk::http(authorize = "public")]
fn handle(_ctx: Ctx, _req: Request) -> Response {
    match run() {
        Ok(summary) => Response::text(summary),
        Err(err) => Response::text(err.to_string()).with_status(500),
    }
}

/// Open `name`, write `marker` into a table, and read it back from the same handle.
fn write_then_read(name: &str, marker: &str) -> Result<String> {
    let db = sql::open(name)?;
    db.execute("CREATE TABLE IF NOT EXISTS t (v TEXT)", params![])?;
    db.execute("INSERT INTO t (v) VALUES (?1)", params![marker])?;
    let (v,): (String,) = db.query_one("SELECT v FROM t LIMIT 1", params![])?;
    Ok(v)
}

fn run() -> Result<String> {
    // The default and the named `product` database each hold their own distinct data.
    let default_v = write_then_read("", "from-default")?;
    let product_v = write_then_read("product", "from-product")?;
    // Fail-closed: `privileged` was never granted to this handler, so opening it must be denied.
    let privileged_denied = sql::open("privileged").is_err();
    Ok(format!(
        "default={default_v} product={product_v} privileged_denied={privileged_denied}\n"
    ))
}
