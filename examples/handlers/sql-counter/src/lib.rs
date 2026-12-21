//! A single-function handler on the boatramp SDK that uses the `sql` capability: each request
//! inserts a row into a per-site table and returns the running row count. The host scopes the
//! database to the calling site and commits the invocation's transaction on a successful response.

use boatramp_sdk::{Ctx, Request, Response, Result, params, sql};

#[boatramp_sdk::http(authorize = "public")]
fn handle(_ctx: Ctx, _req: Request) -> Response {
    match count_rows() {
        Ok(rows) => Response::text(format!("rows={rows}\n")),
        // Surface a binding failure (e.g. capability not granted) as a 500 carrying the cause.
        Err(err) => Response::text(err.to_string()).with_status(500),
    }
}

fn count_rows() -> Result<i64> {
    let db = sql::open("")?;
    db.execute("CREATE TABLE IF NOT EXISTS hits (id INTEGER)", params![])?;
    db.execute("INSERT INTO hits (id) VALUES (?1)", params![1])?;
    let (count,): (i64,) = db.query_one("SELECT count(*) FROM hits", params![])?;
    Ok(count)
}
