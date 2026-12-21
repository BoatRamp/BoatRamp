//! A boatramp MIGRATION-FUNCTION guest on the SDK. The orchestrator invokes it as a migration step
//! with the step's `args` string as the request body; a live gate also invokes it as a NORMAL
//! request to prove the context-gate. It dispatches on the first body token:
//!
//! ```text
//! exec <sql>          run owner-role DDL/DML via migrate; 200 "exec-ok" / 500 "exec-err:<reason>"
//! query <sql>         run an owner-role verification query; 200 "<json>" / 500 "query-err:<reason>"
//! fail-after <sql>    run <sql> via migrate, then return 500 (a partial step that is NOT recorded)
//! sql-open            attempt sql::open(""); 200 "sql:absent" / 500 "sql:present-LEAK" (binding-split)
//! (empty / other)     200 "noop"
//! ```
//!
//! `<reason>` is the migrate error kind: `not-a-migration` / `ledger-protected` / `txn-control` /
//! `sql:<msg>` — so a gate can assert the exact refusal.

use boatramp_sdk::migrate::{self, MigrateError};
use boatramp_sdk::{Ctx, Request, Response, sql};

#[boatramp_sdk::http(authorize = "public")]
fn handle(_ctx: Ctx, req: Request) -> Response {
    let cmd = String::from_utf8_lossy(req.body());
    let cmd = cmd.trim();
    let (verb, rest) = cmd.split_once(' ').unwrap_or((cmd, ""));
    let (status, out): (u16, String) = match verb {
        "exec" => match migrate::exec(rest) {
            Ok(()) => (200, "exec-ok".to_string()),
            Err(e) => (500, format!("exec-err:{}", reason(&e))),
        },
        "query" => match migrate::query_json(rest) {
            Ok(json) => (200, json),
            Err(e) => (500, format!("query-err:{}", reason(&e))),
        },
        // Run the DDL, then FAIL: a partial step that must NOT be recorded (idempotent re-run).
        "fail-after" => match migrate::exec(rest) {
            Ok(()) => (500, "failed-after-partial-work".to_string()),
            Err(e) => (500, format!("exec-err:{}", reason(&e))),
        },
        // Binding-split probe (Security S1): a migration invocation must have NO tenant sql
        // binding. `absent` is the CORRECT outcome → 200 (the step applies); `present` is a
        // binding-split LEAK → 500, so the migration report surfaces it as a failed step and a gate
        // catches the regression.
        "sql-open" => match sql::open("") {
            Ok(_) => (500, "sql:present-LEAK".to_string()),
            Err(_) => (200, "sql:absent".to_string()),
        },
        _ => (200, "noop".to_string()),
    };
    Response::new(status).with_body(out)
}

fn reason(e: &MigrateError) -> String {
    match e {
        MigrateError::Sql(m) => format!("sql:{m}"),
        other => other.kind().to_string(),
    }
}
