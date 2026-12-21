//! A durable-run emitter and attacher on the boatramp SDK.
//!
//! - `POST /runs` creates a run, emits three `progress` events and a `result`, and answers the id;
//!   `POST /runs?hold` emits only the progress (the run stays active, to be cancelled);
//! - `GET /runs/:id[?after=<seq>]` attaches (resuming after `seq`) and answers the events, one
//!   `<seq> <kind> <payload>` line each, until the terminal one;
//! - `POST /runs/:id/cancel` cancels a run; `POST /runs/:id/emit` then reports the stop signal;
//! - `GET /runs/:id/status` answers the status.
//!
//! A foreign or unknown id answers `404` (the host fences runs to their creator's tenant).

use boatramp_sdk::run::{self, RunError, Status};
use boatramp_sdk::{Ctx, Error, Request, Response, Result, handler};

fn not_found(e: RunError) -> Error {
    match e {
        RunError::NotFound => Error::http(404, "no such run"),
        other => other.into(),
    }
}

#[handler(route = "POST /runs", authorize = "public")]
fn create(_ctx: Ctx, req: Request) -> Result<Response> {
    let r = run::create()?;
    for step in 1..=3 {
        r.progress(&serde_json::json!({ "step": step }))?;
    }
    if req.query_param("hold").is_none() {
        r.result(&serde_json::json!({ "done": true }))?;
    }
    Ok(Response::text(r.id().to_string()))
}

#[handler(route = "GET /runs/:id", authorize = "public")]
fn attach(_ctx: Ctx, req: Request) -> Result<Response> {
    let id = req.param("id").unwrap_or_default();
    let after = req.query_param("after").and_then(|a| a.parse().ok());
    let mut out = String::new();
    for event in run::attach(id, after).map_err(not_found)? {
        let e = event.map_err(not_found)?;
        out.push_str(&format!(
            "{} {} {}\n",
            e.seq,
            e.kind.as_str(),
            String::from_utf8_lossy(&e.payload)
        ));
    }
    Ok(Response::text(out))
}

#[handler(route = "POST /runs/:id/cancel", authorize = "public")]
fn cancel(_ctx: Ctx, req: Request) -> Result<Response> {
    run::open(req.param("id").unwrap_or_default())
        .cancel()
        .map_err(not_found)?;
    Ok(Response::text("cancelled"))
}

#[handler(route = "POST /runs/:id/emit", authorize = "public")]
fn emit(_ctx: Ctx, req: Request) -> Result<Response> {
    let r = run::open(req.param("id").unwrap_or_default());
    Ok(match r.progress(&serde_json::json!({ "late": true })) {
        Ok(seq) => Response::text(format!("emitted {seq}")),
        Err(Error::Run(e)) if e.is_stop() => Response::text(format!("stop: {e}")),
        Err(Error::Run(e)) => return Err(not_found(e)),
        Err(e) => return Err(e),
    })
}

#[handler(route = "GET /runs/:id/status", authorize = "public")]
fn status(_ctx: Ctx, req: Request) -> Result<Response> {
    let s = run::open(req.param("id").unwrap_or_default())
        .status()
        .map_err(not_found)?;
    Ok(Response::text(
        match s {
            Status::Active => "active",
            Status::Ended => "ended",
            Status::Errored => "errored",
            Status::Cancelled => "cancelled",
            _ => "unknown",
        }
        .to_string(),
    ))
}
