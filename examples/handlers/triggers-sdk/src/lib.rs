//! Declared triggers on the boatramp SDK: every kind the host fires reaches this one `POST /`
//! handler; a deploy registers each only when its config grants it. `authorize = "trigger"`
//! admits only host-fired requests (an `invoke` call is refused before the body runs).

use boatramp_sdk::caller::host_trigger;
use boatramp_sdk::{Ctx, Request, Response, kv};

#[boatramp_sdk::handler(route = "POST /", authorize = "trigger", triggers = [
    cron("* * * * *"),
    queue("jobs"),
    blob("uploads/"),
    webhook("boatramp:triggers-webhook", tolerance_secs = 300),
])]
fn on_trigger(_ctx: Ctx, req: Request) -> Response {
    // `authorize = "trigger"` already guaranteed a host-fired request; record which kind.
    let kind = host_trigger(&req).unwrap_or("none").to_string();
    let counted = kv::open_default()
        .map_err(|err| format!("open: {err:?}"))
        .and_then(|bucket| {
            bucket
                .increment(&format!("hits-{kind}"), 1)
                .map_err(|err| format!("increment: {err:?}"))
        });
    match counted {
        Ok(n) => Response::text(format!("{kind} {n}\n")),
        Err(message) => Response::text(message).with_status(500),
    }
}
