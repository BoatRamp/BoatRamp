//! A single-function handler on the boatramp SDK that calls a sibling function through the `invoke`
//! module and returns the callee's response body. It invokes a function named `greeter` with a
//! GET `/` (or the path in an `x-invoke-path` request header, forwarded verbatim) and echoes what
//! comes back, so a deployment can wire two functions together in-process (no network hop). The
//! host gates which targets are callable (the `invoke_targets` allowlist) and caps call depth; an
//! ungranted or disallowed call surfaces here as an error.

use boatramp_sdk::invoke::{self, InvokeError};
use boatramp_sdk::{Ctx, Request, Response};

#[boatramp_sdk::http(authorize = "public")]
fn handle(_ctx: Ctx, req: Request) -> Response {
    let path = req.header("x-invoke-path").unwrap_or("/").to_string();
    // Forwarding mode (host-authority header gate): when the caller names an `x-invoke-target`,
    // invoke THAT function at `x-invoke-path` (default `/`), forwarding every `x-invoke-hdr-<name>`
    // request header as `<name>` — so a test can make a GUEST send an arbitrary (e.g. forged
    // `x-boatramp-*`) header on the in-process invoke lane.
    let reply = match req.header("x-invoke-target") {
        Some(target) => {
            let mut call = invoke::Call::get(target, path);
            for (name, value) in req.headers() {
                if let Some(rest) = name.to_ascii_lowercase().strip_prefix("x-invoke-hdr-") {
                    call = call.header(rest, value.clone());
                }
            }
            call.send().map(|r| (target.to_string(), r))
        }
        None => invoke::get("greeter", &path).map(|r| ("greeter".to_string(), r)),
    };
    match reply {
        Ok((target, r)) => {
            // Prefix the callee's body so the composition is visible in the response.
            let mut body = format!("{target} said ({}): ", r.status).into_bytes();
            body.extend_from_slice(&r.body);
            Response::new(200).with_body(body)
        }
        // A binding failure (capability not granted, target not allowed, the callee erroring, a
        // loop) is surfaced as a 500 with the reason.
        Err(err) => Response::new(500).with_body(describe(err)),
    }
}

fn describe(err: InvokeError) -> String {
    match err {
        InvokeError::AccessDenied => "invoke: capability not granted".to_string(),
        InvokeError::TargetNotAllowed(t) => format!("invoke: target {t:?} not in the allowlist"),
        InvokeError::NotFound(t) => format!("invoke: no function named {t:?}"),
        InvokeError::LoopDetected => "invoke: call depth exceeded (loop guard)".to_string(),
        InvokeError::Failed(reason) => format!("invoke: callee failed: {reason}"),
        other => format!("invoke: {other}"),
    }
}
