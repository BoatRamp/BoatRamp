// A wasi:http handler that calls a sibling function through the boatramp
// `invoke` capability and returns the callee's response body. It invokes a
// function named `greeter` with a GET `/` (or the path in an `x-invoke-path` request header,
// forwarded verbatim) and echoes what comes back, so a deployment can wire two functions
// together in-process (no network hop). The
// host gates which targets are callable (the `invoke_targets` allowlist) and
// caps call depth; an ungranted or disallowed call surfaces here as an error.
wit_bindgen::generate!({
    world: "boatramp:caps-example/handler",
    path: "wit",
    generate_all,
});

use boatramp::handlers::invoke;
use boatramp::handlers::invoke_types::{Error, Header, InvokeRequest};
use exports::wasi::http::incoming_handler::Guest;
use wasi::http::types::{Fields, IncomingRequest, OutgoingBody, OutgoingResponse, ResponseOutparam};

struct Component;

impl Guest for Component {
    fn handle(request: IncomingRequest, outparam: ResponseOutparam) {
        let headers = request.headers().entries();
        let find = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .and_then(|(_, v)| String::from_utf8(v.clone()).ok())
        };
        let path = find("x-invoke-path").unwrap_or_else(|| "/".to_string());
        // Forwarding mode (host-authority header gate): when the caller names an `x-invoke-target`,
        // invoke THAT function at `x-invoke-path` (default `/`), forwarding every
        // `x-invoke-hdr-<name>` request header as `<name>` — so a test can make a GUEST send an
        // arbitrary (e.g. forged `x-boatramp-*`) header on the in-process invoke lane.
        if let Some(target) = find("x-invoke-target") {
            let forwarded: Vec<Header> = headers
                .iter()
                .filter_map(|(n, v)| {
                    let lower = n.to_ascii_lowercase();
                    lower.strip_prefix("x-invoke-hdr-").map(|rest| Header {
                        name: rest.to_string(),
                        value: v.clone(),
                    })
                })
                .collect();
            match call(&target, &path, forwarded) {
                Ok(body) => respond(outparam, 200, &body),
                Err(message) => respond(outparam, 500, message.as_bytes()),
            }
            return;
        }
        match call_greeter(path) {
            Ok(body) => respond(outparam, 200, &body),
            // A binding failure (capability not granted, target not allowed, the
            // callee erroring, a loop) is surfaced as a 500 with the reason.
            Err(message) => respond(outparam, 500, message.as_bytes()),
        }
    }
}

fn call_greeter(path: String) -> Result<Vec<u8>, String> {
    let request = InvokeRequest {
        method: "GET".to_string(),
        path,
        headers: Vec::new(),
        body: Vec::new(),
    };
    let response = invoke::invoke("greeter", &request).map_err(describe)?;
    // Prefix the callee's body so the composition is visible in the response.
    let mut body = format!("greeter said ({}): ", response.status).into_bytes();
    body.extend_from_slice(&response.body);
    Ok(body)
}

fn call(target: &str, path: &str, headers: Vec<Header>) -> Result<Vec<u8>, String> {
    let request = InvokeRequest {
        method: "GET".to_string(),
        path: path.to_string(),
        headers,
        body: Vec::new(),
    };
    let response = invoke::invoke(target, &request).map_err(describe)?;
    let mut body = format!("{target} said ({}): ", response.status).into_bytes();
    body.extend_from_slice(&response.body);
    Ok(body)
}

fn describe(err: Error) -> String {
    match err {
        Error::AccessDenied => "invoke: capability not granted".to_string(),
        Error::TargetNotAllowed(t) => format!("invoke: target {t:?} not in the allowlist"),
        Error::NotFound(t) => format!("invoke: no function named {t:?}"),
        Error::LoopDetected => "invoke: call depth exceeded (loop guard)".to_string(),
        Error::Failed(reason) => format!("invoke: callee failed: {reason}"),
    }
}

fn respond(outparam: ResponseOutparam, status: u16, message: &[u8]) {
    let resp = OutgoingResponse::new(Fields::new());
    resp.set_status_code(status).unwrap();
    let body = resp.body().unwrap();
    ResponseOutparam::set(outparam, Ok(resp));
    let stream = body.write().unwrap();
    stream.blocking_write_and_flush(message).unwrap();
    drop(stream);
    OutgoingBody::finish(body, None).unwrap();
}

export!(Component);
