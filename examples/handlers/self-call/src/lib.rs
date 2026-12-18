//! A `wasi:http` guest that makes a REAL loopback HTTP call back to its own boatramp node — the
//! fixture for the self-egress re-entrancy / recursion gates (`boatramp-server` conformance).
//!
//! `GET <prefix>/hop/<n>` with request headers `x-self-authority: <host:port>` and
//! `x-self-prefix: <path prefix, e.g. /_sites/selfsite>`:
//!   * `n == 0` ⇒ `200 leaf`;
//!   * otherwise ⇒ `GET http://<authority><prefix>/hop/<n-1>` (forwarding both headers) and answer
//!     `200 hop<n>><child body>` on success, or `502 hop<n>:egress-refused:<error>` when the host
//!     refuses the outbound call (the self-egress recursion cap).
//!
//! `GET <prefix>/echo-depth` reflects the `x-boatramp-egress-depth` header the guest receives
//! (`ABSENT` when the host sealed it, as it must).
wit_bindgen::generate!({
    world: "wasi:http/proxy",
    path: "wit",
    generate_all,
});

use exports::wasi::http::incoming_handler::Guest;
use wasi::http::outgoing_handler;
use wasi::http::types::{
    Fields, IncomingRequest, Method, OutgoingBody, OutgoingRequest, OutgoingResponse,
    ResponseOutparam, Scheme,
};
use wasi::io::streams::StreamError;

struct Component;

impl Guest for Component {
    fn handle(request: IncomingRequest, outparam: ResponseOutparam) {
        let path = request.path_with_query().unwrap_or_default();
        let headers = request.headers();
        let get = |name: &str| {
            headers
                .get(&name.to_string())
                .into_iter()
                .next()
                .and_then(|v| String::from_utf8(v).ok())
        };
        if path.ends_with("/echo-depth") {
            let d = get("x-boatramp-egress-depth").unwrap_or_else(|| "ABSENT".into());
            respond(outparam, 200, format!("egress-depth={d}").as_bytes());
            return;
        }
        let Some(n) = path
            .rsplit_once("/hop/")
            .and_then(|(_, n)| n.parse::<u32>().ok())
        else {
            respond(outparam, 404, b"unknown path");
            return;
        };
        if n == 0 {
            respond(outparam, 200, b"leaf");
            return;
        }
        let authority = get("x-self-authority").unwrap_or_default();
        let prefix = get("x-self-prefix").unwrap_or_default();
        match call(&authority, &format!("{prefix}/hop/{}", n - 1), &authority, &prefix) {
            Ok((200, body)) => {
                let mut out = format!("hop{n}>").into_bytes();
                out.extend_from_slice(&body);
                respond(outparam, 200, &out);
            }
            Ok((status, body)) => {
                let mut out = format!("hop{n}:child-status-{status}>").into_bytes();
                out.extend_from_slice(&body);
                respond(outparam, 502, &out);
            }
            Err(e) => respond(
                outparam,
                502,
                format!("hop{n}:egress-refused:{e}").as_bytes(),
            ),
        }
    }
}

fn call(
    authority: &str,
    path: &str,
    fwd_authority: &str,
    fwd_prefix: &str,
) -> Result<(u16, Vec<u8>), String> {
    let fields = Fields::from_list(&[
        ("x-self-authority".to_string(), fwd_authority.as_bytes().to_vec()),
        ("x-self-prefix".to_string(), fwd_prefix.as_bytes().to_vec()),
    ])
    .map_err(|e| format!("fields: {e:?}"))?;
    let req = OutgoingRequest::new(fields);
    req.set_method(&Method::Get).map_err(|_| "method")?;
    req.set_scheme(Some(&Scheme::Http)).map_err(|_| "scheme")?;
    req.set_authority(Some(authority)).map_err(|_| "authority")?;
    req.set_path_with_query(Some(path)).map_err(|_| "path")?;
    let body = req.body().map_err(|_| "body")?;
    let fut = outgoing_handler::handle(req, None).map_err(|e| format!("{e:?}"))?;
    OutgoingBody::finish(body, None).map_err(|e| format!("finish: {e:?}"))?;
    fut.subscribe().block();
    let resp = fut
        .get()
        .ok_or("no response")?
        .map_err(|_| "response already taken")?
        .map_err(|e| format!("{e:?}"))?;
    let status = resp.status();
    let incoming = resp.consume().map_err(|_| "consume")?;
    let stream = incoming.stream().map_err(|_| "stream")?;
    let mut out = Vec::new();
    loop {
        match stream.blocking_read(64 * 1024) {
            Ok(chunk) => out.extend_from_slice(&chunk),
            Err(StreamError::Closed) => break,
            Err(e) => return Err(format!("read: {e:?}")),
        }
    }
    Ok((status, out))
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
