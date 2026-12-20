//! Guest authorizer for a `guest_mediated` stream (stream-authz hardening gate).
//!
//! The host invokes this TOP-LEVEL function once per subscribe with the connection's request
//! (`GET <stream-route-path>`, plus the bearer / the host-verified `x-boatramp-stream-principal`
//! when the stream sets `token_claims`). It returns the per-subscriber topic set to grant, or a
//! non-2xx to refuse — the host then CONFINES the returned set to the stream's declared `topics`
//! templates (the ceiling), so an over-broad returned topic is clamped, never widened.
//!
//! Behaviour keys off the LAST path segment of the connection path (the per-connection scope the
//! stream route captures, e.g. `/events/shared/<mailbox>` ⇒ `<mailbox>`):
//!   * `<mailbox> == "deny"` ⇒ **403** (refuse) — exercises the no-oracle denial.
//!   * otherwise ⇒ **200** with a JSON array of three topics, only ONE of which matches the
//!     declared template `shared/{mailbox}/events`:
//!        `["shared/<mailbox>/events", "shared/<mailbox>/secret", "evil/<mailbox>/events"]`
//!     The host must confine the grant to `["shared/<mailbox>/events"]` (the `secret` tail and the
//!     `evil` namespace are dropped) — the clamp the confinement test asserts.
//!
//! **Principal-keyed grant (host-authority header gate).** Whenever the request carries an
//! `x-boatramp-stream-principal` header, the guest TRUSTS it (as a real authorizer would) and ALSO
//! grants `principal/<sub>/events` for the principal's `sub` claim. So the granted set reveals exactly
//! which principal the authorizer saw: the host-verified one on the stream lane, and NONE on any lane
//! where a client/guest tried to forge it (the host strips forgeries at the guest boundary).
wit_bindgen::generate!({
    world: "wasi:http/proxy",
    path: "wit",
    generate_all,
});

use exports::wasi::http::incoming_handler::Guest;
use wasi::http::types::{
    Fields, IncomingRequest, OutgoingBody, OutgoingResponse, ResponseOutparam,
};

struct Component;

impl Guest for Component {
    fn handle(request: IncomingRequest, outparam: ResponseOutparam) {
        let path = request.path_with_query().unwrap_or_default();
        // The principal the authorizer sees (trusted, as a real authorizer would trust it).
        let principal_sub = request
            .headers()
            .get(&"x-boatramp-stream-principal".to_string())
            .into_iter()
            .next()
            .and_then(|v| String::from_utf8(v).ok())
            .and_then(|json| claim_str(&json, "sub"));
        let principal_topic = principal_sub
            .map(|sub| format!(",\"principal/{sub}/events\""))
            .unwrap_or_default();
        // The per-connection scope is the last non-empty path segment (the `{mailbox}` capture).
        let mailbox = path
            .split('?')
            .next()
            .unwrap_or("")
            .trim_end_matches('/')
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();

        if mailbox == "deny" {
            // Refuse: any non-2xx denies. The host maps this to a 403 with NO oracle (the same 403
            // a non-member or a non-existent scope gets).
            refuse(outparam, 403);
            return;
        }

        // "count<N>" mode: grant N DISTINCT in-template topics (`shared/c0/events` ..
        // `shared/c{N-1}/events`, all matching the declared `shared/{mailbox}/events`), to exercise
        // the per-connection topic cap — the confined set size is exactly N.
        if let Some(n) = mailbox
            .strip_prefix("count")
            .and_then(|s| s.parse::<usize>().ok())
        {
            let mut parts: Vec<String> = Vec::with_capacity(n);
            for i in 0..n {
                parts.push(format!("\"shared/c{i}/events\""));
            }
            let body = format!("[{}]", parts.join(","));
            respond(outparam, 200, body.as_bytes());
            return;
        }

        // Default: grant three topics; only `shared/<mailbox>/events` matches the declared template —
        // the other two (`.../secret`, `evil/...`) MUST be clamped by the host's confinement.
        let body = format!(
            "[\"shared/{m}/events\",\"shared/{m}/secret\",\"evil/{m}/events\"{principal_topic}]",
            m = mailbox
        );
        respond(outparam, 200, body.as_bytes());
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

/// Extract a top-level string claim `"<name>":"<value>"` from compact JSON (no serde in the guest; the
/// host serialises the principal compactly). Values containing a quote/backslash are not supported.
fn claim_str(json: &str, name: &str) -> Option<String> {
    let key = format!("\"{name}\":\"");
    let start = json.find(&key)? + key.len();
    let end = json[start..].find('"')? + start;
    Some(json[start..end].to_string())
}

fn refuse(outparam: ResponseOutparam, status: u16) {
    let resp = OutgoingResponse::new(Fields::new());
    resp.set_status_code(status).unwrap();
    let body = resp.body().unwrap();
    ResponseOutparam::set(outparam, Ok(resp));
    OutgoingBody::finish(body, None).unwrap();
}

export!(Component);
