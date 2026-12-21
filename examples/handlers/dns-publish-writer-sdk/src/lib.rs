//! A DNS-publish probe on the boatramp SDK: `GET /` attempts an in-zone `A`, an in-zone `MX`, an
//! out-of-zone `A` and an apex `NS`; `GET /ns` an in-list and an out-of-list delegation `NS`. Each
//! line reports `<case>=<outcome>` (`ok` or the refusal kind), so a gate asserts the host's gates.

use boatramp_sdk::dns::publish::{self, PublishError, Record};
use boatramp_sdk::{Ctx, Request, Response};

#[boatramp_sdk::http(authorize = "public")]
fn handle(_ctx: Ctx, req: Request) -> Response {
    let body = if req.path().starts_with("/ns") {
        [
            (
                "ns-in-list",
                Record::ns("deleg.app.example.com", "ns1.ns.app-dns.net"),
            ),
            (
                "ns-out-of-list",
                Record::ns("deleg.app.example.com", "ns1.attacker.test"),
            ),
        ]
        .iter()
        .map(|(k, r)| format!("{k}={}", token(&publish::upsert(r))))
        .collect::<Vec<_>>()
    } else {
        [
            ("a-in-zone", Record::a("www.app.example.com", "203.0.113.7")),
            (
                "mx-in-zone",
                Record::mx("app.example.com", 10, "mx.mailprovider.net"),
            ),
            (
                "out-of-zone",
                Record::a("www.evil.example.net", "203.0.113.9"),
            ),
            (
                "apex-ns",
                Record::ns("app.example.com", "ns1.somewhere.net"),
            ),
        ]
        .iter()
        .map(|(k, r)| format!("{k}={}", token(&publish::upsert(r))))
        .collect::<Vec<_>>()
    };
    Response::new(200).with_body(body.join("\n"))
}

fn token(r: &Result<(), PublishError>) -> &'static str {
    match r {
        Ok(()) => "ok",
        Err(e) => e.kind(),
    }
}
