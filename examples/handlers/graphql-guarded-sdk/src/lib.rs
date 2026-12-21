//! A guarded federation subgraph: every field — `_service` included — needs a host-verified caller
//! with `role(staff)`. The deploy still registers it: the host's own `{ _service { sdl } }` fetch
//! carries the host-only `x-boatramp-trigger: subgraph-introspection` marker, which the SDK lets
//! read `_service` (and only `_service`). An anonymous POST to the route gets `null` everywhere.

use boatramp_sdk::subgraph::Subgraph;
use boatramp_sdk::{Ctx, Request, Response};
use serde_json::json;

const SDL: &str =
    r#"type Query { secrets: [Secret] } type Secret @key(fields: "id") { id: ID! value: String }"#;

#[boatramp_sdk::handler(route = "POST /", authorize = "public", subgraph)]
fn graphql(ctx: Ctx, req: Request) -> Response {
    Subgraph::new(SDL)
        .query("secrets", |_ctx, _args| Ok(json!([{ "id": "1", "value": "s" }])))
        .entity("Secret", |_ctx, repr| Ok(json!({ "id": repr["id"], "value": "s" })))
        .authorize("Query", "role(staff)")
        .require_caller()
        .serve(&ctx, &req)
}
