//! The `accounts` federation subgraph on the boatramp SDK: it owns the `User` entity (keyed by
//! `id`) and the `users` root field, and answers the gateway's root fetch with two keyed users (each
//! carries `__typename` + `id`, so the gateway can build the `_entities` representations for the
//! dependent `reviews` fetch). `subgraph` marks the component, so a deploy registers it.

use boatramp_sdk::subgraph::Subgraph;
use boatramp_sdk::{Ctx, Request, Response};
use serde_json::json;

const SDL: &str =
    r#"type Query { users: [User] } type User @key(fields: "id") { id: ID! name: String }"#;

#[boatramp_sdk::handler(route = "POST /", authorize = "public", subgraph)]
fn graphql(ctx: Ctx, req: Request) -> Response {
    Subgraph::new(SDL)
        .query("users", |_ctx, _args| {
            Ok(json!([{ "id": "1", "name": "Alice" }, { "id": "2", "name": "Bob" }]))
        })
        .entity("User", |_ctx, repr| {
            let name = match repr["id"].as_str() {
                Some("1") => "Alice",
                Some("2") => "Bob",
                _ => return Ok(serde_json::Value::Null),
            };
            Ok(json!({ "id": repr["id"], "name": name }))
        })
        .serve(&ctx, &req)
}
