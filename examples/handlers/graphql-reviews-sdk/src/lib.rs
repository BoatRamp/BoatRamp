//! The `reviews` federation subgraph on the boatramp SDK: it contributes `User.reviews`, which the
//! `accounts` subgraph does not own. The gateway sends a dependent `_entities` fetch with one
//! `{ __typename, id }` representation per user it resolved upstream; each is resolved by its key,
//! in representation order, so the gateway stitches every user to its own reviews.

use boatramp_sdk::subgraph::Subgraph;
use boatramp_sdk::{Ctx, Request, Response};
use serde_json::json;

const SDL: &str = r#"type Query { topReviews: [Review] } type Review { id: ID! body: String } extend type User @key(fields: "id") { id: ID! @external reviews: [Review] }"#;

#[boatramp_sdk::handler(route = "POST /", authorize = "public", subgraph)]
fn graphql(ctx: Ctx, req: Request) -> Response {
    Subgraph::new(SDL)
        .query("topReviews", |_ctx, _args| {
            Ok(json!([{ "id": "r0", "body": "a top review" }]))
        })
        .entity("User", |_ctx, repr| {
            let id = repr["id"].as_str().unwrap_or_default();
            Ok(json!({ "id": id, "reviews": [{ "id": format!("r-{id}"), "body": format!("review for {id}") }] }))
        })
        .serve(&ctx, &req)
}
