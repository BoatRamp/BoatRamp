//! A single-function handler on the boatramp SDK that runs a GraphQL operation against the
//! project's composed supergraph through the `graphql` module, returning the supergraph response.
//! It forwards its own Authorization bearer (so each subgraph's field guards see this guest's
//! principal) and returns the stitched `{data, errors}` JSON. The host gates the capability
//! (deny-by-default), enforces the operation safelist, and caps call depth; a refusal surfaces
//! here as an error.

use boatramp_sdk::graphql::{GraphqlError, Query};
use boatramp_sdk::{Ctx, Request, Response};

#[boatramp_sdk::http(authorize = "public")]
fn handle(_ctx: Ctx, req: Request) -> Response {
    // Forward this request's own Authorization to the supergraph (re-verified per subgraph).
    let run = Query::new("{ me { name reviews { body } } }")
        .authorization(req.header("authorization"))
        .run();
    match run {
        Ok(response) => Response::new(200).with_body(response.body),
        Err(err) => Response::new(500).with_body(describe(err)),
    }
}

fn describe(err: GraphqlError) -> String {
    match err {
        GraphqlError::AccessDenied => "graphql: capability not granted".to_string(),
        GraphqlError::NotSafelisted => "graphql: operation not on the safelist".to_string(),
        GraphqlError::PlanFailed(reason) => format!("graphql: cannot plan: {reason}"),
        GraphqlError::DepthExceeded => "graphql: call depth exceeded (loop guard)".to_string(),
        GraphqlError::Failed(reason) => format!("graphql: run failed: {reason}"),
        other => format!("graphql: {other}"),
    }
}
