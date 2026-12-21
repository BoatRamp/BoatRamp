//! A boatramp function on the boatramp SDK. Each `#[handler]` is a route; the SDK routes the
//! request, checks the caller and `authorize` rules, and turns an `Err` into a sanitized `500`.
//! Add capabilities from the SDK's modules (`sql`, `kv`, `messaging`, …) as you need them:
//! `boatramp function build` works out what the component requires from what it uses.

use boatramp_sdk::{Ctx, Request, Response, Result};

/// `/` — a greeting (any method).
#[boatramp_sdk::handler(route = "/", authorize = "public")]
fn index(_ctx: Ctx, req: Request) -> Result<Response> {
    Ok(Response::text(format!(
        "hello from your boatramp function ({})\n",
        req.path()
    )))
}

/// `GET /hello/:name` — a JSON greeting for `name`.
#[boatramp_sdk::handler(route = "GET /hello/:name", authorize = "public")]
fn hello(_ctx: Ctx, req: Request) -> Result<Response> {
    let name = req.param("name").unwrap_or("world");
    Ok(Response::json(
        &serde_json::json!({ "greeting": format!("hello, {name}!") }),
    ))
}

#[cfg(test)]
mod tests {
    use boatramp_sdk::Request;
    use boatramp_sdk::testing::call;

    #[test]
    fn routes() {
        let r = call(Request::new("GET", "/hello/ada"));
        assert_eq!(r.status(), 200);
        assert_eq!(r.body(), br#"{"greeting":"hello, ada!"}"#);
        assert_eq!(call(Request::new("GET", "/nope")).status(), 404);
    }
}
