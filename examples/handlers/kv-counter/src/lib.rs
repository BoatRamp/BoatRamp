//! A single-function handler on the boatramp SDK that uses the `kv` store: each request atomically
//! increments a `hits` counter in the default bucket and returns its new value. The host scopes the
//! bucket to the calling site (`hkv/{site}/`).

use boatramp_sdk::{Ctx, Request, Response, kv};

#[boatramp_sdk::http(authorize = "public")]
fn handle(_ctx: Ctx, _req: Request) -> Response {
    match count_hit() {
        Ok(hits) => Response::text(format!("hits={hits}\n")),
        // Surface a binding failure (e.g. capability not granted) as a 500 carrying the cause.
        Err(message) => Response::text(message).with_status(500),
    }
}

fn count_hit() -> Result<u64, String> {
    let bucket = kv::open_default().map_err(|err| format!("open: {err:?}"))?;
    bucket
        .increment("hits", 1)
        .map_err(|err| format!("increment: {err:?}"))
}
