# Write your first handler

In this tutorial you scaffold a handler on the boatramp SDK, test it, build it to a WebAssembly
component, wire it to a route, and call it. You can follow it in **Rust** or in **TypeScript**;
each step shows both.

You need the `boatramp` binary (see [Install boatramp](../how-to/install.md)) and a server built
with the `handlers` feature, plus:

- **Rust:** a Rust toolchain with the `wasm32-wasip2` target (`rustup target add wasm32-wasip2`).
- **TypeScript:** Node.js (with `npm`).

## 1. Scaffold the project

```sh
boatramp function init hello                # Rust
boatramp function init hello --lang js      # TypeScript
```

```text
scaffolded hello in ./hello
  next: cd ./hello && boatramp function build
```

The project depends on the SDK at the same version as your `boatramp` CLI. (Working from a
boatramp checkout instead? Add `--sdk-path <checkout>` to build against its SDK.)

## 2. Read the code

The template declares two routes. In Rust (`src/lib.rs`):

```rust
use boatramp_sdk::{Ctx, Request, Response, Result};

#[boatramp_sdk::handler(route = "/", authorize = "public")]
fn index(_ctx: Ctx, req: Request) -> Result<Response> {
    Ok(Response::text(format!("hello from your boatramp function ({})\n", req.path())))
}

#[boatramp_sdk::handler(route = "GET /hello/:name", authorize = "public")]
fn hello(_ctx: Ctx, req: Request) -> Result<Response> {
    let name = req.param("name").unwrap_or("world");
    Ok(Response::json(&serde_json::json!({ "greeting": format!("hello, {name}!") })))
}
```

In TypeScript (`src/index.ts`):

```ts
import { handler, json, text } from "@boatramp/sdk";

handler({ route: "/", authorize: "public" }, (_ctx, req) => text(`hello from your boatramp function (${new URL(req.url).pathname})\n`));
handler({ route: "GET /hello/:name", authorize: "public" }, (_ctx, req) => json({ greeting: `hello, ${req.params.name ?? "world"}!` }));
```

Each handler registers itself: the SDK routes each request to the most specific matching route,
answers `404` / `405` when none matches, and turns an error into a sanitized `500`.
Every route says who may call it: `authorize = "public"` makes these two open to anyone. A route
is never public by omission: leave `authorize` out and the build fails. Use a criterion such as
`"authenticated"` or `"role(staff)"` for a route that is not open
([Know the caller and authorize](../how-to/author-with-the-sdk.md#know-the-caller-and-authorize)).

## 3. Test it off-host

The Rust template includes a test that runs the routes through the SDK's real router — no
server needed:

```sh
cd hello
cargo test
```

```text
test tests::routes ... ok
```

(In TypeScript, `npm install`, then test with `@boatramp/sdk/testing` under vitest — see
[Test handlers off-host](../how-to/author-with-the-sdk.md#test-handlers-off-host).)

## 4. Build it to a component

```sh
boatramp function build                     # Rust
npm install && boatramp function build      # TypeScript
```

```text
built target/wasm32-wasip2/release/hello.wasm
  handlers: 2 registered (all declared handlers present)
  requires: (none)
  imports: (none to grant)
  deploy: boatramp function deploy <name> --component target/wasm32-wasip2/release/hello.wasm
```

`function build` compiled the component, checked that both handlers made it in, and worked out
what it needs from the host: nothing (`requires`, `imports`) — it uses no database, queue or
other capability yet. (The TypeScript build prints `built hello.wasm` in the project folder.)

## 5. Wire it to a route

In a separate project folder, copy the component next to a site folder you will publish:

```sh
mkdir -p ../my-project/site && cp target/wasm32-wasip2/release/hello.wasm ../my-project/site/hello.wasm   # Rust
mkdir -p ../my-project/site && cp hello.wasm ../my-project/site/hello.wasm                              # TypeScript
cd ../my-project
```

Create `project.cfg` and declare the handler under `routing.handlers`. This entry serves the
component under `/hello/` and grants it no host bindings:

```ron
(
    publish: ( server: "http://127.0.0.1:8080", site: "my-site" ),
    routing: (
        handlers: [
            ( route: "/hello/**", component: "hello.wasm", imports: [] ),
        ],
    ),
)
```

## 6. Enable handlers on the site

A deployment that ships handlers is refused at activation unless the **site** permits them —
the `handlers.enabled` [site policy](../reference/siteconfig.md#handlers), which is separate from
the deployment and which **`sync` does not set**. Enable it once (this handler requests no
imports, so there is no allowlist to pass):

```sh
boatramp handlers enable --site my-site
```

## 7. Publish and call it

Start the server in another terminal (`boatramp serve`), then publish the `site` folder. `sync`
validates the component (it parses, and exports the HTTP entry point) before it activates:

```sh
boatramp sync ./site
```

`my-site` is the only site on this server, so it answers at the root:

```sh
curl http://127.0.0.1:8080/hello/ada
```

```text
{"greeting":"hello, ada!"}
```

Your handler is live. It ran in an in-process wasmtime sandbox and reached only what you granted
(nothing, here).

## Where to go next

- Add a database, a queue, outbound HTTP and more: [Write handlers with the SDK](../how-to/author-with-the-sdk.md).
- Call it by name instead of a route: [Deploy & invoke a function](../how-to/functions.md).
- Run work off the request path: [Run consumers, crons, and streams](../how-to/background-work.md).
- Deploy a component you built elsewhere: [Deploy a handler](../how-to/deploy-handler.md).
