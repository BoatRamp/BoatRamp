# Deploy a handler

**For: app developers**

Serve a route from an already-built WebAssembly component. A handler is a
[function](../explanation/functions.md) reached by an HTTP route — you declare it
in `project.cfg`, validate the manifest, then sync, and the sync step validates the
component blob and activates it against the site policy.

To build a component from scratch, see
[Write your first handler](../tutorials/first-handler.md). To use the host
bindings from guest code, see [Use handler bindings](./handler-bindings.md). To
run the same kind of component *invoked by name* instead of behind a route, see
[Deploy & invoke a function](./functions.md).

## Write the handler

Write it on the [handler SDK](./author-with-the-sdk.md) (Rust `boatramp-sdk` or TypeScript
`@boatramp/sdk`) — `boatramp function init <name> [--lang js]` scaffolds a project — and build it
with `boatramp function build`. The build checks that every declared handler is in the component,
stamps the host features it requires, and prints the `imports` grants its route entry needs
(step 1); `boatramp function routes <component>` prints its routes. Any other toolchain that
produces a `wasi:http` component works too.

Activation refuses a component whose stamped `requires` names a feature the host lacks, and a
component that declares triggers (`triggers = [...]` on an SDK handler): a site route's
triggers are its site config, so build it without `triggers`, or deploy it as a
[top-level function](./functions.md#declared-triggers-deploy-granted).

## Before you start

- A component built to the `wasm32-wasip2` target that exports
  `wasi:http/incoming-handler`. Sync rejects a component without this export.
- The component file reachable from your project root (here, `dist/api.wasm`).
- A server built with the `handlers` feature.
- The **site policy enabled** (`handlers.enabled` on the site) and its
  `allow_imports` covering every import you request — set this in
  [step 3](#3-enable-handlers-on-the-site). `sync` does **not** set it, so a fresh
  site refuses a handler deployment until you do.

## 1. Declare the handler in `project.cfg`

Add the handler to the `routing.handlers` list. Each entry names a route pattern,
the allowed methods, the component file, and the host imports it may use (`sql`,
`wasi:keyvalue`, `wasi:blobstore`, `wasi:messaging`, `invoke`, plus `wasi:http` /
`wasi:io`, which every handler gets):

```ron
routing: (
    handlers: [
        ( route: "/api/**", component: "dist/api.wasm",
          methods: ["GET", "POST"],
          imports: ["sql", "wasi:keyvalue"] ),
    ],
),
```

A component receives only the imports it declares here, and only those the site
also grants. Unlisted interfaces (for example `wasi:filesystem`) are refused even
when named.

A handler can also call a sibling top-level function in-process: grant it
`invoke` and add an `invoke_targets` allowlist naming the functions it may reach
(deny by default, `*` wildcards allowed). See
[Deploy & invoke a function](./functions.md) and
[Use handler bindings](./handler-bindings.md).

## 2. Validate the manifest

Check the config shape and route table before you deploy:

```sh
boatramp validate
```

```text
project.cfg: routing OK (1 handler: /api/** [GET, POST])
```

`validate` checks the manifest. The component blob itself — parseability, the
`wasi:http/incoming-handler` export, and the import allowlist — is validated at
sync.

## 3. Enable handlers on the site

The route you declared ships **in the deployment**, but a deployment that ships
handlers is refused at activation unless the **site** permits them. That gate is the
site's `handlers.enabled` policy — a piece of
[site config](../reference/siteconfig.md#handlers) **separate from the deployment**,
and **`sync` never sets it**. Skip this step and the sync below fails with:

```text
activation refused: deployment ships handlers/consumers but the site has them disabled
```

Enable it once with `boatramp handlers`. List the interfaces your handlers import
(`allow_imports` must be a **superset** of every handler's `imports`); the example
`/api/**` handler above imports `sql` and `wasi:keyvalue`:

```sh
boatramp handlers enable --site my-site --allow sql --allow wasi:keyvalue
```

`boatramp handlers show --site my-site` prints the current policy; `handlers disable`
turns it back off; `handlers allow`/`deny <import>…` adjust the allowlist. An import a
handler requests but the site doesn't grant is refused at activation — see
[Use handler bindings](./handler-bindings.md).

**Or, declaratively**, fold the same policy into an `apply.cfg` `config.handlers` block
and run `boatramp apply` — it sets the site policy *then* deploys + activates, in the
right order, so one command does the whole thing:

```ron
sites: [(
    name: "my-site",
    path: "./dist",
    routing: ( handlers: [( route: "/api/**", component: "dist/api.wasm",
                            methods: ["GET", "POST"], imports: ["sql", "wasi:keyvalue"] )] ),
    config:  ( handlers: ( enabled: true, allow_imports: ["sql", "wasi:keyvalue"] ) ),
)],
```

## 4. Sync the deployment

Upload the component and activate it:

```sh
boatramp sync ./dist --site my-site
```

```text
validated dist/api.wasm — exports wasi:http/incoming-handler, imports OK
activated my-site -> 7f3a2b2c — handler /api/**
```

If the component requests an import the site does not allow, sync rejects the
deployment and the previous one stays live.

## 5. Call the route

```sh
curl https://my-site.example/api/health
```

```text
{"status":"ok"}
```

A method outside the handler's `methods` list returns `405`; a path outside the
route pattern falls through to rewrites, then static content.

## Stream a response (SSE, chunked, token streaming)

A handler normally returns a complete, buffered response. To instead hold one response
**open** and write its body incrementally — a `text/event-stream` a browser `EventSource`
consumes, chunked output, or an LLM token stream — mark the route **streaming**. With the
[SDK](./author-with-the-sdk.md#stream-a-response) that is a
`#[handler(route = "…", authorize = "…", stream)]` body (TypeScript:
`handler({ route, authorize, stream: true }, …)`), and the route
carries `"streaming": true` in the component's manifest. The guest sets the response head (e.g. `Content-Type: text/event-stream`) and then
writes body frames over the life of the call; the edge flushes each frame to the client
promptly.

A streaming handler runs on an **isolated streaming lane** — its own concurrency budget
(`streaming_max_concurrency`) and a much larger wall-clock than a fast request — so a
long-lived stream never ties up a fast-request slot. The host holds the lane slot for the
stream's whole life and reclaims it when the stream ends, the client disconnects, or the
stream emits no frame for the idle cap (`[handlers] streaming_idle_timeout_ms`, default
600 s); an absolute `streaming_max_timeout_ms` bounds the maximum duration. Send a periodic
heartbeat (a comment line or a keep-alive event) so a quiet SSE feed is never idle-reaped.

This is one call, one response body you write yourself. For the other two push shapes — a
host-only topic **fan-out** to many subscribers, or a resumable **duplex session** that runs
your code per inbound frame — see [Run consumers, crons, and streams](./background-work.md)
and [Build a duplex agent session](./sessions.md).

## Reference

- Route and import fields: [project.cfg schema](../reference/project-cfg.md).
- Using bindings from guest code: [Use handler bindings](./handler-bindings.md).
- Build a handler end to end: [Write your first handler](../tutorials/first-handler.md).
