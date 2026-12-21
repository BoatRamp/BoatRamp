# @boatramp/sdk

The boatramp handler-authoring SDK for JavaScript/TypeScript: ergonomic bindings for the native
`boatramp:handlers` capabilities, for components built with `boatramp function build`.

```ts
import { handler, json, HttpError } from "@boatramp/sdk";
import * as t from "@boatramp/sdk/columns";
import { col, defineTable, open, relatedCount } from "@boatramp/sdk/orm";

const Order = defineTable("orders", {
  id: t.int().generated(),
  customer: t.text(),
  total: t.float(),
  status: t.text(),
});

// Handlers register when their module is imported.
export const list = handler({ route: "GET /orders", authorize: "public" }, () =>
  json(
    Order.select()
      .columnAs(relatedCount("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines")
      .orderByDesc(Order.id)
      .as((r) => ({ ...Order.decode(r), lines: r.int("lines") }))
      .fetch(open()),
  ),
);

export const pay = handler(
  { route: "POST /orders/:id/pay", caller: "required", authorize: "role(staff)" },
  (ctx, req) => {
    const n = Order.update().set(Order.status, "paid").filter(Order.id.eq(Number(req.params.id))).execute(open());
    if (n === 0) throw HttpError.notFound();
    return `paid by ${ctx.caller?.sub}\n`;
  },
);
```

- **Handlers** — `handler({ route, authorize, methods, caller, stream }, fn)` (or
  `http(fn, { authorize })` for a single-function component) registers when its module is
  evaluated. `authorize` is required on every route — a criterion, or `"public"` for an open one
  (a route is never public by omission). The SDK serves the
  component's `wasi:http/incoming-handler` with web-standard `Request`/`Response`, routes with
  boatramp's own globs (most specific wins, `404`/`405` + `allow`), and runs the prologue before
  the handler body: `caller: "required"` without a host-verified caller is `401`; `authorize` is
  decided by the `Policy` (`public`, `authenticated`, `role(x)` — honoured only from an
  unambiguous issuer: single-issuer trust, or `new DefaultPolicy({ roleIssuers })`; anything else
  fails closed) —
  `401`/`403`. A thrown `HttpError` is its status; anything else a sanitized `500`.
- **Caller** — `ctx.caller` is read from `x-boatramp-verified-claims`, which only the host writes
  (declare `verify_caller` on the route). `setPolicy` installs a custom policy;
  `ctx.authenticate(auth, req)` opts into in-guest verification. `@boatramp/sdk/lanes` reads the
  async-lane principal and the capability-target context.
- **`@boatramp/sdk/sql`** — `open()` / `openReadOnly()`, `query` / `execute` with `?N`
  parameters from plain JavaScript values, rows decoded by column name.
- **`@boatramp/sdk/orm`** — an untyped builder (`select`/`insert`/`update`/`deleteFrom`/
  `attachReference`, `col`/`val`, predicates, aggregates, `CASE`, JSON, joins, one-level union)
  and a typed layer (`defineTable` + `@boatramp/sdk/columns`), lowered to the host's `orm` arena
  exactly as the Rust SDK lowers it. The tenant scope is never an input: the host injects it.
- **Every other native capability has its own subpath module** (imported only when used, so the
  component imports — and requires — only what it calls): `/migrate`, `/kv`, `/blob`,
  `/blob-upload`, `/messaging` (publish + `consumer(...)`), `/http` (+ `http.dynamic`), `/egress`,
  `/email`, `/invoke`, `/graphql`, `/run`, `/session` (+ `session(...)`), `/tcp` (+
  `tcpConnection(...)`), `/io`, `/dns`, `/secrets`, `/sealed-state`, `/capability`, `/tenancy`,
  `/target-context`, `/admin`, `/secret`; `/connect` serves Connect / gRPC-web RPCs and
  `/subgraph` a GraphQL federation subgraph; `/testing` unit-tests handlers off-host.
- `@boatramp/sdk/env`, `/id` (UUIDv7), `/log`, `/manifest`.

See [Write handlers with the SDK](https://docs.boatramp.dev/how-to/author-with-the-sdk.html).

`boatramp function build` (for a project whose `package.json` depends on `@boatramp/sdk`) runs
this package's build (`@boatramp/sdk/build`, bin `boatramp-sdk-build`): esbuild bundle → a
**completeness check** (every `handler(...)` declared in the sources must have registered, or the
build fails naming it) → the component's world derived from the host imports that survive
tree-shaking → `jco componentize -d stdio` → the component's `requires` **derived from what it
uses** and stamped, with the route table, into its `boatramp:function-manifest`. The completeness
probe **runs the project's top-level module code in Node** on the build machine (trust it like a
`build.rs`). `BOATRAMP_JCO_WIZER_BIN` (a local `wizer` for jco) is a build-machine knob; a server
never reads it.

The route table is advisory (`boatramp function routes`); enforcement is the dispatcher, which
routes on the RAW request path (`414` over 8 KiB; `400` for a dot-segment, `%2e`-encoded or
backslash path — the host's rule), refuses an unresolved tie between
equally specific routes (`500`), and runs the caller/authorization prologue first. Registrations
are frozen, and a `handler(...)` / `setPolicy` after the component starts serving throws.

The package ships the exact host WIT of its boatramp release under `wit/` (+ the SDK's WASI deps
under `sdk-wit/`) and generated typings for the `boatramp:handlers/*` module specifiers under
`types/`.

Licensed under either of Apache License 2.0 or MIT, at your option.
