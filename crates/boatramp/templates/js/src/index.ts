// A boatramp function on @boatramp/sdk. Each `handler(...)` is a route; the SDK routes the request,
// checks the caller and `authorize` rules, and turns a thrown error into a sanitized `500`. Add
// capabilities from the SDK's modules (`@boatramp/sdk/sql`, `/kv`, `/messaging`, …) as you need
// them: `boatramp function build` works out what the component requires from what it imports.

import { handler, json, text } from "@boatramp/sdk";

// `/` — a greeting (any method).
handler({ route: "/", authorize: "public" }, (_ctx, req) => text(`hello from your boatramp function (${new URL(req.url).pathname})\n`));

// `GET /hello/:name` — a JSON greeting for `name`.
handler({ route: "GET /hello/:name", authorize: "public" }, (_ctx, req) => json({ greeting: `hello, ${req.params.name ?? "world"}!` }));
