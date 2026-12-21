// A routed handler on the boatramp SDK that reports which route answered and the request URL the
// runtime handed it — the live probe (crates/boatramp/tests/js_route_probe_live.rs) that a
// dot-segment path never reaches a JavaScript component's router, and of what StarlingMonkey's
// `req.url` carries.

import { handler, text } from "@boatramp/sdk";

handler({ route: "/partner/**", authorize: "public" }, (_ctx, req) => text(`partner url=${req.url}\n`));
handler({ route: "/admin/**", authorize: "public" }, (_ctx, req) => text(`admin url=${req.url}\n`));
