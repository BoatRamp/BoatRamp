// `@boatramp/sdk/testing` — unit-test handlers OFF-HOST (vitest/Node): run a request through the
// component's real router, prologue and error mapping, the way the `wasi:http` export does.
//
//   import { call, host } from "@boatramp/sdk/testing";
//   const r = await call(host(new Request("http://x/orders/1/pay", { method: "POST", headers })));
//
// A test request is one your code built, so its identity headers verify nothing — exactly as on a
// node, where only the request the host delivered carries a verified caller. `host(req)` simulates
// the host's delivery. `boatramp function build` REFUSES a component that bundles this module, so
// the simulation can never reach a deployed handler.

import { dispatch } from "./app.js";
import { enableTestDelivery } from "./caller.js";

/**
 * `req` as if the HOST had delivered it (its identity headers are read as host-verified facts).
 * Calling it disables serving in this module instance for good: a deployed component that loaded
 * the harness refuses every request.
 */
export function host<R extends Request>(req: R): R {
  enableTestDelivery()(req);
  return req;
}

/** Dispatch `req` to the registered handlers and return the response. */
export function call(req: Request): Promise<Response> {
  return dispatch(req);
}
