// A multi-route order service on the boatramp SDK — the TypeScript twin of
// examples/handlers/orders (same routes, same behaviour, same responses).
//
// | Route                      | Module     | Notes                                                  |
// |----------------------------|------------|--------------------------------------------------------|
// | GET /orders                | orders.ts  | typed select + a correlated relatedCount roll-up (orm-subquery) |
// | POST /orders               | orders.ts  | caller: "required" — the host-verified caller owns the order |
// | GET /orders/:id            | orders.ts  | 404 when absent                                         |
// | POST /orders/:id/lines     | orders.ts  | add a line to an order                                  |
// | POST /orders/:id/pay       | orders.ts  | caller: "required" + authorize: "role(staff)"           |
// | GET /orders/:id/events     | orders.ts  | a streamed (server-sent events) response                |
// | GET /settings              | settings.ts| base-vs-override read: the caller's own rows first (ownFirst) |
//
// Handlers register when their module is imported: this entry only imports the route modules.
// `boatramp function build` checks every declared handler registered, derives the component's
// imports and `requires` (here `orm-subquery`, `orm-own-pref`, `streaming`) from what is used, and
// stamps the route table into the component.
//
// Host configuration: every route maps to this one component with the `sql` grant; POST /orders and
// POST /orders/:id/pay declare `verify_caller`; GET /orders/:id/events is `streaming = true`;
// GET /settings declares an in-site tenancy so `ownFirst` has a scope to rank by.

import "./orders.js";
import "./settings.js";
