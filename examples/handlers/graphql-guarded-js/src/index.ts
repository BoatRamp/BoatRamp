// A guarded federation subgraph (the TypeScript twin of examples/handlers/graphql-guarded-sdk): every
// field — `_service` included — needs a host-verified caller with `role(staff)`. The deploy still
// registers it: the host's own `{ _service { sdl } }` fetch carries the host-only
// `x-boatramp-trigger: subgraph-introspection` marker, which the SDK lets read `_service` (only).

import { handler } from "@boatramp/sdk";
import { Subgraph } from "@boatramp/sdk/subgraph";

const SDL = 'type Query { secrets: [Secret] } type Secret @key(fields: "id") { id: ID! value: String }';

const guarded = new Subgraph(SDL)
  .query("secrets", () => [{ id: "1", value: "s" }])
  .entity("Secret", (_ctx, repr) => ({ id: repr.id, value: "s" }))
  .authorize("Query", "role(staff)")
  .requireCaller();

handler({ route: "POST /", authorize: "public", subgraph: true }, (ctx, req) => guarded.serve(ctx, req));
