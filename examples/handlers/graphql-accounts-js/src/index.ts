// The `accounts` federation subgraph on the boatramp SDK (the TypeScript twin of
// examples/handlers/graphql-accounts-sdk): owns the `User` entity (keyed by `id`) and `users`.
// `subgraph: true` marks the component, so a deploy registers it.

import { handler } from "@boatramp/sdk";
import { Subgraph } from "@boatramp/sdk/subgraph";

const SDL = 'type Query { users: [User] } type User @key(fields: "id") { id: ID! name: String }';
const NAMES: Record<string, string> = { "1": "Alice", "2": "Bob" };

const accounts = new Subgraph(SDL)
  .query("users", () => [
    { id: "1", name: "Alice" },
    { id: "2", name: "Bob" },
  ])
  .entity("User", (_ctx, repr) => {
    const name = NAMES[String(repr.id)];
    return name === undefined ? null : { id: repr.id, name };
  });

handler({ route: "POST /", authorize: "public", subgraph: true }, (ctx, req) => accounts.serve(ctx, req));
