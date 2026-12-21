// The `reviews` federation subgraph on the boatramp SDK (the TypeScript twin of
// examples/handlers/graphql-reviews-sdk): contributes `User.reviews`, resolved for each `_entities`
// representation by its key, in order, so the gateway stitches every user to its own reviews.

import { handler } from "@boatramp/sdk";
import { Subgraph } from "@boatramp/sdk/subgraph";

const SDL =
  'type Query { topReviews: [Review] } type Review { id: ID! body: String } extend type User @key(fields: "id") { id: ID! @external reviews: [Review] }';

const reviews = new Subgraph(SDL)
  .query("topReviews", () => [{ id: "r0", body: "a top review" }])
  .entity("User", (_ctx, repr) => {
    const id = String(repr.id ?? "");
    return { id, reviews: [{ id: `r-${id}`, body: `review for ${id}` }] };
  });

handler({ route: "POST /", authorize: "public", subgraph: true }, (ctx, req) => reviews.serve(ctx, req));
