// `@boatramp/sdk/subgraph` — the same cases as the Rust SDK's `subgraph::tests`.
import { expect, test } from "vitest";
import { Ctx } from "../src/app.js";
import { DefaultPolicy, hostCaller } from "../src/caller.js";
import { HttpError } from "../src/error.js";
import { Subgraph } from "../src/subgraph.js";

const SDL = `
  extend schema @link(url: "https://specs.apollo.dev/federation/v2.3", import: ["@key"])
  type Query { users: [User] me: User! }
  type User @key(fields: "id") { id: ID! name: String email: String reviews: [Review] }
  type Review { body: String! }
`;

const sg = () =>
  new Subgraph(SDL)
    .query("users", () => [
      { id: "1", name: "Alice", email: "a@x" },
      { id: "2", name: "Bob" },
    ])
    .query("me", () => null)
    .entity("User", (_c, repr) => ({ id: repr.id, name: "Ent" }))
    .field("User", "reviews", async (_c, parent) => [{ body: `review for ${(parent as { id: string }).id}` }])
    .authorize("User.email", "role(staff)");

const anon = () => new Ctx(undefined, new DefaultPolicy(), "/");
const staff = () => new Ctx(hostCaller({ role: "staff" }, "http", "single"), new DefaultPolicy(), "/");

test("root fields, entities and _service", async () => {
  expect(await sg().execute(anon(), "{ users { id who: name __typename } }")).toEqual({
    data: {
      users: [
        { id: "1", who: "Alice", __typename: "User" },
        { id: "2", who: "Bob", __typename: "User" },
      ],
    },
  });
  expect(
    await sg().execute(
      anon(),
      "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id reviews { body } } } }",
      { r: [{ __typename: "User", id: "7" }] },
    ),
  ).toEqual({ data: { _entities: [{ id: "7", reviews: [{ body: "review for 7" }] }] } });
  const r = (await sg().execute(anon(), "{ _service { sdl } }")) as { data: { _service: { sdl: string } } };
  expect(r.data._service.sdl).toBe(SDL);
});

test("field authorization uses the policy and the host-verified caller", async () => {
  const a = (await sg().execute(anon(), "{ users { id email } }")) as {
    data: { users: { email: unknown }[] };
    errors: { extensions: { code: string }; path: unknown[] }[];
  };
  expect(a.data.users[0]?.email).toBeNull();
  expect(a.errors[0]?.extensions.code).toBe("UNAUTHENTICATED");
  expect(a.errors[0]?.path).toEqual(["users", 0, "email"]);
  const s = (await sg().execute(staff(), "{ users { id email } }")) as { data: { users: { email: unknown }[] }; errors?: unknown };
  expect(s.data.users[0]?.email).toBe("a@x");
  expect(s.errors).toBeUndefined();
});

test("non-null propagates; internal errors stay private; directives and fragment cycles", async () => {
  expect((await sg().execute(anon(), "{ me { id } }")).data).toBeNull();
  const failing = new Subgraph(SDL).query("users", () => {
    throw new Error("password=hunter2");
  });
  const r = await failing.execute(anon(), "{ users { id } }");
  expect(JSON.stringify(r)).not.toContain("hunter2");
  expect((r.errors as { message: string }[])[0]?.message).toBe("internal error");
  const h = await new Subgraph(SDL)
    .query("users", () => {
      throw new HttpError(404, "no users here");
    })
    .execute(anon(), "{ users { id } }");
  expect((h.errors as { message: string }[])[0]?.message).toBe("no users here");
  const skip = (await sg().execute(anon(), "query($s: Boolean!) { users { id name @skip(if: $s) } }", { s: true })) as {
    data: { users: unknown[] };
  };
  expect(skip.data.users[0]).toEqual({ id: "1" });
  const cyc = (await sg().execute(anon(), "query { users { ...A } } fragment A on User { id ...A }")) as {
    data: { users: { id: string }[] };
  };
  expect(cyc.data.users[0]?.id).toBe("1");
});

test("serve: JSON in, JSON out; a malformed body is 400", async () => {
  const r = await sg().serve(anon(), new Request("http://x/", { method: "POST", body: '{"query":"{ users { id } }"}' }));
  expect(await r.json()).toEqual({ data: { users: [{ id: "1" }, { id: "2" }] } });
  expect((await sg().serve(anon(), new Request("http://x/", { method: "POST", body: "nope" }))).status).toBe(400);
});
