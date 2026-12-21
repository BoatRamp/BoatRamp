// `@boatramp/sdk/subgraph` — the same cases as the Rust SDK's `subgraph::tests`.
import { expect, test } from "vitest";
import { Ctx } from "../src/app.js";
import { DefaultPolicy, enableTestDelivery, hostCaller } from "../src/caller.js";
import { HttpError } from "../src/error.js";
import { Subgraph } from "../src/subgraph.js";

const SDL = `
  extend schema @link(url: "https://specs.apollo.dev/federation/v2.3", import: ["@key"])
  type Query { users: [User] me: User! node: Node pet: Pet }
  interface Node { id: ID! secret: String }
  type User implements Node @key(fields: "id") { id: ID! name: String email: String secret: String reviews: [Review] }
  type Note implements Node { id: ID! secret: String email: String }
  type Review { body: String! }
  union Pet = User | Note
`;

const sg = () =>
  new Subgraph(SDL)
    .query("users", () => [
      { id: "1", name: "Alice", email: "a@x", passwordHash: "h" },
      { id: "2", name: "Bob" },
    ])
    .query("me", () => null)
    .query("node", () => ({ __typename: "Note", id: "n", secret: "s" }))
    .entity("User", (_c, repr) => ({ id: repr.id, name: "Ent" }))
    .field("User", "reviews", async (_c, parent) => [{ body: `review for ${(parent as { id: string }).id}` }])
    .authorize("User.email", "role(staff)")
    .authorize("Node.secret", "role(staff)");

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

});

test("serve: JSON in, JSON out; a malformed body is 400; a non-JSON content type is 415", async () => {
  const post = (body: string, ct = "application/json") =>
    new Request("http://x/", { method: "POST", body, headers: { "content-type": ct } });
  const r = await sg().serve(anon(), post('{"query":"{ users { id } }"}'));
  expect(await r.json()).toEqual({ data: { users: [{ id: "1" }, { id: "2" }] } });
  expect((await sg().serve(anon(), post("nope"))).status).toBe(400);
  expect((await sg().serve(anon(), post('{"query":"{ users { id } }"}', "text/plain"))).status).toBe(415);
});

// The P4 review's H1 / M1 / M2 / M3 / L5 — the same cases as the Rust SDK's.
test("composite fields need a selection; undeclared keys never leak", async () => {
  const r = await sg().execute(anon(), "{ users }");
  expect((r.data as { users: unknown }).users).toBeNull();
  expect(JSON.stringify(r)).not.toMatch(/a@x|passwordHash/);
  const leaky = new Subgraph(SDL).query("users", () => [{ id: "1", name: { secret: 1 } }]);
  expect(((await leaky.execute(anon(), "{ users { id name } }")).data as { users: { name: unknown }[] }).users[0]?.name).toBeNull();
  const sub = await sg().execute(anon(), "{ users { id name { x } } }");
  expect((sub.errors as { message: string }[])[0]?.message).toContain("no subfields");
});

test("__typename cannot dodge a rule; interface rules apply to implementations", async () => {
  const lying = new Subgraph(SDL)
    .query("users", () => [{ __typename: "Note", id: "1", email: "a@x" }])
    .authorize("User.email", "role(staff)");
  expect(((await lying.execute(anon(), "{ users { email } }")).data as { users: { email: unknown }[] }).users[0]?.email).toBeNull();
  const n = (await sg().execute(anon(), "{ node { id ... on Note { secret } } }")).data as { node: { id: string; secret: unknown } };
  expect(n.node).toEqual({ id: "n", secret: null });
  const bad = new Subgraph(SDL).query("pet", () => ({ __typename: "Review", body: "x" }));
  expect(((await bad.execute(anon(), "{ pet { __typename } }")).data as { pet: unknown }).pet).toBeNull();
});

test("misconfigured rules fail closed; type and _entities rules are honoured", async () => {
  for (const target of ["User.mail", "Usr"]) {
    const r = await sg().authorize(target, "role(staff)").execute(anon(), "{ users { id } }");
    expect((r.errors as { message: string }[])[0]?.message).toBe("the subgraph is misconfigured");
  }
  const typed = await sg().authorize("User", "role(staff)").execute(anon(), "{ users { id } }");
  expect((typed.data as { users: unknown }).users).toEqual([null, null]);
  const q = "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id } } }";
  const vars = { r: [{ __typename: "User", id: "7" }] };
  expect(((await sg().authorize("Query._entities", "authenticated").execute(anon(), q, vars)).data as { _entities: unknown })._entities).toBeNull();
  expect(((await sg().authorize("User", "role(staff)").execute(anon(), q, vars)).data as { _entities: unknown })._entities).toEqual([null]);
});

test("query size is bounded", async () => {
  const cyc = await sg().execute(anon(), "query { users { ...A } } fragment A on User { id ...A }");
  expect((cyc.errors as { message: string }[])[0]?.message).toContain("spreads itself");
  let q = "query { ...F0 }";
  for (let i = 0; i < 30; i += 1) q += ` fragment F${i} on Query { ...F${i + 1} ...F${i + 1} }`;
  q += " fragment F30 on Query { users { id } }";
  const started = Date.now();
  const big = await sg().execute(anon(), q);
  expect((big.errors as { message: string }[])[0]?.message).toContain("more than");
  expect(Date.now() - started).toBeLessThan(5000);
  const deep = `${"{ users ".repeat(300)}${"}".repeat(300)}`;
  expect(((await sg().execute(anon(), deep)).errors as { message: string }[])[0]?.message).toContain("too deeply");
  const many = Array.from({ length: 1001 }, (_, i) => ({ __typename: "User", id: String(i) }));
  const r = await sg().execute(anon(), "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id } } }", { r: many });
  expect((r.errors as { message: string }[])[0]?.message).toContain("at most 1000");
});

// The P4 independent review's H1 (a Query / Mutation type rule accepted but never consulted): every
// rule target `misconfigured` accepts × every path that reaches the data it guards.
test("every accepted rule target guards every path", async () => {
  const SDL2 = `
    type Query { users: [User] node: Node secretCount: Int }
    type Mutation { wipe: Boolean }
    interface Node { id: ID! secret: String }
    type User implements Node @key(fields: "id") { id: ID! email: String secret: String }
  `;
  const base = () =>
    new Subgraph(SDL2)
      .query("users", () => [{ id: "1", email: "e", secret: "s" }])
      .query("node", () => ({ __typename: "User", id: "1", email: "e", secret: "s" }))
      .query("secretCount", () => 42)
      .mutation("wipe", () => true)
      .entity("User", (_c, r) => ({ id: r.id, email: "e", secret: "s" }));
  const ents = "query($r: [_Any!]!) { _entities(representations: $r) { ... on User { id email secret } } }";
  const cases: [string, [string, (string | number)[]][]][] = [
    ["User", [["{ users { id } }", ["users", 0]], [ents, ["_entities", 0]], ["{ node { id } }", ["node"]]]],
    ["Node", [["{ users { id } }", ["users", 0]], [ents, ["_entities", 0]], ["{ node { ... on Node { id } } }", ["node"]]]],
    ["User.email", [["{ users { email } }", ["users", 0, "email"]], [ents, ["_entities", 0, "email"]], ["{ node { ... on User { email } } }", ["node", "email"]]]],
    ["Node.secret", [["{ users { secret } }", ["users", 0, "secret"]], [ents, ["_entities", 0, "secret"]], ["{ node { ... on Node { secret } } }", ["node", "secret"]]]],
    ["Query", [["{ secretCount }", ["secretCount"]], ["{ users { id } }", ["users"]], [ents, ["_entities"]], ["{ _service { sdl } }", ["_service"]]]],
    ["Mutation", [["mutation { wipe }", ["wipe"]]]],
    ["Query.secretCount", [["{ secretCount }", ["secretCount"]]]],
    ["Mutation.wipe", [["mutation { wipe }", ["wipe"]]]],
    ["Query._entities", [[ents, ["_entities"]]]],
    ["Query._service", [["{ _service { sdl } }", ["_service"]]]],
  ];
  const at = (r: Record<string, unknown>, path: (string | number)[]) =>
    path.reduce<unknown>((v, k) => (v == null ? undefined : (v as Record<string | number, unknown>)[k]), r.data);
  const vars = { r: [{ __typename: "User", id: "1" }] };
  for (const [target, probes] of cases) {
    const g = base().authorize(target, "role(staff)");
    for (const [q, path] of probes) {
      const a = await g.execute(anon(), q, vars);
      expect(at(a, path), `${target} anon ${q}: ${JSON.stringify(a)}`).toBeNull();
      expect(a.errors, `${target} ${q}`).toBeDefined();
      const s = await g.execute(staff(), q, vars);
      expect(at(s, path), `${target} staff ${q}: ${JSON.stringify(s)}`).not.toBeNull();
      expect(at(s, path)).toBeDefined();
    }
  }
  const g = base().requireCaller();
  for (const [q, path] of [
    ["{ secretCount }", ["secretCount"]],
    ["mutation { wipe }", ["wipe"]],
    [ents, ["_entities"]],
    ["{ _service { sdl } }", ["_service"]],
  ] as [string, string[]][]) {
    expect(at(await g.execute(anon(), q, vars), path)).toBeNull();
  }
});

// The review's L1: the host's own deploy-time SDL fetch (a host-delivered request carrying the
// host-only `x-boatramp-trigger: subgraph-introspection`) reads `_service` under `requireCaller` and
// `Query` rules — and only `_service`; nothing else gets that pass.
test("only the host's introspection reads a guarded _service", async () => {
  const mark = enableTestDelivery();
  const g = new Subgraph(SDL)
    .query("users", () => [{ id: "1", name: "n" }])
    .authorize("Query", "role(staff)")
    .requireCaller();
  const post = (q: string, trigger?: string) =>
    new Request("http://x/", {
      method: "POST",
      headers: { "content-type": "application/json", ...(trigger ? { "x-boatramp-trigger": trigger } : {}) },
      body: JSON.stringify({ query: q }),
    });
  const hostReq = (q: string, trigger?: string) => {
    const r = post(q, trigger);
    mark(r);
    return r;
  };
  const data = async (r: Response) => ((await r.json()) as { data: Record<string, unknown> | null }).data;
  expect(((await data(await g.serve(anon(), hostReq("{ _service { sdl } }", "subgraph-introspection")))) as { _service: { sdl: string } })._service.sdl).toBe(SDL);
  const both = await data(await g.serve(anon(), hostReq("{ _service { sdl } users { id } }", "subgraph-introspection")));
  expect((both as { _service: { sdl: string } })._service.sdl).toBe(SDL);
  expect((both as { users: unknown }).users).toBeNull();
  const repeated = new Request("http://x/", {
    method: "POST",
    headers: [["content-type", "application/json"], ["x-boatramp-trigger", "subgraph-introspection"], ["x-boatramp-trigger", "subgraph-introspection"]],
    body: JSON.stringify({ query: "{ _service { sdl } }" }),
  });
  mark(repeated);
  for (const [what, req] of [
    ["an app-built request carrying the marker", post("{ _service { sdl } }", "subgraph-introspection")],
    ["a host request without the marker", hostReq("{ _service { sdl } }")],
    ["another trigger", hostReq("{ _service { sdl } }", "cron")],
    ["a repeated marker", repeated],
  ] as [string, Request][]) {
    expect((await data(await g.serve(anon(), req)))?._service, what).toBeNull();
  }
  expect((await g.execute(anon(), "{ _service { sdl } }")).data).toEqual({ _service: null });
});

test("fragments on abstract types apply to their members; open entities are reported once", async () => {
  const r = (await sg().execute(staff(), "{ users { ... on Node { id secret } } }")) as { data: { users: { id: string }[] } };
  expect(r.data.users[0]?.id).toBe("1");
  const f = (await sg().execute(staff(), "query { users { ...N } } fragment N on Node { id }")) as { data: { users: { id: string }[] } };
  expect(f.data.users[1]?.id).toBe("2");
  expect(sg().openEntityTypes()).toEqual(["User"]);
  for (const guarded of [
    sg().authorize("User", "authenticated"),
    sg().authorize("Node", "authenticated"),
    sg().authorize("Query._entities", "authenticated"),
    sg().requireCaller(),
  ]) {
    expect(guarded.openEntityTypes()).toEqual([]);
  }
});

test("interface rules are transitive (an interface implementing an interface)", async () => {
  const SDL3 = `
    type Query { users: [User] entity: Entity }
    interface Entity { id: ID! }
    interface Node implements Entity { id: ID! }
    type User implements Node { id: ID! }
  `;
  const g = new Subgraph(SDL3)
    .query("users", () => [{ id: "1" }])
    .query("entity", () => ({ __typename: "User", id: "2" }))
    .authorize("Entity.id", "role(staff)");
  // `id` is non-null: the denial nulls the whole user.
  expect(((await g.execute(anon(), "{ users { id } }")).data as { users: unknown[] }).users).toEqual([null]);
  expect(((await g.execute(staff(), "{ entity { id } }")).data as { entity: { id: string } }).entity.id).toBe("2");
});
