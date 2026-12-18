import { afterEach, describe, expect, test } from "vitest";
import {
  type Ctx,
  dispatch,
  handler,
  http,
  json,
  registered,
  resetRegistry,
  setPolicy,
} from "../src/app.js";
import { VERIFIED_CLAIMS_HEADER, VERIFIED_ISSUER_TRUST_HEADER } from "../src/caller.js";
import { HttpError } from "../src/error.js";

afterEach(() => resetRegistry());

// A verified caller as the host forwards it for a single-issuer verifier (`trust` overrides).
const req = (method: string, path: string, claims?: object, trust = "single") =>
  new Request(`http://site${path}`, {
    method,
    headers: claims
      ? { [VERIFIED_CLAIMS_HEADER]: JSON.stringify(claims), [VERIFIED_ISSUER_TRUST_HEADER]: trust }
      : {},
  });

describe("routing", () => {
  test("the most specific route wins; captures reach the handler", async () => {
    handler({ route: "GET /orders/:id" }, (_ctx, r) => `get ${r.params.id}`);
    handler({ route: "GET /orders/new" }, () => "new");
    handler({ route: "/files/**" }, (_ctx, r) => `file ${r.splat}`);
    expect(await (await dispatch(req("GET", "/orders/7"))).text()).toBe("get 7");
    expect(await (await dispatch(req("GET", "/orders/new"))).text()).toBe("new");
    expect(await (await dispatch(req("PUT", "/files/a/b.txt"))).text()).toBe("file a/b.txt");
  });

  test("no route is 404; a path without the method is 405 with allow", async () => {
    handler({ route: "POST /orders" }, () => "created");
    handler({ route: "/orders", methods: ["PUT"] }, () => "replaced");
    const nf = await dispatch(req("GET", "/nope"));
    expect(nf.status).toBe(404);
    const na = await dispatch(req("GET", "/orders"));
    expect(na.status).toBe(405);
    expect(na.headers.get("allow")).toBe("POST, PUT");
  });

  test("an http(fn) component receives every request", async () => {
    http(() => "all");
    expect(await (await dispatch(req("DELETE", "/x/y"))).text()).toBe("all");
  });

  test("mixing http(fn) with routes, or nothing registered, is a 500", async () => {
    expect((await dispatch(req("GET", "/"))).status).toBe(500);
    http(() => "all");
    handler({ route: "/a" }, () => "a");
    expect((await dispatch(req("GET", "/a"))).status).toBe(500);
  });
});

describe("the prologue runs before the handler body", () => {
  test("caller: required without a verified caller is 401", async () => {
    let ran = false;
    handler({ route: "/me", caller: "required" }, (ctx) => {
      ran = true;
      return ctx.requireCaller().sub ?? "";
    });
    expect((await dispatch(req("GET", "/me"))).status).toBe(401);
    expect(ran).toBe(false);
    expect(await (await dispatch(req("GET", "/me", { sub: "u1" }))).text()).toBe("u1");
  });

  test("authorize: denied is 401 without a caller, 403 with one", async () => {
    let ran = 0;
    handler({ route: "/staff", authorize: "role(staff)" }, () => {
      ran += 1;
      return "ok";
    });
    expect((await dispatch(req("GET", "/staff"))).status).toBe(401);
    expect((await dispatch(req("GET", "/staff", { role: "user" }))).status).toBe(403);
    expect(ran).toBe(0);
    expect((await dispatch(req("GET", "/staff", { role: "staff" }))).status).toBe(200);
    // Under multi-issuer trust a bare role(staff) is ambiguous: denied by the default policy.
    expect((await dispatch(req("GET", "/staff", { role: "staff" }, "multi"))).status).toBe(403);
  });

  test("an unknown criterion fails closed under the default policy", async () => {
    handler({ route: "/x", authorize: "scope(orders:write)" }, () => "ok");
    expect((await dispatch(req("GET", "/x", { sub: "u", scope: "orders:write" }))).status).toBe(403);
  });

  test("a custom policy decides custom criteria", async () => {
    setPolicy({
      decide: (c, crit) =>
        crit.kind === "custom" && crit.name === "scope" && c?.claim("scope") === crit.args[0]
          ? "allow"
          : "deny",
    });
    handler({ route: "/x", authorize: "scope(orders:write)" }, (ctx: Ctx) =>
      ctx.can("scope(orders:read)") ? "read too" : "write only",
    );
    const r = await dispatch(req("GET", "/x", { scope: "orders:write" }));
    expect([r.status, await r.text()]).toEqual([200, "write only"]);
  });

  test("a malformed authorize is refused at registration", () => {
    expect(() => handler({ route: "/x", authorize: "role(" }, () => "")).toThrow(/criterion/);
    expect(() => handler({ route: "x" }, () => "")).toThrow(/starts with \//);
    expect(() => handler({ route: "/:" }, () => "")).toThrow();
  });
});

describe("results and errors", () => {
  test("return values convert to responses", async () => {
    handler({ route: "/s" }, () => "text");
    handler({ route: "/o" }, () => ({ a: 1 }));
    handler({ route: "/n" }, () => undefined);
    handler({ route: "/r" }, () => json({ created: true }, 201));
    handler({ route: "/async" }, async () => {
      await new Promise((r) => setTimeout(r, 1));
      return "later";
    });
    const s = await dispatch(req("GET", "/s"));
    expect([s.headers.get("content-type"), await s.text()]).toEqual(["text/plain; charset=utf-8", "text"]);
    expect(await (await dispatch(req("GET", "/o"))).json()).toEqual({ a: 1 });
    expect((await dispatch(req("GET", "/n"))).status).toBe(204);
    expect((await dispatch(req("GET", "/r"))).status).toBe(201);
    expect(await (await dispatch(req("GET", "/async"))).text()).toBe("later");
  });

  test("an HttpError is its status; anything else is a sanitized 500", async () => {
    handler({ route: "/conflict" }, () => {
      throw new HttpError(409, "already exists");
    });
    handler({ route: "/boom" }, () => {
      throw new Error("secret detail");
    });
    const c = await dispatch(req("GET", "/conflict"));
    expect([c.status, await c.text()]).toEqual([409, "already exists\n"]);
    const b = await dispatch(req("GET", "/boom"));
    const body = await b.text();
    expect(b.status).toBe(500);
    expect(body).not.toContain("secret");
  });

  test("multiple Set-Cookie headers survive", async () => {
    handler({ route: "/c" }, () => {
      const h = new Headers();
      h.append("set-cookie", "a=1");
      h.append("set-cookie", "b=2");
      return new Response("ok", { headers: h });
    });
    expect((await dispatch(req("GET", "/c"))).headers.getSetCookie()).toEqual(["a=1", "b=2"]);
  });
});

test("handlers register in module order (auto-registration)", () => {
  handler({ route: "/a" }, () => "");
  handler({ route: "POST /b", stream: true, name: "b" }, () => "");
  expect(registered().map((d) => [d.route, d.methods, d.stream, d.name])).toEqual([
    ["/a", [], false, undefined],
    ["/b", ["POST"], true, "b"],
  ]);
});

test("a malformed JSON body is a 400 from req.json(), not a 500", async () => {
  handler({ route: "POST /j" }, async (_ctx, r) => (await r.json()) as object);
  const bad = await dispatch(new Request("http://site/j", { method: "POST", body: "not json" }));
  expect(bad.status).toBe(400);
  const ok = await dispatch(new Request("http://site/j", { method: "POST", body: '{"a":1}' }));
  expect(await ok.json()).toEqual({ a: 1 });
});

test("eventStream writes server-sent events", async () => {
  const { eventStream } = await import("../src/app.js");
  handler({ route: "/events", stream: true }, () =>
    eventStream(async (out) => {
      out.send("status", "paid");
      out.send(undefined, "a\nb");
      out.send("end", "");
    }),
  );
  const r = await dispatch(req("GET", "/events"));
  expect(r.headers.get("content-type")).toBe("text/event-stream");
  expect(await r.text()).toBe("event: status\ndata: paid\n\ndata: a\ndata: b\n\nevent: end\ndata: \n\n");
});
