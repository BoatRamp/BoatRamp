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
  trigger,
  triggerCriterion,
} from "../src/app.js";
import { Caller, VERIFIED_CLAIMS_HEADER, VERIFIED_ISSUER_TRUST_HEADER } from "../src/caller.js";
import { HttpError } from "../src/error.js";
import { host } from "../src/testing.js";

afterEach(() => resetRegistry());

// A verified caller as the host forwards it for a single-issuer verifier (`trust` overrides).
// Delivered by the host (`testing.host`): only then are the identity headers host facts.
const req = (method: string, path: string, claims?: object, trust = "single") =>
  host(
    new Request(`http://site${path}`, {
      method,
      headers: claims
        ? { [VERIFIED_CLAIMS_HEADER]: JSON.stringify(claims), [VERIFIED_ISSUER_TRUST_HEADER]: trust }
        : {},
    }),
  );

// Owner decision: every route declares who may call it — a route is never public by omission.
describe("authorize is required on every route", () => {
  test("handler(...) / http(...) without authorize (or with a malformed one) throw at registration", () => {
    const noAuth = { route: "/x" } as unknown as Parameters<typeof handler>[0];
    expect(() => handler(noAuth, () => "x")).toThrow(/`authorize` is required.*never public by omission/);
    expect(() => http(() => "x", {} as unknown as Parameters<typeof http>[1])).toThrow(/`authorize` is required/);
    expect(() => http(() => "x", undefined as unknown as Parameters<typeof http>[1])).toThrow(/`authorize` is required/);
    expect(() => handler({ route: "/y", authorize: "role(" }, () => "y")).toThrow(/not a criterion/);
    expect(registered()).toHaveLength(0);
  });

  test('"public" is the explicit open route; anything else is decided before the body', async () => {
    let ran = 0;
    handler({ route: "/open", authorize: "public" }, () => "open");
    handler({ route: "/staff", authorize: "role(staff)" }, () => {
      ran++;
      return "staff";
    });
    expect(await (await dispatch(req("GET", "/open"))).text()).toBe("open");
    expect((await dispatch(req("GET", "/staff"))).status).toBe(401);
    expect((await dispatch(req("GET", "/staff", { sub: "u", roles: ["x"] }))).status).toBe(403);
    expect(ran).toBe(0);
    expect(await (await dispatch(req("GET", "/staff", { sub: "u", roles: ["staff"] }))).text()).toBe("staff");
  });
});

// Handler-declared triggers (deploy-granted): declared on the host's POST /, and `trigger` /
// `trigger(<kind>)` admit exactly the requests the HOST fired (its sealed provenance).
describe("declared triggers", () => {
  const fired = (kind: string | string[]) => {
    const r = new Request("http://site/", {
      method: "POST",
      headers: Array.isArray(kind) ? kind.map((k) => ["x-boatramp-trigger", k] as [string, string]) : { "x-boatramp-trigger": kind },
    });
    return host(r);
  };

  test("triggers register on POST / with their declarations; elsewhere or malformed they throw", () => {
    const d = handler(
      {
        route: "POST /",
        authorize: "trigger",
        triggers: [trigger.cron("*/5 * * * *"), trigger.queue("bus:events", { group: "billing" }), trigger.blob("uploads/"), trigger.webhook("STRIPE_SECRET")],
      },
      () => "ok",
    );
    expect(d.triggers).toEqual([
      { on: "cron", schedule: "*/5 * * * *" },
      { on: "queue", channel: "bus:events", group: "billing" },
      { on: "blob", source: "uploads/" },
      { on: "webhook", secret_env: "STRIPE_SECRET" },
    ]);
    resetRegistry();
    expect(() => handler({ route: "GET /tick", authorize: "trigger", triggers: [trigger.cron("* * * * *")] }, () => "")).toThrow(/POST \//);
    expect(() => handler({ route: "POST /", authorize: "trigger", triggers: [trigger.cron("every minute")] }, () => "")).toThrow(/5 fields/);
    expect(() => handler({ route: "POST /", authorize: "trigger", triggers: [trigger.webhook("9x")] }, () => "")).toThrow(/project secret store/);
    expect(() => handler({ route: "POST /", authorize: "trigger", triggers: [trigger.webhook("vault:x")] }, () => "")).toThrow(/project secret store/);
    expect(() => handler({ route: "POST /", authorize: "trigger", triggers: [trigger.webhook("boatramp:a/b")] }, () => "")).toThrow(/project secret store/);
    resetRegistry();
    expect(() => handler({ route: "POST /", authorize: "trigger", triggers: [trigger.webhook("boatramp:stripe-secret")] }, () => "")).not.toThrow();
    resetRegistry();
    const w = handler({ route: "POST /", authorize: "trigger", triggers: [trigger.webhook("boatramp:s", { toleranceSecs: 300 })] }, () => "");
    expect(w.triggers).toEqual([{ on: "webhook", secret_env: "boatramp:s", timestamp_tolerance_secs: 300 }]);
    resetRegistry();
    expect(() => handler({ route: "POST /", authorize: "trigger", triggers: [trigger.webhook("boatramp:s", { toleranceSecs: 0 })] }, () => "")).toThrow(/replay window/);
    expect(() => handler({ route: "POST /", authorize: "trigger", triggers: [trigger.webhook("boatramp:s", { toleranceSecs: 1.5 })] }, () => "")).toThrow(/replay window/);
    resetRegistry();
    expect(() => handler({ route: "POST /", authorize: "trigger(ftp)" }, () => "")).toThrow(/cron, queue, blob or webhook/);
    expect(() => http(() => "", { authorize: "trigger", triggers: [trigger.queue("jobs")] })).not.toThrow();
  });

  test("declaring triggers requires a trigger criterion (never an ordinary route)", () => {
    for (const authorize of ["public", "authenticated", "role(staff)", "triggers", "trigger_x"]) {
      resetRegistry();
      expect(() => handler({ route: "POST /", authorize, triggers: [trigger.cron("* * * * *")] }, () => "")).toThrow(
        /must use authorize: "trigger" or "trigger\(<kind>\)"/,
      );
      expect(() => http(() => "", { authorize, triggers: [trigger.queue("jobs")] })).toThrow(/must use authorize: "trigger"/);
    }
    resetRegistry();
    expect(() => handler({ route: "POST /", authorize: "trigger(queue)", triggers: [trigger.queue("jobs")] }, () => "")).not.toThrow();
    resetRegistry();
    // Without triggers, any criterion is fine.
    expect(() => handler({ route: "POST /", authorize: "public" }, () => "")).not.toThrow();
  });

  test("trigger(kind) must cover every declared kind; plain trigger covers all", () => {
    resetRegistry();
    expect(() =>
      handler({ route: "POST /", authorize: "trigger(cron)", triggers: [trigger.cron("* * * * *"), trigger.queue("jobs"), trigger.blob("u/"), trigger.queue("bus:x")] }, () => ""),
    ).toThrow(/admits only cron deliveries, but the handler also declares queue, blob trigger/);
    expect(() => http(() => "", { authorize: "trigger(webhook)", triggers: [trigger.queue("jobs")] })).toThrow(/declares queue trigger/);
    resetRegistry();
    expect(() => handler({ route: "POST /", authorize: "trigger(queue)", triggers: [trigger.queue("jobs"), trigger.queue("bus:x", { group: "g" })] }, () => "")).not.toThrow();
    resetRegistry();
    expect(() =>
      handler({ route: "POST /", authorize: "trigger", triggers: [trigger.cron("* * * * *"), trigger.queue("jobs"), trigger.blob("u/"), trigger.webhook("boatramp:s")] }, () => ""),
    ).not.toThrow();
    resetRegistry();
    // A kind-scoped handler with no declarations (operator-added triggers) is fine.
    expect(() => handler({ route: "POST /", authorize: "trigger(cron)" }, () => "")).not.toThrow();
  });

  test("trigger / trigger(kind) admit only host-fired requests", async () => {
    handler({ route: "POST /", authorize: "trigger(cron)", triggers: [trigger.cron("* * * * *")] }, () => "fired");
    expect(await (await dispatch(fired("cron"))).text()).toBe("fired");
    expect((await dispatch(fired("queue"))).status).toBe(401);
    expect((await dispatch(fired(["cron", "cron"]))).status).toBe(401);
    resetRegistry();
    handler({ route: "POST /", authorize: "trigger" }, () => "any");
    expect(await (await dispatch(fired("queue"))).text()).toBe("any");
    expect((await dispatch(fired(["queue", "queue"]))).status).toBe(401);
    // The host's other provenance (its subgraph introspection) is no declared trigger.
    expect((await dispatch(fired("subgraph-introspection"))).status).toBe(401);
    expect((await dispatch(req("POST", "/"))).status).toBe(401);
    // An app-built request carrying the header is no host fact.
    const forged = new Request("http://site/", { method: "POST", headers: { "x-boatramp-trigger": "cron" } });
    expect((await dispatch(forged)).status).toBe(401);
    // A verified caller does not stand in for a trigger.
    expect((await dispatch(req("POST", "/", { sub: "u", roles: ["staff"] }))).status).toBe(403);
    expect(triggerCriterion("trigger")).toBeNull();
    expect(triggerCriterion("trigger(blob)")).toBe("blob");
    expect(triggerCriterion("role(staff)")).toBeUndefined();
  });
});

describe("routing", () => {
  test("the most specific route wins; captures reach the handler", async () => {
    handler({ route: "GET /orders/:id", authorize: "public" }, (_ctx, r) => `get ${r.params.id}`);
    handler({ route: "GET /orders/new", authorize: "public" }, () => "new");
    handler({ route: "/files/**", authorize: "public" }, (_ctx, r) => `file ${r.splat}`);
    expect(await (await dispatch(req("GET", "/orders/7"))).text()).toBe("get 7");
    expect(await (await dispatch(req("GET", "/orders/new"))).text()).toBe("new");
    expect(await (await dispatch(req("PUT", "/files/a/b.txt"))).text()).toBe("file a/b.txt");
  });

  test("no route is 404; a path without the method is 405 with allow", async () => {
    handler({ route: "POST /orders", authorize: "public" }, () => "created");
    handler({ route: "/orders", authorize: "public", methods: ["PUT"] }, () => "replaced");
    const nf = await dispatch(req("GET", "/nope"));
    expect(nf.status).toBe(404);
    const na = await dispatch(req("GET", "/orders"));
    expect(na.status).toBe(405);
    expect(na.headers.get("allow")).toBe("POST, PUT");
  });

  test("an http(fn) component receives every request", async () => {
    http(() => "all", { authorize: "public" });
    expect(await (await dispatch(req("DELETE", "/x/y"))).text()).toBe("all");
  });

  test("mixing http(fn) with routes, or nothing registered, is a 500", async () => {
    expect((await dispatch(req("GET", "/"))).status).toBe(500);
    resetRegistry(); // dispatching the registry sealed it
    http(() => "all", { authorize: "public" });
    handler({ route: "/a", authorize: "public" }, () => "a");
    expect((await dispatch(req("GET", "/a"))).status).toBe(500);
  });
});

// A request whose URL string carries a RAW path, exactly as the runtime may hand it over (a web
// `Request` would already have normalised it).
const rawReq = (method: string, path: string) =>
  ({ url: `http://site${path}`, method, headers: new Headers() }) as unknown as Request;

describe("raw-path routing (parity with the host and the Rust SDK)", () => {
  test("a dot-segment or backslash path is refused 400, never routed elsewhere", async () => {
    let admin = 0;
    handler({ route: "/partner/**", authorize: "public" }, () => "partner");
    handler({ route: "/admin/**", authorize: "public" }, () => {
      admin += 1;
      return "admin";
    });
    for (const p of [
      "/partner/../admin/x",
      "/partner/%2e%2e/admin/x",
      "/partner/.%2E/admin/x",
      "/partner/./x",
      "/partner\\..\\admin\\x",
      "/partner/%2E/x",
    ]) {
      expect((await dispatch(rawReq("GET", p))).status, p).toBe(400);
    }
    expect(admin).toBe(0);
    // A raw form a serializer would percent-encode (`"`, `{`, `}`) cannot cross a segment: it is
    // routed as is, exactly like the host and the Rust SDK route it.
    for (const p of ["/partner/{x}", '/partner/"q"', "/partner/a}b"]) {
      const r = await dispatch(rawReq("GET", p));
      expect([r.status, (await r.text()).trim()], p).toEqual([200, "partner"]);
    }
    expect(await (await dispatch(rawReq("GET", "/partner/a.b/..."))).text()).toBe("partner");
  });

  test("an over-long path is 414 before matching", async () => {
    handler({ route: "/f/:x", authorize: "public" }, (_c, r) => r.params.x ?? "");
    expect((await dispatch(req("GET", `/f/${"a".repeat(8 * 1024)}`))).status).toBe(414);
    const atCap = "a".repeat(8 * 1024 - "/f/".length);
    expect((await dispatch(req("GET", `/f/${atCap}`))).status).toBe(200);
  });

  test("two equally specific routes answering one request fail closed (500)", async () => {
    handler({ route: "GET /a/:id", authorize: "public" }, () => "a");
    handler({ route: "GET /a/*", authorize: "public" }, () => "b");
    handler({ route: "POST /a/:x", authorize: "public" }, () => "c");
    expect((await dispatch(req("GET", "/a/1"))).status).toBe(500);
    expect(await (await dispatch(req("POST", "/a/1"))).text()).toBe("c");
    expect(await (await dispatch(req("GET", "/a/"))).text()).toBe("b");
  });
});

describe("the route table is fixed once serving starts", () => {
  test("registrations are frozen and a late handler(...) / setPolicy throws", async () => {
    const d = handler({ route: "/a", authorize: "public" }, () => "a");
    expect(Object.isFrozen(d)).toBe(true);
    expect(Object.isFrozen(d.methods)).toBe(true);
    expect(Object.isFrozen(registered())).toBe(true);
    expect(() => (registered() as unknown as unknown[]).push(d)).toThrow();
    await dispatch(req("GET", "/a"));
    expect(() => handler({ route: "/late", authorize: "public" }, () => "late")).toThrow(/started serving/);
    expect(() => http(() => "late", { authorize: "public" })).toThrow(/started serving/);
    expect(() => setPolicy({ decide: () => "allow" })).toThrow(/started serving/);
    expect((await dispatch(req("GET", "/late"))).status).toBe(404);
  });
});

describe("the prologue runs before the handler body", () => {
  test("caller: required without a verified caller is 401", async () => {
    let ran = false;
    handler({ route: "/me", authorize: "public", caller: "required" }, (ctx) => {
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
    expect(() => handler({ route: "x", authorize: "public" }, () => "")).toThrow(/starts with \//);
    expect(() => handler({ route: "/:", authorize: "public" }, () => "")).toThrow();
  });
});

describe("results and errors", () => {
  test("return values convert to responses", async () => {
    handler({ route: "/s", authorize: "public" }, () => "text");
    handler({ route: "/o", authorize: "public" }, () => ({ a: 1 }));
    handler({ route: "/n", authorize: "public" }, () => undefined);
    handler({ route: "/r", authorize: "public" }, () => json({ created: true }, 201));
    handler({ route: "/async", authorize: "public" }, async () => {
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
    handler({ route: "/conflict", authorize: "public" }, () => {
      throw new HttpError(409, "already exists");
    });
    handler({ route: "/boom", authorize: "public" }, () => {
      throw new Error("secret detail");
    });
    const c = await dispatch(req("GET", "/conflict"));
    expect([c.status, await c.text()]).toEqual([409, "already exists\n"]);
    const b = await dispatch(req("GET", "/boom"));
    const body = await b.text();
    expect(b.status).toBe(500);
    expect(body).not.toContain("secret");
  });

  test("an HttpError status outside 200-599 is a sanitized 500 (parity with Rust)", async () => {
    for (const s of [0, 99, 100, 199, 600, 1000, 404.5]) {
      resetRegistry();
      handler({ route: "/x", authorize: "public" }, () => {
        throw new HttpError(s, "secret");
      });
      const r = await dispatch(req("GET", "/x"));
      expect([r.status, await r.text()], String(s)).toEqual([500, "internal error\n"]);
    }
  });

  test("ctx.authenticate: no credential keeps the host caller; an invalid one is a 401", async () => {
    const auth = (outcome: "none" | "ok" | "bad") => ({
      authenticate: () => {
        if (outcome === "bad") throw new Error("bad signature");
        return outcome === "ok" ? new Caller({ sub: "app" }, "guest") : undefined;
      },
    });
    handler({ route: "/me/:how", authorize: "public" }, async (ctx, r) => {
      const c = await ctx.authenticate(auth(r.params.how as "none" | "ok" | "bad"), r);
      return `${c?.sub ?? "-"} ${ctx.caller?.sub ?? "-"}`;
    });
    expect(await (await dispatch(req("GET", "/me/none", { sub: "host" }))).text()).toBe("host host");
    expect(await (await dispatch(req("GET", "/me/ok", { sub: "host" }))).text()).toBe("app app");
    expect((await dispatch(req("GET", "/me/bad", { sub: "host" }))).status).toBe(401);
  });

  test("multiple Set-Cookie headers survive", async () => {
    handler({ route: "/c", authorize: "public" }, () => {
      const h = new Headers();
      h.append("set-cookie", "a=1");
      h.append("set-cookie", "b=2");
      return new Response("ok", { headers: h });
    });
    expect((await dispatch(req("GET", "/c"))).headers.getSetCookie()).toEqual(["a=1", "b=2"]);
  });
});

test("handlers register in module order (auto-registration)", () => {
  handler({ route: "/a", authorize: "public" }, () => "");
  handler({ route: "POST /b", authorize: "public", stream: true, name: "b" }, () => "");
  expect(registered().map((d) => [d.route, d.methods, d.stream, d.name])).toEqual([
    ["/a", [], false, undefined],
    ["/b", ["POST"], true, "b"],
  ]);
});

test("a malformed JSON body is a 400 from req.json(), not a 500", async () => {
  handler({ route: "POST /j", authorize: "public" }, async (_ctx, r) => (await r.json()) as object);
  const bad = await dispatch(new Request("http://site/j", { method: "POST", body: "not json" }));
  expect(bad.status).toBe(400);
  const ok = await dispatch(new Request("http://site/j", { method: "POST", body: '{"a":1}' }));
  expect(await ok.json()).toEqual({ a: 1 });
});

test("eventStream writes server-sent events", async () => {
  const { eventStream } = await import("../src/app.js");
  handler({ route: "/events", authorize: "public", stream: true }, () =>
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

describe("host provenance", () => {
  // The independent review's scenario: app code builds (or rebuilds / relays) a request carrying
  // the identity headers itself — never a verified caller.
  test("identity headers on an app-built or rebuilt request verify nothing", async () => {
    handler({ route: "GET /who", authorize: "public", caller: "required" }, (ctx) => ctx.caller?.verifiedTenant()?.id ?? "none");
    const headers = {
      [VERIFIED_CLAIMS_HEADER]: '{"sub":"x","tid":"victim"}',
      [VERIFIED_ISSUER_TRUST_HEADER]: "single",
    };
    const forged = new Request("http://site/who", { headers });
    expect((await dispatch(forged)).status).toBe(401);
    const hostReq = host(new Request("http://site/who", { headers }));
    expect(await (await dispatch(hostReq)).text()).toBe("victim");
    const rebuilt = new Request(hostReq, { headers: { ...headers, [VERIFIED_CLAIMS_HEADER]: '{"tid":"other"}' } });
    expect((await dispatch(rebuilt)).status).toBe(401);
    // Changing a host request's headers afterwards changes nothing: the facts were captured.
    const h2 = host(new Request("http://site/who", { headers }));
    h2.headers.set(VERIFIED_CLAIMS_HEADER, '{"tid":"other"}');
    expect(await (await dispatch(h2)).text()).toBe("victim");
  });
});
