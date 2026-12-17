import { expect, test } from "vitest";
import {
  Caller,
  DefaultPolicy,
  decide,
  httpCaller,
  parseCriterion,
  STREAM_PRINCIPAL_HEADER,
  streamPrincipal,
  VERIFIED_CLAIMS_HEADER,
} from "../src/caller.js";
import { host } from "./stubs/host.js";
import { asyncPrincipal, targetContext } from "../src/lanes.js";

const caller = (claims: Record<string, unknown>) => new Caller(claims, "http");

test("criteria parse, and anything malformed is undefined (a denial)", () => {
  expect(parseCriterion("public")).toEqual({ kind: "public" });
  expect(parseCriterion(" role( staff ) ")).toEqual({ kind: "role", role: "staff" });
  expect(parseCriterion("scope(orders:write)")).toEqual({
    kind: "custom",
    name: "scope",
    args: ["orders:write"],
  });
  for (const bad of ["", "role(", "role(a))", "ro le", "role((x))", "a;b"]) {
    expect(parseCriterion(bad), bad).toBeUndefined();
  }
});

test("the default policy denies what it does not know (fail closed)", () => {
  const p = new DefaultPolicy();
  const staff = caller({ sub: "u1", role: ["staff", "x"] });
  const user = caller({ sub: "u2", role: "user" });
  expect(decide(p, undefined, "public")).toBe("allow");
  expect(decide(p, undefined, "authenticated")).toBe("deny");
  expect(decide(p, user, "authenticated")).toBe("allow");
  expect(decide(p, staff, "role(staff)")).toBe("allow");
  expect(decide(p, user, "role(staff)")).toBe("deny");
  expect(decide(p, staff, "scope(x)")).toBe("deny");
  expect(decide(p, staff, "role(staff")).toBe("deny");
  const custom = new DefaultPolicy({ roleClaim: "groups" });
  expect(decide(custom, caller({ groups: ["staff"] }), "role(staff)")).toBe("allow");
  expect(decide(custom, staff, "role(staff)")).toBe("deny");
});

test("a policy that throws or answers anything but 'allow' denies", () => {
  const throws = { decide: () => { throw new Error("boom"); } };
  const weird = { decide: () => "maybe" as never };
  expect(decide(throws, caller({}), "public")).toBe("deny");
  expect(decide(weird, caller({}), "public")).toBe("deny");
});

test("verified claims are read only from one well-formed host header", () => {
  const req = new Request("http://h/", {
    headers: { [VERIFIED_CLAIMS_HEADER]: '{"sub":"u42","tid":"acme","role":"staff"}' },
  });
  const c = httpCaller(req) as Caller;
  expect(c.sub).toBe("u42");
  expect(c.tenant).toBe("acme");
  expect(c.hasRole("staff")).toBe(true);
  expect(c.lane).toBe("http");
  expect(httpCaller(new Request("http://h/"))).toBeUndefined();
  const twice = new Headers();
  twice.append(VERIFIED_CLAIMS_HEADER, '{"sub":"a"}');
  twice.append(VERIFIED_CLAIMS_HEADER, "{}");
  expect(httpCaller({ headers: twice }), "two values: not host-written").toBeUndefined();
  expect(httpCaller(new Request("http://h/", { headers: { [VERIFIED_CLAIMS_HEADER]: "[1]" } }))).toBeUndefined();
  const spoof = new Request("http://h/", { headers: { [STREAM_PRINCIPAL_HEADER]: '{"sub":"x"}' } });
  expect(httpCaller(spoof), "the stream principal is never the HTTP caller").toBeUndefined();
  expect(streamPrincipal(spoof)?.sub).toBe("x");
});

test("the async and capability-target lanes read the host", () => {
  host.reset();
  expect(asyncPrincipal()).toBeUndefined();
  host.principal = { tenant: "acme", persona: "staff" };
  const c = asyncPrincipal() as Caller;
  expect([c.tenant, c.hasRole("staff"), c.lane]).toEqual(["acme", true, "async"]);
  host.target = [["k", "v"]];
  expect(targetContext()).toEqual([["k", "v"]]);
});
