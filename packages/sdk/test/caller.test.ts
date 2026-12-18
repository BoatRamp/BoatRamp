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
  VERIFIED_ISSUER_TRUST_HEADER,
} from "../src/caller.js";
import { host } from "./stubs/host.js";
import { asyncPrincipal, targetContext } from "../src/lanes.js";

// An HTTP caller under single-issuer trust (what the host stamps for a one-issuer verifier).
const caller = (claims: Record<string, unknown>) => new Caller(claims, "http", "single");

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

test("roles are honoured only from an unambiguous issuer (parity with the Rust SDK)", () => {
  const claims = (iss: string) => ({ sub: "u", iss, role: "admin" });
  const ours = new Caller(claims("https://idp.acme.test"), "http");
  const theirs = new Caller(claims("https://evil.my.vendor.test"), "http");
  expect(ours.issuerTrust, "unknown => multi").toBe("multi");
  const p = new DefaultPolicy();
  expect(decide(p, ours, "role(admin)")).toBe("deny");
  expect(decide(p, theirs, "role(admin)")).toBe("deny");
  expect(decide(p, theirs, "authenticated")).toBe("allow");
  expect(decide(p, new Caller(claims("https://idp.acme.test"), "http", "single"), "role(admin)")).toBe("allow");

  const pinned = new DefaultPolicy({ roleIssuers: ["https://idp.acme.test"] });
  expect(decide(pinned, ours, "role(admin)")).toBe("allow");
  expect(decide(pinned, theirs, "role(admin)")).toBe("deny");
  // Pinned issuers apply even under single trust, and a principal with no `iss` never matches.
  expect(decide(pinned, new Caller(claims("https://evil.my.vendor.test"), "http", "single"), "role(admin)")).toBe("deny");
  const sealed = new Caller({ role: "admin" }, "async");
  expect(decide(p, sealed, "role(admin)")).toBe("allow");
  expect(decide(pinned, sealed, "role(admin)")).toBe("deny");
  expect(decide(pinned, ours, "role(staff)")).toBe("deny");
});

test("the issuer trust is read from the host header", () => {
  const claims = '{"sub":"u","role":"admin"}';
  const mk = (...trust: string[]) => {
    const h = new Headers({ [VERIFIED_CLAIMS_HEADER]: claims });
    for (const t of trust) h.append(VERIFIED_ISSUER_TRUST_HEADER, t);
    return httpCaller({ headers: h }) as Caller;
  };
  expect(mk().issuerTrust).toBe("multi");
  expect(mk("single").issuerTrust).toBe("single");
  expect(mk("multi").issuerTrust).toBe("multi");
  expect(mk("single", "single").issuerTrust, "repeated: not host-written").toBe("multi");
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
