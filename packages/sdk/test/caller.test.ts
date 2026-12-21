import { expect, test } from "vitest";
import { hostCaller } from "../src/caller.js";
import {
  Caller,
  DefaultPolicy,
  decide,
  httpCaller,
  enableTestDelivery,
  parseCriterion,
  STREAM_PRINCIPAL_HEADER,
  streamPrincipal,
  VERIFIED_CLAIMS_HEADER,
  VERIFIED_ISSUER_TRUST_HEADER,
} from "../src/caller.js";
import { host } from "./stubs/host.js";
import { asyncPrincipal, sealedCaller, targetContext } from "../src/lanes.js";

// An HTTP caller under single-issuer trust (what the host stamps for a one-issuer verifier).
const caller = (claims: Record<string, unknown>) => hostCaller(claims, "http", "single");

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
  const ours = hostCaller(claims("https://idp.acme.test"), "http");
  const theirs = hostCaller(claims("https://evil.my.vendor.test"), "http");
  expect(ours.issuerTrust, "unknown => multi").toBe("multi");
  const p = new DefaultPolicy();
  expect(decide(p, ours, "role(admin)")).toBe("deny");
  expect(decide(p, theirs, "role(admin)")).toBe("deny");
  expect(decide(p, theirs, "authenticated")).toBe("allow");
  expect(decide(p, hostCaller(claims("https://idp.acme.test"), "http", "single"), "role(admin)")).toBe("allow");

  const pinned = new DefaultPolicy({ roleIssuers: ["https://idp.acme.test"] });
  expect(decide(pinned, ours, "role(admin)")).toBe("allow");
  expect(decide(pinned, theirs, "role(admin)")).toBe("deny");
  // Pinned issuers apply even under single trust, and a principal with no `iss` never matches.
  expect(decide(pinned, hostCaller(claims("https://evil.my.vendor.test"), "http", "single"), "role(admin)")).toBe("deny");
  const unknown = hostCaller({ role: "admin" }, "async");
  expect(decide(p, unknown, "role(admin)")).toBe("deny");
  expect(decide(pinned, hostCaller({ role: "admin" }, "async", "single"), "role(admin)")).toBe("deny");
  expect(decide(pinned, ours, "role(staff)")).toBe("deny");
});

// The async lane, two trusted issuers (parity with the Rust SDK's
// `an_async_principal_carries_its_sealed_issuer`): a seal from issuer B (multi) never satisfies a
// role scoped to issuer A, bare or pinned; A's seal (the bound persona issuer) does; a seal naming
// no issuer (an older host) is multi.
test("an async principal carries its sealed issuer", () => {
  const A = "https://a.example";
  const B = "https://b.example";
  const p = new DefaultPolicy();
  const pinnedA = new DefaultPolicy({ roleIssuers: [A] });
  const fromA = sealedCaller("acme", "admin", { issuer: A, trust: "single" });
  expect([fromA.lane, fromA.issuer]).toEqual(["async", A]);
  expect(decide(p, fromA, "role(admin)")).toBe("allow");
  expect(decide(pinnedA, fromA, "role(admin)")).toBe("allow");
  const fromB = sealedCaller("acme", "admin", { issuer: B, trust: "multi" });
  expect(decide(p, fromB, "role(admin)")).toBe("deny");
  expect(decide(pinnedA, fromB, "role(admin)")).toBe("deny");
  expect(decide(p, fromB, "authenticated")).toBe("allow");
  const legacy = sealedCaller("acme", "admin", undefined);
  expect(legacy.issuerTrust).toBe("multi");
  expect(decide(p, legacy, "role(admin)")).toBe("deny");
  expect(decide(pinnedA, legacy, "role(admin)")).toBe("deny");
});

test("the issuer trust is read from the host header", () => {
  const claims = '{"sub":"u","role":"admin"}';
  const mk = (...trust: string[]) => {
    const h = new Headers({ [VERIFIED_CLAIMS_HEADER]: claims });
    for (const t of trust) h.append(VERIFIED_ISSUER_TRUST_HEADER, t);
    const r = { headers: h };
    enableTestDelivery()(r);
    return httpCaller(r) as Caller;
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
  const hosted = <R extends { headers: { get(n: string): string | null } }>(r: R): R => {
    enableTestDelivery()(r);
    return r;
  };
  const req = hosted(
    new Request("http://h/", {
      headers: { [VERIFIED_CLAIMS_HEADER]: '{"sub":"u42","tid":"acme","role":"staff"}' },
    }),
  );
  const c = httpCaller(req) as Caller;
  expect(c.sub).toBe("u42");
  expect(c.tenant).toBe("acme");
  expect(c.hasRole("staff")).toBe(true);
  expect(c.lane).toBe("http");
  expect(httpCaller(hosted(new Request("http://h/")))).toBeUndefined();
  const twice = new Headers();
  twice.append(VERIFIED_CLAIMS_HEADER, '{"sub":"a"}');
  twice.append(VERIFIED_CLAIMS_HEADER, "{}");
  expect(httpCaller(hosted({ headers: twice })), "two values: not host-written").toBeUndefined();
  expect(httpCaller(hosted(new Request("http://h/", { headers: { [VERIFIED_CLAIMS_HEADER]: "[1]" } })))).toBeUndefined();
  const spoof = hosted(new Request("http://h/", { headers: { [STREAM_PRINCIPAL_HEADER]: '{"sub":"x"}' } }));
  expect(httpCaller(spoof), "the stream principal is never the HTTP caller").toBeUndefined();
  expect(streamPrincipal(spoof)?.sub).toBe("x");
  // Not delivered by the host: the same headers are nobody.
  const built = new Request("http://h/", {
    headers: { [VERIFIED_CLAIMS_HEADER]: '{"sub":"u42"}', [STREAM_PRINCIPAL_HEADER]: '{"sub":"x"}' },
  });
  expect(httpCaller(built)).toBeUndefined();
  expect(streamPrincipal(built)).toBeUndefined();
});

test("the async and capability-target lanes read the host", () => {
  host.reset();
  expect(asyncPrincipal()).toBeUndefined();
  host.principal = { tenant: "acme", persona: "staff" };
  const c = asyncPrincipal() as Caller;
  expect([c.tenant, c.hasRole("staff"), c.lane, c.issuerTrust]).toEqual(["acme", true, "async", "multi"]);
  host.principalIssuer = { issuer: "https://a.example", trust: "single" };
  const s = asyncPrincipal() as Caller;
  expect([s.issuer, s.issuerTrust]).toEqual(["https://a.example", "single"]);
  host.target = [["k", "v"]];
  expect(targetContext()).toEqual([["k", "v"]]);
});
