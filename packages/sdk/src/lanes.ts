// The caller on the non-HTTP lanes (plan §3.6). Separate from `./caller.ts` so a component that
// never reads them never imports `boatramp:handlers/tenancy` / `target-context` (the build derives
// the component's world — and its grants and `requires` — from the imports that survive).

import { currentPrincipal, currentPrincipalIssuer } from "boatramp:handlers/tenancy";
import { get as targetGet } from "boatramp:handlers/target-context";
import { type Caller, hostCaller, type IssuerTrust } from "./caller.js";

/**
 * The async lane's host-sealed principal (`tenancy.current-principal()`): `tenant`, `role` when the
 * operator configured a persona claim, and `iss` + its issuer trust from
 * `tenancy.current-principal-issuer()` (`multi` when the seal names no issuer). `undefined` on the
 * HTTP lane and when nothing was sealed. Imports both functions (the component then needs the
 * `tenancy` grant, `tenancy-persona` and `tenancy-persona-issuer`).
 */
export function asyncPrincipal(): Caller | undefined {
  const p = currentPrincipal();
  if (p === undefined || p === null) return undefined;
  const i = currentPrincipalIssuer();
  return sealedCaller(
    p.tenant,
    p.persona ?? undefined,
    i === undefined || i === null ? undefined : { issuer: i.issuer, trust: i.trust },
  );
}

/**
 * @internal The `Caller` for an async-lane seal: `tenant`, `role` (the persona), `iss` and the
 * host's trust verdict — `multi` when the seal names no issuer (parity with the Rust SDK).
 */
export function sealedCaller(
  tenant: string,
  persona: string | undefined,
  issuer: { issuer: string; trust: IssuerTrust } | undefined,
): Caller {
  const claims: Record<string, unknown> = { tenant };
  if (persona !== undefined) claims.role = persona;
  if (issuer !== undefined) claims.iss = issuer.issuer;
  return hostCaller(claims, "async", issuer?.trust === "single" ? "single" : "multi");
}

/**
 * The app-context a verified capability TARGET carried (`target-context.get()`), as
 * `[key, value]` pairs; empty when the request was not resolved through a capability. The
 * host-forced target tenant is never exposed.
 */
export function targetContext(): [string, string][] {
  return targetGet();
}
