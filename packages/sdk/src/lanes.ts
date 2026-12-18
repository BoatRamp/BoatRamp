// The caller on the non-HTTP lanes (plan §3.6). Separate from `./caller.ts` so a component that
// never reads them never imports `boatramp:handlers/tenancy` / `target-context` (the build derives
// the component's world — and its grants and `requires` — from the imports that survive).

import { currentPrincipal } from "boatramp:handlers/tenancy";
import { get as targetGet } from "boatramp:handlers/target-context";
import { Caller } from "./caller.js";

/**
 * The async lane's host-sealed principal (`tenancy.current-principal()`): `tenant` and, when the
 * operator configured a persona claim, `role`. `undefined` on the HTTP lane and when nothing was
 * sealed. Imports `tenancy` (the component then needs the `tenancy` grant and `tenancy-persona`).
 */
export function asyncPrincipal(): Caller | undefined {
  const p = currentPrincipal();
  if (p === undefined || p === null) return undefined;
  const claims: Record<string, unknown> = { tenant: p.tenant };
  if (p.persona !== undefined && p.persona !== null) claims.role = p.persona;
  return new Caller(claims, "async");
}

/**
 * The app-context a verified capability TARGET carried (`target-context.get()`), as
 * `[key, value]` pairs; empty when the request was not resolved through a capability. The
 * host-forced target tenant is never exposed.
 */
export function targetContext(): [string, string][] {
  return targetGet();
}
