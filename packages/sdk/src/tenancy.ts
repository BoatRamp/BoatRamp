// `@boatramp/sdk/tenancy` — the host-verified tenant of an invocation (`boatramp:handlers/tenancy`)
// and the `Tenant` type the SDK's tenant-taking calls accept. A guest never names a tenant value to
// the host: `presentToken` hands a credential the HOST re-verifies; `currentPrincipal` reads what
// the host verified on the async lane.

import { currentPrincipal as hostPrincipal, currentPrincipalIssuer as hostIssuer, presentToken as hostPresent } from "boatramp:handlers/tenancy";
import { CapabilityError, rethrowHost } from "./error.js";
import { Secret } from "./secret.js";
import { Tenant, verifiedTenant } from "./tenant.js";

export { Tenant };

/** Why presenting a token failed — the host's `tenancy-error`, every case kept. */
export type TenancyErrorKind = "access-denied" | "invalid-token" | "failed";

/** A refused token. */
export class TenancyError extends CapabilityError<TenancyErrorKind> {
  constructor(kind: TenancyErrorKind, detail = "", context?: string) {
    super("tenancy", kind, detail, context);
    this.name = "TenancyError";
  }
}

/** The host-verified principal of this invocation (async lane). */
export interface Principal {
  /** The producer's host-sealed tenant. */
  readonly tenant: Tenant;
  /** The host-verified persona, when one was sealed. */
  readonly persona: string | undefined;
}

/** Hand a tenant credential to the host to RE-verify; it then stamps the tenant on this invocation's publishes. */
export function presentToken(token: Secret | string): void {
  try {
    hostPresent(token instanceof Secret ? token.exposeText() : token);
  } catch (e) {
    rethrowHost(e, (kind, detail) => new TenancyError(kind as TenancyErrorKind, detail, "present-token"), "failed");
  }
}

/** The host-verified principal (async lane), or `undefined`. */
export function currentPrincipal(): Principal | undefined {
  const p = hostPrincipal();
  return p === undefined || p === null ? undefined : { tenant: verifiedTenant(p.tenant), persona: p.persona ?? undefined };
}

/** The verified issuer of `currentPrincipal` (`undefined`: unknown — deny issuer-scoped roles). */
export function currentPrincipalIssuer(): { issuer: string; trust: "single" | "multi" } | undefined {
  const i = hostIssuer();
  return i === undefined || i === null ? undefined : { issuer: i.issuer, trust: i.trust };
}
