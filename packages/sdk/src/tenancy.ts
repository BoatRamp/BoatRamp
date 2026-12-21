// `@boatramp/sdk/tenancy` — the host-verified tenant of an invocation (`boatramp:handlers/tenancy`)
// and the `Tenant` type the SDK's tenant-taking calls accept. A guest never names a tenant value to
// the host: `presentToken` hands a credential the HOST re-verifies; `currentPrincipal` reads what
// the host verified on the async lane.

import { currentPrincipal as hostPrincipal, currentPrincipalIssuer as hostIssuer, presentToken as hostPresent } from "boatramp:handlers/tenancy";
import type { Caller } from "./caller.js";
import { CapabilityError, rethrowHost } from "./error.js";

/**
 * A tenant id with its provenance: from the host (`Tenant.fromCaller`, `Principal.tenant`) or
 * explicitly `Tenant.chosenByApp`. It records where a tenant came from for the reader of the code;
 * it is not an authorization (the host enforces tenancy on every call).
 */
export class Tenant {
  readonly id: string;
  readonly hostVerified: boolean;

  private constructor(id: string, hostVerified: boolean) {
    this.id = id;
    this.hostVerified = hostVerified;
  }

  /** The caller's tenant, when a host lane verified the caller (never an in-guest authenticator's). */
  static fromCaller(c: Caller | undefined): Tenant | undefined {
    if (!c || c.lane === "guest") return undefined;
    const t = c.tenant;
    return t === undefined ? undefined : new Tenant(t, true);
  }

  /** @internal */
  static verified(id: string): Tenant {
    return new Tenant(id, true);
  }

  /** A tenant the APPLICATION chose (e.g. an app-level tag it authorized itself). */
  static chosenByApp(id: string): Tenant {
    return new Tenant(id, false);
  }
}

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
export function presentToken(token: string): void {
  try {
    hostPresent(token);
  } catch (e) {
    rethrowHost(e, (kind, detail) => new TenancyError(kind as TenancyErrorKind, detail, "present-token"), "failed");
  }
}

/** The host-verified principal (async lane), or `undefined`. */
export function currentPrincipal(): Principal | undefined {
  const p = hostPrincipal();
  return p === undefined || p === null ? undefined : { tenant: Tenant.verified(p.tenant), persona: p.persona ?? undefined };
}

/** The verified issuer of `currentPrincipal` (`undefined`: unknown — deny issuer-scoped roles). */
export function currentPrincipalIssuer(): { issuer: string; trust: "single" | "multi" } | undefined {
  const i = hostIssuer();
  return i === undefined || i === null ? undefined : { issuer: i.issuer, trust: i.trust };
}
