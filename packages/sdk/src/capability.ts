// `@boatramp/sdk/capability` — mint a fleet-signed TARGET capability (`boatramp:handlers/capability-minter`):
// a bounded slice of this project's authority for a third party (an embed, a share link). Its
// audience is host-forced to THIS project and its lifetime clamped; it reaches ONE tenant's data,
// named with a `Tenant` so the code says where the tenant came from.

import { mint as hostMint } from "boatramp:handlers/capability-minter";
import { CapabilityError as BaseError, rethrowHost } from "./error.js";
import { Secret } from "./secret.js";
import { Tenant } from "./tenant.js";

/** Why a mint failed — the host's `mint-error`, every case kept. */
export type CapabilityErrorKind = "access-denied" | "invalid-request" | "failed";

/** A refused mint. */
export class MintError extends BaseError<CapabilityErrorKind> {
  constructor(kind: CapabilityErrorKind, detail = "", context?: string) {
    super("capability", kind, detail, context);
    this.name = "MintError";
  }
}

/** What a capability grants. */
export interface Grant {
  /** The tenant whose data it reaches (within this project only). */
  tenant: Tenant;
  /** The public-subset name a redeeming route must declare. */
  publicSubset: string;
  /** Opaque app context handed back to the resolver (`target-context`). */
  context?: Record<string, string>;
  /** Requested lifetime in seconds (default 3600; clamped). */
  ttlSeconds?: number;
}

/** Mint the capability; the bearer token (a `Secret`) to hand to the client. */
export function mint(g: Grant): Secret {
  if (!Tenant.is(g.tenant)) {
    throw new TypeError("capability.mint: `tenant` is a Tenant (Caller.verifiedTenant() or Tenant.chosenByApp)");
  }
  try {
    return new Secret(
      hostMint({
        targetTenant: g.tenant.id,
        publicSubset: g.publicSubset,
        appContext: Object.entries(g.context ?? {}),
        ttlSeconds: BigInt(g.ttlSeconds ?? 3600),
      }),
    );
  } catch (e) {
    rethrowHost(e, (kind, detail) => new MintError(kind as CapabilityErrorKind, detail, "mint"), "failed");
  }
}
