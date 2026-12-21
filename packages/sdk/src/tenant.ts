// The `Tenant` type (no host imports: `Caller.verifiedTenant()` uses it without pulling in the
// `tenancy` capability).

const VERIFIED = Symbol("boatramp.tenant.verified");

/**
 * A tenant id with its provenance: from the host (`Caller.verifiedTenant()`,
 * `tenancy.currentPrincipal()`) or explicitly `Tenant.chosenByApp`. The SDK's tenant-taking calls
 * (`capability.mint`) accept only a `Tenant`, so the code says where a tenant came from. It is not
 * an authorization — the host enforces tenancy on every call.
 */
export class Tenant {
  /** The tenant id. */
  readonly id: string;
  /** Whether the host verified it (not `chosenByApp`). */
  readonly hostVerified: boolean;

  private constructor(id: string, hostVerified: boolean) {
    this.id = id;
    this.hostVerified = hostVerified;
  }

  /** @internal A host-verified tenant (only the SDK constructs one). */
  static [VERIFIED](id: string): Tenant {
    return new Tenant(id, true);
  }

  /**
   * A tenant the APPLICATION chose (e.g. an app-level tenant tag it authorized itself). Use a
   * host-verified source instead whenever the tenant is "the caller's own".
   */
  static chosenByApp(id: string): Tenant {
    return new Tenant(id, false);
  }
}

/** @internal */
export function verifiedTenant(id: string): Tenant {
  return Tenant[VERIFIED](id);
}
