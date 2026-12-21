// The `Tenant` type (no host imports: `Caller.verifiedTenant()` uses it without pulling in the
// `tenancy` capability).

/** Module-private: only code holding it can build a host-verified `Tenant`. */
const HOST = Symbol("boatramp.tenant.host");

/**
 * A tenant id with its provenance: from the host (`Caller.verifiedTenant()`,
 * `tenancy.currentPrincipal()`) or explicitly `Tenant.chosenByApp`. The SDK's tenant-taking calls
 * (`capability.mint`) accept only a real `Tenant` (checked at run time too), so the code says where
 * a tenant came from. It is not an authorization — the host enforces tenancy on every call.
 *
 * A `Tenant` is frozen, and its provenance lives in a private field: a plain object, an
 * `Object.create(Tenant.prototype, …)` or a mutated instance is not a host-verified tenant.
 */
export class Tenant {
  readonly #id: string;
  readonly #verified: boolean;

  /** @internal Use `Tenant.chosenByApp`, or a host-verified source. */
  constructor(id: string, verified = false, key?: symbol) {
    if (typeof id !== "string" || id === "") throw new TypeError("a tenant id is a non-empty string");
    if (verified && key !== HOST) throw new TypeError("only the SDK builds a host-verified Tenant");
    this.#id = id;
    this.#verified = verified;
    Object.freeze(this);
  }

  /** The tenant id. */
  get id(): string {
    return this.#id;
  }

  /** Whether the host verified it (not `chosenByApp`). */
  get hostVerified(): boolean {
    return this.#verified;
  }

  /**
   * A tenant the APPLICATION chose (e.g. an app-level tenant tag it authorized itself). Use a
   * host-verified source instead whenever the tenant is "the caller's own".
   */
  static chosenByApp(id: string): Tenant {
    return new Tenant(id, false);
  }

  /** Whether `t` is a real `Tenant` (not a look-alike object). */
  static is(t: unknown): t is Tenant {
    return typeof t === "object" && t !== null && #verified in t;
  }

  /** The tenant id, for logs. */
  toString(): string {
    return this.#id;
  }
}

/** @internal A host-verified tenant (only the SDK calls this; not exported from the package). */
export function verifiedTenant(id: string): Tenant {
  return new Tenant(id, true, HOST);
}
