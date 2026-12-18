// The caller identity a handler may trust, and authorization over it (ratified D5).
//
// The host verifies identity; the SDK only READS facts the host already verified:
//
//   lane               source                                              SDK
//   HTTP (verify_caller) `x-boatramp-verified-claims` (compact JSON claims) ctx.caller
//   stream authorizer  `x-boatramp-stream-principal`                       streamPrincipal(req)
//   async lane         `tenancy.current-principal()`                       asyncPrincipal()  (/lanes)
//   capability target  `target-context.get()`                              targetContext()   (/lanes)
//
// The host is the SOLE writer of `x-boatramp-verified-claims`: it strips any client- or
// guest-supplied copy at dispatch entry for every handler, then sets it only after verifying the
// bearer of a route that declares `verify_caller` (no/invalid bearer there is a host `401` before
// the guest runs). So `ctx.caller` is set exactly when the host verified a caller for this request.
//
// Policy: `handler({ authorize: "<criterion>" })` (checked before the handler runs) and
// `ctx.can(criterion)` evaluate a `Policy` over the verified caller. The built-in `DefaultPolicy`
// understands `public`, `authenticated` and `role(<name>)` (from the `role`/`roles` claim, or the
// claim it is configured with). ANY OTHER CRITERION IS DENIED (fail closed), and so is a malformed
// one; a custom policy is installed with `setPolicy`.
//
// In-guest verification is opt-in: an app that verifies its own tokens implements `Authenticator`
// and calls `ctx.authenticate(auth, req)`; the result applies to that request only.

/** The header the host writes the verified caller claims into. */
export const VERIFIED_CLAIMS_HEADER = "x-boatramp-verified-claims";

/** The header the host passes a stream authorizer's verified principal in. */
export const STREAM_PRINCIPAL_HEADER = "x-boatramp-stream-principal";

/** Where a `Caller` came from. */
export type Lane = "http" | "stream" | "async" | "guest";

/** A JSON object of verified claims. */
export type Claims = Readonly<Record<string, unknown>>;

/** A verified caller: the claims of the token the host (or an opted-in `Authenticator`) verified. */
export class Caller {
  readonly claims: Claims;
  readonly lane: Lane;

  constructor(claims: Record<string, unknown>, lane: Lane) {
    this.claims = Object.freeze({ ...claims });
    this.lane = lane;
  }

  /** The `sub` claim. */
  get sub(): string | undefined {
    const s = this.claims.sub;
    return typeof s === "string" ? s : undefined;
  }

  /** The caller's tenant: the `tid` claim, else `tenant`. */
  get tenant(): string | undefined {
    for (const k of ["tid", "tenant"]) {
      const v = this.claims[k];
      if (v !== undefined) return typeof v === "string" ? v : undefined;
    }
    return undefined;
  }

  /** Any claim. */
  claim(name: string): unknown {
    return this.claims[name];
  }

  /** Whether claim `claim` holds `role` (a string equal to it, or an array containing it). */
  hasRoleIn(claim: string, role: string): boolean {
    const v = this.claims[claim];
    if (typeof v === "string") return v === role;
    if (Array.isArray(v)) return v.some((x) => x === role);
    return false;
  }

  /** Whether the `role` (or `roles`) claim holds `role`. */
  hasRole(role: string): boolean {
    return this.hasRoleIn("role", role) || this.hasRoleIn("roles", role);
  }
}

/** Parse the claims JSON the host wrote; anything but one JSON object is not an identity. */
function claimsFrom(raw: string | null): Record<string, unknown> | undefined {
  if (raw === null) return undefined;
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return undefined; // incl. two values joined by `, ` — never a host-written header
  }
  return typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined;
}

/** The minimal request shape the caller readers need (a web `Request` satisfies it). */
export interface HasHeaders {
  readonly headers: { get(name: string): string | null };
}

/** The host-verified caller of an HTTP request (`x-boatramp-verified-claims`), if any. */
export function httpCaller(req: HasHeaders): Caller | undefined {
  const claims = claimsFrom(req.headers.get(VERIFIED_CLAIMS_HEADER));
  return claims && new Caller(claims, "http");
}

/**
 * A stream authorizer's verified principal (`x-boatramp-stream-principal`). Only meaningful in a
 * component deployed as a stream authorizer: on the ordinary HTTP lane the host does not strip a
 * client-supplied copy of this header, so the dispatcher never reads it implicitly.
 */
export function streamPrincipal(req: HasHeaders): Caller | undefined {
  const claims = claimsFrom(req.headers.get(STREAM_PRINCIPAL_HEADER));
  return claims && new Caller(claims, "stream");
}

/** An authorization criterion, as written in `authorize: "…"` / `ctx.can(…)`. */
export type Criterion =
  | { kind: "public" }
  | { kind: "authenticated" }
  | { kind: "role"; role: string }
  | { kind: "custom"; name: string; args: string[] };

const IDENT = /^[A-Za-z0-9_.-]+$/;
const ARG = /^[A-Za-z0-9_.:-]*$/;

/**
 * Parse `name` / `name(arg, …)`. `undefined` for a malformed criterion (which every policy must
 * treat as a denial). The same grammar as the Rust SDK's `Criterion::parse`.
 */
export function parseCriterion(input: string): Criterion | undefined {
  const s = input.trim();
  let name: string;
  let args: string[] = [];
  const open = s.indexOf("(");
  if (open < 0) {
    name = s;
  } else {
    if (!s.endsWith(")")) return undefined;
    const inner = s.slice(open + 1, -1);
    if (inner.includes("(") || inner.includes(")")) return undefined;
    args = inner
      .split(",")
      .map((a) => a.trim())
      .filter((a) => a.length > 0);
    if (args.some((a) => !ARG.test(a))) return undefined;
    name = s.slice(0, open).trim();
  }
  if (!IDENT.test(name)) return undefined;
  if (name === "public" && args.length === 0) return { kind: "public" };
  if (name === "authenticated" && args.length === 0) return { kind: "authenticated" };
  if (name === "role" && args.length === 1) return { kind: "role", role: args[0] as string };
  return { kind: "custom", name, args };
}

/** A policy's answer. */
export type Decision = "allow" | "deny";

/**
 * Authorization over the verified caller. Implementations MUST fail closed: an unknown or
 * malformed criterion is `"deny"`. (Any answer other than exactly `"allow"` — including a throw —
 * is treated as a denial by the dispatcher.)
 */
export interface Policy {
  decide(caller: Caller | undefined, criterion: Criterion): Decision;
}

/** The built-in policy: `public`, `authenticated`, `role(x)`. Everything else is denied. */
export class DefaultPolicy implements Policy {
  readonly #roleClaim: string | undefined;

  /** Roles from `role` / `roles`, or from `roleClaim` when given. */
  constructor(opts: { roleClaim?: string } = {}) {
    this.#roleClaim = opts.roleClaim;
  }

  decide(caller: Caller | undefined, c: Criterion): Decision {
    let allow: boolean;
    switch (c.kind) {
      case "public":
        allow = true;
        break;
      case "authenticated":
        allow = caller !== undefined;
        break;
      case "role":
        allow =
          caller !== undefined &&
          (this.#roleClaim === undefined
            ? caller.hasRole(c.role)
            : caller.hasRoleIn(this.#roleClaim, c.role));
        break;
      default:
        allow = false;
    }
    return allow ? "allow" : "deny";
  }
}

/** Evaluate a textual criterion: malformed, a throwing policy or a non-`"allow"` answer deny. */
export function decide(policy: Policy, caller: Caller | undefined, criterion: string): Decision {
  const c = parseCriterion(criterion);
  if (c === undefined) return "deny";
  try {
    return policy.decide(caller, c) === "allow" ? "allow" : "deny";
  } catch {
    return "deny";
  }
}

/** In-guest token verification, for apps that verify their own bearer (opt-in). */
export interface Authenticator {
  /** `undefined` = no credential; throw for an invalid one (the handler decides on a `401`). */
  authenticate(req: Request): Caller | undefined | Promise<Caller | undefined>;
}
