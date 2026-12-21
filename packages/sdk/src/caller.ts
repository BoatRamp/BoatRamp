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
// Roles are issuer-bound (parity with the Rust SDK). A role claim is only as trustworthy as the
// issuer that minted it: when the route's verifier trusts several issuers (the host's multi-issuer
// `issuer_trust` — an allow-list of more than one, or a suffix family), each of them can mint
// `"role": "admin"`. So `DefaultPolicy` honours `role(x)` only from an unambiguous issuer:
//   - single-issuer trust (the host stamps `x-boatramp-verified-issuer-trust: single`): the role
//     claim decides, as usual;
//   - otherwise (multi-issuer, a stream principal, or a host that did not say): `role(x)` is DENIED
//     unless the policy names the issuers it takes roles from (`roleIssuers`) and the caller's
//     verified `iss` is one of them (exact match).
// The async lane follows the same rule: its sealed principal carries the verified `iss` it was sealed
// from and the host's trust verdict (`tenancy.current-principal-issuer()` — `single` under
// single-issuer trust or for the operator's bound `persona_issuer`); a seal naming no issuer (an
// older host, or a producer stamp with no presented bearer) is `multi`.
// With `roleIssuers` set, it applies on every lane whatever the trust mode (a principal with no
// `iss` then never matches). `public` / `authenticated` are issuer-independent.
// "Single" means one ISSUER, not one application: an IdP serving several apps mints tokens for all
// of them — set `audience` on the route's `verify_caller` so another app's token is refused first.
//
// In-guest verification is opt-in: an app that verifies its own tokens implements `Authenticator`
// and calls `ctx.authenticate(auth, req)`; the result applies to that request only.

import { type Tenant, verifiedTenant } from "./tenant.js";

/** Module-private: only code holding it can build a host-lane `Caller`. */
const HOST = Symbol("boatramp.caller.host");

/** @internal A caller the HOST verified on `lane` (the SDK's lane readers only; not exported from the package). */
export function hostCaller(claims: Record<string, unknown>, lane: Exclude<Lane, "guest">, trust?: IssuerTrust): Caller {
  return new Caller(claims, lane, trust, HOST);
}

/** The header the host writes the verified caller claims into. */
export const VERIFIED_CLAIMS_HEADER = "x-boatramp-verified-claims";

/** The header the host passes a stream authorizer's verified principal in. */
export const STREAM_PRINCIPAL_HEADER = "x-boatramp-stream-principal";

/**
 * The host-set companion of `VERIFIED_CLAIMS_HEADER`: `single` when the route's verifier trusts
 * exactly one issuer, `multi` when it trusts several.
 */
export const VERIFIED_ISSUER_TRUST_HEADER = "x-boatramp-verified-issuer-trust";

/**
 * The host-set provenance of a host-originated invocation (`cron` for a scheduler-fired cron route,
 * `subgraph-introspection` for the deploy-time `{ _service { sdl } }` fetch). Host-authority like the
 * identity headers: stripped from every client/guest/upstream request, set only by the host.
 */
export const TRIGGER_HEADER = "x-boatramp-trigger";

/** Where a `Caller` came from. */
export type Lane = "http" | "stream" | "async" | "guest";

/**
 * How many issuers could have minted a caller's token: `single` (the host said so — for an async
 * principal: single-issuer trust or the bound `persona_issuer` — or the app verified it itself) or
 * `multi` (several, or unknown — roles then need `DefaultPolicy`'s `roleIssuers`).
 */
export type IssuerTrust = "single" | "multi";

/** A JSON object of verified claims. */
export type Claims = Readonly<Record<string, unknown>>;

/** A verified caller: the claims of the token the host (or an opted-in `Authenticator`) verified. */
export class Caller {
  readonly claims: Claims;
  readonly lane: Lane;
  /** Defaults by lane: `guest` is `single`; `http` / `stream` / `async` are `multi` unless the host said `single`. */
  readonly issuerTrust: IssuerTrust;
  /** Set only when the SDK built this caller from a host lane (never by app code). */
  readonly #host: boolean;

  /**
   * A caller verified IN-GUEST (lane `guest`) — what an `Authenticator` returns; prefer
   * `Caller.fromAuthenticator(claims)`. Only the SDK builds a host-lane caller: any other `lane`
   * throws here.
   */
  constructor(claims: Record<string, unknown>, lane: Lane = "guest", issuerTrust?: IssuerTrust, key?: symbol) {
    if (lane !== "guest" && key !== HOST) {
      throw new TypeError(
        "only the SDK builds a host-lane Caller: an Authenticator returns Caller.fromAuthenticator(claims)",
      );
    }
    this.claims = Object.freeze({ ...claims });
    this.lane = lane;
    this.issuerTrust = issuerTrust ?? (lane === "guest" ? "single" : "multi");
    this.#host = lane !== "guest";
    Object.freeze(this);
  }

  /** The caller an in-guest `Authenticator` verified (lane `guest`, single-issuer trust). */
  static fromAuthenticator(claims: Record<string, unknown>): Caller {
    return new Caller(claims, "guest");
  }

  /** The verified `iss` claim. */
  get issuer(): string | undefined {
    const s = this.claims.iss;
    return typeof s === "string" ? s : undefined;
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

  /**
   * The caller's tenant as a host-verified `Tenant` — `undefined` when there is none, or when the
   * caller came from an in-guest `Authenticator` (lane `guest`): only a host lane verifies a tenant.
   */
  verifiedTenant(): Tenant | undefined {
    if (!(#host in this) || !this.#host) return undefined;
    const t = this.tenant;
    return t === undefined ? undefined : verifiedTenant(t);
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

/**
 * The identity headers of each request the HOST delivered, captured when the SDK's serving glue
 * received it. Only the SDK marks a request (`serve()`; the off-host `@boatramp/sdk/testing`
 * simulation, which `function build` refuses to bundle), so a request app code builds, rebuilds
 * (`new Request(req, …)`) or relays is never a host-verified identity — and changing a host
 * request's headers afterwards changes nothing, because the values were captured.
 */
const HOST_FACTS = new WeakMap<
  object,
  { claims: string | null; trust: string | null; stream: string | null; trigger: string | null }
>();

function markHostRequest(req: HasHeaders): void {
  HOST_FACTS.set(req, {
    claims: req.headers.get(VERIFIED_CLAIMS_HEADER),
    trust: req.headers.get(VERIFIED_ISSUER_TRUST_HEADER),
    stream: req.headers.get(STREAM_PRINCIPAL_HEADER),
    trigger: req.headers.get(TRIGGER_HEADER),
  });
}

/** Set (for good) once the off-host test harness obtained the marking function. */
let testDelivery = false;

interface FetchEvent {
  readonly request: Request;
  respondWith(r: Response | Promise<Response>): void;
}

/**
 * @internal The component's fetch listener (what `serve()` installs): marks each request the HOST
 * delivered, then dispatches it. Once the test harness is loaded (`enableTestDelivery`), every
 * request is refused instead — a component that could mark arbitrary requests never serves.
 */
export function serveHostRequests(dispatch: (req: Request) => Promise<Response>): void {
  (globalThis as unknown as {
    addEventListener(type: "fetch", f: (e: FetchEvent) => void): void;
  }).addEventListener("fetch", (event) => {
    if (testDelivery) {
      try {
        console.error("boatramp-sdk: the off-host test harness (@boatramp/sdk/testing) is loaded: refusing to serve");
      } catch {
        // logging is best-effort
      }
      event.respondWith(new Response("internal error\n", { status: 500 }));
      return;
    }
    markHostRequest(event.request);
    event.respondWith(dispatch(event.request));
  });
}

/**
 * @internal The off-host test harness's way to simulate the host's delivery (`testing.host`).
 * Obtaining it disables serving for good (see `serveHostRequests`).
 */
export function enableTestDelivery(): (req: HasHeaders) => void {
  testDelivery = true;
  return markHostRequest;
}

/**
 * The host's provenance marker for `req` (`x-boatramp-trigger`) — only for the request the host
 * delivered. (A repeated header reads as `"a, b"`, never one of the host's values.)
 */
export function hostTrigger(req: object): string | undefined {
  const t = HOST_FACTS.get(req)?.trigger ?? undefined;
  // The host writes exactly one value; a repeated header (joined with ", ") is no host fact.
  return t === undefined || t.includes(",") ? undefined : t;
}

/** Whether the host delivered `req` (only then are its identity headers host-verified facts). */
export function isHostRequest(req: object): boolean {
  return HOST_FACTS.has(req);
}

/**
 * @internal The host-verified caller of an HTTP request (`x-boatramp-verified-claims`), if any —
 * only for the request the host delivered. Handlers read it as `ctx.caller`.
 */
export function httpCaller(req: HasHeaders): Caller | undefined {
  const facts = HOST_FACTS.get(req);
  if (!facts) return undefined;
  const claims = claimsFrom(facts.claims);
  // A repeated header reads as "single, single" — never the host's one value — so it is `multi`.
  const trust: IssuerTrust = facts.trust === "single" ? "single" : "multi";
  return claims && hostCaller(claims, "http", trust);
}

/**
 * A stream authorizer's verified principal (`x-boatramp-stream-principal`). The host is the sole
 * writer of this header (a client- or guest-supplied copy is stripped on every lane) and sets it
 * only when it invokes the component as a stream authorizer, so it is present only in that role;
 * the dispatcher never reads it implicitly. Like every identity header it is read only from the
 * request the host delivered: a request app code built or rebuilt yields `undefined`.
 */
export function streamPrincipal(req: HasHeaders): Caller | undefined {
  const facts = HOST_FACTS.get(req);
  if (!facts) return undefined;
  const claims = claimsFrom(facts.stream);
  return claims && hostCaller(claims, "stream");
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

/**
 * The built-in policy: `public`, `authenticated`, `role(x)`. Everything else is denied. A role is
 * honoured only from an unambiguous issuer (see "Roles are issuer-bound" above).
 */
export class DefaultPolicy implements Policy {
  readonly #roleClaim: string | undefined;
  readonly #roleIssuers: readonly string[];

  /**
   * Roles from `role` / `roles`, or from `roleClaim` when given. `roleIssuers`: honour roles only
   * from these issuers (exact `iss` match), on every lane — required for `role(x)` to ever match
   * when the route trusts several issuers.
   */
  constructor(opts: { roleClaim?: string; roleIssuers?: readonly string[] } = {}) {
    this.#roleClaim = opts.roleClaim;
    this.#roleIssuers = Object.freeze([...(opts.roleIssuers ?? [])]);
  }

  #roleIssuerOk(caller: Caller): boolean {
    if (this.#roleIssuers.length === 0) return caller.issuerTrust === "single";
    const iss = caller.issuer;
    return iss !== undefined && this.#roleIssuers.includes(iss);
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
          this.#roleIssuerOk(caller) &&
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
