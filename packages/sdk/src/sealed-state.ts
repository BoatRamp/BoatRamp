// `@boatramp/sdk/sealed-state` — mint an AEAD-sealed OAuth/OIDC `state` (`boatramp:handlers/sealed-state`),
// bound host-side to THIS invocation's resolved project, site and tenant (none is a parameter). Send
// it as the IdP `state` and bind it to the browser with your own signed cookie.

import { mint as hostMint } from "boatramp:handlers/sealed-state";
import { CapabilityError, rethrowHost } from "./error.js";
import { Secret } from "./secret.js";

/** Why a mint failed — the host's `mint-error`, every case kept. */
export type StateErrorKind = "access-denied" | "no-resolved-tenant" | "no-resolved-site" | "not-configured" | "failed";

/** A refused mint. */
export class StateError extends CapabilityError<StateErrorKind> {
  constructor(kind: StateErrorKind, detail = "", context?: string) {
    super("sealed-state", kind, detail, context);
    this.name = "StateError";
  }
}

/** What to seal (the PKCE verifier and nonce are carried opaquely). */
export interface StateRequest {
  pkce?: Secret | string;
  nonce?: Secret | string;
  /** Requested lifetime in seconds (default: the host's; clamped). */
  ttlSeconds?: number;
}

const text = (v: Secret | string | undefined): string | undefined =>
  v === undefined ? undefined : v instanceof Secret ? v.exposeText() : v;

/** Mint a sealed state token (a `Secret`: redacted when printed). */
export function mint(req: StateRequest = {}): Secret {
  try {
    return new Secret(hostMint({ pkce: text(req.pkce), nonce: text(req.nonce), ttlSeconds: BigInt(req.ttlSeconds ?? 0) }));
  } catch (e) {
    rethrowHost(e, (kind, detail) => new StateError(kind as StateErrorKind, detail, "mint"), "failed");
  }
}
