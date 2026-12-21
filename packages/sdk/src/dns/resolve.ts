// Host-side lookups (`boatramp:handlers/dns-resolve`): egress-class, gated by the node posture,
// SSRF-floored (`resolveAddr` drops non-globally-routable addresses).

import { resolveAddr as hostAddr, resolveMx as hostMx, resolveTxt as hostTxt } from "boatramp:handlers/dns-resolve";
import { CapabilityError, rethrowHost } from "../error.js";

/** Why a lookup failed — the host's `dns-error`, every case kept. */
export type ResolveErrorKind = "access-denied" | "invalid-name" | "not-found" | "failed" | "rate-limited";

/** A failed lookup. */
export class ResolveError extends CapabilityError<ResolveErrorKind> {
  constructor(kind: ResolveErrorKind, detail = "", context?: string) {
    super("dns", kind, detail, context);
    this.name = "ResolveError";
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new ResolveError(kind as ResolveErrorKind, detail, context), "failed");
}

/** One MX record (lower `preference` is tried first). */
export interface Mx {
  preference: number;
  exchange: string;
}

/** The MX records of `domain`, most preferred first. */
export function resolveMx(domain: string): Mx[] {
  try {
    return hostMx(domain)
      .map((m) => ({ preference: m.preference, exchange: m.exchange }))
      .sort((a, b) => a.preference - b.preference);
  } catch (e) {
    fail(e, `mx ${domain}`);
  }
}

/** The globally-routable addresses of `host`. */
export function resolveAddr(host: string): string[] {
  try {
    return hostAddr(host);
  } catch (e) {
    fail(e, `addr ${host}`);
  }
}

/** The TXT strings of `name`. */
export function resolveTxt(name: string): string[] {
  try {
    return hostTxt(name);
  } catch (e) {
    fail(e, `txt ${name}`);
  }
}
