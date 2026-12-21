// `@boatramp/sdk/egress` — register the outbound destinations this workload may dial
// (`boatramp:handlers/egress-register`). The host scopes the write to THIS invocation's own workload
// (the guest names none), validates every entry (grammar + SSRF floor) before persisting any, and
// applies it from the next invocation on.

import { setEgress } from "boatramp:handlers/egress-register";
import { CapabilityError, rethrowHost } from "./error.js";

/** Why a register was refused — every host case kept. */
export type RegisterErrorKind = "access-denied" | "invalid-entry" | "backend";

/** A refused register. */
export class RegisterError extends CapabilityError<RegisterErrorKind> {
  constructor(kind: RegisterErrorKind, detail = "", context?: string) {
    super("egress", kind, detail, context);
    this.name = "RegisterError";
  }
}

/** Replace this workload's runtime egress overlay with exactly `hosts` (empty clears it). */
export function set(hosts: readonly string[]): void {
  try {
    setEgress([...hosts]);
  } catch (e) {
    rethrowHost(e, (kind, detail) => new RegisterError(kind as RegisterErrorKind, detail, "set"), "backend");
  }
}
