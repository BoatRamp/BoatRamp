// The shared error type and helpers of `@boatramp/sdk/messaging`. No host imports here, so either
// publishing module (`producer`, `ephemeral`) can use it without pulling in the other's interface.

import { CapabilityError, rethrowHost } from "../error.js";

/**
 * Why a publish failed — the host's `messaging-types.error`, every case kept (`access-denied`,
 * `other`), plus `invalid`: refused by the SDK before reaching the host (two delivery options on
 * one message, or a delivery option inside a batch — no host verb carries those).
 */
export type MessagingErrorKind = "access-denied" | "other" | "invalid";

/** A failed publish. */
export class MessagingError extends CapabilityError<MessagingErrorKind> {
  constructor(kind: MessagingErrorKind, detail = "", context?: string) {
    super("messaging", kind, detail, context);
    this.name = "MessagingError";
  }
}

/** @internal */
export function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new MessagingError(kind as MessagingErrorKind, detail, context), "other");
}

const enc = /* @__PURE__ */ new TextEncoder();
/** @internal */
export const bytes = (v: Uint8Array | string): Uint8Array => (typeof v === "string" ? enc.encode(v) : v);

