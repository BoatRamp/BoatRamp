// `session(fn)` — the component's session handler (the `boatramp:handlers/session-handler` entry
// point). Registered at module load like `handler(...)`; `boatramp function build` then exports the
// entry point (and only then). The host re-enters it with each batch of inbound frames: returning
// commits the re-entry's sends + checkpoint, throwing redelivers the batch. SYNCHRONOUS.

import { type EntryDef, EntryRegistry, refusePromise, withPayload } from "./entry.js";

/** One re-entry's batch. */
export interface SessionInput {
  /** The session id (host-assigned). */
  readonly id: string;
  /** The last checkpoint, if any. */
  readonly resumed: Uint8Array | undefined;
  /** The inbound frames, in order. */
  readonly frames: readonly Uint8Array[];
}

/** A session handler body. */
export type SessionFn = (input: SessionInput) => void;

const registry = new EntryRegistry<SessionFn>("session");

/** Declare the component's session handler (at most one per component). */
export function session(fn: SessionFn, opts: { name?: string } = {}): EntryDef<SessionFn> {
  return registry.register(fn, opts.name, session);
}

/** Every registered session handler (what the build probe reads). */
export function registeredSessions(): readonly EntryDef<SessionFn>[] {
  return registry.registered();
}

/** @internal Forget the registration (tests). */
export function resetSessions(): void {
  registry.reset();
}

/** Re-enter the registered handler with `input`, as the host does (tests: drive it directly). */
export function reenter(input: SessionInput): void {
  refusePromise("session", registry.one()(input) as unknown);
}

const SESSION_TAGS = new Set(["access-denied", "frame-too-large", "buffer-full", "closed"]);

/**
 * The component's `boatramp:handlers/session-handler` export. `boatramp function build` exports it
 * from the entry it generates when a session handler is registered.
 */
export const sessionHandler = {
  handle(input: { id: string; resumed?: Uint8Array; frames: Uint8Array[] }): void {
    try {
      reenter({ id: input.id, resumed: input.resumed, frames: input.frames });
    } catch (e) {
      // A session error the handler propagated keeps its case; anything else is `other`.
      const kind = (e as { kind?: string; capability?: string }).capability === "session"
        ? (e as { kind: string }).kind
        : undefined;
      const detail = e instanceof Error ? e.message : String(e);
      if (kind && SESSION_TAGS.has(kind)) throw withPayload(detail, { tag: kind });
      try {
        console.error(`boatramp-sdk: session handler failed: ${detail}`);
      } catch {
        // logging is best-effort
      }
      throw withPayload(detail, { tag: "other", val: detail });
    }
  },
};
