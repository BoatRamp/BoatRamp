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

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/**
 * The batch the host delivered, as a value whose printed forms (`String`, `JSON.stringify`,
 * `console.log`) show the id and sizes only — frames and checkpoints are the client's data (often
 * credentials, on a listener session) and never reach a log.
 */
class Batch implements SessionInput {
  readonly id: string;
  // Private fields behind getters: no printer that walks own properties (a runtime's console)
  // ever sees the bytes.
  readonly #resumed: Uint8Array | undefined;
  readonly #frames: readonly Uint8Array[];

  constructor(id: string, resumed: Uint8Array | undefined, frames: readonly Uint8Array[]) {
    this.id = id;
    this.#resumed = resumed;
    this.#frames = Object.freeze([...frames]);
    Object.freeze(this);
  }

  get resumed(): Uint8Array | undefined {
    return this.#resumed;
  }

  get frames(): readonly Uint8Array[] {
    return this.#frames;
  }

  #summary(): string {
    const sizes = this.frames.map((f) => `${f.length} bytes`).join(", ");
    const r = this.resumed === undefined ? "none" : `${this.resumed.length} bytes`;
    return `SessionInput { id: ${this.id}, resumed: ${r}, frames: [${sizes}] }`;
  }

  toString(): string {
    return this.#summary();
  }

  toJSON(): { id: string; resumed: number | null; frames: number[] } {
    return { id: this.id, resumed: this.resumed?.length ?? null, frames: this.frames.map((f) => f.length) };
  }

  [INSPECT](): string {
    return this.#summary();
  }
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
      reenter(new Batch(input.id, input.resumed, input.frames));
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
