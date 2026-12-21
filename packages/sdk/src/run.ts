// `@boatramp/sdk/run` — durable, resumable event streams (`boatramp:handlers/run`).
//
// An emitter `create()`s a run and reports `progress` and a terminal `result` / `fail` / `end`; any
// number of attachers `attach` and read its events in `seq` order, resuming losslessly after a
// disconnect from the last `seq` they saw. The host fences a run to its creator's tenant and
// project (the guest names only the id), so a foreign id is simply `not-found`; within it the id is
// the only key — ANY component there holding it can attach, emit or cancel, so treat a run id as a
// capability and authorize the routes that take one. A cancelled or
// concluded run refuses further emits with `cancelled` / `terminal` — `RunError.isStop` is the
// signal a long-lived emitter checks to stop working.
//
//   import * as run from "@boatramp/sdk/run";
//   const r = run.create();
//   r.progress({ step: 1 });
//   r.result({ ok: true });
//   for (const e of run.attach(r.id)) console.log(e.seq, e.kind);

import { attach as hostAttach, cancel as hostCancel, create as hostCreate, emit as hostEmit, status as hostStatus } from "boatramp:handlers/run";
import type { RunStream } from "boatramp:handlers/run";
import { CapabilityError, rethrowHost } from "./error.js";

/**
 * Why a run operation was refused — the host's `run-error`, every case kept: `access-denied`,
 * `not-found`, `terminal` and `cancelled` (the STOP signals), `invalid`, `backend`.
 */
export type RunErrorKind = "access-denied" | "not-found" | "terminal" | "cancelled" | "invalid" | "backend";

/** A failed run operation. */
export class RunError extends CapabilityError<RunErrorKind> {
  constructor(kind: RunErrorKind, detail = "", context?: string) {
    super("run", kind, detail, context);
    this.name = "RunError";
  }

  /** Whether this is a STOP signal for an emitter (`terminal` / `cancelled`), not a failure. */
  get isStop(): boolean {
    return this.kind === "terminal" || this.kind === "cancelled";
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new RunError(kind as RunErrorKind, detail, context), "backend");
}

/** An event kind; `progress` is the only non-terminal one. */
export type EventKind = "progress" | "result" | "error" | "end" | "cancelled";

/** A run's lifecycle status. */
export type Status = "active" | "ended" | "errored" | "cancelled";

/** One run event. */
export class RunEvent {
  constructor(
    /** The run. */
    readonly runId: string,
    /** The monotonic per-run cursor (resume after it). */
    readonly seq: bigint,
    /** The kind. */
    readonly kind: EventKind,
    /** When the host appended it. */
    readonly timestamp: Date,
    /** The emitter's payload (JSON bytes). */
    readonly payload: Uint8Array,
  ) {}

  /** Whether this event concludes the run. */
  get terminal(): boolean {
    return this.kind !== "progress";
  }

  /** The payload parsed as JSON. */
  json<T = unknown>(): T {
    return JSON.parse(new TextDecoder().decode(this.payload)) as T;
  }
}

/** A handle to a run (by id). */
export class Run {
  /** The run id (hand it to the watchers). */
  readonly id: string;

  constructor(id: string) {
    this.id = id;
  }

  /** Emit an event of `kind` with a JSON payload; the host-assigned `seq`. */
  emit(kind: EventKind, value: unknown): bigint {
    try {
      return hostEmit(this.id, kind, new TextEncoder().encode(JSON.stringify(value ?? null)));
    } catch (e) {
      fail(e, `emit ${kind}`);
    }
  }

  /** Report progress (non-terminal). */
  progress(value: unknown): bigint {
    return this.emit("progress", value);
  }

  /** Conclude with a result. */
  result(value: unknown): bigint {
    return this.emit("result", value);
  }

  /** Conclude with an error. */
  fail(value: unknown): bigint {
    return this.emit("error", value);
  }

  /** Conclude without a result. */
  end(): bigint {
    return this.emit("end", null);
  }

  /** Cancel the run (idempotent). */
  cancel(): void {
    try {
      hostCancel(this.id);
    } catch (e) {
      fail(e, "cancel");
    }
  }

  /** The run's current status. */
  status(): Status {
    try {
      return hostStatus(this.id);
    } catch (e) {
      fail(e, "status");
    }
  }
}

/** Create a new run fenced to this invocation's tenant and project. */
export function create(): Run {
  try {
    return new Run(hostCreate());
  } catch (e) {
    fail(e, "create");
  }
}

/** A handle to the run `id` (no host call; a wrong or foreign id is `not-found` on use). */
export function open(id: string): Run {
  return new Run(id);
}

/** An attach stream: iterate it for the events in `seq` order (it blocks for each next one). */
export class Attach implements Iterable<RunEvent> {
  #s: RunStream | undefined;

  /** @internal */
  constructor(s: RunStream) {
    this.#s = s;
  }

  /** The next event, `undefined` after the terminal one. */
  next(): RunEvent | undefined {
    const s = this.#s;
    if (!s) return undefined;
    try {
      const e = s.next();
      if (e === undefined || e === null) {
        this.#s = undefined;
        return undefined;
      }
      return new RunEvent(e.runId, e.seq, e.kind, new Date(Number(e.timestampMs)), e.payload);
    } catch (err) {
      this.#s = undefined;
      fail(err, "attach.next");
    }
  }

  *[Symbol.iterator](): Iterator<RunEvent> {
    for (let e = this.next(); e !== undefined; e = this.next()) yield e;
  }
}

/** Attach to the run `id`, resuming strictly after `after` (default: from the first event). */
export function attach(id: string, after?: bigint | number): Attach {
  try {
    return new Attach(hostAttach(id, after === undefined ? undefined : BigInt(after)));
  } catch (e) {
    fail(e, "attach");
  }
}
