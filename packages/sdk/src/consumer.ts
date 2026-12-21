// Messaging consumers: `consumer({ topic }, fn)` registers `fn` the moment its module is evaluated
// (like `handler(...)`). A component that registers one exposes the
// `boatramp:handlers/messaging-handler` entry point — `boatramp function build` writes that export
// into the component's world only then — and the host calls it once per delivered message.
//
// Dispatch (parity with the Rust SDK's `#[consumer]`): the most specific matching topic pattern
// wins (route globs: `:name` and `*` one segment, `**` the rest); a consumer without `topic`
// receives what no pattern claims. No match, two equally specific matches, or two topic-less
// consumers is an error, so the delivery is redelivered (and eventually dead-lettered) — never
// silently acked. A consumer is SYNCHRONOUS: returning normally acks, throwing redelivers.

import { compareSpecificity, Pattern } from "./router.js";

/** One delivered message, as a consumer receives it. */
export class Delivered {
  /** The (guest-relative) topic it was published to. */
  readonly topic: string;
  /** The payload. */
  readonly data: Uint8Array;

  constructor(topic: string, data: Uint8Array | string) {
    this.topic = topic;
    this.data = typeof data === "string" ? new TextEncoder().encode(data) : data;
  }

  /** The payload as UTF-8 text. */
  text(): string {
    return new TextDecoder("utf-8", { fatal: true }).decode(this.data);
  }

  /** The payload parsed as JSON. */
  json<T = unknown>(): T {
    return JSON.parse(this.text()) as T;
  }
}

/** A consumer body: return to ack, throw to redeliver. */
export type ConsumerFn = (msg: Delivered) => void;

/** What `consumer(...)` declares. */
export interface ConsumerOptions {
  /** A topic pattern (route globs); absent: every delivery no pattern claims. */
  topic?: string;
  /** A name for the route table (default: derived by the build from the declaration). */
  name?: string;
}

/** A registered consumer. */
export interface ConsumerDef {
  readonly topic: string | undefined;
  readonly name: string | undefined;
  /** @internal Where `consumer(...)` was called (build-time probe only). */
  readonly site: string | undefined;
  /** @internal */
  readonly fn: ConsumerFn;
  /** @internal */
  readonly pattern: Pattern | undefined;
}

const registry: ConsumerDef[] = [];
let sealed = false;
const PROBE = Symbol.for("boatramp.sdk.probe");

function callSite(): string | undefined {
  if (!(globalThis as Record<symbol, unknown>)[PROBE]) return undefined;
  const holder: { stack?: string } = {};
  (Error as unknown as { captureStackTrace?: (o: object, f: Function) => void }).captureStackTrace?.(
    holder,
    consumer,
  );
  return (holder.stack ?? "").split("\n")[1]?.trim();
}

/**
 * Declare (and register) a messaging consumer. Call it at module top level: it registers when the
 * module is evaluated. Returns the definition (handy for tests: `deliver` a message to it).
 */
export function consumer(opts: ConsumerOptions, fn: ConsumerFn): ConsumerDef;
/** Declare a consumer of every delivery no topic pattern claims. */
export function consumer(fn: ConsumerFn): ConsumerDef;
export function consumer(a: ConsumerOptions | ConsumerFn, b?: ConsumerFn): ConsumerDef {
  const [opts, fn] = typeof a === "function" ? [{}, a] : [a, b];
  if (typeof fn !== "function") throw new Error("consumer(opts, fn): fn is the consumer body");
  // An async consumer would ack (or fail) when the call returns, not when its work settles — and
  // its side effects before the first `await` would re-run on every redelivery. Refused here, so
  // the build (whose probe evaluates every registration) fails too.
  if ((fn as { constructor?: { name?: string } }).constructor?.name === "AsyncFunction") {
    throw new Error(
      "consumer(...): a consumer is synchronous — an async function would be acked before its work settles; use the synchronous host APIs",
    );
  }
  if (sealed) {
    throw new Error("consumer(...) after the component started consuming: declare every consumer at module top level");
  }
  if (opts.topic !== undefined && opts.topic.trim() === "") throw new Error("consumer: an empty `topic`");
  const def: ConsumerDef = Object.freeze({
    topic: opts.topic,
    name: opts.name,
    site: callSite(),
    fn,
    pattern: opts.topic === undefined ? undefined : Pattern.compile(opts.topic),
  });
  registry.push(def);
  return def;
}

/** Every registered consumer, in registration order (a frozen snapshot). */
export function registeredConsumers(): readonly ConsumerDef[] {
  return Object.freeze([...registry]);
}

/** @internal Forget every consumer and unseal (tests). */
export function resetConsumers(): void {
  registry.length = 0;
  sealed = false;
}

/**
 * Route one delivery to `defs` (default: every registered consumer) and run it. Throws when no
 * consumer claims the topic, when the choice is ambiguous, or when the consumer throws — the
 * caller (the messaging-handler export) turns that into the host's `err`, so the message is
 * redelivered.
 */
export function deliver(msg: Delivered, defs: readonly ConsumerDef[] = registry): void {
  if (defs === registry) sealed = true;
  let best: [ConsumerDef, [number, boolean, number]] | undefined;
  let tied = false;
  let fallback: ConsumerDef | undefined;
  for (const d of defs) {
    if (!d.pattern) {
      if (fallback) throw new Error("more than one consumer(...) without a topic: give each a `topic`");
      fallback = d;
      continue;
    }
    if (!d.pattern.matches(msg.topic)) continue;
    const spec = d.pattern.specificity();
    const cmp = best ? compareSpecificity(spec, best[1]) : 1;
    if (cmp > 0) {
      best = [d, spec];
      tied = false;
    } else if (cmp === 0) {
      tied = true;
    }
  }
  if (tied) throw new Error(`two consumer(...) topic patterns match \`${msg.topic}\` equally: make one more specific`);
  const chosen = best?.[0] ?? fallback;
  if (!chosen) throw new Error(`no consumer(...) matches topic \`${msg.topic}\``);
  const r = chosen.fn(msg) as unknown;
  if (r && typeof (r as { then?: unknown }).then === "function") {
    throw new Error(
      "a consumer is synchronous: it returned a Promise (the host acks when the call returns, so it cannot wait for it)",
    );
  }
}

/** The error value the messaging-handler export returns (`messaging-types.error.other`). */
function hostErr(e: unknown): Error {
  const detail = e instanceof Error ? e.message : String(e);
  try {
    console.error(`boatramp-sdk: consumer failed: ${e instanceof Error ? (e.stack ?? e.message) : detail}`);
  } catch {
    // logging is best-effort
  }
  return Object.assign(new Error(detail), { payload: { tag: "other", val: detail } });
}

/**
 * The component's `boatramp:handlers/messaging-handler` export. `boatramp function build` exports
 * it from the entry it generates when a consumer is registered — export it yourself only for a
 * hand-rolled build.
 */
export const messagingHandler = {
  handle(msg: { topic: string; data: Uint8Array }): void {
    try {
      deliver(new Delivered(msg.topic, msg.data));
    } catch (e) {
      throw hostErr(e);
    }
  },
};
