// `@boatramp/sdk/invoke` — call a sibling function in-process (`boatramp:handlers/invoke`), the
// same way the platform invokes it from outside: an HTTP-shaped request in, a response out, no
// network hop. The host decides WHICH functions are callable (the `invoke_targets` allowlist) and
// caps the call depth.
//
//   import * as invoke from "@boatramp/sdk/invoke";
//   const greeting = invoke.get("greeter", "/hello").text();

import { invoke as hostInvoke, invokeStreaming as hostInvokeStreaming } from "boatramp:handlers/invoke";
import type { IncomingResponse } from "boatramp:handlers/invoke";
import { CapabilityError, rethrowHost } from "./error.js";

/**
 * Why an invoke failed — the host's `invoke-types.error`, every case kept: `access-denied`,
 * `target-not-allowed`, `not-found`, `loop-detected`, `failed` (the callee trapped, timed out, …).
 */
export type InvokeErrorKind = "access-denied" | "target-not-allowed" | "not-found" | "loop-detected" | "failed";

/** A failed invoke. */
export class InvokeError extends CapabilityError<InvokeErrorKind> {
  constructor(kind: InvokeErrorKind, detail = "", context?: string) {
    super("invoke", kind, detail, context);
    this.name = "InvokeError";
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new InvokeError(kind as InvokeErrorKind, detail, context));
}

/** A call: method (default `GET`), path (default `/`), headers, body. */
export interface Call {
  method?: string;
  path?: string;
  /** Headers, passed verbatim (`x-boatramp-*` authority headers are host-owned and stripped). */
  headers?: Record<string, string> | readonly (readonly [string, string | Uint8Array])[];
  /** The body (a string is sent as UTF-8). */
  body?: Uint8Array | string;
  /** A JSON body (sets `content-type: application/json`). */
  json?: unknown;
}

const enc = /* @__PURE__ */ new TextEncoder();

function request(call: Call): { method: string; path: string; headers: { name: string; value: Uint8Array }[]; body: Uint8Array } {
  const pairs: [string, string | Uint8Array][] = Array.isArray(call.headers)
    ? call.headers.map(([k, v]) => [k, v] as [string, string | Uint8Array])
    : Object.entries((call.headers ?? {}) as Record<string, string>);
  let body = typeof call.body === "string" ? enc.encode(call.body) : (call.body ?? new Uint8Array());
  if (call.json !== undefined) {
    if (!pairs.some(([k]) => k.toLowerCase() === "content-type")) pairs.push(["content-type", "application/json"]);
    body = enc.encode(JSON.stringify(call.json));
  }
  return {
    method: call.method ?? "GET",
    path: call.path ?? "/",
    headers: pairs.map(([name, value]) => ({ name, value: typeof value === "string" ? enc.encode(value) : value })),
    body,
  };
}

/** The callee's buffered response. */
export class Reply {
  readonly status: number;
  readonly headers: readonly (readonly [string, Uint8Array])[];
  readonly body: Uint8Array;

  constructor(status: number, headers: readonly (readonly [string, Uint8Array])[], body: Uint8Array) {
    this.status = status;
    this.headers = headers;
    this.body = body;
  }

  /** Whether the status is 2xx. */
  get ok(): boolean {
    return this.status >= 200 && this.status < 300;
  }

  /** The first value of header `name` (case-insensitive) as text. */
  header(name: string): string | undefined {
    const n = name.toLowerCase();
    const v = this.headers.find(([k]) => k.toLowerCase() === n)?.[1];
    return v === undefined ? undefined : new TextDecoder().decode(v);
  }

  /** The body as UTF-8 text. */
  text(): string {
    return new TextDecoder().decode(this.body);
  }

  /** The body parsed as JSON. */
  json<T = unknown>(): T {
    return JSON.parse(this.text()) as T;
  }
}

/** Call `target`; the whole (buffered) response. */
export function invoke(target: string, call: Call = {}): Reply {
  try {
    const r = hostInvoke(target, request(call));
    return new Reply(r.status, r.headers.map((h) => [h.name, h.value] as const), r.body);
  } catch (e) {
    fail(e, `${JSON.stringify(target)}`);
  }
}

/** `GET path` on `target`. */
export function get(target: string, path = "/"): Reply {
  return invoke(target, { path });
}

/** A streamed reply: status and headers now, the body read in chunks. */
export class StreamingReply {
  readonly status: number;
  readonly headers: readonly (readonly [string, Uint8Array])[];
  readonly #r: IncomingResponse;
  #done = false;

  /** @internal */
  constructor(r: IncomingResponse) {
    this.#r = r;
    this.status = r.status();
    this.headers = r.headers().map((h) => [h.name, h.value] as const);
  }

  /** The next chunk of up to `max` bytes; `undefined` at the end of the body. */
  read(max = 64 * 1024): Uint8Array | undefined {
    if (this.#done) return undefined;
    try {
      const chunk = this.#r.read(BigInt(max));
      if (chunk.length === 0) {
        this.#done = true;
        return undefined;
      }
      return chunk;
    } catch (e) {
      this.#done = true;
      fail(e, "read");
    }
  }

  /** Iterate the body's chunks. */
  *[Symbol.iterator](): Iterator<Uint8Array> {
    for (let c = this.read(); c !== undefined; c = this.read()) yield c;
  }
}

/** Call `target`; the body streams (never buffered whole in host memory). */
export function invokeStreaming(target: string, call: Call = {}): StreamingReply {
  try {
    return new StreamingReply(hostInvokeStreaming(target, request(call)));
  } catch (e) {
    fail(e, `${JSON.stringify(target)}`);
  }
}
