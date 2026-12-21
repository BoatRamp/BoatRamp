// `@boatramp/sdk/session` — the current duplex session (`boatramp:handlers/session`): send frames,
// checkpoint state across re-entries, close, and promote a listener connection to a splice. These
// act on the CURRENT session only (bound host-side; there is no id to pass), so a handler cannot
// address another session — or another tenant's. Declare the handler with `session(fn)` (also
// re-exported here).
//
//   import { session } from "@boatramp/sdk";
//   import * as s from "@boatramp/sdk/session";
//   session((input) => {
//     let n = input.resumed ? new DataView(input.resumed.buffer).getUint32(0, true) : 0;
//     for (const f of input.frames) s.send(`echo#${++n}:${new TextDecoder().decode(f)}`);
//     s.checkpointJson(n);
//   });

import { checkpoint as hostCheckpoint, close as hostClose, promoteConnection, send as hostSend } from "boatramp:handlers/session";
import { CapabilityError, rethrowHost } from "./error.js";
import { Secret } from "./secret.js";

export { reenter, type SessionFn, type SessionInput, session } from "./session-entry.js";

/**
 * Why a session operation failed — the host's `session-error`, every case kept: `access-denied`,
 * `frame-too-large`, `buffer-full` (backpressure: retry after the client acks), `closed`, `other`.
 */
export type SessionErrorKind = "access-denied" | "frame-too-large" | "buffer-full" | "closed" | "other";

/** A failed session operation (thrown from the handler, it keeps its case for the host). */
export class SessionError extends CapabilityError<SessionErrorKind> {
  constructor(kind: SessionErrorKind, detail = "", context?: string) {
    super("session", kind, detail, context);
    this.name = "SessionError";
  }
}

/**
 * Why a promote failed — the host's `promote-error`, every case kept: `not-authorized`
 * (undifferentiated gate refusal), `upstream-unreachable`, `not-promotable`, `capacity`
 * (retryable), `preamble-too-large`, `other`. The session is unchanged on any error.
 */
export type PromoteErrorKind =
  | "not-authorized"
  | "upstream-unreachable"
  | "not-promotable"
  | "capacity"
  | "preamble-too-large"
  | "other";

/** A refused promote. */
export class PromoteError extends CapabilityError<PromoteErrorKind> {
  constructor(kind: PromoteErrorKind, detail = "", context?: string) {
    super("session-promote", kind, detail, context);
    this.name = "PromoteError";
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new SessionError(kind as SessionErrorKind, detail, context), "other");
}

const bytes = (v: Uint8Array | string): Uint8Array => (typeof v === "string" ? new TextEncoder().encode(v) : v);

/** Enqueue an outbound frame (a string is sent as UTF-8); its host cursor. */
export function send(frame: Uint8Array | string): bigint {
  try {
    return hostSend(bytes(frame));
  } catch (e) {
    fail(e, "send");
  }
}

/** Set the snapshot replayed as `input.resumed` on the next re-entry. */
export function checkpoint(snapshot: Uint8Array | string): void {
  try {
    hostCheckpoint(bytes(snapshot));
  } catch (e) {
    fail(e, "checkpoint");
  }
}

/** `checkpoint` a value serialized as JSON. */
export function checkpointJson(value: unknown): void {
  checkpoint(JSON.stringify(value));
}

/** The resumed checkpoint parsed as JSON (`undefined` on the first entry). */
export function resumeJson<T = unknown>(input: { resumed: Uint8Array | undefined }): T | undefined {
  return input.resumed === undefined ? undefined : (JSON.parse(new TextDecoder().decode(input.resumed)) as T);
}

/** End the session with `reason`. */
export function close(reason: string): void {
  try {
    hostClose(reason);
  } catch (e) {
    fail(e, "close");
  }
}

/**
 * A promotion of the current listener connection to a persistent splice. `tls` is REQUIRED — no
 * default: `implicit-tls` (terminated and verified strictly by the host) or `plaintext` (raw TCP;
 * the preamble and every spliced byte cross the network unencrypted — a trusted network only).
 */
export interface Promote {
  host: string;
  port: number;
  tls: "plaintext" | "implicit-tls";
  /** The SNI for an implicit-TLS upstream (default: the host name). */
  sni?: string;
  /** Bytes written to the upstream before splicing (typically a replayed `LOGIN`: pass a `Secret`). */
  preamble?: Secret | Uint8Array | string;
}

/**
 * Promote THIS listener-session connection to a persistent duplex splice — only after it is
 * authenticated. On success the handler is not re-entered again on this connection.
 */
export function promote(p: Promote): void {
  if (p.tls !== "plaintext" && p.tls !== "implicit-tls") {
    throw new TypeError('session.promote: choose `tls: "implicit-tls"` or `tls: "plaintext"` explicitly');
  }
  const pre = p.preamble instanceof Secret ? p.preamble.expose() : bytes(p.preamble ?? new Uint8Array());
  try {
    promoteConnection(p.host, p.port, p.tls, p.sni, pre);
  } catch (e) {
    rethrowHost(e, (kind, detail) => new PromoteError(kind as PromoteErrorKind, detail, "promote"), "other");
  }
}
