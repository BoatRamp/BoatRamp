// `@boatramp/sdk/io` — byte streams (`wasi:io/streams`) the TCP entry point and dials hand you.
// `read` blocks until bytes are available and answers `undefined` once the peer closed its side;
// `write` blocks until the bytes are flushed. The host's pollables stay internal.

/** The component-binding shape of a `wasi:io` input stream (what the host hands the SDK). */
export interface HostInput {
  blockingRead(len: bigint): Uint8Array;
}
/** The component-binding shape of a `wasi:io` output stream (what the host hands the SDK). */
export interface HostOutput {
  blockingWriteAndFlush(contents: Uint8Array): void;
}

function streamError(e: unknown): { closed: boolean; message: string } {
  const p = (e && typeof e === "object" && "payload" in e ? (e as { payload: unknown }).payload : undefined) as
    | { tag?: string; val?: { toDebugString?: () => string } }
    | undefined;
  if (p?.tag === "closed") return { closed: true, message: "closed" };
  if (p?.tag === "last-operation-failed") {
    return { closed: false, message: p.val?.toDebugString?.() ?? "the stream operation failed" };
  }
  return { closed: false, message: e instanceof Error ? e.message : String(e) };
}

/** The read half of a byte stream. */
export class InputStream {
  #s: HostInput | undefined;
  #detached: string | undefined;

  /** @internal */
  constructor(s: HostInput) {
    this.#s = s;
  }

  /** @internal Make this stream unusable (every later read throws `reason`). */
  detach(reason: string): void {
    this.#s = undefined;
    this.#detached = reason;
  }

  /** The next chunk of at most `max` bytes, blocking until one is available; `undefined` at EOF. */
  read(max = 64 * 1024): Uint8Array | undefined {
    const n = Number.isFinite(max) ? Math.max(1, Math.min(Math.trunc(max), 64 * 1024)) : 64 * 1024;
    for (;;) {
      if (this.#detached !== undefined) throw new Error(this.#detached);
      const s = this.#s;
      if (!s) return undefined;
      try {
        const chunk = s.blockingRead(BigInt(n));
        if (chunk.length === 0) continue; // a spurious wake-up, not EOF
        return chunk;
      } catch (e) {
        this.#s = undefined;
        const err = streamError(e);
        if (err.closed) return undefined;
        throw new Error(`read failed: ${err.message}`);
      }
    }
  }

  /** Iterate the chunks until EOF. */
  *[Symbol.iterator](): Iterator<Uint8Array> {
    for (let c = this.read(); c !== undefined; c = this.read()) yield c;
  }
}

/** The write half of a byte stream. */
export class OutputStream {
  #s: HostOutput | undefined;
  #detached: string | undefined;

  /** @internal */
  constructor(s: HostOutput) {
    this.#s = s;
  }

  /** @internal Make this stream unusable (every later write throws `reason`). */
  detach(reason: string): void {
    this.#s = undefined;
    this.#detached = reason;
  }

  /** Write (and flush) all of `bytes` (a string is written as UTF-8). Throws once the peer closed. */
  write(bytes: Uint8Array | string): void {
    if (this.#detached !== undefined) throw new Error(this.#detached);
    const s = this.#s;
    if (!s) throw new Error("the stream is closed");
    const b = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
    for (let at = 0; at < b.length; at += 4096) {
      try {
        s.blockingWriteAndFlush(b.subarray(at, Math.min(at + 4096, b.length)));
      } catch (e) {
        this.#s = undefined;
        const err = streamError(e);
        throw new Error(err.closed ? "the peer closed the stream" : `write failed: ${err.message}`);
      }
    }
  }
}
