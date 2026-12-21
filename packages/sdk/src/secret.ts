// `@boatramp/sdk/secret` — values that must never leak: a secret read from the host, a credential
// you hand it, a token you mint. A `Secret` prints as `[redacted]` (toString, toJSON, Node's
// inspect) and is read only through an explicit `expose()` / `exposeText()`; `wipe()` overwrites
// its bytes (JavaScript cannot guarantee a string copy is gone — keep secrets as bytes, and wipe).

const INSPECT = Symbol.for("nodejs.util.inspect.custom");

/** A secret value. */
export class Secret {
  #bytes: Uint8Array;

  constructor(value: Uint8Array | string) {
    this.#bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  }

  /** The secret bytes. Every read of a secret goes through this call. */
  expose(): Uint8Array {
    return this.#bytes;
  }

  /** The secret as UTF-8 text. */
  exposeText(): string {
    return new TextDecoder().decode(this.#bytes);
  }

  /** The length in bytes. */
  get length(): number {
    return this.#bytes.length;
  }

  /** Overwrite the bytes with zeros (the value is empty afterwards). */
  wipe(): void {
    this.#bytes.fill(0);
    this.#bytes = new Uint8Array();
  }

  toString(): string {
    return "[redacted]";
  }

  toJSON(): string {
    return "[redacted]";
  }

  [INSPECT](): string {
    return "Secret([redacted])";
  }
}
