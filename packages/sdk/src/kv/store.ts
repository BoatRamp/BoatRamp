// The bucket operations of `@boatramp/sdk/kv` (`wasi:keyvalue/store`).

import { type Bucket as HostBucket, open as hostOpen } from "wasi:keyvalue/store@0.2.0-draft";
import { CapabilityError, rethrowHost } from "../error.js";

/**
 * Why a key/value operation failed — the `wasi:keyvalue` `error`, every case kept:
 * `no-such-store`, `access-denied` (not granted), `other` (`detail` says why).
 */
export type KvErrorKind = "no-such-store" | "access-denied" | "other";

/** A failed `kv` call. */
export class KvError extends CapabilityError<KvErrorKind> {
  constructor(kind: KvErrorKind, detail = "", context?: string) {
    super("kv", kind, detail, context);
    this.name = "KvError";
  }
}

/** @internal */
export function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new KvError(kind as KvErrorKind, detail, context), "other");
}

const enc = /* @__PURE__ */ new TextEncoder();
const dec = /* @__PURE__ */ new TextDecoder("utf-8", { fatal: true });
/** @internal */
export const bytes = (v: Uint8Array | string): Uint8Array => (typeof v === "string" ? enc.encode(v) : v);

/** One page of keys and the cursor to resume after (`undefined` once exhausted). */
export interface KeyPage {
  keys: string[];
  cursor: bigint | undefined;
}

/** An open bucket. */
export class Bucket {
  readonly #b: HostBucket;
  /** The bucket name this handle was opened with (`""` = the default). */
  readonly name: string;

  /** @internal */
  constructor(b: HostBucket, name: string) {
    this.#b = b;
    this.name = name;
  }

  /** The value under `key` (`undefined` when absent). */
  get(key: string): Uint8Array | undefined {
    try {
      return this.#b.get(key);
    } catch (e) {
      fail(e, `get ${JSON.stringify(key)}`);
    }
  }

  /** The value under `key` as UTF-8 text. */
  getText(key: string): string | undefined {
    const v = this.get(key);
    return v === undefined ? undefined : dec.decode(v);
  }

  /** The value under `key` parsed as JSON. */
  getJson<T = unknown>(key: string): T | undefined {
    const t = this.getText(key);
    return t === undefined ? undefined : (JSON.parse(t) as T);
  }

  /** Set `key` (a string is stored as UTF-8). */
  set(key: string, value: Uint8Array | string): void {
    try {
      this.#b.set(key, bytes(value));
    } catch (e) {
      fail(e, `set ${JSON.stringify(key)}`);
    }
  }

  /** Set `key` to `value` serialized as JSON. */
  setJson(key: string, value: unknown): void {
    this.set(key, JSON.stringify(value));
  }

  /** Delete `key` (absent is not an error). */
  delete(key: string): void {
    try {
      this.#b.delete(key);
    } catch (e) {
      fail(e, `delete ${JSON.stringify(key)}`);
    }
  }

  /** Whether `key` exists. */
  exists(key: string): boolean {
    try {
      return this.#b.exists(key);
    } catch (e) {
      fail(e, `exists ${JSON.stringify(key)}`);
    }
  }

  /** One page of keys, resuming after `cursor` (`undefined` = from the start). */
  listKeys(cursor?: bigint): KeyPage {
    try {
      const r = this.#b.listKeys(cursor);
      return { keys: r.keys, cursor: r.cursor };
    } catch (e) {
      fail(e, "list-keys");
    }
  }

  /** Every key (pages through `listKeys` until exhausted). */
  keys(): string[] {
    const out: string[] = [];
    let cursor: bigint | undefined;
    for (;;) {
      const page = this.listKeys(cursor);
      out.push(...page.keys);
      if (page.cursor === undefined || page.cursor === cursor) return out;
      cursor = page.cursor;
    }
  }

  /** @internal The host bucket (for the standalone atomic / batch functions). */
  get host(): HostBucket {
    return this.#b;
  }
}

/** Open the bucket bound under `name` (`""`, the default, is the component's default bucket). */
export function open(name = ""): Bucket {
  try {
    return new Bucket(hostOpen(name), name);
  } catch (e) {
    fail(e, `open ${JSON.stringify(name)}`);
  }
}

