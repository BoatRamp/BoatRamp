// `kv.increment` — the atomic counter (`wasi:keyvalue/atomics`), in its own module so a component
// that never increments does not import the interface.

import { increment as hostIncrement } from "wasi:keyvalue/atomics@0.2.0-draft";
import { type Bucket, fail } from "./store.js";

/** Atomically add `delta` (default 1) to the counter under `key` in `bucket`; the new value. */
export function increment(bucket: Bucket, key: string, delta: number | bigint = 1): number {
  try {
    return Number(hostIncrement(bucket.host, key, BigInt(delta)));
  } catch (e) {
    fail(e, `increment ${JSON.stringify(key)}`);
  }
}
