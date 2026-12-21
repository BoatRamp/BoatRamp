// `kv.increment` — the atomic counter (`wasi:keyvalue/atomics`), in its own module so a component
// that never increments does not import the interface.

import { increment as hostIncrement } from "wasi:keyvalue/atomics@0.2.0-draft";
import { type Bucket, fail } from "./store.js";

/**
 * Atomically add `delta` (default 1) to the counter under `key` in `bucket`; the new value, as a
 * `bigint` (the counter is a 64-bit unsigned integer — a `number` would round past 2^53).
 */
export function increment(bucket: Bucket, key: string, delta: number | bigint = 1): bigint {
  try {
    return hostIncrement(bucket.host, key, BigInt(delta));
  } catch (e) {
    fail(e, `increment ${JSON.stringify(key)}`);
  }
}
