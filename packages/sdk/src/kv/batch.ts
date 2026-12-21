// `kv.getMany` / `setMany` / `deleteMany` — the batch operations (`wasi:keyvalue/batch`), in their
// own module so a component that never batches does not import the interface.

import {
  deleteMany as hostDeleteMany,
  getMany as hostGetMany,
  setMany as hostSetMany,
} from "wasi:keyvalue/batch@0.2.0-draft";
import { type Bucket, bytes, fail } from "./store.js";

/** Several values of `bucket` at once, in `keys` order (`undefined` for an absent key). */
export function getMany(bucket: Bucket, keys: readonly string[]): (Uint8Array | undefined)[] {
  try {
    return hostGetMany(bucket.host, [...keys]).map((e) => e?.[1]);
  } catch (e) {
    fail(e, "get-many");
  }
}

/** Set several keys of `bucket` at once (a string is stored as UTF-8). */
export function setMany(bucket: Bucket, entries: Iterable<readonly [string, Uint8Array | string]>): void {
  try {
    hostSetMany(bucket.host, [...entries].map(([k, v]) => [k, bytes(v)] as [string, Uint8Array]));
  } catch (e) {
    fail(e, "set-many");
  }
}

/** Delete several keys of `bucket` at once. */
export function deleteMany(bucket: Bucket, keys: readonly string[]): void {
  try {
    hostDeleteMany(bucket.host, [...keys]);
  } catch (e) {
    fail(e, "delete-many");
  }
}
