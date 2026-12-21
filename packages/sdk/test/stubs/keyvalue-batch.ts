import { host } from "./host.js";
import type { Bucket } from "./keyvalue-store.js";
export const getMany = (b: Bucket, keys: string[]): ([string, Uint8Array] | undefined)[] =>
  host.call("kv", "get-many", [b.name, keys], keys.map(() => undefined));
export const setMany = (b: Bucket, kv: [string, Uint8Array][]): void => host.call("kv", "set-many", [b.name, kv]);
export const deleteMany = (b: Bucket, keys: string[]): void => host.call("kv", "delete-many", [b.name, keys]);
