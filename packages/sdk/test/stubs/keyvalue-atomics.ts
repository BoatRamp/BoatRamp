import { host } from "./host.js";
import type { Bucket } from "./keyvalue-store.js";
export const increment = (b: Bucket, key: string, delta: bigint): bigint =>
  host.call("kv", "increment", [b.name, key, delta], delta);
