import { host } from "./host.js";
export const publish = (t: string, d: Uint8Array): void => host.call("messaging", "publish", [t, d]);
export const publishBatch = (m: { topic: string; data: Uint8Array }[]): void => host.call("messaging", "publish-batch", [m]);
export const publishDelayed = (t: string, d: Uint8Array, ms: bigint): void =>
  host.call("messaging", "publish-delayed", [t, d, ms]);
export const publishWithTtl = (t: string, d: Uint8Array, ms: bigint): void =>
  host.call("messaging", "publish-with-ttl", [t, d, ms]);
export const publishEphemeral = (t: string, d: Uint8Array): number =>
  host.call("messaging", "publish-ephemeral", [t, d], 0);
export const publishWithPriority = (t: string, d: Uint8Array, p: number): void =>
  host.call("messaging", "publish-with-priority", [t, d, p]);
