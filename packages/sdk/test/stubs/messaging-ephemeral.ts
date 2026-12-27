import { host } from "./host.js";
export const publishEphemeral = (t: string, d: Uint8Array): number =>
  host.call("messaging", "publish-ephemeral", [t, d], 0);
