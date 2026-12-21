import { host } from "./host.js";
export const get = (topic: string) =>
  host.call("messaging-stats", "get", [topic], { deadLetterCount: 0n, backlog: 0n, inFlight: 0n });
export const groups = (topic: string) => host.call("messaging-stats", "groups", [topic], []);
