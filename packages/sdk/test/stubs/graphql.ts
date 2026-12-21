import { host } from "./host.js";
const empty = new TextEncoder().encode('{"data":null}');
export const run = (r: unknown): Uint8Array => host.call("graphql", "run", [r], empty);
export const runPersisted = (h: string, v: string, a: string | undefined): Uint8Array =>
  host.call("graphql", "run-persisted", [h, v, a], empty);
