import { host } from "./host.js";
export function get(): [string, string][] {
  host.record("target-context", "get", []);
  return host.target;
}
