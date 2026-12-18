import { host } from "./host.js";
export function getEnvironment(): [string, string][] {
  host.record("environment", "get-environment", []);
  return host.env;
}
