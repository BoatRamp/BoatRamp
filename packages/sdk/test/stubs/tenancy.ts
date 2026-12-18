import { host } from "./host.js";
export function currentPrincipal() {
  host.record("tenancy", "current-principal", []);
  return host.principal;
}
