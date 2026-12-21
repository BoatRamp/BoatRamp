import { host } from "./host.js";
export function currentPrincipal() {
  host.record("tenancy", "current-principal", []);
  return host.principal;
}
export function currentPrincipalIssuer() {
  host.record("tenancy", "current-principal-issuer", []);
  return host.principalIssuer;
}
export const presentToken = (token: string): void => host.call("tenancy", "present-token", [token]);
