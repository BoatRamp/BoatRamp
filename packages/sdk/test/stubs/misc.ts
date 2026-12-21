// dns-resolve, dns-publish, tenant-secrets, sealed-state, capability-minter, blob-upload,
// egress-register, admin.
import { host } from "./host.js";
export const resolveMx = (d: string) => host.call("dns", "resolve-mx", [d], [] as unknown[]);
export const resolveAddr = (h: string) => host.call("dns", "resolve-addr", [h], [] as string[]);
export const resolveTxt = (n: string) => host.call("dns", "resolve-txt", [n], [] as string[]);
export const upsert = (r: unknown): void => host.call("dns-publish", "upsert", [r]);
export const upsertSet = (r: unknown): void => host.call("dns-publish", "upsert-set", [r]);
export const registerZoneCredential = (z: string, p: string, c: unknown): void =>
  host.call("dns-publish", "register", [z, p, c]);
export const unregisterZoneCredential = (z: string): void => host.call("dns-publish", "unregister", [z]);
export const get = (n: string): Uint8Array | undefined => host.call("secrets", "get", [n]);
export const set = (n: string, v: Uint8Array) =>
  host.call("secrets", "set", [n, new TextDecoder().decode(v)], { name: n, createdAt: 1n, updatedAt: 2n, revision: 1 });
export const list = () => host.call("secrets", "list", [], []);
export const mint = (r: unknown): unknown => host.call("mint", "mint", [r], "minted-token");
export const setEgress = (h: string[]): void => host.call("egress", "set-egress", [h]);
export const domainAdd = (s: string, h: string, m: string) =>
  host.call("admin", "domain-add", [s, h, m], { host: h, method: m, token: "tok" });
export const domainVerify = (s: string, h: string) => host.call("admin", "domain-verify", [s, h], true);
export const domainRemove = (s: string, h: string): void => host.call("admin", "domain-remove", [s, h]);
export const domainList = (s: string) => host.call("admin", "domain-list", [s], [] as string[]);
export const emailSet = (n: string, p: unknown): void => host.call("admin", "email-set", [n, p]);
export const emailDelete = (n: string): void => host.call("admin", "email-delete", [n]);
export const emailList = () => host.call("admin", "email-list", [], [] as string[]);
export const siteConfigGet = (s: string) => host.call("admin", "site-config-get", [s], "{}");
export const siteConfigPut = (s: string, c: string): void => host.call("admin", "site-config-put", [s, c]);
export const secretSet = (n: string, v: string): void => host.call("admin", "secret-set", [n, v]);
export const secretDelete = (n: string): void => host.call("admin", "secret-delete", [n]);
export const secretList = () => host.call("admin", "secret-list", [], [] as string[]);
function del(x: unknown): unknown {
  return host.call("del", "delete", [x], true);
}
export { del as delete };
