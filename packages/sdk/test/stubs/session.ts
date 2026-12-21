import { host } from "./host.js";
export const send = (p: Uint8Array): bigint => host.call("session", "send", [new TextDecoder().decode(p)], 1n);
export const checkpoint = (s: Uint8Array): void => host.call("session", "checkpoint", [s]);
export const close = (r: string): void => host.call("session", "close", [r]);
export const promoteConnection = (h: string, p: number, tls: string, sni: string | undefined, pre: Uint8Array): void =>
  host.call("session", "promote", [h, p, tls, sni, new TextDecoder().decode(pre)]);
