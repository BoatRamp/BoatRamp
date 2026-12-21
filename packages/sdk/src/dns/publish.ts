// `dns.publish` — write records through a host-held provider credential
// (`boatramp:handlers/dns-publish`). Every write is checked host-side against the component's
// writable-zone allowlist, the record guardrail (no apex NS; supported types; well-formed data)
// and a per-invocation budget. Provider-managed types (SOA, the apex NS set, DNSSEC) are not
// representable.

import {
  delete as hostDelete,
  registerZoneCredential as hostRegister,
  unregisterZoneCredential as hostUnregister,
  upsert as hostUpsert,
  upsertSet as hostUpsertSet,
} from "boatramp:handlers/dns-publish";
import { CapabilityError, rethrowHost } from "../error.js";
import type { Secret } from "../secret.js";

/** Why a write was refused — the host's `publish-error`, every case kept. */
export type PublishErrorKind =
  | "access-denied"
  | "not-authorized"
  | "unsupported"
  | "apex-refused"
  | "invalid-record"
  | "rate-limited"
  | "backend";

/** A refused write. */
export class PublishError extends CapabilityError<PublishErrorKind> {
  constructor(kind: PublishErrorKind, detail = "", context?: string) {
    super("dns-publish", kind, detail, context);
    this.name = "PublishError";
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new PublishError(kind as PublishErrorKind, detail, context), "backend");
}

/** A record's data. */
export type Rdata =
  | { type: "A"; ip: string }
  | { type: "AAAA"; ip: string }
  | { type: "CNAME"; target: string }
  | { type: "TXT"; texts: string[] }
  | { type: "MX"; preference: number; exchange: string }
  | { type: "SRV"; priority: number; weight: number; port: number; target: string }
  | { type: "CAA"; flags: number; tag: "issue" | "issue-wild" | "iodef"; value: string }
  | { type: "HTTPS" | "SVCB"; priority: number; target: string; params: [string, string][] }
  | { type: "NS"; target: string }
  | { type: "PTR"; target: string }
  | { type: "TLSA"; usage: number; selector: number; matching: number; data: string };

/** One record (TTL default 300). */
export interface Record {
  name: string;
  ttl?: number;
  data: Rdata;
}

/** An `A` record. */
export const a = (name: string, ip: string, ttl = 300): Record => ({ name, ttl, data: { type: "A", ip } });
/** An `MX` record. */
export const mx = (name: string, preference: number, exchange: string, ttl = 300): Record => ({
  name,
  ttl,
  data: { type: "MX", preference, exchange },
});
/** An `NS` delegation. */
export const ns = (name: string, target: string, ttl = 300): Record => ({ name, ttl, data: { type: "NS", target } });
/** A `TXT` record. */
export const txt = (name: string, text: string, ttl = 300): Record => ({ name, ttl, data: { type: "TXT", texts: [text] } });

type DnsRecord = import("boatramp:handlers/dns-publish").DnsRecord;

function wireData(d: Rdata): DnsRecord["data"] {
  switch (d.type) {
    case "A":
      return { tag: "a", val: d.ip };
    case "AAAA":
      return { tag: "aaaa", val: d.ip };
    case "CNAME":
      return { tag: "cname", val: d.target };
    case "TXT":
      return { tag: "txt", val: d.texts };
    case "MX":
      return { tag: "mx", val: { preference: d.preference, exchange: d.exchange } };
    case "SRV":
      return { tag: "srv", val: { priority: d.priority, weight: d.weight, port: d.port, target: d.target } };
    case "CAA":
      return { tag: "caa", val: { flags: d.flags, tag: d.tag, value: d.value } };
    case "HTTPS":
      return { tag: "https", val: svcb(d) };
    case "SVCB":
      return { tag: "svcb", val: svcb(d) };
    case "NS":
      return { tag: "ns", val: d.target };
    case "PTR":
      return { tag: "ptr", val: d.target };
    case "TLSA":
      return { tag: "tlsa", val: { usage: d.usage, selector: d.selector, matching: d.matching, data: d.data } };
  }
}

function svcb(d: { priority: number; target: string; params: [string, string][] }) {
  return { priority: d.priority, target: d.target, params: d.params.map(([key, value]) => ({ key, value })) };
}

/** @internal */
export function wire(r: Record): DnsRecord {
  return { name: r.name, ttl: r.ttl ?? 300, data: wireData(r.data) };
}

/** Create or replace one record (idempotent). */
export function upsert(r: Record): void {
  try {
    hostUpsert(wire(r));
  } catch (e) {
    fail(e, `upsert ${r.name}`);
  }
}

/** Remove one record (absent is success). */
function del(r: Record): void {
  try {
    hostDelete(wire(r));
  } catch (e) {
    fail(e, `delete ${r.name}`);
  }
}

/** Upsert a whole set — validated as a whole before any write. */
export function upsertSet(records: readonly Record[]): void {
  try {
    hostUpsertSet(records.map(wire));
  } catch (e) {
    fail(e, "upsert-set");
  }
}

/** A DNS provider. */
export type Provider =
  | "cloudflare"
  | "route53"
  | "oci"
  | "akamai"
  | "dnsimple"
  | "gcp"
  | "azure"
  | "digitalocean"
  | "hetzner"
  | "ns1";

/**
 * Register this tenant's OWN provider credential for `zoneRoot` (`[field, Secret]` pairs). The host
 * validates, seals and keys it to THIS invocation's resolved project and tenant; no value is ever
 * returned or logged.
 */
export function registerZoneCredential(zoneRoot: string, provider: Provider, credential: readonly (readonly [string, Secret])[]): void {
  try {
    hostRegister(
      zoneRoot,
      provider,
      credential.map(([name, value]) => ({ name, value: value.exposeText() })),
    );
  } catch (e) {
    fail(e, `register ${zoneRoot}`);
  }
}

/** Remove this tenant's registered credential for `zoneRoot` (idempotent). */
export function unregisterZoneCredential(zoneRoot: string): void {
  try {
    hostUnregister(zoneRoot);
  } catch (e) {
    fail(e, `unregister ${zoneRoot}`);
  }
}

export { del as delete };
