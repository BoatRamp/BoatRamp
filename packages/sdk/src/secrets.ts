// `@boatramp/sdk/secrets` — per-tenant sealed secrets (`boatramp:handlers/tenant-secrets`). Every call
// acts on secrets sealed to THIS invocation's host-resolved tenant (there is no tenant parameter); a
// handler with no single resolved tenant gets `no-resolved-tenant` from every call. Values come
// back as `Secret` (redacted when printed). Not the per-PROJECT env secrets (read those with `env`).

import { delete as hostDelete, get as hostGet, list as hostList, set as hostSet } from "boatramp:handlers/tenant-secrets";
import { CapabilityError, rethrowHost } from "./error.js";
import { Secret } from "./secret.js";

/**
 * Why a call was refused — the host's `secret-error`, every case kept: `access-denied`,
 * `no-resolved-tenant`, `not-configured`, `invalid-name`, `value-too-large`, `other`. (No
 * "not found": an unset name is `get` ⇒ `undefined`.)
 */
export type SecretErrorKind = "access-denied" | "no-resolved-tenant" | "not-configured" | "invalid-name" | "value-too-large" | "other";

/** A refused tenant-secret call. */
export class SecretError extends CapabilityError<SecretErrorKind> {
  constructor(kind: SecretErrorKind, detail = "", context?: string) {
    super("secrets", kind, detail, context);
    this.name = "SecretError";
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new SecretError(kind as SecretErrorKind, detail, context), "other");
}

/** Value-free metadata of one secret. */
export interface SecretMeta {
  name: string;
  /** First set, unix seconds. */
  createdAt: bigint;
  /** Last set, unix seconds. */
  updatedAt: bigint;
  /** Write counter. */
  revision: number;
}

/** The current tenant's secret `name` (`undefined` when unset). */
export function get(name: string): Secret | undefined {
  try {
    const v = hostGet(name);
    return v === undefined || v === null ? undefined : new Secret(v);
  } catch (e) {
    fail(e, `get ${JSON.stringify(name)}`);
  }
}

/** Set the current tenant's secret `name` (`tenant-secrets:admin`). */
export function set(name: string, value: Secret | Uint8Array | string): SecretMeta {
  const bytes = value instanceof Secret ? value.expose() : typeof value === "string" ? new TextEncoder().encode(value) : value;
  try {
    return hostSet(name, bytes);
  } catch (e) {
    fail(e, `set ${JSON.stringify(name)}`);
  }
}

/** Delete the current tenant's secret `name`; whether it existed. */
function del(name: string): boolean {
  try {
    return hostDelete(name);
  } catch (e) {
    fail(e, `delete ${JSON.stringify(name)}`);
  }
}

/** The current tenant's secrets (metadata only). */
export function list(): SecretMeta[] {
  try {
    return hostList();
  } catch (e) {
    fail(e, "list");
  }
}

export { del as delete };
