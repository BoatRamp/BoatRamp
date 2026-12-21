// `@boatramp/sdk/admin` — project self-configuration (`boatramp:handlers/admin`): domains, SMTP
// profiles, site config, and write-only project secrets. Each surface is its own grant
// (`admin:domains` / `:email` / `:site` / `:secrets`); mutations are rate-limited and audited; reads
// are redacted views — no call returns a password or secret value.

import * as host from "boatramp:handlers/admin";
import { CapabilityError, rethrowHost } from "./error.js";
import type { Secret } from "./secret.js";

/** Why an admin call was refused — the host's `admin-error`, every case kept. */
export type AdminErrorKind = "access-denied" | "invalid-input" | "not-verified" | "not-found" | "rate-limited" | "other";

/** A refused admin call. */
export class AdminError extends CapabilityError<AdminErrorKind> {
  constructor(kind: AdminErrorKind, detail = "", context?: string) {
    super("admin", kind, detail, context);
    this.name = "AdminError";
  }
}

function call<T>(context: string, f: () => T): T {
  try {
    return f();
  } catch (e) {
    rethrowHost(e, (kind, detail) => new AdminError(kind as AdminErrorKind, detail, context), "other");
  }
}

/** A pending ownership challenge: publish `token`, then `domains.verify`. */
export interface Challenge {
  host: string;
  method: string;
  token: string;
}

/** Domains of the project's sites (`admin:domains`). */
export const domains = {
  /** Begin verifying `host` for `site`; the challenge to publish. */
  add: (site: string, hostName: string, method: "http" | "dns"): Challenge =>
    call("domain-add", () => host.domainAdd(site, hostName, method)),
  /** Probe ownership: `true` = verified and attached. */
  verify: (site: string, hostName: string): boolean => call("domain-verify", () => host.domainVerify(site, hostName)),
  /** Detach `host` (destructive). */
  remove: (site: string, hostName: string): void => call("domain-remove", () => host.domainRemove(site, hostName)),
  /** The site's domains. */
  list: (site: string): string[] => call("domain-list", () => host.domainList(site)),
};

/** An SMTP profile update (partial; the password is sealed host-side, never returned). */
export interface EmailProfile {
  host?: string;
  port?: number;
  security?: "starttls" | "tls" | "plaintext";
  username?: string;
  password?: Secret;
  from?: string;
  durable?: boolean;
  clearAuth?: boolean;
}

/** SMTP profiles (`admin:email`). */
export const email = {
  /** Create or merge the profile `name`. */
  set: (name: string, p: EmailProfile): void =>
    call("email-set", () =>
      host.emailSet(name, {
        host: p.host,
        port: p.port,
        security: p.security,
        username: p.username,
        password: p.password?.exposeText(),
        from: p.from,
        durable: p.durable,
        clearAuth: p.clearAuth ?? false,
      }),
    ),
  /** Delete the profile `name`. */
  remove: (name: string): void => call("email-delete", () => host.emailDelete(name)),
  /** The profile names. */
  list: (): string[] => call("email-list", () => host.emailList()),
};

/** A site's configuration (`admin:site`), as its JSON `SiteConfig` wire form. */
export const site = {
  /** The site's config. */
  get: (name: string): unknown => JSON.parse(call("site-config-get", () => host.siteConfigGet(name))),
  /** Replace the site's config. */
  put: (name: string, config: unknown): void => call("site-config-put", () => host.siteConfigPut(name, JSON.stringify(config))),
};

/** Project environment secrets (`admin:secrets`) — WRITE-ONLY. */
export const secrets = {
  /** Set the project secret `name`. */
  set: (name: string, value: Secret): void => call("secret-set", () => host.secretSet(name, value.exposeText())),
  /** Delete the project secret `name`. */
  remove: (name: string): void => call("secret-delete", () => host.secretDelete(name)),
  /** The secret names (never values). */
  list: (): string[] => call("secret-list", () => host.secretList()),
};
