// `http.dynamic` — HTTPS to a host only known at runtime, through the host-mediated
// `boatramp:handlers/http-egress` verb. The WHOLE exchange runs host-side: the host resolves `host`
// exactly once and connects only to that pinned, gate-checked address (no DNS rebinding), with
// strict TLS, under its per-call timeouts and a response-size cap. The gate: the operator's
// `allow_guest_dynamic_egress` posture AND the component's `dynamic_egress_hosts` allowlist AND
// the SSRF floor — any refusal is the single, undifferentiated `refused-by-gate`. Redirects are
// NOT followed: a 3xx comes back as-is (`redirect`), and a new call for the new host is re-gated.

import { emitHttpDynamic } from "boatramp:handlers/http-egress";
import { CapabilityError, rethrowHost } from "../error.js";

/** Why a dynamic request failed — the host's `http-error`, every case kept. */
export type EgressErrorKind =
  | "refused-by-gate"
  | "dns-failure"
  | "invalid-request"
  | "timeout"
  | "connect-failed"
  | "tls-failure"
  | "response-too-large"
  | "other";

/** A failed dynamic request. */
export class EgressError extends CapabilityError<EgressErrorKind> {
  constructor(kind: EgressErrorKind, detail = "", context?: string) {
    super("http-egress", kind, detail, context);
    this.name = "EgressError";
  }
}

/** A dynamic request: everything inside the request line and below. */
export interface DynamicRequest {
  /** The method token (default `GET`). */
  method?: string;
  /** Origin-form target `/path?query` (default `/`). */
  path?: string;
  /** Headers (the host owns `host`, `connection`, `content-length`, `transfer-encoding`). */
  headers?: Record<string, string> | readonly (readonly [string, string])[];
  /** The body (a string is sent as UTF-8). */
  body?: Uint8Array | string;
  /** A JSON body (sets `content-type: application/json`). */
  json?: unknown;
}

/** A fully buffered response. */
export class DynamicResponse {
  readonly status: number;
  readonly headers: readonly (readonly [string, string])[];
  readonly body: Uint8Array;

  constructor(status: number, headers: readonly (readonly [string, string])[], body: Uint8Array) {
    this.status = status;
    this.headers = headers;
    this.body = body;
  }

  /** Whether the status is 2xx. */
  get ok(): boolean {
    return this.status >= 200 && this.status < 300;
  }

  /** The first value of header `name` (case-insensitive). */
  header(name: string): string | undefined {
    const n = name.toLowerCase();
    return this.headers.find(([k]) => k.toLowerCase() === n)?.[1];
  }

  /** For a 3xx: its `location` — following it is the caller's decision (a new, re-gated call). */
  redirect(): string | undefined {
    return this.status >= 300 && this.status < 400 ? this.header("location") : undefined;
  }

  /** The body as UTF-8 text. */
  text(): string {
    return new TextDecoder().decode(this.body);
  }

  /** The body parsed as JSON. */
  json<T = unknown>(): T {
    return JSON.parse(this.text()) as T;
  }
}

/** Send `req` to `host` (port 443 unless `port` is given). */
export function request(host: string, req: DynamicRequest = {}, port = 443): DynamicResponse {
  if (req.path !== undefined && req.path !== "" && !req.path.startsWith("/")) {
    throw new EgressError("invalid-request", "the path is origin-form: it starts with `/`");
  }
  const headers: [string, string][] = Array.isArray(req.headers)
    ? req.headers.map(([k, v]) => [k, v] as [string, string])
    : Object.entries((req.headers ?? {}) as Record<string, string>);
  let body: Uint8Array = typeof req.body === "string" ? new TextEncoder().encode(req.body) : (req.body ?? new Uint8Array());
  if (req.json !== undefined) {
    if (!headers.some(([k]) => k.toLowerCase() === "content-type")) headers.push(["content-type", "application/json"]);
    body = new TextEncoder().encode(JSON.stringify(req.json));
  }
  try {
    const r = emitHttpDynamic(host, port, {
      method: req.method ?? "GET",
      path: req.path ?? "/",
      headers: headers.map(([name, value]) => ({ name, value })),
      body,
    });
    return new DynamicResponse(
      r.status,
      r.headers.map((h) => [h.name, h.value] as const),
      r.body,
    );
  } catch (e) {
    rethrowHost(e, (kind, detail) => new EgressError(kind as EgressErrorKind, detail, `${req.method ?? "GET"} https://${host}${req.path ?? "/"}`), "other");
  }
}
