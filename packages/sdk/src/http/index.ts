// `@boatramp/sdk/http` — outbound HTTP from a handler.
//
// - `fetch` / `get` reach a URL over the component's own `wasi:http/outgoing-handler` (the
//   runtime's web `fetch`): the host gates WHICH hosts a component may reach (the operator's
//   per-handler egress allowlist and its SSRF floor). Asynchronous, like the web API — use it from
//   an HTTP handler (a consumer is synchronous).
// - `dynamic` reaches a host only known at runtime through the host-mediated
//   `boatramp:handlers/http-egress` verb (HTTPS-only, strict TLS, the host resolved once and
//   pinned, gated by the component's `dynamic_egress_hosts` + the `allow_guest_dynamic_egress`
//   posture). Synchronous.
//
//   import * as http from "@boatramp/sdk/http";
//   const rates = await (await http.get("https://api.example.com/rates")).json();
//   const hook = http.dynamic.request(tenantHost, { method: "POST", path: "/hooks", json: event });

import { CapabilityError } from "../error.js";

export * as dynamic from "./dynamic.js";

/**
 * Why an outbound request failed: `invalid-url` (not an absolute `http(s)://` URL) or `failed`
 * (the runtime's fetch rejected — a refused destination, DNS, connect, TLS; `detail` says why).
 */
export type FetchErrorKind = "invalid-url" | "failed";

/** A failed `fetch`. */
export class FetchError extends CapabilityError<FetchErrorKind> {
  constructor(kind: FetchErrorKind, detail = "", context?: string) {
    super("http", kind, detail, context);
    this.name = "FetchError";
  }
}

/** Options of a `fetch` (the web `RequestInit`, plus `json`). */
export interface FetchInit extends RequestInit {
  /** A JSON body (sets `content-type: application/json`). */
  json?: unknown;
}

/** `url` for an error message: origin + path only (userinfo and query may carry credentials). */
function redact(url: string): string {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return url.split(/[?#]/)[0]?.replace(/\/\/[^/@]*@/, "//").slice(0, 64) ?? "";
  }
}

/**
 * Fetch `url` (absolute `http://` / `https://`, no userinfo). Redirects follow the runtime's web
 * `fetch` default; every hop is a new outbound request, re-gated by the host's egress policy.
 */
export async function fetch(url: string, init: FetchInit = {}): Promise<Response> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new FetchError("invalid-url", redact(url));
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.username || parsed.password || !parsed.host) {
    throw new FetchError("invalid-url", redact(url));
  }
  const { json, ...rest } = init;
  const req: RequestInit = { ...rest };
  if (json !== undefined) {
    const headers = new Headers(rest.headers);
    if (!headers.has("content-type")) headers.set("content-type", "application/json");
    req.headers = headers;
    req.body = JSON.stringify(json);
  }
  try {
    return await globalThis.fetch(url, req);
  } catch (e) {
    throw new FetchError("failed", e instanceof Error ? e.message : String(e), `${req.method ?? "GET"} ${redact(url)}`);
  }
}

/** `GET url`. */
export function get(url: string, init: Omit<FetchInit, "method"> = {}): Promise<Response> {
  return fetch(url, { ...init, method: "GET" });
}
