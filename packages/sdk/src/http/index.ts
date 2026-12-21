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
 * Why an outbound request failed: `invalid-url` (not an absolute `http(s)://` URL, or one with
 * userinfo), `invalid` (refused by the SDK before sending — e.g. following redirects with a
 * credential header), `failed` (the runtime's fetch rejected — a refused destination, DNS,
 * connect, TLS; `detail` says why), or `too-large` (the body exceeded the `limit`, raised while
 * reading it).
 */
export type FetchErrorKind = "invalid-url" | "invalid" | "failed" | "too-large";

/** A failed `fetch`. */
export class FetchError extends CapabilityError<FetchErrorKind> {
  constructor(kind: FetchErrorKind, detail = "", context?: string) {
    super("http", kind, detail, context);
    this.name = "FetchError";
  }
}

/** Options of a `fetch` (the web `RequestInit`, plus `json` and `limit`). */
export interface FetchInit extends RequestInit {
  /** A JSON body (sets `content-type: application/json`). */
  json?: unknown;
  /**
   * The most response-body bytes to read (default `DEFAULT_BODY_LIMIT`, 16 MiB); reading past it
   * fails with `too-large`. `Infinity` lifts the cap — then read `response.body` as a stream.
   */
  limit?: number;
}

/** The default response-body cap of `fetch` (16 MiB). */
export const DEFAULT_BODY_LIMIT = 16 * 1024 * 1024;

/** Request headers that carry credentials (never re-sent across a followed redirect). */
const CREDENTIAL_HEADERS = ["authorization", "cookie", "proxy-authorization"];

/** `body` capped at `limit` bytes: the stream errors with `too-large` past it. */
function capped(body: ReadableStream<Uint8Array>, limit: number, context: string): ReadableStream<Uint8Array> {
  let seen = 0;
  return body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        seen += chunk.byteLength;
        if (seen > limit) {
          controller.error(new FetchError("too-large", `the body exceeds ${limit} bytes (raise \`limit\` or stream it)`, context));
          return;
        }
        controller.enqueue(chunk);
      },
    }),
  );
}

/**
 * `url` for an error message: `scheme://host/path` only — nothing before the last `@` of the
 * authority (userinfo), no query or fragment, and `<invalid url>` for anything that is not
 * `http(s)://…`, so credentials never reach a log line however malformed the URL.
 * @internal
 */
export function redact(url: string): string {
  const sep = url.indexOf("://");
  if (sep < 0) return "<invalid url>";
  const scheme = url.slice(0, sep).toLowerCase();
  if (scheme !== "http" && scheme !== "https") return "<invalid url>";
  const rest = url.slice(sep + 3).split(/[?#]/)[0] ?? "";
  const slash = rest.indexOf("/");
  const authority = slash < 0 ? rest : rest.slice(0, slash);
  const path = slash < 0 ? "" : rest.slice(slash);
  const host = authority.slice(authority.lastIndexOf("@") + 1);
  return `${scheme}://${host}${path}`;
}

/**
 * Fetch `url` (absolute `http://` / `https://`, no userinfo).
 *
 * Redirects are NOT followed by default (`redirect: "manual"`, like the Rust SDK): a redirect comes
 * back to you — per the Fetch standard as an `opaqueredirect` response. Opt in with
 * `redirect: "follow"` (each hop is a new outbound request, re-gated by the host's egress policy);
 * a request carrying a credential header (`authorization`, `cookie`, `proxy-authorization`) is then
 * refused (`invalid`), since the runtime could re-send it to another origin — follow such a
 * redirect yourself. The body is capped at `limit` bytes (default 16 MiB).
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
  const { json, limit = DEFAULT_BODY_LIMIT, ...rest } = init;
  const headers = new Headers(rest.headers);
  const req: RequestInit = { ...rest, headers, redirect: rest.redirect ?? "manual" };
  const context = `${req.method ?? "GET"} ${redact(url)}`;
  if (req.redirect === "follow" && CREDENTIAL_HEADERS.some((h) => headers.has(h))) {
    throw new FetchError(
      "invalid",
      'redirect: "follow" with a credential header could re-send it to another origin: follow the redirect yourself',
      context,
    );
  }
  if (json !== undefined) {
    if (!headers.has("content-type")) headers.set("content-type", "application/json");
    req.body = JSON.stringify(json);
  }
  let resp: Response;
  try {
    resp = await globalThis.fetch(url, req);
  } catch (e) {
    throw new FetchError("failed", e instanceof Error ? e.message : String(e), context);
  }
  if (!resp.body || limit === Infinity) return resp;
  return new Response(capped(resp.body, limit, context), {
    status: resp.status,
    statusText: resp.statusText,
    headers: resp.headers,
  });
}

/** `GET url`. */
export function get(url: string, init: Omit<FetchInit, "method"> = {}): Promise<Response> {
  return fetch(url, { ...init, method: "GET" });
}
