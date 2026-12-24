// Handler registration and dispatch (ratified D4, amended: handlers AUTO-REGISTER).
//
// `handler({ route, methods, caller, authorize, stream }, fn)` registers `fn` the moment its
// module is evaluated — importing a module is what wires its routes. `boatramp function build`
// then (1) checks that every `handler(...)` call in the bundled sources really registered (a
// call inside a function that never runs, behind a condition, or in a module whose import was
// tree-shaken would otherwise be silently unreachable), and (2) writes the route table into the
// component's `boatramp:function-manifest`.
//
// The SDK serves the component's `wasi:http/incoming-handler` through the runtime's fetch event
// (web-standard `Request`/`Response`); dispatch:
//   1. match the RAW request path (as the host routed it, never a WHATWG-normalised one) with
//      boatramp's route globs (`./router.ts`), the most specific route winning; a path over 8 KiB
//      is `414`, a non-canonical one (dot segments — also `%2e`-encoded — or backslashes) `400`; a path that matches but not for this method is `405` (with `allow`), none
//      is `404`, and two equally specific routes that both answer it a `500` (never a silent pick);
//   2. the prologue, BEFORE the handler body: `caller: "required"` with no host-verified caller
//      is `401`; the REQUIRED `authorize: "<criterion>"` (`"public"` for an open route — a route
//      is never public by omission) is decided by the `Policy` — denied is `401` (no caller) / `403`;
//   3. the handler; a thrown `HttpError` becomes its status, anything else a sanitized `500`.

import {
  type Authenticator,
  Caller,
  DefaultPolicy,
  decide,
  hostTrigger,
  httpCaller,
  serveHostRequests,
  parseCriterion,
  type Policy,
} from "./caller.js";
import { HttpError } from "./error.js";
import {
  type Captures,
  compareSpecificity,
  MAX_PATH_BYTES,
  methodMatches,
  methodOk,
  Pattern,
  pathIsCanonical,
} from "./router.js";

/** What `handler(...)` declares. */
export interface HandlerOptions {
  /** `"/path"` or `"METHOD /path"` (boatramp route globs: `:name`, `*`, `**`). */
  route: string;
  /** Allowed methods (empty / absent = any; a method in `route` is added). */
  methods?: readonly string[];
  /** `"required"`: no host-verified caller ⇒ `401` before the handler runs. */
  caller?: "required" | "optional";
  /**
   * REQUIRED: the authorization criterion evaluated by the `Policy` before the handler runs —
   * `"public"` for an open route (a route is never public by omission), `"authenticated"`,
   * `"role(staff)"`, …. A missing one throws at registration (and fails `boatramp function build`).
   */
  authorize: string;
  /** The route streams its response (a `Response` with a streamed body); declared in the manifest. */
  stream?: boolean;
  /** A name for the route table (default: derived by the build from the declaration). */
  name?: string;
  /**
   * The component is a GraphQL federation subgraph (the manifest's `subgraph` marker: the host
   * introspects `{ _service { sdl } }` and registers it on deploy). Serve the route with
   * `Subgraph` from `@boatramp/sdk/subgraph`.
   */
  subgraph?: boolean;
  /**
   * Triggers this handler receives — `trigger.cron(…)`, `trigger.queue(…)`, `trigger.blob(…)`,
   * `trigger.webhook(…)`. DECLARED in the manifest; a `boatramp function deploy` registers each
   * only when its config grants it (`--grant-trigger`), else refuses the deploy. The host delivers
   * them as `POST /`, so they belong on `route: "POST /"` (or `http(fn)`); pair them with
   * `authorize: "trigger"` (only host-fired requests) or `"trigger(<kind>)"`.
   */
  triggers?: readonly DeclaredTrigger[];
}

/** A trigger a handler declares (see `HandlerOptions.triggers`). */
export type DeclaredTrigger =
  | { readonly on: "cron"; readonly schedule: string }
  | { readonly on: "queue"; readonly channel: string; readonly group?: string }
  | { readonly on: "blob"; readonly source: string }
  | { readonly on: "webhook"; readonly secret_env: string; readonly timestamp_tolerance_secs?: number };

/** Constructors for `HandlerOptions.triggers` (validated when the handler registers). */
export const trigger = Object.freeze({
  /** A 5-field UTC cron schedule (`"*\/5 * * * *"`). */
  cron: (schedule: string): DeclaredTrigger => ({ on: "cron", schedule }),
  /** A topic the function drains (`"bus:<topic>"` for the shared project bus). */
  queue: (topic: string, opts: { group?: string } = {}): DeclaredTrigger =>
    opts.group ? { on: "queue", channel: topic, group: opts.group } : { on: "queue", channel: topic },
  /** Object-storage changes under a prefix of the function's blob namespace. */
  blob: (prefix: string): DeclaredTrigger => ({ on: "blob", source: prefix }),
  /**
   * A signed inbound webhook, verified with the secret this ref names: `"boatramp:<name>"` (the
   * project secret store — use this on a multi-tenant node) or a host env var (single-tenant only).
   */
  webhook: (secretRef: string, opts: { toleranceSecs?: number } = {}): DeclaredTrigger =>
    opts.toleranceSecs === undefined
      ? { on: "webhook", secret_env: secretRef }
      : { on: "webhook", secret_env: secretRef, timestamp_tolerance_secs: opts.toleranceSecs },
});

/**
 * A webhook's verifying-secret ref: `boatramp:<name>` (the project secret store — the form for a
 * multi-tenant node) or a host env var (`env:<VAR>` / bare `<VAR>`, single-tenant nodes only).
 */
function webhookSecretRefOk(r: string): boolean {
  const env = /^[A-Za-z_][A-Za-z0-9_]*$/;
  const i = r.indexOf(":");
  if (i < 0) return env.test(r);
  const [scheme, rest] = [r.slice(0, i), r.slice(i + 1)];
  if (scheme === "boatramp") return /^[A-Za-z0-9._-]{1,128}$/.test(rest) && rest !== "." && rest !== "..";
  if (scheme === "env") return env.test(rest);
  return false;
}

/** Why a declared trigger is malformed (`undefined` when it is fine). */
function triggerError(t: DeclaredTrigger): string | undefined {
  switch (t?.on) {
    case "cron":
      return typeof t.schedule === "string" && t.schedule.trim().split(/\s+/).length === 5
        ? undefined
        : `cron ${JSON.stringify(t.schedule)}: a schedule has 5 fields (min hour day-of-month month day-of-week, UTC)`;
    case "queue":
      return typeof t.channel === "string" && t.channel.replace(/^bus:/, "").length > 0
        ? undefined
        : "a queue trigger names a topic";
    case "blob":
      return typeof t.source === "string" ? undefined : "a blob trigger names a prefix";
    case "webhook":
      if (
        t.timestamp_tolerance_secs !== undefined &&
        !(Number.isInteger(t.timestamp_tolerance_secs) && t.timestamp_tolerance_secs >= 1)
      ) {
        return "a webhook's replay window (toleranceSecs) is a whole number of seconds, at least 1";
      }
      return typeof t.secret_env === "string" && webhookSecretRefOk(t.secret_env)
        ? undefined
        : 'webhook("boatramp:<name>") names the verifying secret in the project secret store ([A-Za-z0-9._-]); a host env var is admitted only on a single-tenant node';
    default:
      return `unknown trigger ${JSON.stringify(t)} (use trigger.cron / queue / blob / webhook)`;
  }
}

/**
 * `undefined` for an ordinary criterion; `null` for `"trigger"` (any host-fired trigger); the kind
 * for `"trigger(<kind>)"`. Decided by the dispatch prologue from the host's sealed provenance —
 * never by the Policy.
 */
/** The kinds the host fires for a declared trigger (what `"trigger"` admits). */
const TRIGGER_KINDS: readonly string[] = ["cron", "queue", "blob", "webhook"];

export function triggerCriterion(criterion: string): string | null | undefined {
  const c = criterion.trim();
  if (c === "trigger") return null;
  const m = /^trigger\(\s*([^()\s]*)\s*\)$/.exec(c);
  return m ? (m[1] as string) : undefined;
}

/** What a handler may return: a `Response`, or a body (`string` → text, bytes, else JSON). */
export type HandlerResult = Response | string | Uint8Array | object | null | undefined;

/** A handler body. */
export type HandlerFn = (ctx: Ctx, req: RoutedRequest) => HandlerResult | Promise<HandlerResult>;

/** The request a handler receives: a web `Request` plus the route captures. */
export interface RoutedRequest extends Request {
  /** `:name` captures. */
  readonly params: Readonly<Record<string, string>>;
  /** The `**` capture. */
  readonly splat: string | undefined;
}

/** A registered handler. */
export interface HandlerDef {
  readonly route: string;
  readonly methods: readonly string[];
  readonly caller: "required" | "optional";
  readonly authorize: string;
  readonly stream: boolean;
  readonly name: string | undefined;
  /** The component is a federation subgraph (`subgraph: true`). */
  readonly subgraph: boolean;
  /** The triggers it declares (granted at deploy). */
  readonly triggers: readonly DeclaredTrigger[];
  /** `http(fn)`: a single-function component (receives every request). */
  readonly catchAll: boolean;
  /** @internal Where `handler(...)` was called (build-time probe only). */
  readonly site: string | undefined;
  /** @internal */
  readonly fn: HandlerFn;
  /** @internal */
  readonly pattern: Pattern | undefined;
}

const registry: HandlerDef[] = [];
let policy: Policy = new DefaultPolicy();
/**
 * Set when the component starts serving (`serve()`, or the first `dispatch` of the registry):
 * from then on the route table is fixed — a late `handler(...)` / `http(...)` / `setPolicy` throws.
 */
let sealed = false;

const PROBE = Symbol.for("boatramp.sdk.probe");

/** The build probe records each registration's call site (never set on a host). */
function callSite(declaredBy?: Function): string | undefined {
  if (!(globalThis as Record<symbol, unknown>)[PROBE]) return undefined;
  const holder: { stack?: string } = {};
  (Error as unknown as { captureStackTrace?: (o: object, f: Function) => void })
    .captureStackTrace?.(holder, declaredBy ?? register);
  const frames = (holder.stack ?? "").split("\n").slice(1);
  // With `declaredBy` (an SDK function declaring handlers for its caller, like `connect.service`)
  // the first frame is that caller; otherwise the first frame below `register` is
  // `handler`/`http`, and the next one is the caller.
  return (declaredBy ? frames[0] : frames[1])?.trim();
}

/** @internal `handler(...)` on behalf of `declaredBy` (its caller is the registration site). */
export function handlerFor(declaredBy: Function, opts: HandlerOptions, fn: HandlerFn): HandlerDef {
  declaring = declaredBy;
  try {
    return handler(opts, fn);
  } finally {
    declaring = undefined;
  }
}

let declaring: Function | undefined;

function register(def: Omit<HandlerDef, "site">): HandlerDef {
  if (sealed) {
    throw new Error(
      "handler(...) / http(...) after the component started serving: declare every handler at module top level",
    );
  }
  const full: HandlerDef = Object.freeze({ ...def, methods: Object.freeze([...def.methods]), site: callSite(declaring) });
  registry.push(full);
  return full;
}

function parseRoute(opts: HandlerOptions): { path: string; methods: string[] } {
  const r = opts.route.trim();
  const ws = r.search(/\s/);
  const method = ws < 0 ? undefined : r.slice(0, ws).trim();
  const path = ws < 0 ? r : r.slice(ws).trim();
  if (!path.startsWith("/")) {
    throw new Error(
      `handler route ${JSON.stringify(opts.route)}: a route is "/path" or "METHOD /path" (the path starts with /)`,
    );
  }
  const methods = [...(method ? [method] : []), ...(opts.methods ?? [])];
  for (const m of methods) {
    if (!methodOk(m)) throw new Error(`handler route ${JSON.stringify(opts.route)}: bad method ${JSON.stringify(m)}`);
  }
  return { path, methods: [...new Set(methods)] };
}

/**
 * Declare (and register) a route handler. Call it at module top level: it registers when the
 * module is evaluated. Returns the definition (handy for tests: `dispatch` a request to it).
 */
export function handler(opts: HandlerOptions, fn: HandlerFn): HandlerDef {
  const { path, methods } = parseRoute(opts);
  const pattern = Pattern.compile(path);
  checkAuthorize(`handler ${JSON.stringify(opts.route)}`, (opts as { authorize?: unknown }).authorize);
  const triggers = checkTriggers(`handler ${JSON.stringify(opts.route)}`, opts.triggers, opts.authorize);
  if (triggers.length > 0 && (path !== "/" || (methods.length > 0 && !methods.some((m) => m === "*" || m.toUpperCase() === "POST")))) {
    throw new Error(
      `handler ${JSON.stringify(opts.route)}: the host delivers a declared trigger as POST / — put \`triggers\` on route: "POST /" (or http(fn))`,
    );
  }
  if (opts.caller !== undefined && opts.caller !== "required" && opts.caller !== "optional") {
    throw new Error(`handler ${JSON.stringify(opts.route)}: caller is "required" or "optional"`);
  }
  return register({
    route: path,
    methods,
    caller: opts.caller ?? "optional",
    authorize: opts.authorize,
    stream: opts.stream === true,
    name: opts.name,
    subgraph: opts.subgraph === true,
    triggers,
    catchAll: false,
    fn,
    pattern,
  });
}

/**
 * Every route declares who may call it: `authorize` is required — a criterion, or `"public"` for an
 * open route. A missing or malformed one throws (at registration: the build probe reports it, and a
 * component that somehow skipped the build never serves).
 */
function checkAuthorize(what: string, authorize: unknown): void {
  if (authorize === undefined) {
    throw new Error(
      `${what}: \`authorize\` is required — e.g. authorize: "role(staff)", "authenticated", or "public" for an open route (a route is never public by omission)`,
    );
  }
  if (typeof authorize !== "string" || parseCriterion(authorize) === undefined) {
    throw new Error(
      `${what}: authorize ${JSON.stringify(authorize)} is not a criterion (\`name\` or \`name(arg, …)\`, e.g. "role(staff)")`,
    );
  }
  const kind = triggerCriterion(authorize);
  if (kind && !["cron", "queue", "blob", "webhook"].includes(kind)) {
    throw new Error(`${what}: trigger(${kind}): the kind is cron, queue, blob or webhook (or "trigger" for any)`);
  }
}

/**
 * Why a handler's `authorize` cannot front its declared `triggers`, if it cannot. It must admit only
 * host-fired requests (`"trigger"` / `"trigger(<kind>)"`): any other criterion would leave its
 * `POST /` callable by ordinary requests too. And a `"trigger(<kind>)"` must cover every declared
 * kind, or the host's deliveries of the others would be refused.
 */
function declaredTriggersAuthorizeError(authorize: string, triggers: readonly DeclaredTrigger[]): string | undefined {
  if (triggers.length === 0) return undefined;
  const kind = triggerCriterion(authorize);
  if (kind === undefined) {
    return `a handler that declares triggers must use authorize: "trigger" or "trigger(<kind>)", not ${JSON.stringify(authorize)} — any other criterion would leave the trigger route callable by ordinary requests too`;
  }
  if (kind === null) return undefined;
  const uncovered = [...new Set(triggers.map((t) => t.on))].filter((on) => on !== kind);
  if (uncovered.length === 0) return undefined;
  return `authorize: "trigger(${kind})" admits only ${kind} deliveries, but the handler also declares ${uncovered.join(", ")} trigger(s), which the host would deliver and the handler refuse: use authorize: "trigger" (any declared trigger), or move them to a handler of their own`;
}

/** Validate a handler's declared triggers (a frozen copy), including the `authorize` that fronts them. */
function checkTriggers(what: string, triggers: readonly DeclaredTrigger[] | undefined, authorize: string): readonly DeclaredTrigger[] {
  if (triggers === undefined) return Object.freeze([]);
  if (!Array.isArray(triggers)) throw new Error(`${what}: triggers is an array of trigger.cron / queue / blob / webhook`);
  for (const t of triggers) {
    const why = triggerError(t);
    if (why) throw new Error(`${what}: ${why}`);
  }
  const why = declaredTriggersAuthorizeError(authorize, triggers);
  if (why) throw new Error(`${what}: ${why}`);
  return Object.freeze(triggers.map((t) => Object.freeze({ ...t })));
}

/**
 * Declare a single-function component: `fn` receives every request (no routing). `opts.authorize`
 * is required like on `handler` (`http(fn, { authorize: "public" })` for an open component).
 */
export function http(fn: HandlerFn, opts: Omit<HandlerOptions, "route" | "methods">): HandlerDef {
  checkAuthorize("http()", (opts as { authorize?: unknown } | undefined)?.authorize);
  const triggers = checkTriggers("http()", opts.triggers, opts.authorize);
  return register({
    route: "",
    methods: [],
    caller: opts.caller ?? "optional",
    authorize: opts.authorize,
    stream: opts.stream === true,
    name: opts.name,
    subgraph: opts.subgraph === true,
    triggers,
    catchAll: true,
    fn,
    pattern: undefined,
  });
}

/** Install the component's `Policy` (the default understands public/authenticated/role(x)). */
export function setPolicy(p: Policy): void {
  if (sealed) throw new Error("setPolicy after the component started serving: call it at module top level");
  policy = p;
}

/** Every registered handler, in registration order (a frozen snapshot). */
export function registered(): readonly HandlerDef[] {
  return Object.freeze([...registry]);
}

/** @internal Forget every registration and unseal (tests). */
export function resetRegistry(): void {
  registry.length = 0;
  policy = new DefaultPolicy();
  sealed = false;
}

/** The per-request context a handler receives. */
export class Ctx {
  #caller: Caller | undefined;
  readonly #policy: Policy;
  /** The matched route pattern (`""` for `http(fn)`). */
  readonly route: string;
  /** The handler's name, when it has one. */
  readonly handler: string | undefined;

  constructor(caller: Caller | undefined, p: Policy, route: string, name?: string) {
    this.#caller = caller;
    this.#policy = p;
    this.route = route;
    this.handler = name;
  }

  /** The verified caller, if any. */
  get caller(): Caller | undefined {
    return this.#caller;
  }

  /** The verified caller, or a `401`. */
  requireCaller(): Caller {
    if (!this.#caller) throw HttpError.unauthorized("a verified caller is required");
    return this.#caller;
  }

  /** Whether the policy allows `criterion` for the caller. */
  can(criterion: string): boolean {
    return decide(this.#policy, this.#caller, criterion) === "allow";
  }

  /** `can(criterion)`, or throw `401` (no caller) / `403`. */
  authorize(criterion: string): void {
    if (!this.can(criterion)) {
      throw this.#caller ? HttpError.forbidden() : HttpError.unauthorized();
    }
  }

  /**
   * Run an in-guest `Authenticator` (opt-in). A credential it verifies replaces the host's caller
   * for this request; no credential (`undefined`) keeps the host-verified caller; an invalid one
   * (the authenticator throws) is a `401` (parity with the Rust SDK's `Ctx::authenticate`).
   */
  async authenticate(auth: Authenticator, req: Request): Promise<Caller | undefined> {
    let c: Caller | undefined;
    try {
      c = await auth.authenticate(req);
    } catch {
      throw HttpError.unauthorized("invalid credential");
    }
    // Whatever the authenticator returned, the guest verified it: never a host lane.
    if (c !== undefined) this.#caller = new Caller(c.claims, "guest", c.issuerTrust === "multi" ? "multi" : "single");
    return this.#caller;
  }
}

/** The response for a thrown `HttpError`: its status + message, or a sanitized `500` for a status
 * outside 200–599 (parity with the Rust SDK). */
function httpErrorResponse(e: HttpError): Response {
  if (!Number.isInteger(e.status) || e.status < 200 || e.status > 599) {
    logError(new Error(`HttpError with an invalid status ${String(e.status)}: ${e.message}`));
    return plain(500, "internal error");
  }
  return plain(e.status, e.message);
}

/**
 * The raw request path (no query), exactly as the URL string carries it — never re-parsed, so no
 * dot-segment removal, backslash rewriting or percent-encoding is applied.
 */
export function rawPath(url: string): string {
  const scheme = url.indexOf("://");
  const start = scheme < 0 ? url.indexOf("/") : url.indexOf("/", scheme + 3);
  if (start < 0) return "/";
  let end = url.length;
  for (const c of ["?", "#"]) {
    const i = url.indexOf(c, start);
    if (i >= 0 && i < end) end = i;
  }
  return url.slice(start, end) || "/";
}

function utf8Length(s: string): number {
  let n = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0) as number;
    n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
  }
  return n;
}

/** A plain-text response with a trailing newline (the SDK's own status replies). */
function plain(status: number, body: string, headers?: Record<string, string>): Response {
  return new Response(`${body}\n`, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8", ...headers },
  });
}

/** Turn a handler's return value into a `Response`. */
export function toResponse(r: HandlerResult): Response {
  if (r instanceof Response) return r;
  if (r === null || r === undefined) return new Response(null, { status: 204 });
  if (typeof r === "string") {
    return new Response(r, { headers: { "content-type": "text/plain; charset=utf-8" } });
  }
  if (r instanceof Uint8Array) {
    return new Response(r as unknown as BodyInit, {
      headers: { "content-type": "application/octet-stream" },
    });
  }
  return json(r);
}

/** A JSON response (`status` default 200). */
export function json(data: unknown, status = 200, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

/** A plain-text response (`status` default 200). */
export function text(body: string, status = 200, headers?: Record<string, string>): Response {
  return new Response(body, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8", ...headers },
  });
}

function routed(req: Request, caps: Captures): RoutedRequest {
  // A malformed JSON body is the client's error: `req.json()` throws a `400` `HttpError`.
  const parse = async (): Promise<unknown> => {
    const body = await req.text();
    try {
      return JSON.parse(body);
    } catch (e) {
      throw HttpError.badRequest(`invalid JSON body: ${(e as Error).message}`);
    }
  };
  return Object.assign(req, {
    params: Object.freeze({ ...caps.params }),
    splat: caps.splat,
    json: parse,
  });
}

/** One server-sent event writer (`eventStream`). */
export interface EventSink {
  /** `event: <event>\ndata: <data>\n\n` (`event` omitted when `undefined`; multi-line data split). */
  send(event: string | undefined, data: string): void;
  /** Raw text. */
  write(text: string): void;
}

/**
 * A streamed `text/event-stream` response: `fn` writes events as they happen (declare the route
 * with `stream: true` and configure the host route `streaming = true`). Throwing inside `fn` ends
 * the stream (the status line is already sent).
 */
export function eventStream(
  fn: (sink: EventSink) => void | Promise<void>,
  init: { status?: number; headers?: Record<string, string> } = {},
): Response {
  const enc = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    async start(controller) {
      const sink: EventSink = {
        write: (t) => controller.enqueue(enc.encode(t)),
        send: (event, data) => {
          const lines = data.split("\n").map((l) => `data: ${l}\n`).join("");
          controller.enqueue(enc.encode(`${event === undefined ? "" : `event: ${event}\n`}${lines}\n`));
        },
      };
      try {
        await fn(sink);
      } catch (e) {
        logError(e);
      }
      controller.close();
    },
  });
  return new Response(body, {
    status: init.status ?? 200,
    headers: { "content-type": "text/event-stream", "cache-control": "no-cache", ...init.headers },
  });
}

function logError(e: unknown): void {
  try {
    console.error(`boatramp-sdk: handler failed: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}`);
  } catch {
    // logging is best-effort
  }
}

/** Dispatch one request to `defs` (default: every registered handler). */
export async function dispatch(
  req: Request,
  defs: readonly HandlerDef[] = registry,
): Promise<Response> {
  if (defs === registry) sealed = true;
  const catchAll = defs.filter((d) => d.catchAll);
  const routes = defs.filter((d) => !d.catchAll);
  let chosen: HandlerDef;
  let caps: Captures = { params: {}, splat: undefined };
  if (catchAll.length === 1 && routes.length === 0) {
    chosen = catchAll[0] as HandlerDef;
  } else if (catchAll.length === 0 && routes.length > 0) {
    // Route on the RAW path the host routed — never `new URL(req.url).pathname`, which WHATWG-
    // normalises (`..`, `%2e%2e`, `\` → `/`) and could land on a different route than the host
    // matched. A dot-segment / backslash path — exactly the host's `handler_path_is_canonical`
    // rule — is refused; any other raw form (`"`, `{`, `}`, which a serializer would percent-encode
    // but cannot move across segments) is routed as is, like the host and the Rust SDK route it.
    const path = rawPath(req.url);
    if (utf8Length(path) > MAX_PATH_BYTES) return plain(414, "uri too long");
    if (!pathIsCanonical(path)) return plain(400, "non-canonical request path");
    let best: [HandlerDef, Captures, [number, boolean, number]] | undefined;
    let tied = false;
    const allow: string[] = [];
    for (const d of routes) {
      const m = d.pattern?.matches(path);
      if (!m) continue;
      if (!methodMatches(d.methods, req.method)) {
        allow.push(...d.methods);
        continue;
      }
      const spec = (d.pattern as Pattern).specificity();
      const cmp = best ? compareSpecificity(spec, best[2]) : 1;
      if (cmp > 0) {
        best = [d, m, spec];
        tied = false;
      } else if (cmp === 0) {
        tied = true;
      }
    }
    if (!best) {
      if (allow.length > 0) {
        return plain(405, "method not allowed", { allow: [...new Set(allow)].sort().join(", ") });
      }
      return plain(404, "not found");
    }
    if (tied) {
      // Two equally specific routes answer this request: never pick one by registration order
      // (the build check flags such overlaps; this is the runtime backstop).
      console.error(`boatramp-sdk: ambiguous routes for ${req.method} ${path}`);
      return plain(500, "internal error");
    }
    [chosen, caps] = best;
  } else if (defs.length === 0) {
    console.error("boatramp-sdk: no handler(...) is registered");
    return plain(500, "internal error");
  } else {
    console.error("boatramp-sdk: an http(fn) component has exactly one handler and no routes");
    return plain(500, "internal error");
  }

  // Prologue: the verified caller and the declared authorization, before the handler body.
  const caller = httpCaller(req);
  if (chosen.caller === "required" && caller === undefined) {
    return plain(401, "a verified caller is required");
  }
  const kind = triggerCriterion(chosen.authorize);
  const allowed =
    kind === undefined
      ? decide(policy, caller, chosen.authorize) === "allow"
      : // `trigger` / `trigger(<kind>)`: a host fact about THIS request (its sealed provenance).
        ((t) => t !== undefined && TRIGGER_KINDS.includes(t) && (kind === null || t === kind))(hostTrigger(req));
  if (!allowed) {
    return caller === undefined ? plain(401, "unauthorized") : plain(403, "forbidden");
  }
  const ctx = new Ctx(caller, policy, chosen.route, chosen.name);
  try {
    return toResponse(await chosen.fn(ctx, routed(req, caps)));
  } catch (e) {
    if (e instanceof HttpError) return httpErrorResponse(e);
    logError(e);
    return plain(500, "internal error");
  }
}

let serving = false;

/**
 * Serve the registered handlers as the component's `wasi:http/incoming-handler` (the runtime's
 * fetch event). `boatramp function build` calls this from the entry it generates — call it
 * yourself only for a hand-rolled build.
 */
export function serve(): void {
  if (serving) return;
  serving = true;
  sealed = true;
  // The one place host-delivered requests are marked as such.
  serveHostRequests((req) => dispatch(req));
}
