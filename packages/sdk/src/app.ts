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
//   1. match the path with boatramp's route globs (`./router.ts`), the most specific route
//      winning; a path that matches but not for this method is `405` (with `allow`), none is `404`;
//   2. the prologue, BEFORE the handler body: `caller: "required"` with no host-verified caller
//      is `401`; `authorize: "<criterion>"` is decided by the `Policy` — denied is `401` (no
//      caller) / `403`;
//   3. the handler; a thrown `HttpError` becomes its status, anything else a sanitized `500`.

import {
  type Authenticator,
  type Caller,
  DefaultPolicy,
  decide,
  httpCaller,
  parseCriterion,
  type Policy,
} from "./caller.js";
import { HttpError } from "./error.js";
import { compareSpecificity, type Captures, methodMatches, methodOk, Pattern } from "./router.js";

/** What `handler(...)` declares. */
export interface HandlerOptions {
  /** `"/path"` or `"METHOD /path"` (boatramp route globs: `:name`, `*`, `**`). */
  route: string;
  /** Allowed methods (empty / absent = any; a method in `route` is added). */
  methods?: readonly string[];
  /** `"required"`: no host-verified caller ⇒ `401` before the handler runs. */
  caller?: "required" | "optional";
  /** An authorization criterion evaluated by the `Policy` before the handler runs. */
  authorize?: string;
  /** The route streams its response (a `Response` with a streamed body); declared in the manifest. */
  stream?: boolean;
  /** A name for the route table (default: derived by the build from the declaration). */
  name?: string;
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
  readonly authorize: string | undefined;
  readonly stream: boolean;
  readonly name: string | undefined;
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

const PROBE = Symbol.for("boatramp.sdk.probe");

/** The build probe records each registration's call site (never set on a host). */
function callSite(): string | undefined {
  if (!(globalThis as Record<symbol, unknown>)[PROBE]) return undefined;
  const holder: { stack?: string } = {};
  (Error as unknown as { captureStackTrace?: (o: object, f: Function) => void })
    .captureStackTrace?.(holder, register);
  // The first frame below `register` is `handler`/`http`; the next one is the caller.
  const frames = (holder.stack ?? "").split("\n").slice(1);
  return frames[1]?.trim();
}

function register(def: Omit<HandlerDef, "site">): HandlerDef {
  const full: HandlerDef = { ...def, site: callSite() };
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
  if (opts.authorize !== undefined && parseCriterion(opts.authorize) === undefined) {
    throw new Error(
      `handler ${JSON.stringify(opts.route)}: authorize ${JSON.stringify(opts.authorize)} is not a criterion (\`name\` or \`name(arg, …)\`, e.g. "role(staff)")`,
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
    catchAll: false,
    fn,
    pattern,
  });
}

/** Declare a single-function component: `fn` receives every request (no routing). */
export function http(
  fn: HandlerFn,
  opts: Omit<HandlerOptions, "route" | "methods"> = {},
): HandlerDef {
  if (opts.authorize !== undefined && parseCriterion(opts.authorize) === undefined) {
    throw new Error(`http(): authorize ${JSON.stringify(opts.authorize)} is not a criterion`);
  }
  return register({
    route: "",
    methods: [],
    caller: opts.caller ?? "optional",
    authorize: opts.authorize,
    stream: opts.stream === true,
    name: opts.name,
    catchAll: true,
    fn,
    pattern: undefined,
  });
}

/** Install the component's `Policy` (the default understands public/authenticated/role(x)). */
export function setPolicy(p: Policy): void {
  policy = p;
}

/** Every registered handler, in registration order. */
export function registered(): readonly HandlerDef[] {
  return registry;
}

/** @internal Forget every registration (tests). */
export function resetRegistry(): void {
  registry.length = 0;
  policy = new DefaultPolicy();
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

  /** Run an in-guest `Authenticator` (opt-in); its caller replaces the host's for this request. */
  async authenticate(auth: Authenticator, req: Request): Promise<Caller | undefined> {
    const c = await auth.authenticate(req);
    if (c !== undefined) this.#caller = c;
    return c;
  }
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
  const catchAll = defs.filter((d) => d.catchAll);
  const routes = defs.filter((d) => !d.catchAll);
  let chosen: HandlerDef;
  let caps: Captures = { params: {}, splat: undefined };
  if (catchAll.length === 1 && routes.length === 0) {
    chosen = catchAll[0] as HandlerDef;
  } else if (catchAll.length === 0 && routes.length > 0) {
    const path = new URL(req.url).pathname;
    let best: [HandlerDef, Captures, [number, boolean, number]] | undefined;
    const allow: string[] = [];
    for (const d of routes) {
      const m = d.pattern?.matches(path);
      if (!m) continue;
      if (!methodMatches(d.methods, req.method)) {
        allow.push(...d.methods);
        continue;
      }
      const spec = (d.pattern as Pattern).specificity();
      if (!best || compareSpecificity(spec, best[2]) > 0) best = [d, m, spec];
    }
    if (!best) {
      if (allow.length > 0) {
        return plain(405, "method not allowed", { allow: [...new Set(allow)].sort().join(", ") });
      }
      return plain(404, "not found");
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
  if (chosen.authorize !== undefined && decide(policy, caller, chosen.authorize) !== "allow") {
    return caller === undefined ? plain(401, "unauthorized") : plain(403, "forbidden");
  }
  const ctx = new Ctx(caller, policy, chosen.route, chosen.name);
  try {
    return toResponse(await chosen.fn(ctx, routed(req, caps)));
  } catch (e) {
    if (e instanceof HttpError) return plain(e.status, e.message);
    logError(e);
    return plain(500, "internal error");
  }
}

interface FetchEvent {
  readonly request: Request;
  respondWith(r: Response | Promise<Response>): void;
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
  (globalThis as unknown as {
    addEventListener(type: "fetch", f: (e: FetchEvent) => void): void;
  }).addEventListener("fetch", (event) => {
    event.respondWith(dispatch(event.request));
  });
}
