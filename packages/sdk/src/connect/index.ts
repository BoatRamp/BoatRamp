// `@boatramp/sdk/connect` — serve Connect / gRPC-web RPCs (unary and server-streaming) from
// handlers, with the message types and service descriptors protobuf-es generates (`protoc-gen-es`,
// the same codegen boatramp's Connect clients use). Parity with the Rust SDK's `connect` module.
//
//   import * as connect from "@boatramp/sdk/connect";
//   import { Greeter } from "./gen/connect/greeter/v1/greeter_pb.js";
//
//   connect.service(Greeter, {
//     sayHello: (_ctx, req) => ({ greeting: `hello, ${req.name || "world"}!` }),
//   }, { authorize: "public" });   // authorize is required: never public by omission
//
// `service` declares one handler per RPC on its Connect route `POST /<package>.<Service>/<Method>`
// (a server-streaming RPC as a `stream: true` route — configure the host route `streaming = true`),
// typed from the generated descriptor: a unary method returns its reply, a server-streaming method
// sends replies through `out`. Every wire a Connect or gRPC-web client speaks is served:
// Connect unary (`application/proto` | `application/json`), Connect streaming
// (`application/connect+proto` | `+json`) and gRPC-web (`application/grpc-web+proto` | `+json`).
//
// Errors: throw a `Status` — its code and message reach the client as written. An `HttpError`
// keeps its message under the matching code; anything else is `internal` with no detail (logged).
// Compressed requests are refused (`unimplemented`); responses are never compressed.
//
// Needs `@boatramp/sdk`'s peer dependency `@bufbuild/protobuf` (v2) — the runtime your generated
// code already imports.

import {
  create,
  type DescMessage,
  type DescMethod,
  type DescService,
  fromBinary,
  fromJsonString,
  type MessageInitShape,
  type MessageShape,
  toBinary,
  toJsonString,
} from "@bufbuild/protobuf";
import { type Ctx, type HandlerDef, handlerFor, type RoutedRequest } from "../app.js";
import { HttpError } from "../error.js";
import * as frame from "./frame.js";

export type { Code } from "./frame.js";

/** An RPC status: a code and a client-visible message. Throw it from an RPC. */
export class Status extends Error {
  /** The code. */
  readonly code: frame.Code;

  constructor(code: frame.Code, message = "") {
    super(message);
    this.name = "Status";
    // An unknown code (plain JS, a cast) is `unknown`, never an encoder failure mid-stream.
    this.code = frame.isCode(code) ? code : "unknown";
  }

  /** `invalid_argument`. */
  static invalidArgument(message: string): Status {
    return new Status("invalid_argument", message);
  }

  /** `not_found`. */
  static notFound(message: string): Status {
    return new Status("not_found", message);
  }

  /** `permission_denied`. */
  static permissionDenied(message: string): Status {
    return new Status("permission_denied", message);
  }

  /** `unauthenticated`. */
  static unauthenticated(message: string): Status {
    return new Status("unauthenticated", message);
  }

  /** `unimplemented`. */
  static unimplemented(message: string): Status {
    return new Status("unimplemented", message);
  }

  /** `internal` with no detail. */
  static internal(): Status {
    return new Status("internal", "internal error");
  }
}

/** What a thrown value becomes on the wire (never an internal detail). */
function toStatus(e: unknown): Status {
  if (e instanceof Status) return e;
  if (e instanceof HttpError && e.status >= 400 && e.status < 600) {
    return new Status(frame.codeFromHttpStatus(e.status), e.message);
  }
  try {
    console.error(`boatramp-sdk: rpc failed: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}`);
  } catch {
    // logging is best-effort
  }
  return Status.internal();
}

const dec = new TextDecoder();
const enc = new TextEncoder();

function decode<D extends DescMessage>(schema: D, w: frame.Wire, body: Uint8Array): MessageShape<D> {
  let raw: Uint8Array;
  try {
    raw = frame.requestMessage(w, body);
  } catch (e) {
    if (e instanceof frame.CompressedFrame) throw Status.unimplemented(e.message);
    throw Status.invalidArgument((e as Error).message);
  }
  try {
    return w.codec === "json" ? fromJsonString(schema, dec.decode(raw)) : fromBinary(schema, raw);
  } catch (e) {
    throw Status.invalidArgument(`malformed request: ${(e as Error).message}`);
  }
}

function encode<D extends DescMessage>(schema: D, w: frame.Wire, msg: MessageInitShape<D>): Uint8Array {
  const m = create(schema, msg);
  return w.codec === "json" ? enc.encode(toJsonString(schema, m)) : toBinary(schema, m);
}

function unsupportedMediaType(): Response {
  return new Response("unsupported content type: a Connect or gRPC-web request is expected\n", {
    status: 415,
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
}

/** The request's wire (identity encoding only), or the finished response. */
function wireOf(req: Request): frame.Wire | Response {
  const w = frame.parseContentType(req.headers.get("content-type"));
  if (!w) return unsupportedMediaType();
  for (const h of ["content-encoding", "connect-content-encoding", "grpc-encoding"]) {
    const v = req.headers.get(h);
    if (v !== null && v.trim().toLowerCase() !== "identity") {
      return errorResponse(w, Status.unimplemented("compressed requests are not supported"));
    }
  }
  return w;
}

function bodyOf(bytes: Uint8Array): BodyInit {
  return bytes as unknown as BodyInit;
}

function errorResponse(w: frame.Wire, s: Status): Response {
  const ct = { "content-type": frame.responseContentType(w) };
  if (w.protocol === "connect-unary") {
    return new Response(frame.connectErrorJson(s.code, s.message), {
      status: frame.httpStatus(s.code),
      headers: { "content-type": "application/json" },
    });
  }
  const end =
    w.protocol === "grpc-web"
      ? frame.encodeGrpcWebTrailers(s.code, s.message)
      : frame.encodeConnectEndStream(s.code, s.message);
  return new Response(bodyOf(end), { status: 200, headers: ct });
}

function endFrame(w: frame.Wire, s: Status | undefined): Uint8Array {
  const code = s?.code ?? "ok";
  const message = s?.message ?? "";
  return w.protocol === "grpc-web"
    ? frame.encodeGrpcWebTrailers(code, message)
    : frame.encodeConnectEndStream(code, message);
}

async function body(req: Request): Promise<Uint8Array> {
  return new Uint8Array(await req.arrayBuffer());
}

/** Serve one UNARY RPC from a handler: decode the request for its wire, run `fn`, answer in kind. */
export async function unary<I extends DescMessage, O extends DescMessage>(
  input: I,
  output: O,
  ctx: Ctx,
  req: Request,
  fn: (ctx: Ctx, request: MessageShape<I>) => MessageInitShape<O> | Promise<MessageInitShape<O>>,
): Promise<Response> {
  const w = wireOf(req);
  if (w instanceof Response) return w;
  let payload: Uint8Array;
  try {
    payload = encode(output, w, await fn(ctx, decode(input, w, await body(req))));
  } catch (e) {
    return errorResponse(w, toStatus(e));
  }
  const ct = { "content-type": frame.responseContentType(w) };
  if (!frame.isEnveloped(w)) return new Response(bodyOf(payload), { status: 200, headers: ct });
  const env = frame.encodeEnvelope(0, payload);
  const end = endFrame(w, undefined);
  const all = new Uint8Array(env.length + end.length);
  all.set(env);
  all.set(end, env.length);
  return new Response(bodyOf(all), { status: 200, headers: ct });
}

/** The sending half of a server-streaming RPC. */
export interface Sender<O extends DescMessage> {
  /**
   * Send one message (throws `Status("canceled")` once the client went away). The returned promise
   * resolves when the client is ready for more — `await` it to apply backpressure.
   */
  send(message: MessageInitShape<O>): Promise<void>;
  /** How many messages were sent. */
  readonly sent: number;
}

/**
 * Serve one SERVER-STREAMING RPC from a `stream: true` handler: decode the request, run `fn` with
 * a `Sender`, and end the stream with `fn`'s status. A Connect-unary content type is refused
 * (`415`): a streaming RPC is always enveloped.
 */
export async function serverStream<I extends DescMessage, O extends DescMessage>(
  input: I,
  output: O,
  ctx: Ctx,
  req: Request,
  fn: (ctx: Ctx, request: MessageShape<I>, out: Sender<O>) => void | Promise<void>,
): Promise<Response> {
  const w = wireOf(req);
  if (w instanceof Response) return w;
  if (!frame.isEnveloped(w)) return unsupportedMediaType();
  const raw = await body(req);
  let gone = false;
  // Senders waiting for the client to drain (resolved on `pull` / `cancel`).
  let waiting: (() => void)[] = [];
  const wake = () => {
    const w2 = waiting;
    waiting = [];
    for (const f of w2) f();
  };
  // The producer runs beside the stream (not inside `start`, whose completion gates `pull`): a
  // sender awaiting backpressure is woken by `pull`, and by `cancel` when the client leaves.
  const run = async (controller: ReadableStreamDefaultController<Uint8Array>) => {
    let sent = 0;
    const sender: Sender<O> = {
      send(message) {
        if (gone) throw new Status("canceled", "the client went away");
        const bytes = frame.encodeEnvelope(0, encode(output, w, message));
        try {
          controller.enqueue(bytes);
        } catch {
          gone = true;
          throw new Status("canceled", "the client went away");
        }
        sent += 1;
        if ((controller.desiredSize ?? 1) > 0) return Promise.resolve();
        return new Promise<void>((resolve) => waiting.push(resolve));
      },
      get sent() {
        return sent;
      },
    };
    let status: Status | undefined;
    try {
      await fn(ctx, decode(input, w, raw), sender);
    } catch (e) {
      status = toStatus(e);
    }
    if (!gone) {
      try {
        controller.enqueue(endFrame(w, status));
        controller.close();
      } catch {
        // the client went away during the last frame
      }
    }
  };
  const stream = new ReadableStream<Uint8Array>(
    {
      start(controller) {
        void run(controller);
      },
      pull() {
        wake();
      },
      cancel() {
        gone = true;
        wake();
      },
    },
    { highWaterMark: 16 },
  );
  return new Response(stream, { status: 200, headers: { "content-type": frame.responseContentType(w) } });
}

/** The implementation of a generated service descriptor, typed from it. */
export type ServiceImpl<S extends DescService> = {
  [K in keyof S["method"]]: S["method"][K] extends { methodKind: "unary"; input: infer I; output: infer O }
    ? I extends DescMessage
      ? O extends DescMessage
        ? (ctx: Ctx, request: MessageShape<I>) => MessageInitShape<O> | Promise<MessageInitShape<O>>
        : never
      : never
    : S["method"][K] extends { methodKind: "server_streaming"; input: infer I; output: infer O }
      ? I extends DescMessage
        ? O extends DescMessage
          ? (ctx: Ctx, request: MessageShape<I>, out: Sender<O>) => void | Promise<void>
          : never
        : never
      : never;
};

/** Options for `service` (per-route, applied to every RPC of the service). */
export interface ServiceOptions {
  /** `"required"`: no host-verified caller ⇒ `401` before the RPC runs. */
  caller?: "required" | "optional";
  /**
   * REQUIRED: the criterion every RPC of the service is checked against first — `"public"` for an
   * open service. A service is never public by omission.
   */
  authorize: string;
}

/**
 * Serve the generated service `svc` with `impl`: declares one handler per RPC on its Connect route
 * (`POST /<typeName>/<Method>`). Client- and bidi-streaming methods are refused (not served over
 * this transport). Call it at module top level, like `handler(...)`.
 */
export function service<S extends DescService>(svc: S, impl: ServiceImpl<S>, opts: ServiceOptions): HandlerDef[] {
  if (typeof opts?.authorize !== "string" || opts.authorize.trim() === "") {
    throw new Error(
      `connect.service(${svc.typeName}, impl, { authorize }): \`authorize\` is required ("public" for an open service)`,
    );
  }
  const defs: HandlerDef[] = [];
  for (const m of svc.methods as readonly DescMethod[]) {
    const fn = (impl as Record<string, unknown>)[m.localName];
    if (typeof fn !== "function") throw new Error(`connect.service(${svc.typeName}): no implementation of ${m.localName}`);
    const route = `POST /${svc.typeName}/${m.name}`;
    const name = `${svc.typeName}.${m.name}`;
    if (m.methodKind === "unary") {
      defs.push(
        handlerFor(service, { route, name, caller: opts.caller, authorize: opts.authorize }, (ctx, req: RoutedRequest) =>
          unary(m.input, m.output, ctx, req, fn as never),
        ),
      );
    } else if (m.methodKind === "server_streaming") {
      defs.push(
        handlerFor(service, { route, name, caller: opts.caller, authorize: opts.authorize, stream: true }, (ctx, req: RoutedRequest) =>
          serverStream(m.input, m.output, ctx, req, fn as never),
        ),
      );
    } else {
      throw new Error(`connect.service(${svc.typeName}): ${m.name} is ${m.methodKind}, which this transport does not serve`);
    }
  }
  return defs;
}
