// The Connect / gRPC-web wire framing (parity with the Rust `boatramp-connect-frame` crate the host
// and the Rust SDK share): the 5-byte length-prefixed envelope, the end-of-stream frames, and the one
// status vocabulary both protocols carry. Pure bytes.

/** The canonical gRPC / Connect status codes, by their Connect name. */
export type Code =
  | "ok"
  | "canceled"
  | "unknown"
  | "invalid_argument"
  | "deadline_exceeded"
  | "not_found"
  | "already_exists"
  | "permission_denied"
  | "resource_exhausted"
  | "failed_precondition"
  | "aborted"
  | "out_of_range"
  | "unimplemented"
  | "internal"
  | "unavailable"
  | "data_loss"
  | "unauthenticated";

const CODES: readonly [Code, number, number][] = [
  ["ok", 0, 200],
  ["canceled", 1, 499],
  ["unknown", 2, 500],
  ["invalid_argument", 3, 400],
  ["deadline_exceeded", 4, 504],
  ["not_found", 5, 404],
  ["already_exists", 6, 409],
  ["permission_denied", 7, 403],
  ["resource_exhausted", 8, 429],
  ["failed_precondition", 9, 412],
  ["aborted", 10, 409],
  ["out_of_range", 11, 400],
  ["unimplemented", 12, 501],
  ["internal", 13, 500],
  ["unavailable", 14, 503],
  ["data_loss", 15, 500],
  ["unauthenticated", 16, 401],
];

/** Whether `c` is a status code. */
export function isCode(c: unknown): c is Code {
  return typeof c === "string" && CODES.some(([k]) => k === c);
}

/** The gRPC numeric status of `code`. */
export function grpcStatus(code: Code): number {
  return (CODES.find(([c]) => c === code) as [Code, number, number])[1];
}

/** The HTTP status a Connect-unary error of `code` answers with. */
export function httpStatus(code: Code): number {
  return (CODES.find(([c]) => c === code) as [Code, number, number])[2];
}

/** The code for an HTTP status (Connect's mapping; anything else is `unknown`). */
export function codeFromHttpStatus(status: number): Code {
  const m: Record<number, Code> = {
    200: "ok",
    400: "invalid_argument",
    401: "unauthenticated",
    403: "permission_denied",
    404: "not_found",
    409: "aborted",
    412: "failed_precondition",
    429: "resource_exhausted",
    499: "canceled",
    501: "unimplemented",
    503: "unavailable",
    504: "deadline_exceeded",
  };
  return m[status] ?? "unknown";
}

/** The protocol a request speaks, by its `Content-Type`. */
export type Protocol = "connect-unary" | "connect-streaming" | "grpc-web";

/** A parsed `Content-Type`. */
export interface Wire {
  protocol: Protocol;
  codec: "proto" | "json";
}

/** Recognize a Connect / gRPC-web content type (`undefined`: not an RPC; answer `415`). */
export function parseContentType(contentType: string | null): Wire | undefined {
  const main = (contentType ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
  switch (main) {
    case "application/proto":
    case "application/protobuf":
    case "application/x-protobuf":
      return { protocol: "connect-unary", codec: "proto" };
    case "application/json":
      return { protocol: "connect-unary", codec: "json" };
    case "application/connect+proto":
      return { protocol: "connect-streaming", codec: "proto" };
    case "application/connect+json":
      return { protocol: "connect-streaming", codec: "json" };
    case "application/grpc-web+proto":
    case "application/grpc-web":
      return { protocol: "grpc-web", codec: "proto" };
    case "application/grpc-web+json":
      return { protocol: "grpc-web", codec: "json" };
    default:
      return undefined;
  }
}

/** The response `Content-Type` for `wire`. */
export function responseContentType(w: Wire): string {
  if (w.protocol === "connect-unary") return w.codec === "json" ? "application/json" : "application/proto";
  if (w.protocol === "connect-streaming") return `application/connect+${w.codec}`;
  return `application/grpc-web+${w.codec}`;
}

/** Whether `wire` frames its messages (and ends with an end-of-stream frame). */
export function isEnveloped(w: Wire): boolean {
  return w.protocol !== "connect-unary";
}

export const FLAG_COMPRESSED = 0x01;
export const FLAG_CONNECT_END_STREAM = 0x02;
export const FLAG_GRPC_WEB_TRAILER = 0x80;

/** One envelope: `flags`, a big-endian u32 length, the payload. */
export function encodeEnvelope(flags: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.length);
  out[0] = flags;
  new DataView(out.buffer).setUint32(1, payload.length, false);
  out.set(payload, 5);
  return out;
}

/** One decoded frame. */
export interface Frame {
  flags: number;
  payload: Uint8Array;
}

/** Every complete frame of `buf` (throws on a truncated one). */
export function decodeFrames(buf: Uint8Array): Frame[] {
  const out: Frame[] = [];
  let at = 0;
  while (at < buf.length) {
    if (buf.length - at < 5) throw new Error("truncated envelope prefix");
    const len = new DataView(buf.buffer, buf.byteOffset + at + 1, 4).getUint32(0, false);
    if (buf.length - at - 5 < len) throw new Error(`envelope declares ${len} payload bytes but fewer are present`);
    out.push({ flags: buf[at] as number, payload: buf.subarray(at + 5, at + 5 + len) });
    at += 5 + len;
  }
  return out;
}

/** The single request message of `body` for `wire` (unary and server-streaming take one). */
export function requestMessage(w: Wire, body: Uint8Array): Uint8Array {
  if (!isEnveloped(w)) return body;
  if (body.length === 0) throw new Error("expected one request message, found none");
  if (body.length < 5) throw new Error("truncated envelope prefix");
  const flags = body[0] as number;
  const len = new DataView(body.buffer, body.byteOffset + 1, 4).getUint32(0, false);
  if (body.length - 5 < len) throw new Error(`envelope declares ${len} payload bytes but only ${body.length - 5} are present`);
  if (flags & FLAG_COMPRESSED) throw new CompressedFrame();
  if (flags & (FLAG_CONNECT_END_STREAM | FLAG_GRPC_WEB_TRAILER)) {
    throw new Error("expected a data frame, found an end-of-stream frame");
  }
  if (body.length !== 5 + len) {
    throw new Error("expected exactly one request message (client streaming is not served)");
  }
  return body.subarray(5, 5 + len);
}

/** @internal A compressed inbound frame (identity encoding only). */
export class CompressedFrame extends Error {
  constructor() {
    super("compressed frames are not supported (identity encoding only)");
  }
}

const enc = new TextEncoder();

/** `grpc-message` percent-encoding (bytes outside 0x20..0x7E and `%`). */
function pctEncode(message: string): string {
  let out = "";
  for (const b of enc.encode(message)) {
    out += b >= 0x20 && b <= 0x7e && b !== 0x25 ? String.fromCharCode(b) : `%${b.toString(16).toUpperCase().padStart(2, "0")}`;
  }
  return out;
}

/** A gRPC-web trailers frame carrying the status. */
export function encodeGrpcWebTrailers(code: Code, message: string): Uint8Array {
  let block = `grpc-status: ${grpcStatus(code)}\r\n`;
  if (message !== "") block += `grpc-message: ${pctEncode(message)}\r\n`;
  return encodeEnvelope(FLAG_GRPC_WEB_TRAILER, enc.encode(block));
}

/** The JSON body of a Connect error: `{"code", "message"?}`. */
export function connectErrorJson(code: Code, message: string): string {
  return JSON.stringify(message === "" ? { code } : { code, message });
}

/** A Connect EndStream frame (`{}` for ok, else `{"error": {...}}`). */
export function encodeConnectEndStream(code: Code, message: string): Uint8Array {
  const body = code === "ok" ? "{}" : `{"error":${connectErrorJson(code, message)}}`;
  return encodeEnvelope(FLAG_CONNECT_END_STREAM, enc.encode(body));
}
