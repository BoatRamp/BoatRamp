// Errors. Every case the host reports is kept (discriminated unions), and a handler that throws is
// answered safely: an `HttpError` becomes its status + message, anything else a sanitized `500`.

/** The host's `sql-types.error` variant. */
export type SqlErrorKind = "syntax" | "constraint" | "other";

/** A statement failed on the host (`sql` and `orm`). */
export class SqlError extends Error {
  readonly kind: SqlErrorKind;
  readonly detail: string;

  constructor(kind: SqlErrorKind, detail: string, context?: string) {
    super(`${context ? `${context}: ` : ""}${kind}: ${detail}`);
    this.name = "SqlError";
    this.kind = kind;
    this.detail = detail;
  }
}

/** A deliberate HTTP outcome: thrown from a handler, it is answered with `status` + `message`. */
export class HttpError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "HttpError";
    this.status = status;
  }

  static badRequest(message: string): HttpError {
    return new HttpError(400, message);
  }
  static unauthorized(message = "unauthorized"): HttpError {
    return new HttpError(401, message);
  }
  static forbidden(message = "forbidden"): HttpError {
    return new HttpError(403, message);
  }
  static notFound(message = "not found"): HttpError {
    return new HttpError(404, message);
  }
}

/** A capability was used outside a boatramp host (e.g. a unit test without a stub). */
export class OffHostError extends Error {
  readonly capability: string;

  constructor(capability: string) {
    super(`${capability} is only available on a boatramp host`);
    this.name = "OffHostError";
    this.capability = capability;
  }
}

/**
 * The error value of a failed host call. The component bindings throw a failed `result` as an
 * error carrying the WIT error value in `payload`.
 * @internal
 */
export function hostErrorPayload(e: unknown): unknown {
  if (e && typeof e === "object" && "payload" in e) return (e as { payload: unknown }).payload;
  return undefined;
}

/** @internal Map a thrown host `sql-types.error` to a `SqlError`; rethrow anything else. */
export function sqlError(e: unknown, context: string): never {
  const p = hostErrorPayload(e) as { tag?: unknown; val?: unknown } | undefined;
  if (p && (p.tag === "syntax" || p.tag === "constraint" || p.tag === "other")) {
    throw new SqlError(p.tag, String(p.val ?? ""), context);
  }
  throw e;
}
