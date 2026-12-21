// Errors. Every case the host reports is kept (discriminated unions), and a handler that throws is
// answered safely: an `HttpError` becomes its status + message, anything else a sanitized `500`.

/**
 * The host's `sql-types.error` variant, plus `unsupported`: an `orm` query the bound database's
 * ENGINE cannot run safely, refused by the host (retrying it unchanged never helps; `detail` names
 * the remedy). Today, on MySQL: `returning(...)` on an insert/update/delete (MySQL has no
 * `RETURNING` — re-read the written rows with a `select`), and a tenant-scoped upsert
 * (`onConflictUpdate` / `onConflictDoNothing`) on a table whose unique keys are not
 * tenant-partitioned and whose UPDATE triggers the host cannot rule out. The same builders compile
 * unchanged on SQLite and Postgres.
 */
export type SqlErrorKind = "syntax" | "constraint" | "other" | "unsupported";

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

/**
 * @internal Whether a host `syntax` message from an `orm` call is an engine refusal (the
 * `unsupported` kind). The host reports those through `syntax` with a fixed message shape; the
 * host's golden tests pin the same shapes (and the Rust SDK's `SqlError::from_orm_syntax`).
 */
export function isOrmEngineRefusal(message: string): boolean {
  const dialectUnsupported = message.includes(" is not supported on the ") && message.includes(" dialect: ");
  const unsafeUpsert = message.startsWith("tenant-scoped upsert on `") && message.includes(" refused on MySQL");
  return dialectUnsupported || unsafeUpsert;
}

/** @internal `sqlError` for an `orm` call: an engine refusal surfaces as the `unsupported` kind. */
export function ormError(e: unknown, context: string): never {
  const p = hostErrorPayload(e) as { tag?: unknown; val?: unknown } | undefined;
  if (p && p.tag === "syntax" && isOrmEngineRefusal(String(p.val ?? ""))) {
    throw new SqlError("unsupported", String(p.val ?? ""), context);
  }
  sqlError(e, context);
}

/** @internal Map a thrown host `sql-types.error` to a `SqlError`; rethrow anything else. */
export function sqlError(e: unknown, context: string): never {
  const p = hostErrorPayload(e) as { tag?: unknown; val?: unknown } | undefined;
  if (p && (p.tag === "syntax" || p.tag === "constraint" || p.tag === "other")) {
    throw new SqlError(p.tag, String(p.val ?? ""), context);
  }
  throw e;
}

/**
 * A failed host call of a capability module (`migrate`, `kv`, `blob`, `messaging`, `http`,
 * `email`, `invoke`, `graphql`): `kind` is the host's error case (its WIT name, e.g.
 * `"access-denied"`, `"not-a-migration"`) and `detail` the case's message, when it carries one.
 * Every case the host reports is kept; each module narrows `kind` to its own union (`KvError`,
 * `MigrateError`, …). Thrown from a handler, it is answered with a sanitized `500` (like any
 * non-`HttpError`).
 */
export class CapabilityError<K extends string = string> extends Error {
  /** The module that failed (`"kv"`, `"migrate"`, …). */
  readonly capability: string;
  /** The host's error case. */
  readonly kind: K;
  /** The case's message (`""` when it carries none). */
  readonly detail: string;

  constructor(capability: string, kind: K, detail = "", context?: string) {
    super(`${capability}${context ? ` ${context}` : ""}: ${kind}${detail ? `: ${detail}` : ""}`);
    this.name = "CapabilityError";
    this.capability = capability;
    this.kind = kind;
    this.detail = detail;
  }
}

/**
 * @internal Map a thrown host error through `make`: a `{ tag, val? }` variant payload keeps its
 * case; a bare string payload (`wasi:blobstore`, `blob-list`) is `fallbackKind` with that message.
 * Anything that is not a host error is rethrown unchanged.
 */
export function rethrowHost(
  e: unknown,
  make: (kind: string, detail: string) => Error,
  fallbackKind = "failed",
): never {
  const p = hostErrorPayload(e);
  if (p && typeof p === "object" && "tag" in p) {
    const { tag, val } = p as { tag: unknown; val?: unknown };
    const detail =
      val === undefined
        ? ""
        : typeof val === "string"
          ? val
          : JSON.stringify(val, (_k, v: unknown) => (typeof v === "bigint" ? v.toString() : v));
    throw make(String(tag), detail);
  }
  if (typeof p === "string") throw make(fallbackKind, p);
  throw e;
}
