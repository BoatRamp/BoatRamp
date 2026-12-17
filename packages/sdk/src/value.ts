// SQL values: the cells the `sql` and `orm` modules bind and return — the host's
// `sql-types.value` variant, in the shape the component bindings carry it (`{ tag, val }`, an
// `s64` as a `bigint`).
//
// Conversions from plain JavaScript (`toValue`) are deliberately unambiguous:
//   null/undefined → null · boolean → boolean · a safe-integer number or a bigint → integer ·
//   any other number → float · string → text · Uint8Array → blob · Date → text (RFC 3339, the
//   same text the Rust SDK writes for a `jiff::Timestamp`) · a `Value` → itself.
// A JSON document is never inferred from an object: use `json(x)` (which marks the component as
// needing the host's `sql-json` feature) — or pass the object's text with `text(...)`.

import { mark, SQL_JSON } from "./requires.js";

/** A bound parameter or a returned cell (`sql-types.value`). */
export type Value =
  | { tag: "null" }
  | { tag: "boolean"; val: boolean }
  | { tag: "integer"; val: bigint }
  | { tag: "float"; val: number }
  | { tag: "text"; val: string }
  | { tag: "blob"; val: Uint8Array }
  | { tag: "json"; val: string };

/** The variant name of a value (`"integer"`, `"text"`, …). */
export type ValueKind = Value["tag"];

/** Anything `toValue` accepts. */
export type ValueLike =
  | Value
  | null
  | undefined
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | Date;

/** SQL `NULL`. */
export const NULL: Value = Object.freeze({ tag: "null" }) as Value;

const I64_MIN = -(2n ** 63n);
const I64_MAX = 2n ** 63n - 1n;

/** An integer value (`s64`). Throws when out of the signed 64-bit range or not an integer. */
export function int(n: number | bigint): Value {
  const val = typeof n === "bigint" ? n : Number.isInteger(n) ? BigInt(n) : NaN;
  if (typeof val !== "bigint" || val < I64_MIN || val > I64_MAX) {
    throw new RangeError(`not a 64-bit integer: ${String(n)}`);
  }
  return { tag: "integer", val };
}

/** A float value (use it for a whole-number float: `float(3)` is `3.0`, not the integer `3`). */
export function float(n: number): Value {
  return { tag: "float", val: n };
}

/** A text value. */
export function text(s: string): Value {
  return { tag: "text", val: s };
}

/** A boolean value. */
export function bool(b: boolean): Value {
  return { tag: "boolean", val: b };
}

/** A blob value. */
export function blob(b: Uint8Array): Value {
  return { tag: "blob", val: b };
}

/**
 * A JSON document (bound with the engine's JSON column type: `jsonb`/`json` on Postgres, a JSON
 * string on MySQL, text on SQLite). Marks the component as needing the host's `sql-json`.
 */
export function json(value: unknown): Value {
  mark(SQL_JSON);
  return { tag: "json", val: JSON.stringify(value) ?? "null" };
}

/** A JSON document from already-serialized text. Marks `sql-json`. */
export function jsonText(textValue: string): Value {
  mark(SQL_JSON);
  return { tag: "json", val: textValue };
}

const KINDS = new Set(["null", "boolean", "integer", "float", "text", "blob", "json"]);

/** Whether `x` is already a `Value`. */
export function isValue(x: unknown): x is Value {
  return (
    typeof x === "object" &&
    x !== null &&
    !(x instanceof Uint8Array) &&
    !(x instanceof Date) &&
    KINDS.has((x as { tag?: unknown }).tag as string)
  );
}

/** RFC 3339 UTC text for a `Date`, without a zero fraction (the `jiff::Timestamp` spelling). */
export function timestampText(d: Date): string {
  if (Number.isNaN(d.getTime())) throw new RangeError("invalid Date");
  const iso = d.toISOString(); // YYYY-MM-DDTHH:MM:SS.mmmZ
  const [head, frac] = iso.slice(0, -1).split(".");
  const trimmed = (frac ?? "").replace(/0+$/, "");
  return trimmed ? `${head}.${trimmed}Z` : `${head}Z`;
}

/** Convert a plain JavaScript value to a `Value` (see the module notes for the rules). */
export function toValue(x: ValueLike): Value {
  if (x === null || x === undefined) return NULL;
  switch (typeof x) {
    case "boolean":
      return bool(x);
    case "bigint":
      return int(x);
    case "number":
      return Number.isSafeInteger(x) && !Object.is(x, -0) ? int(x) : float(x);
    case "string":
      return text(x);
    default:
      break;
  }
  if (x instanceof Uint8Array) return blob(x);
  if (x instanceof Date) return text(timestampText(x));
  if (isValue(x)) return x;
  throw new TypeError(
    "not a SQL value: pass a primitive, Uint8Array, Date or Value — a JSON document must be " +
      "explicit: json(x)",
  );
}

/** Why a cell could not be decoded. */
export class DecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DecodeError";
  }
}

function typeErr(expected: string, v: Value): never {
  throw new DecodeError(`expected ${expected}, found ${v.tag}`);
}

/** A cell as an integer `number` (throws when not an integer or not a safe integer). */
export function asInt(v: Value): number {
  if (v.tag !== "integer") typeErr("integer", v);
  const n = Number(v.val);
  if (!Number.isSafeInteger(n)) throw new DecodeError("integer out of range for number");
  return n;
}

/** A cell as a `bigint`. */
export function asBigInt(v: Value): bigint {
  if (v.tag !== "integer") typeErr("integer", v);
  return v.val;
}

/** A cell as a float `number` (an integer cell converts). */
export function asFloat(v: Value): number {
  if (v.tag === "float") return v.val;
  if (v.tag === "integer") return Number(v.val);
  typeErr("float", v);
}

/** A cell as text (a JSON cell is its JSON text). */
export function asText(v: Value): string {
  if (v.tag === "text" || v.tag === "json") return v.val;
  typeErr("text", v);
}

/** A cell as a boolean (`0`/`1` integers convert: SQLite and MySQL have no boolean class). */
export function asBool(v: Value): boolean {
  if (v.tag === "boolean") return v.val;
  if (v.tag === "integer" && (v.val === 0n || v.val === 1n)) return v.val === 1n;
  typeErr("boolean", v);
}

/** A cell as bytes. */
export function asBlob(v: Value): Uint8Array {
  if (v.tag === "blob") return v.val;
  typeErr("blob", v);
}

/** A cell parsed as JSON (a JSON or text cell; `NULL` is `null`). */
export function asJson<T = unknown>(v: Value): T {
  if (v.tag === "null") return null as T;
  if (v.tag !== "json" && v.tag !== "text") typeErr("json", v);
  try {
    return JSON.parse(v.val) as T;
  } catch (e) {
    throw new DecodeError(`invalid json: ${(e as Error).message}`);
  }
}

/** A cell as a `Date`: RFC 3339 text, or integer Unix seconds. */
export function asTimestamp(v: Value): Date {
  if (v.tag === "integer") return new Date(Number(v.val) * 1000);
  if (v.tag === "text") {
    const d = new Date(v.val);
    if (Number.isNaN(d.getTime())) throw new DecodeError(`invalid timestamp: ${v.val}`);
    return d;
  }
  typeErr("timestamp", v);
}

/**
 * The natural JavaScript value of a cell: `null`, a boolean, a number (a `bigint` when the integer
 * is not safe), a string, a `Uint8Array`, or — for a JSON cell — the parsed document.
 */
export function fromValue(v: Value): unknown {
  switch (v.tag) {
    case "null":
      return null;
    case "boolean":
    case "float":
    case "text":
    case "blob":
      return v.val;
    case "integer": {
      const n = Number(v.val);
      return Number.isSafeInteger(n) ? n : v.val;
    }
    case "json":
      return asJson(v);
  }
}
