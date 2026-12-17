// `@boatramp/sdk/columns` — column types for `defineTable`: `import * as t from
// "@boatramp/sdk/columns"`, then `t.int()`, `t.text()`, `t.json<T>()`, …
// Each is a standalone function: a bundler drops the kinds a component never declares, so the
// JSON kind's `sql-json` usage marker survives only when a table really has a `t.json` column.
// The optional argument is the SQL column name (default: the property key).

import {
  asBigInt,
  asBlob,
  asBool,
  asFloat,
  asInt,
  asJson,
  asText,
  asTimestamp,
  blob as blobValue,
  bool as boolValue,
  float as floatValue,
  int as intValue,
  json as jsonValue,
  text as textValue,
  timestampText,
} from "../value.js";
import { type ColKind, ColumnType } from "./coltype.js";

const kind = <T>(k: ColKind<T>): ColKind<unknown> => k as ColKind<unknown>;

/** An integer column read as a `number` (a safe integer). */
export function int(column?: string): ColumnType<number> {
  return new ColumnType(kind({ kind: "int", bind: (v: number) => intValue(v), decode: asInt }), column);
}

/** An integer column read as a `bigint`. */
export function bigint(column?: string): ColumnType<bigint> {
  return new ColumnType(
    kind({ kind: "bigint", bind: (v: bigint) => intValue(v), decode: asBigInt }),
    column,
  );
}

/** A floating-point column. */
export function float(column?: string): ColumnType<number> {
  return new ColumnType(
    kind({ kind: "float", bind: (v: number) => floatValue(v), decode: asFloat }),
    column,
  );
}

/** A text column. */
export function text(column?: string): ColumnType<string> {
  return new ColumnType(kind({ kind: "text", bind: (v: string) => textValue(v), decode: asText }), column);
}

/** A boolean column (`0`/`1` on engines without a boolean type). */
export function bool(column?: string): ColumnType<boolean> {
  return new ColumnType(kind({ kind: "bool", bind: (v: boolean) => boolValue(v), decode: asBool }), column);
}

/** A binary column. */
export function blob(column?: string): ColumnType<Uint8Array> {
  return new ColumnType(
    kind({ kind: "blob", bind: (v: Uint8Array) => blobValue(v), decode: asBlob }),
    column,
  );
}

/** A timestamp column (RFC 3339 text; reads Unix seconds too). */
export function timestamp(column?: string): ColumnType<Date> {
  return new ColumnType(
    kind({ kind: "timestamp", bind: (v: Date) => textValue(timestampText(v)), decode: asTimestamp }),
    column,
  );
}

/** A JSON column (written as a JSON document: needs the host's `sql-json`, derived from use). */
export function json<J>(column?: string): ColumnType<J> {
  return new ColumnType(kind({ kind: "json", bind: (v: unknown) => jsonValue(v), decode: asJson }), column);
}
