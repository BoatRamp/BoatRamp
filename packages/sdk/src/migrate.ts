// `@boatramp/sdk/migrate` — owner-role DDL for an in-app migration FUNCTION STEP
// (`boatramp:handlers/migrate-ddl`).
//
// The host attaches this capability ONLY while the component runs as a step of a `Project·Admin`
// migration run; each statement executes on a host-held, orchestrator-owned owner-role connection
// (the guest never sees the credential) and auto-commits. Invoked any other way (a normal request,
// a consumer, cron) every call throws `MigrateError` with kind `"not-a-migration"`.
//
//   import * as migrate from "@boatramp/sdk/migrate";
//   migrate.exec("ALTER TABLE orders ADD COLUMN note TEXT");
//   const n = migrate.query("SELECT count(*) AS n FROM orders").first()?.int("n");

import { exec as hostExec, execBatch as hostExecBatch, query as hostQuery } from "boatramp:handlers/migrate-ddl";
import { CapabilityError, rethrowHost } from "./error.js";
import { Rows } from "./rows.js";
import type { Value } from "./value.js";

/**
 * Why a `migrate` call was refused or failed — the host's `migrate-error`, every case kept:
 * `not-a-migration` (not invoked as a migration step), `ledger-protected` (the statement touched
 * the host-owned `boatramp_migrations` ledger), `txn-control` (its own BEGIN/COMMIT/ROLLBACK —
 * each call auto-commits), `sql` (the owner connection rejected it; `detail` says why), and
 * `malformed` (the host's query result was not the documented `{columns, rows}` JSON).
 */
export type MigrateErrorKind = "not-a-migration" | "ledger-protected" | "txn-control" | "sql" | "malformed";

/** A failed `migrate` call. */
export class MigrateError extends CapabilityError<MigrateErrorKind> {
  constructor(kind: MigrateErrorKind, detail = "", context?: string) {
    super("migrate", kind, detail, context);
    this.name = "MigrateError";
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new MigrateError(kind as MigrateErrorKind, detail, context));
}

/** Run a DDL/DML `script` (one or more statements) as the owner role; auto-commits on success. */
export function exec(script: string): void {
  try {
    hostExec(script);
  } catch (e) {
    fail(e, "exec");
  }
}

/** Run several scripts in order, each auto-committing. */
export function execBatch(scripts: readonly string[]): void {
  try {
    hostExecBatch([...scripts]);
  } catch (e) {
    fail(e, "exec-batch");
  }
}

/** The host's raw query result: the `{"columns": [...], "rows": [[...], ...]}` JSON text. */
export function queryJson(sql: string): string {
  try {
    return hostQuery(sql);
  } catch (e) {
    fail(e, "query");
  }
}

/**
 * Run a read query as the owner role (it sees every row — right for an in-migration check). Each
 * cell is a JSON scalar on the wire: integers, floats, booleans, text and null come back as those
 * values; a JSON document as a `json` value.
 */
export function query(sql: string): Rows {
  return parseRows(queryJson(sql));
}

/**
 * A JSON value whose numbers keep their source text (so a 64-bit integer survives exactly — a
 * plain `JSON.parse` rounds anything past 2^53 before it could become a `bigint`), and whose
 * object/array nodes keep their exact source slice.
 */
type Lossless =
  | { t: "null" }
  | { t: "bool"; v: boolean }
  | { t: "num"; src: string }
  | { t: "str"; v: string }
  | { t: "arr"; v: Lossless[]; src: string }
  | { t: "obj"; v: Map<string, Lossless>; src: string };

/** Nesting deeper than this is refused (`malformed`) rather than recursed into (stack exhaustion). */
const MAX_DEPTH = 128;

/** @internal Parse JSON losslessly (see `Lossless`). Throws `MigrateError("malformed")`. */
export function parseLossless(text: string): Lossless {
  let i = 0;
  let depth = 0;
  const bad = (what: string): never => {
    throw new MigrateError("malformed", `${what} at offset ${i}`);
  };
  const ws = () => {
    while (i < text.length && " \t\n\r".includes(text[i] as string)) i += 1;
  };
  const str = (): string => {
    const start = i;
    i += 1;
    while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    if (i >= text.length) bad("unterminated string");
    i += 1;
    return JSON.parse(text.slice(start, i)) as string;
  };
  const value = (): Lossless => {
    ws();
    const c = text[i];
    const start = i;
    if (c === "{" || c === "[") {
      depth += 1;
      if (depth > MAX_DEPTH) bad(`nesting deeper than ${MAX_DEPTH}`);
      try {
        return container(c, start);
      } finally {
        depth -= 1;
      }
    }
    return scalar(c);
  };
  const container = (c: string, start: number): Lossless => {
    if (c === "{") {
      i += 1;
      const v = new Map<string, Lossless>();
      ws();
      if (text[i] === "}") {
        i += 1;
        return { t: "obj", v, src: text.slice(start, i) };
      }
      for (;;) {
        ws();
        if (text[i] !== '"') bad("expected a key");
        const k = str();
        ws();
        if (text[i] !== ":") bad("expected `:`");
        i += 1;
        v.set(k, value());
        ws();
        if (text[i] === ",") {
          i += 1;
          continue;
        }
        if (text[i] === "}") {
          i += 1;
          return { t: "obj", v, src: text.slice(start, i) };
        }
        bad("expected `,` or `}`");
      }
    }
    if (c === "[") {
      i += 1;
      const v: Lossless[] = [];
      ws();
      if (text[i] === "]") {
        i += 1;
        return { t: "arr", v, src: text.slice(start, i) };
      }
      for (;;) {
        v.push(value());
        ws();
        if (text[i] === ",") {
          i += 1;
          continue;
        }
        if (text[i] === "]") {
          i += 1;
          return { t: "arr", v, src: text.slice(start, i) };
        }
        bad("expected `,` or `]`");
      }
    }
    return bad("expected a value");
  };
  const scalar = (c: string | undefined): Lossless => {
    if (c === '"') return { t: "str", v: str() };
    if (text.startsWith("true", i)) {
      i += 4;
      return { t: "bool", v: true };
    }
    if (text.startsWith("false", i)) {
      i += 5;
      return { t: "bool", v: false };
    }
    if (text.startsWith("null", i)) {
      i += 4;
      return { t: "null" };
    }
    const m = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(i));
    if (!m) bad("unexpected character");
    i += (m as RegExpExecArray)[0].length;
    return { t: "num", src: (m as RegExpExecArray)[0] };
  };
  const v = value();
  ws();
  if (i !== text.length) bad("trailing characters");
  return v;
}

const I64_MIN = -(2n ** 63n);
const I64_MAX = 2n ** 63n - 1n;

/** @internal Parse the host's `{columns, rows}` JSON (integers exact, as `bigint`). */
export function parseRows(json: string): Rows {
  const wire = parseLossless(json);
  const columnsNode = wire.t === "obj" ? wire.v.get("columns") : undefined;
  const rowsNode = wire.t === "obj" ? wire.v.get("rows") : undefined;
  if (columnsNode?.t !== "arr" || rowsNode?.t !== "arr") {
    throw new MigrateError("malformed", "expected an object with `columns` and `rows` arrays");
  }
  const columns = columnsNode.v.map((c) => (c.t === "str" ? c.v : ""));
  const rows = rowsNode.v.map((r): Value[] => {
    if (r.t !== "arr" || r.v.length !== columns.length) {
      throw new MigrateError("malformed", `a row has ${r.t === "arr" ? r.v.length : 0} cells for ${columns.length} columns`);
    }
    return r.v.map(cell);
  });
  return new Rows(columns, rows);
}

function cell(v: Lossless): Value {
  switch (v.t) {
    case "null":
      return { tag: "null" };
    case "bool":
      return { tag: "boolean", val: v.v };
    case "str":
      return { tag: "text", val: v.v };
    case "num": {
      if (/^-?\d+$/.test(v.src)) {
        const n = BigInt(v.src);
        if (n < I64_MIN || n > I64_MAX) throw new MigrateError("malformed", `integer ${v.src} is outside the 64-bit range`);
        return { tag: "integer", val: n };
      }
      return { tag: "float", val: Number(v.src) };
    }
    default:
      // A JSON document cell, exactly as the host sent it.
      return { tag: "json", val: v.src };
  }
}
