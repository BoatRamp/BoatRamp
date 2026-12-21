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

/** @internal Parse the host's `{columns, rows}` JSON. */
export function parseRows(json: string): Rows {
  let wire: unknown;
  try {
    wire = JSON.parse(json);
  } catch (e) {
    throw new MigrateError("malformed", (e as Error).message);
  }
  const w = wire as { columns?: unknown; rows?: unknown };
  if (!w || !Array.isArray(w.columns) || !Array.isArray(w.rows)) {
    throw new MigrateError("malformed", "expected an object with `columns` and `rows` arrays");
  }
  const columns = w.columns.map(String);
  const rows = (w.rows as unknown[]).map((r): Value[] => {
    if (!Array.isArray(r) || r.length !== columns.length) {
      throw new MigrateError("malformed", `a row has ${Array.isArray(r) ? r.length : 0} cells for ${columns.length} columns`);
    }
    return r.map(cell);
  });
  return new Rows(columns, rows);
}

function cell(v: unknown): Value {
  if (v === null || v === undefined) return { tag: "null" };
  if (typeof v === "boolean") return { tag: "boolean", val: v };
  if (typeof v === "number") return Number.isInteger(v) ? { tag: "integer", val: BigInt(v) } : { tag: "float", val: v };
  if (typeof v === "string") return { tag: "text", val: v };
  return { tag: "json", val: JSON.stringify(v) };
}
