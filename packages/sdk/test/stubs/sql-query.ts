import { host, type QueryResult } from "./host.js";
import type { Value } from "../../src/value.js";

export class Database {
  constructor(readonly name: string, readonly readOnly: boolean) {}
  query(statement: string, params: Value[]): QueryResult {
    host.record("sql-query", "query", [this.name, statement, params]);
    return host.nextResult();
  }
  execute(statement: string, params: Value[]): bigint {
    host.record("sql-query", "execute", [this.name, statement, params]);
    return host.nextCount();
  }
}

export function open(name: string): Database {
  host.record("sql-query", "open", [name]);
  if (name === "missing") throw Object.assign(new Error("err"), { payload: { tag: "other", val: "no database granted under that name" } });
  return new Database(name, false);
}

export function openReadOnly(name: string): Database {
  host.record("sql-query", "open-read-only", [name]);
  return new Database(name, true);
}
