// `@boatramp/sdk/sql` — raw SQL over the host's `boatramp:handlers/sql-query`.
//
// Parameters are numbered `?1`, `?2`, … on every engine (the host rewrites them for Postgres and
// MySQL) and bind positionally from `params`; plain JavaScript values convert with `toValue`
// (a JSON document must be explicit: `json(x)`). The host wraps each invocation in one
// transaction per opened database, committed on a successful response.
//
//   import * as sql from "@boatramp/sdk/sql";
//   const db = sql.open();
//   db.execute("INSERT INTO hits (id) VALUES (?1)", [1]);
//   const n = db.queryOne("SELECT count(*) AS n FROM hits").int("n");

import { open as hostOpen, openReadOnly as hostOpenReadOnly } from "boatramp:handlers/sql-query";
import type { Database as HostDatabase } from "boatramp:handlers/sql-query";
import { HttpError, sqlError } from "./error.js";
import { type Row, Rows } from "./rows.js";
import { toValue, type ValueLike } from "./value.js";

export { Row, Rows } from "./rows.js";
export { SqlError } from "./error.js";

/** A handle to one of the site's named databases. */
export class Database {
  readonly #db: HostDatabase;
  readonly #name: string;

  /** @internal */
  constructor(db: HostDatabase, name: string) {
    this.#db = db;
    this.#name = name;
  }

  /** The database name this handle was opened with (`""` = the default). */
  get name(): string {
    return this.#name;
  }

  /** Run a row-returning statement. */
  query(statement: string, params: readonly ValueLike[] = []): Rows {
    try {
      return Rows.fromHost(this.#db.query(statement, params.map(toValue)));
    } catch (e) {
      sqlError(e, "query");
    }
  }

  /** Run a statement and return its first row (`undefined` when there is none). */
  queryOptional(statement: string, params: readonly ValueLike[] = []): Row | undefined {
    return this.query(statement, params).first();
  }

  /** Run a statement and return its first row; no row is a `404` `HttpError`. */
  queryOne(statement: string, params: readonly ValueLike[] = []): Row {
    const row = this.queryOptional(statement, params);
    if (!row) throw HttpError.notFound();
    return row;
  }

  /** Run a non-row statement; the number of affected rows (`0` for DDL). */
  execute(statement: string, params: readonly ValueLike[] = []): number {
    try {
      return Number(this.#db.execute(statement, params.map(toValue)));
    } catch (e) {
      sqlError(e, "execute");
    }
  }
}

/** Open the database the operator bound under `name` (`""`, the default, is the default db). */
export function open(name = ""): Database {
  try {
    return new Database(hostOpen(name), name);
  } catch (e) {
    sqlError(e, `open ${JSON.stringify(name)}`);
  }
}

/**
 * Open a database for read-only use (routed to a read replica where one is configured; a replica
 * may lag). With no replica this behaves exactly like `open`.
 */
export function openReadOnly(name = ""): Database {
  try {
    return new Database(hostOpenReadOnly(name), name);
  } catch (e) {
    sqlError(e, `open ${JSON.stringify(name)} (read-only)`);
  }
}
