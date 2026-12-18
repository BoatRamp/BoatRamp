// The orm database handle over the host's `boatramp:handlers/orm`.

import { open as hostOpen } from "boatramp:handlers/orm";
import type { Database as HostDatabase } from "boatramp:handlers/orm";
import { ormError, sqlError } from "../error.js";
import { Rows } from "../rows.js";
import type { AttachReference, Delete, Insert, OrmDatabase, SelectStatement, Update } from "./query.js";

/** A handle to one of the site's named databases through the `orm` interface. */
export class Database implements OrmDatabase {
  readonly #db: HostDatabase;

  /** @internal */
  constructor(db: HostDatabase) {
    this.#db = db;
  }

  /** Run a select (or a union). */
  select(q: SelectStatement<unknown>): Rows {
    try {
      return Rows.fromHost(this.#db.select(q.lowerSelect()));
    } catch (e) {
      ormError(e, "orm select");
    }
  }

  /** Run an insert; the number of rows inserted. */
  insert(q: Insert): number {
    try {
      return Number(this.#db.insert(q.lower()));
    } catch (e) {
      ormError(e, "orm insert");
    }
  }

  /** Run an update; the number of rows updated. */
  update(q: Update): number {
    try {
      return Number(this.#db.update(q.lower()));
    } catch (e) {
      ormError(e, "orm update");
    }
  }

  /** Run a delete; the number of rows deleted. */
  delete(q: Delete): number {
    try {
      return Number(this.#db.delete(q.lower()));
    } catch (e) {
      ormError(e, "orm delete");
    }
  }

  /** Run a delete and return its `RETURNING` rows (the query must have a `returning` list). */
  deleteReturning(q: Delete): Rows {
    try {
      return Rows.fromHost(this.#db.deleteReturning(q.lower()));
    } catch (e) {
      ormError(e, "orm delete-returning");
    }
  }

  /**
   * Claim the visitor's anonymous-session rows in `table` for their (now authenticated) tenant.
   * Host-mediated: the guest names neither the tenant nor the session.
   */
  promote(table: string): number {
    try {
      return Number(this.#db.promote(table));
    } catch (e) {
      ormError(e, "orm promote");
    }
  }

  /** Run an attach-reference insert. */
  attachReference(q: AttachReference): number {
    try {
      return Number(this.#db.attachReference(q.lower()));
    } catch (e) {
      ormError(e, "orm attach-reference");
    }
  }
}

/** Open the database the operator bound under `name` (`""`, the default, is the default db). */
export function open(name = ""): Database {
  try {
    return new Database(hostOpen(name));
  } catch (e) {
    sqlError(e, `orm open ${JSON.stringify(name)}`);
  }
}
