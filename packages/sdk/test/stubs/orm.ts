import { host, type QueryResult } from "./host.js";

export class Database {
  constructor(readonly name: string) {}
  select(q: unknown): QueryResult {
    host.record("orm", "select", [q]);
    return host.nextResult();
  }
  insert(q: unknown): bigint {
    host.record("orm", "insert", [q]);
    return host.nextCount();
  }
  update(q: unknown): bigint {
    host.record("orm", "update", [q]);
    return host.nextCount();
  }
  delete(q: unknown): bigint {
    host.record("orm", "delete", [q]);
    return host.nextCount();
  }
  deleteReturning(q: unknown): QueryResult {
    host.record("orm", "delete-returning", [q]);
    return host.nextResult();
  }
  promote(table: string): bigint {
    host.record("orm", "promote", [table]);
    return host.nextCount();
  }
  attachReference(q: unknown): bigint {
    host.record("orm", "attach-reference", [q]);
    return host.nextCount();
  }
}

export function open(name: string): Database {
  host.record("orm", "open", [name]);
  return new Database(name);
}
