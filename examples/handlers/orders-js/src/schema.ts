import * as orm from "@boatramp/sdk/orm";
import * as t from "@boatramp/sdk/columns";
import { defineTable } from "@boatramp/sdk/orm";
import * as sql from "@boatramp/sdk/sql";

/** An order. */
export const Order = defineTable("orders", {
  id: t.int().generated(),
  customer: t.text(),
  total: t.float(),
  status: t.text(),
});

/** A configuration row: shared base rows (`tenant_id IS NULL`) and per-tenant overrides. */
export const Setting = defineTable("settings", {
  key: t.text(),
  value: t.text(),
});

/**
 * Open the default database, creating the schema on first use (raw `sql` and `orm` share the
 * invocation's transaction).
 */
export function db(): orm.Database {
  const raw = sql.open();
  raw.execute(
    "CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
      "customer TEXT NOT NULL, total REAL NOT NULL, status TEXT NOT NULL)",
  );
  raw.execute(
    "CREATE TABLE IF NOT EXISTS order_lines (id INTEGER PRIMARY KEY AUTOINCREMENT, " +
      "order_id INTEGER NOT NULL, sku TEXT NOT NULL)",
  );
  return orm.open();
}
