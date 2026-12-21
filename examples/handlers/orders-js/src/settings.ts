import { handler, json } from "@boatramp/sdk";
import * as orm from "@boatramp/sdk/orm";
import { ownFirst } from "@boatramp/sdk/orm";
import * as sql from "@boatramp/sdk/sql";
import { Setting } from "./schema.js";

/**
 * GET /settings — the effective settings: the caller's own override of a key wins over the shared
 * base row.
 */
export const settings = handler({ route: "GET /settings", authorize: "public" }, () => {
  sql
    .open()
    .execute(
      "CREATE TABLE IF NOT EXISTS settings (tenant_id TEXT, key TEXT NOT NULL, value TEXT NOT NULL)",
    );
  const rows = ownFirst(Setting.select()).orderBy(Setting.key).fetch(orm.open());
  // Own rows come first: keep the first row per key.
  const effective = new Map<string, { key: string; value: string }>();
  for (const s of rows) if (!effective.has(s.key)) effective.set(s.key, s);
  return json([...effective.values()].sort((a, b) => a.key.localeCompare(b.key)));
});
