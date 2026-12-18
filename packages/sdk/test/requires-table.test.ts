// The TypeScript `requires` table IS the shared contract `requires-table.json`, which
// `crates/boatramp-sdk/tests/ts_requires_table.rs` asserts equal to the Rust SDK's
// `requires::TABLE` — so both SDKs derive `requires` through one table.
import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { deriveRequires, TABLE, tokens } from "../src/build/table.js";
import * as markers from "../src/requires.js";

const shared = JSON.parse(
  readFileSync(new URL("../requires-table.json", import.meta.url), "utf8"),
) as unknown[];

test("the TypeScript table equals the shared table, row for row", () => {
  expect(TABLE).toEqual(shared);
});

test("every marker row has its SDK marker string, spelled like the Rust SDK's", () => {
  const markerTokens = TABLE.filter((e) => e.source === "marker").map((e) => e.token);
  const strings = [
    markers.ORM_SUBQUERY,
    markers.ORM_OWN_PREF,
    markers.COUNT_DISTINCT,
    markers.ORM_VECTOR,
    markers.SQL_JSON,
    markers.STREAMING,
  ];
  expect(strings).toEqual(markerTokens.map(markers.markerString));
  expect(markers.markerString("orm-vector")).toBe("\0BRREQ:orm-vector\0");
});

test("derivation: imports, functions, exports and markers each map through the table", () => {
  expect(
    deriveRequires({
      imports: new Set(["boatramp:handlers/sql-query", "boatramp:handlers/tenancy"]),
      functions: new Set(["boatramp:handlers/tenancy#current-principal"]),
      exports: new Set(["boatramp:handlers/session-handler"]),
      markers: new Set(["orm-subquery", "streaming"]),
    }),
  ).toEqual(["orm-subquery", "session", "streaming", "tenancy", "tenancy-persona"]);
  expect(tokens()).toContain("wasi:sockets");
});
