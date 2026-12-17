import { beforeEach, expect, test } from "vitest";
import { HttpError, SqlError } from "../src/error.js";
import * as sql from "../src/sql.js";
import { json } from "../src/value.js";
import { host, HostError } from "./stubs/host.js";

beforeEach(() => host.reset());

test("parameters convert from plain JavaScript and bind positionally", () => {
  const db = sql.open();
  host.counts.push(1n);
  expect(db.execute("INSERT INTO t (a, b, c, d) VALUES (?1, ?2, ?3, ?4)", [1, "x", null, json({ k: 1 })])).toBe(1);
  expect(host.calls.at(-1)).toEqual({
    iface: "sql-query",
    fn: "execute",
    args: [
      "",
      "INSERT INTO t (a, b, c, d) VALUES (?1, ?2, ?3, ?4)",
      [
        { tag: "integer", val: 1n },
        { tag: "text", val: "x" },
        { tag: "null" },
        { tag: "json", val: '{"k":1}' },
      ],
    ],
  });
});

test("rows decode by column name, not position", () => {
  const db = sql.openReadOnly("main");
  host.results.push({
    columns: ["name", "n"],
    rows: [{ values: [{ tag: "text", val: "a" }, { tag: "integer", val: 2n }] }],
  });
  const row = db.queryOne("SELECT name, count(*) AS n FROM t GROUP BY name");
  expect(row.int("n")).toBe(2);
  expect(row.text("name")).toBe("a");
  expect(row.object()).toEqual({ name: "a", n: 2 });
  expect(() => row.int("name")).toThrow("column `name`: expected integer, found text");
  expect(() => row.int("missing")).toThrow("no column named `missing`");
  expect(host.calls[0]).toEqual({ iface: "sql-query", fn: "open-read-only", args: ["main"] });
});

test("no row is a 404 for queryOne, undefined for queryOptional", () => {
  const db = sql.open();
  expect(db.queryOptional("SELECT 1")).toBeUndefined();
  expect(() => db.queryOne("SELECT 1")).toThrow(HttpError);
});

test("every host error case is kept", () => {
  const db = sql.open();
  host.results.push(new HostError({ tag: "syntax", val: "near FROM" }));
  try {
    db.query("SELECT FROM");
    expect.unreachable();
  } catch (e) {
    expect(e).toBeInstanceOf(SqlError);
    expect([(e as SqlError).kind, (e as SqlError).detail]).toEqual(["syntax", "near FROM"]);
  }
  host.counts.push(new HostError({ tag: "constraint", val: "UNIQUE" }));
  expect(() => db.execute("INSERT")).toThrow(/constraint: UNIQUE/);
  expect(() => sql.open("missing")).toThrow(/other: no database granted/);
});
