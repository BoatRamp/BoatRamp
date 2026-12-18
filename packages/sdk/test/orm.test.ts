import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeEach, describe, expect, test } from "vitest";
import * as orm from "../src/orm/index.js";
import {
  col,
  countDistinct,
  deleteFrom,
  distance,
  insert,
  isOwn,
  ownFirst,
  relatedCount,
  select,
  update,
  vecLiteral,
} from "../src/orm/index.js";
import { COUNT_DISTINCT, lastMark, mark, ORM_OWN_PREF, ORM_SUBQUERY, ORM_VECTOR } from "../src/requires.js";
import { HttpError, SqlError } from "../src/error.js";
import { host, HostError } from "./stubs/host.js";
import { Order, Orders } from "./orm-cases.js";

beforeEach(() => host.reset());

describe("value-level features carry their usage marker", () => {
  const cases: [string, () => unknown, string][] = [
    ["relatedCount", () => relatedCount("t", col("a").eq(1)), ORM_SUBQUERY],
    ["inSubquery", () => orm.inSubquery(col("a"), "id", "t", col("b").eq(1)), ORM_SUBQUERY],
    ["relatedScalar", () => orm.relatedScalar("c", "t", col("b").eq(1)), ORM_SUBQUERY],
    ["isOwn", () => isOwn(), ORM_OWN_PREF],
    ["ownFirst", () => ownFirst(select("t")), ORM_OWN_PREF],
    ["countDistinct", () => countDistinct(col("a")), COUNT_DISTINCT],
    ["vecLiteral", () => vecLiteral([1]), ORM_VECTOR],
    ["distance", () => distance(col("a"), col("b"), "l2"), ORM_VECTOR],
  ];
  test.each(cases)("%s", (_name, build, marker) => {
    mark("");
    build();
    expect(lastMark()).toBe(marker);
  });
});

describe("statements", () => {
  test("builders are immutable", () => {
    const base = select("orders");
    const filtered = base.filter(col("a").eq(1));
    expect(base.lower().filter).toBeUndefined();
    expect(filtered.lower().filter).toBe(0);
  });

  test("repeated filters combine into one AND; one filter is lowered as-is", () => {
    const one = select("t").filter(col("a").eq(1)).lower();
    expect(one.preds.map((p) => p.tag)).toEqual(["compare"]);
    const two = select("t").filter(col("a").eq(1)).filter(col("b").eq(2)).lower();
    expect(two.preds.map((p) => p.tag)).toEqual(["compare", "compare", "conj"]);
    expect(two.filter).toBe(2);
  });

  test("update and delete require a filter (the host refuses unbounded ones)", () => {
    const u = update("t").set("a", 1);
    // @ts-expect-error — an UpdateBuilder has no lower(): add .filter(…) first
    expect(u.lower).toBeUndefined();
    expect(update("t").set("a", 1).filter(col("id").eq(1)).lower().filter).toBe(0);
    // @ts-expect-error — likewise a DeleteBuilder
    expect(deleteFrom("t").lower).toBeUndefined();
  });

  test("limit/offset must be u32", () => {
    expect(() => select("t").limit(-1)).toThrow(RangeError);
    expect(() => select("t").offset(1.5)).toThrow(RangeError);
  });

  test("insert from a plain object keeps key order", () => {
    const q = insert("t").row({ b: 1, a: "x" }).lower();
    expect(q.rows[0]?.cells.map((c) => c.column)).toEqual(["b", "a"]);
  });

  test("the tenant scope is never an input", () => {
    expect(select("t").lower().scope).toBeUndefined();
    expect(insert("t").value("a", 1).lower().scope).toBeUndefined();
  });
});

describe("the typed layer", () => {
  test("an operand binds as the column's type", () => {
    const q = Order.select().filter(Order.total.eq(3)).lower();
    expect(q.exprs.find((e) => e.tag === "literal")).toEqual({
      tag: "literal",
      val: { tag: "float", val: 3 },
    });
  });

  test("mismatched operand types are type errors", () => {
    // @ts-expect-error — status is text
    Order.status.eq(3);
    // @ts-expect-error — total is a number
    Order.total.eq("x");
    // @ts-expect-error — like() is for text columns
    Order.total.like("a%");
    expect(true).toBe(true);
  });

  test("insert leaves generated columns out and requires the rest", () => {
    const q = Orders.insert({ customer: "a", total: 1, status: "open" }).lower();
    expect(q.rows[0]?.cells.map((c) => c.column)).toEqual(["customer", "total", "status"]);
    // @ts-expect-error — status is required (and refused at runtime: it is not nullable)
    expect(() => Orders.insert({ customer: "a", total: 1 })).toThrow(/not nullable/);
  });

  test("a non-nullable column refuses null", () => {
    expect(() => Order.status.eq(null as never)).toThrow(/not nullable/);
    expect(Order.note.eq(null).p.k).toBe("cmp");
  });

  test("rows decode into the row type by column name", () => {
    host.results.push({
      columns: ["status", "id", "total", "customer"],
      rows: [
        {
          values: [
            { tag: "text", val: "open" },
            { tag: "integer", val: 7n },
            { tag: "integer", val: 12n },
            { tag: "text", val: "ada" },
          ],
        },
      ],
    });
    const db = orm.open();
    const [row] = Orders.select().fetch(db);
    expect(row).toEqual({ id: 7, customer: "ada", total: 12, status: "open" });
    const r: { id: number; customer: string; total: number; status: string } | undefined = row;
    expect(r).toBeDefined();
  });

  test("the defined columns are reachable both ways", () => {
    expect(Orders.c.status.name).toBe("status");
    expect(Orders.status.name).toBe("status");
    expect(Orders.columns).toEqual(["id", "customer", "total", "status"]);
    expect(Order.created.name).toBe("created_at");
  });
});

describe("execution through the host orm interface", () => {
  test("each statement reaches its database method with the lowered arena", () => {
    const db = orm.open("main");
    host.counts.push(1n, 2n, 3n, 4n);
    expect(insert("t").value("a", 1).execute(db)).toBe(1);
    expect(update("t").set("a", 2).filter(col("id").eq(1)).execute(db)).toBe(2);
    expect(deleteFrom("t").filter(col("id").eq(1)).execute(db)).toBe(3);
    expect(db.promote("carts")).toBe(4);
    expect(host.calls.map((c) => c.fn)).toEqual(["open", "insert", "update", "delete", "promote"]);
    expect((host.calls[1]?.args[0] as { table: string }).table).toBe("t");
  });

  test("fetchOne: no row is a 404; a host error keeps its case", () => {
    const db = orm.open();
    expect(() => select("t").fetchOne(db)).toThrow(HttpError);
    host.results.push(new HostError({ tag: "constraint", val: "fk" }));
    try {
      select("t").rows(db);
      expect.unreachable();
    } catch (e) {
      expect((e as SqlError).kind).toBe("constraint");
    }
  });

  // The host's MySQL engine refusals travel as `syntax`; the orm surfaces them as `unsupported`.
  // The RETURNING message is the host's own (read from the shared fixtures' MySQL golden, so a
  // rewording on the host side turns this RED); an ordinary syntax error keeps its kind.
  test("a MySQL engine refusal is the `unsupported` kind", () => {
    const fixture = JSON.parse(
      readFileSync(
        fileURLToPath(new URL("../../../crates/boatramp-sdk/fixtures/orm/insert_rows.json", import.meta.url)),
        "utf8",
      ),
    ) as { sql: { mysql: { error?: string } } };
    const golden = /^Error::Syntax\((".*")\)$/.exec(fixture.sql.mysql.error ?? "");
    expect(golden, "insert_rows is refused on MySQL").not.toBeNull();
    const returning = JSON.parse(golden![1]!) as string;
    const upsert =
      "tenant-scoped upsert on `tags` refused on MySQL: the unique key `name` does not include the tenant column";
    const db = orm.open();
    for (const [message, kind] of [
      [returning, "unsupported"],
      [upsert, "unsupported"],
      ["invalid identifier: \"x;y\"", "syntax"],
    ] as const) {
      host.results.push(new HostError({ tag: "syntax", val: message }));
      try {
        select("t").rows(db);
        expect.unreachable();
      } catch (e) {
        expect([(e as SqlError).kind, (e as SqlError).detail]).toEqual([kind, message]);
      }
    }
  });
});
