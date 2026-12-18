// The TypeScript builder for every cross-language `orm` fixture
// (`crates/boatramp-sdk/fixtures/orm/<name>.json`, PLAN-first-party-ergonomic-sdk §3.5). Each
// fixture's `arena` is what the Rust SDK lowers its builder to; the TypeScript builder below must
// lower to the identical arena (the host golden test compiles that arena to the fixture's `sql`).
//
// The `orders_*` / `settings_*` cases are the queries of the `orders` example (Rust
// `examples/handlers/orders`, JS `examples/handlers/orders-js`): their fixtures were added from the
// JS side, with the Rust spelling in `builder` for the Rust case table.

import {
  and,
  attachReference,
  avg,
  caseWhen,
  coalesce,
  col,
  count,
  countDistinct,
  countStar,
  defineTable,
  deleteFrom,
  distance,
  excluded,
  insert,
  inSubquery,
  isOwn,
  max,
  min,
  not,
  notInSubquery,
  now,
  type Op,
  or,
  ownFirst,
  relatedAgg,
  relatedCount,
  relatedScalar,
  select,
  sum,
  update,
  val,
  vecLiteral,
} from "../src/orm/index.js";
import * as t from "../src/orm/columns.js";
import { float, json } from "../src/value.js";

/** The fixtures' typed table (the Rust case table's `Order`). */
export const Order = defineTable("orders", {
  id: t.int().generated(),
  customer: t.text(),
  total: t.float(),
  status: t.text(),
  note: t.text().nullable(),
  created: t.timestamp("created_at"),
});

/** The `orders` example's tables. */
export const Orders = defineTable("orders", {
  id: t.int().generated(),
  customer: t.text(),
  total: t.float(),
  status: t.text(),
});
export const Setting = defineTable("settings", {
  key: t.text(),
  value: t.text(),
});

const ts = new Date("2026-01-02T03:04:05Z");

/** Fixture name → the lowered operation the TypeScript builder produces. */
export const CASES: Record<string, () => Op> = {
  select_basic: () => ({
    op: "select",
    query: select("orders")
      .columns([col("id"), col("total")])
      .filter(col("status").eq("open"))
      .orderByDesc(col("created_at"))
      .limit(10)
      .offset(20)
      .lower(),
  }),
  select_star_and_or: () => ({
    op: "select",
    query: select("orders")
      .filter(col("status").eq("open").and(col("total").gt(100).or(col("vip").eq(true))))
      .filter(col("deleted").eq(false))
      .lower(),
  }),
  select_predicates: () => ({
    op: "select",
    query: select("orders")
      .filter(
        and(
          col("total").between(10, 20),
          col("status").in(["open", "paid"]),
          col("id").notIn([1, 2]),
          col("customer").like("a%"),
          col("customer").ilike("%B"),
          col("note").isNull(),
          col("paid_at").isNotNull(),
          not(col("total").notBetween(0, 1)),
          col("a").ne(1),
          col("b").lt(2),
          col("c").le(3),
          col("d").ge(4),
        ),
      )
      .lower(),
  }),
  select_join_group_having: () => ({
    op: "select",
    query: select("orders")
      .alias("o")
      .column(col("o.customer"))
      .columnAs(countStar(), "n")
      .columnAs(sum(col("o.total")), "spent")
      .columnAs(avg(col("o.total")), "mean")
      .columnAs(min(col("o.total")), "lo")
      .columnAs(max(col("o.total")), "hi")
      .joinAs("customers", "c", col("c.id").eq(col("o.customer")))
      .leftJoin("refunds", col("refunds.order_id").eq(col("o.id")))
      .groupBy([col("o.customer")])
      .having(countStar().gt(1))
      .orderBy(col("o.customer"))
      .lower(),
  }),
  select_distinct: () => ({
    op: "select",
    query: select("orders").columns([col("customer")]).distinct().lower(),
  }),
  select_distinct_on: () => ({
    op: "select",
    query: select("orders")
      .distinctOn([col("customer")])
      .orderBy(col("customer"))
      .orderByDesc(col("created_at"))
      .lower(),
  }),
  select_arith_funcs: () => ({
    op: "select",
    query: select("orders")
      .columnAs(col("total").mul(2).sub(1), "x")
      .columnAs(col("total").div(4).add(col("tax").mod(3)), "y")
      .columnAs(col("customer").lower(), "lc")
      .columnAs(col("customer").upper().trim(), "uc")
      .columnAs(col("customer").length(), "len")
      .columnAs(col("delta").abs().round(), "r")
      .columnAs(coalesce(col("note"), val("none")), "note")
      .columnAs(now(), "at")
      .lower(),
  }),
  select_case: () => ({
    op: "select",
    query: select("orders")
      .columnAs(
        caseWhen(col("total").gt(100), "big").when(col("total").gt(10), "mid").otherwise("small"),
        "size",
      )
      .lower(),
  }),
  select_count_distinct: () => ({
    op: "select",
    query: select("orders").columnAs(countDistinct(col("customer")), "customers").lower(),
  }),
  select_json: () => ({
    op: "select",
    query: select("orders")
      .columnAs(col("meta").json(["shipping", "city"]), "city")
      .filter(col("meta").json(["priority"]).eq("high"))
      .lower(),
  }),
  select_json_dynamic: () => ({
    op: "select",
    query: select("orders")
      .columnAs(col("meta").jsonKey(col("key_col")), "v")
      .columnAs(col("meta").jsonConcat(json({ seen: true })), "merged")
      .lower(),
  }),
  select_union: () => ({
    op: "select",
    query: select("a").columns([col("x")]).union(select("b").columns([col("x")])).lower(),
  }),
  select_union_all: () => ({
    op: "select",
    query: select("orders")
      .columns([col("id")])
      .filter(col("status").eq("open"))
      .unionAll(select("archived_orders").columns([col("id")]).filter(col("year").eq(2025)))
      .lower(),
  }),
  select_related_count: () => ({
    op: "select",
    query: select("orders")
      .columns([col("id")])
      .columnAs(relatedCount("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines")
      .filter(relatedCount("order_lines", col("order_lines.order_id").eq(col("orders.id"))).gt(0))
      .lower(),
  }),
  select_related_agg_scalar: () => ({
    op: "select",
    query: select("orders")
      .columnAs(
        relatedAgg("sum", "qty", "order_lines", col("order_lines.order_id").eq(col("orders.id"))),
        "qty",
      )
      .columnAs(
        relatedScalar("name", "customers", col("customers.id").eq(col("orders.customer"))),
        "customer_name",
      )
      .lower(),
  }),
  select_in_subquery: () => ({
    op: "select",
    query: select("orders")
      .filter(inSubquery(col("customer"), "id", "customers", col("customers.vip").eq(true)))
      .filter(notInSubquery(col("id"), "order_id", "refunds", col("refunds.full").eq(true)))
      .lower(),
  }),
  select_own_first: () => ({
    op: "select",
    query: ownFirst(
      select("settings").columns([col("key"), col("value")]).columnAs(isOwn(), "own"),
    ).lower(),
  }),
  select_vector: () => ({
    op: "select",
    query: select("docs")
      .columns([col("id")])
      .orderBy(distance(col("embedding"), vecLiteral([0.5, 0.25, 1.0]), "cosine"))
      .limit(5)
      .lower(),
  }),
  select_scoped: () => ({
    op: "select",
    query: select("orders").columns([col("id")]).filter(col("status").eq("open")).lower(),
  }),
  insert_rows: () => ({
    op: "insert",
    query: insert("orders")
      .row([
        ["customer", val("ada")],
        ["total", val(9.5)],
      ])
      .row([
        ["customer", val("bob")],
        ["total", val(3)],
      ])
      .returning([col("id")])
      .lower(),
  }),
  insert_upsert: () => ({
    op: "insert",
    query: insert("stock")
      .value("sku", "A1")
      .value("qty", 5)
      .onConflictUpdate(["sku"], [["qty", col("stock.qty").add(excluded("qty"))]])
      .lower(),
  }),
  insert_do_nothing: () => ({
    op: "insert",
    query: insert("tags").value("name", "x").onConflictDoNothing(["name"]).lower(),
  }),
  insert_from_select: () => ({
    op: "insert",
    query: insert("archived_orders")
      .fromSelect(
        ["id", "total"],
        select("orders").columns([col("id"), col("total")]).filter(col("status").eq("closed")),
      )
      .lower(),
  }),
  insert_json_value: () => ({
    op: "insert",
    query: insert("events")
      .value("kind", "created")
      .value("payload", json({ id: 7, tags: ["a"] }))
      .lower(),
  }),
  update_basic: () => ({
    op: "update",
    query: update("orders")
      .set("status", "paid")
      .set("total", col("total").mul(0.9))
      .filter(col("id").eq(7))
      .returning([col("id"), col("total")])
      .lower(),
  }),
  delete_basic: () => ({
    op: "delete",
    query: deleteFrom("sessions")
      .filter(or(col("expires").lt(100), col("revoked").eq(true)))
      .lower(),
  }),
  delete_returning: () => ({
    op: "delete-returning",
    query: deleteFrom("jobs").filter(col("id").eq(3)).returning([col("payload")]).lower(),
  }),
  attach_reference: () => ({
    op: "attach-reference",
    query: attachReference("comments", "posts", "id", 42).set("body", "hi").lower(),
  }),
  promote: () => ({ op: "promote", query: "carts" }),
  typed_select: () => ({
    op: "select",
    query: Order.select()
      .filter(Order.status.eq("open"))
      .filter(Order.customer.like("a%"))
      .filter(Order.created.ge(ts))
      .orderByDesc(Order.total)
      .limit(3)
      .lower(),
  }),
  typed_insert: () => ({
    op: "insert",
    query: Order.insert({
      customer: "ada",
      total: 9.5,
      status: "open",
      note: null,
      created: ts,
    }).lower(),
  }),
  typed_update_delete: () => ({
    op: "update",
    query: Order.update()
      .set(Order.status, "paid")
      .set(Order.note, "ok")
      .filter(Order.id.eq(7).and(Order.note.isNull()))
      .lower(),
  }),

  // ---- the `orders` example's queries -------------------------------------------------------
  orders_list: () => ({
    op: "select",
    query: Orders.select()
      .columnAs(relatedCount("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines")
      .orderByDesc(Orders.id)
      .lower(),
  }),
  orders_list_by_status: () => ({
    op: "select",
    query: Orders.select()
      .columnAs(relatedCount("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines")
      .orderByDesc(Orders.id)
      .filter(Orders.status.eq("open"))
      .lower(),
  }),
  orders_create: () => ({
    op: "insert",
    query: Orders.insert({ customer: "u1", total: 12.5, status: "open" }).lower(),
  }),
  orders_latest: () => ({
    op: "select",
    query: Orders.select().orderByDesc(Orders.id).limit(1).lower(),
  }),
  orders_get: () => ({
    op: "select",
    query: Orders.select().filter(Orders.id.eq(7)).lower(),
  }),
  orders_add_line: () => ({
    op: "insert",
    query: insert("order_lines").value("order_id", 7).value("sku", "A1").lower(),
  }),
  orders_pay: () => ({
    op: "update",
    query: Orders.update().set(Orders.status, "paid").filter(Orders.id.eq(7)).lower(),
  }),
  orders_event_lines: () => ({
    op: "select",
    query: select("order_lines")
      .columns([col("sku")])
      .filter(col("order_id").eq(7))
      .orderBy(col("id"))
      .lower(),
  }),
  settings_own_first: () => ({
    op: "select",
    query: ownFirst(Setting.select()).orderBy(Setting.key).lower(),
  }),
};

/** The Rust spelling of the cases this side added (written into their fixtures' `builder`). */
export const RUST_BUILDERS: Record<string, [string, string]> = {
  orders_list: [
    "orders example GET /orders: typed select + a correlated related_count roll-up, newest first",
    'Order::select().column_as(related_count("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines").order_by_desc(Order::ID)',
  ],
  orders_list_by_status: [
    "orders example GET /orders?status=open: the roll-up plus a typed status filter",
    'Order::select().column_as(related_count("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines").order_by_desc(Order::ID).filter(Order::STATUS.eq("open"))',
  ],
  orders_create: [
    "orders example POST /orders: typed insert of a new open order (generated id left out)",
    'Order::insert(&Order { id: 0, customer: "u1".into(), total: 12.5, status: "open".into() })',
  ],
  orders_latest: [
    "orders example POST /orders: read back the newest order",
    "Order::select().order_by_desc(Order::ID).limit(1)",
  ],
  orders_get: [
    "orders example GET /orders/:id: typed select by id",
    "Order::select().filter(Order::ID.eq(7))",
  ],
  orders_add_line: [
    "orders example POST /orders/:id/lines: untyped insert of a line",
    'orm::insert("order_lines").value("order_id", 7).value("sku", "A1")',
  ],
  orders_pay: [
    "orders example POST /orders/:id/pay: typed update by id",
    'Order::update().set(Order::STATUS, "paid").filter(Order::ID.eq(7))',
  ],
  orders_event_lines: [
    "orders example GET /orders/:id/events: the order's line skus in id order",
    'orm::select("order_lines").columns([col("sku")]).filter(col("order_id").eq(7)).order_by(col("id"))',
  ],
  settings_own_first: [
    "orders example GET /settings: base-vs-override read, the caller's own rows first",
    "Setting::select().own_first().order_by(Setting::KEY)",
  ],
};

/** Silence "unused" for helpers some builds of the case table do not reference. */
export const _unused = [count, float];
