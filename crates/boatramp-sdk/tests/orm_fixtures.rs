//! Cross-language `orm` lowering fixtures (PLAN-first-party-ergonomic-sdk §3.5).
//!
//! Each `fixtures/orm/<name>.json` holds one query: a description, the builder program (the Rust
//! spelling, informative — the TypeScript SDK writes its own equivalent), the **arena** it must
//! lower to (identical in every SDK), an optional host tenant **scope** to compile under, and the
//! golden **SQL** per dialect the host compiles the arena to.
//!
//! - This test: the Rust builder for every case lowers to exactly the fixture's `arena`, and the
//!   fixture set is exactly the case set.
//! - `boatramp-handlers` (`bindings::orm` golden test): the host's real arena rebuild + SQL compiler
//!   turns each fixture's `arena` into exactly its `sql`, for SQLite, Postgres, and MySQL.
//! - The TypeScript SDK checks its builders against the same `arena`s.
//!
//! Regenerate after an intended change: `BOATRAMP_BLESS=1 cargo test -p boatramp-sdk --test
//! orm_fixtures` (writes `arena`), then `BOATRAMP_BLESS=1 cargo test -p boatramp-handlers
//! --features sql,orm-subquery orm_golden` (writes `sql`) — and review the diff.

use std::collections::BTreeMap;
use std::path::PathBuf;

use boatramp_sdk::orm::arena::Op;
use boatramp_sdk::orm::{
    DistanceMetric, RelAgg, Table, TextCol, and, attach_reference, avg, case_when, coalesce, col,
    count_distinct, count_star, delete, distance, excluded, insert, is_own, max, min, not, now, or,
    related_agg, related_count, related_scalar, select, sum, update, val, vec_literal,
};
use boatramp_sdk::{FromRow, Value};
use serde_json::{Value as Json, json};

#[derive(Table, FromRow, Debug)]
#[table(name = "orders")]
#[allow(dead_code)]
struct Order {
    #[column(generated)]
    id: i64,
    customer: String,
    total: f64,
    status: String,
    note: Option<String>,
    #[column(name = "created_at")]
    created: jiff::Timestamp,
}

/// The `examples/handlers/orders` models (the `orders_*`/`settings_*` cases — the example's own
/// queries, shared with the TypeScript `orders-js` example).
mod example {
    use boatramp_sdk::FromRow;
    use boatramp_sdk::orm::Table;

    #[derive(Table, FromRow, Debug)]
    #[table(name = "orders")]
    #[allow(dead_code)]
    pub struct Order {
        #[column(generated)]
        pub id: i64,
        pub customer: String,
        pub total: f64,
        pub status: String,
    }

    #[derive(Table, FromRow, Debug)]
    #[table(name = "settings")]
    #[allow(dead_code)]
    pub struct Setting {
        pub key: String,
        pub value: String,
    }
}

struct Case {
    name: &'static str,
    description: &'static str,
    builder: &'static str,
    scope: Option<Json>,
    op: Op,
}

fn own_scope() -> Json {
    json!({"column": "tenant_id", "tenant": "acme", "mode": "own-or-null"})
}

fn cases() -> Vec<Case> {
    let ts: jiff::Timestamp = "2026-01-02T03:04:05Z".parse().unwrap();
    vec![
        Case {
            name: "select_basic",
            description: "columns, one filter, order by desc, limit/offset",
            builder: r#"select("orders").columns([col("id"), col("total")]).filter(col("status").eq("open")).order_by_desc(col("created_at")).limit(10).offset(20)"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .columns([col("id"), col("total")])
                    .filter(col("status").eq("open"))
                    .order_by_desc(col("created_at"))
                    .limit(10)
                    .offset(20)
                    .lower(),
            ),
        },
        Case {
            name: "select_star_and_or",
            description: "SELECT * with nested and/or and repeated filter calls",
            builder: r#"select("orders").filter(col("status").eq("open").and(col("total").gt(100).or(col("vip").eq(true)))).filter(col("deleted").eq(false))"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .filter(
                        col("status")
                            .eq("open")
                            .and(col("total").gt(100).or(col("vip").eq(true))),
                    )
                    .filter(col("deleted").eq(false))
                    .lower(),
            ),
        },
        Case {
            name: "select_predicates",
            description: "between, in, not in, like, ilike, is null, is not null, not, ne/lt/le/ge",
            builder: r#"select("orders").filter(and([col("total").between(10, 20), col("status").in_list(["open", "paid"]), col("id").not_in([1, 2]), col("customer").like("a%"), col("customer").ilike("%B"), col("note").is_null(), col("paid_at").is_not_null(), not(col("total").not_between(0, 1)), col("a").ne(1), col("b").lt(2), col("c").le(3), col("d").ge(4)]))"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .filter(and([
                        col("total").between(10, 20),
                        col("status").in_list(["open", "paid"]),
                        col("id").not_in([1, 2]),
                        col("customer").like("a%"),
                        col("customer").ilike("%B"),
                        col("note").is_null(),
                        col("paid_at").is_not_null(),
                        not(col("total").not_between(0, 1)),
                        col("a").ne(1),
                        col("b").lt(2),
                        col("c").le(3),
                        col("d").ge(4),
                    ]))
                    .lower(),
            ),
        },
        Case {
            name: "select_join_group_having",
            description: "inner + left join with aliases, aggregates, group by, having, column alias",
            builder: r#"select("orders").alias("o").column(col("o.customer")).column_as(count_star(), "n").column_as(sum(col("o.total")), "spent").column_as(avg(col("o.total")), "mean").column_as(min(col("o.total")), "lo").column_as(max(col("o.total")), "hi").join_as("customers", "c", col("c.id").eq(col("o.customer"))).left_join("refunds", col("refunds.order_id").eq(col("o.id"))).group_by([col("o.customer")]).having(count_star().gt(1)).order_by(col("o.customer"))"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .alias("o")
                    .column(col("o.customer"))
                    .column_as(count_star(), "n")
                    .column_as(sum(col("o.total")), "spent")
                    .column_as(avg(col("o.total")), "mean")
                    .column_as(min(col("o.total")), "lo")
                    .column_as(max(col("o.total")), "hi")
                    .join_as("customers", "c", col("c.id").eq(col("o.customer")))
                    .left_join("refunds", col("refunds.order_id").eq(col("o.id")))
                    .group_by([col("o.customer")])
                    .having(count_star().gt(1))
                    .order_by(col("o.customer"))
                    .lower(),
            ),
        },
        Case {
            name: "select_distinct",
            description: "SELECT DISTINCT",
            builder: r#"select("orders").columns([col("customer")]).distinct()"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .columns([col("customer")])
                    .distinct()
                    .lower(),
            ),
        },
        Case {
            name: "select_distinct_on",
            description: "DISTINCT ON (Postgres-only; refused elsewhere)",
            builder: r#"select("orders").distinct_on([col("customer")]).order_by(col("customer")).order_by_desc(col("created_at"))"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .distinct_on([col("customer")])
                    .order_by(col("customer"))
                    .order_by_desc(col("created_at"))
                    .lower(),
            ),
        },
        Case {
            name: "select_arith_funcs",
            description: "arithmetic and scalar functions",
            builder: r#"select("orders").column_as((col("total") * 2) - 1, "x").column_as(col("total") / 4 + col("tax") % 3, "y").column_as(col("customer").lower(), "lc").column_as(col("customer").upper().trim(), "uc").column_as(col("customer").length(), "len").column_as(col("delta").abs().round(), "r").column_as(coalesce([col("note"), val("none")]), "note").column_as(now(), "at")"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .column_as((col("total") * 2) - 1, "x")
                    .column_as(col("total") / 4 + col("tax") % 3, "y")
                    .column_as(col("customer").lower(), "lc")
                    .column_as(col("customer").upper().trim(), "uc")
                    .column_as(col("customer").length(), "len")
                    .column_as(col("delta").abs().round(), "r")
                    .column_as(coalesce([col("note"), val("none")]), "note")
                    .column_as(now(), "at")
                    .lower(),
            ),
        },
        Case {
            name: "select_case",
            description: "CASE WHEN … THEN … ELSE … END",
            builder: r#"select("orders").column_as(case_when(col("total").gt(100), "big").when(col("total").gt(10), "mid").otherwise("small"), "size")"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .column_as(
                        case_when(col("total").gt(100), "big")
                            .when(col("total").gt(10), "mid")
                            .otherwise("small"),
                        "size",
                    )
                    .lower(),
            ),
        },
        Case {
            name: "select_union_all",
            description: "one-level UNION ALL; each side keeps its own arenas",
            builder: r#"select("orders").columns([col("id")]).filter(col("status").eq("open")).union_all(select("archived_orders").columns([col("id")]).filter(col("year").eq(2025)))"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .columns([col("id")])
                    .filter(col("status").eq("open"))
                    .union_all(
                        select("archived_orders")
                            .columns([col("id")])
                            .filter(col("year").eq(2025)),
                    )
                    .lower(),
            ),
        },
        Case {
            name: "select_union",
            description: "one-level UNION (distinct rows)",
            builder: r#"select("a").columns([col("x")]).union(select("b").columns([col("x")]))"#,
            scope: None,
            op: Op::Select(
                select("a")
                    .columns([col("x")])
                    .union(select("b").columns([col("x")]))
                    .lower(),
            ),
        },
        Case {
            name: "select_count_distinct",
            description: "count(DISTINCT …) — needs count-distinct",
            builder: r#"select("orders").column_as(count_distinct(col("customer")), "customers")"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .column_as(count_distinct(col("customer")), "customers")
                    .lower(),
            ),
        },
        Case {
            name: "select_related_count",
            description: "a correlated roll-up in a column and a filter — needs orm-subquery",
            builder: r#"select("orders").columns([col("id")]).column_as(related_count("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines").filter(related_count("order_lines", col("order_lines.order_id").eq(col("orders.id"))).gt(0))"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .columns([col("id")])
                    .column_as(
                        related_count(
                            "order_lines",
                            col("order_lines.order_id").eq(col("orders.id")),
                        ),
                        "lines",
                    )
                    .filter(
                        related_count(
                            "order_lines",
                            col("order_lines.order_id").eq(col("orders.id")),
                        )
                        .gt(0),
                    )
                    .lower(),
            ),
        },
        Case {
            name: "select_related_agg_scalar",
            description: "related sum + scalar subquery — needs orm-subquery",
            builder: r#"select("orders").column_as(related_agg(RelAgg::Sum, "qty", "order_lines", col("order_lines.order_id").eq(col("orders.id"))), "qty").column_as(related_scalar("name", "customers", col("customers.id").eq(col("orders.customer"))), "customer_name")"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .column_as(
                        related_agg(
                            RelAgg::Sum,
                            "qty",
                            "order_lines",
                            col("order_lines.order_id").eq(col("orders.id")),
                        ),
                        "qty",
                    )
                    .column_as(
                        related_scalar(
                            "name",
                            "customers",
                            col("customers.id").eq(col("orders.customer")),
                        ),
                        "customer_name",
                    )
                    .lower(),
            ),
        },
        Case {
            name: "select_in_subquery",
            description: "IN (SELECT …) and NOT IN (SELECT …) — needs orm-subquery",
            builder: r#"select("orders").filter(col("customer").in_subquery("id", "customers", col("customers.vip").eq(true))).filter(col("id").not_in_subquery("order_id", "refunds", col("refunds.full").eq(true)))"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .filter(col("customer").in_subquery(
                        "id",
                        "customers",
                        col("customers.vip").eq(true),
                    ))
                    .filter(col("id").not_in_subquery(
                        "order_id",
                        "refunds",
                        col("refunds.full").eq(true),
                    ))
                    .lower(),
            ),
        },
        Case {
            name: "select_json",
            description: "JSON path extract + a JSON-path filter",
            builder: r#"select("orders").column_as(col("meta").json(["shipping", "city"]), "city").filter(col("meta").json(["priority"]).eq("high"))"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .column_as(col("meta").json(["shipping", "city"]), "city")
                    .filter(col("meta").json(["priority"]).eq("high"))
                    .lower(),
            ),
        },
        Case {
            name: "select_json_dynamic",
            description: "dynamic-key JSON extract and jsonb concat (Postgres; concat refused elsewhere)",
            builder: r#"select("orders").column_as(col("meta").json_key(col("key_col")), "v").column_as(col("meta").json_concat(Value::json(&json!({"seen": true}))), "merged")"#,
            scope: None,
            op: Op::Select(
                select("orders")
                    .column_as(col("meta").json_key(col("key_col")), "v")
                    .column_as(
                        col("meta").json_concat(Value::json(&json!({"seen": true}))),
                        "merged",
                    )
                    .lower(),
            ),
        },
        Case {
            name: "select_vector",
            description: "pgvector nearest-neighbour order — needs orm-vector (Postgres-only)",
            builder: r#"select("docs").columns([col("id")]).order_by(distance(col("embedding"), vec_literal(&[0.5, 0.25, 1.0]), DistanceMetric::Cosine)).limit(5)"#,
            scope: None,
            op: Op::Select(
                select("docs")
                    .columns([col("id")])
                    .order_by(distance(
                        col("embedding"),
                        vec_literal(&[0.5, 0.25, 1.0]),
                        DistanceMetric::Cosine,
                    ))
                    .limit(5)
                    .lower(),
            ),
        },
        Case {
            name: "select_own_first",
            description: "base-vs-override read: own-tenant rows first — needs orm-own-pref; compiled under an own-or-null scope",
            builder: r#"select("settings").columns([col("key"), col("value")]).column_as(is_own(), "own").own_first()"#,
            scope: Some(own_scope()),
            op: Op::Select(
                select("settings")
                    .columns([col("key"), col("value")])
                    .column_as(is_own(), "own")
                    .own_first()
                    .lower(),
            ),
        },
        Case {
            name: "select_scoped",
            description: "the host injects the tenant scope (never a guest input)",
            builder: r#"select("orders").columns([col("id")]).filter(col("status").eq("open"))"#,
            scope: Some(json!({"column": "tenant_id", "tenant": "acme", "mode": "own"})),
            op: Op::Select(
                select("orders")
                    .columns([col("id")])
                    .filter(col("status").eq("open"))
                    .lower(),
            ),
        },
        Case {
            name: "insert_rows",
            description: "a multi-row insert with RETURNING",
            builder: r#"insert("orders").row([("customer", val("ada")), ("total", val(9.5))]).row([("customer", val("bob")), ("total", val(3))]).returning([col("id")])"#,
            scope: None,
            op: Op::Insert(
                insert("orders")
                    .row([("customer", val("ada")), ("total", val(9.5))])
                    .row([("customer", val("bob")), ("total", val(3))])
                    .returning([col("id")])
                    .lower(),
            ),
        },
        Case {
            name: "insert_upsert",
            description: "ON CONFLICT DO UPDATE from the excluded row",
            builder: r#"insert("stock").value("sku", "A1").value("qty", 5).on_conflict_update(["sku"], [("qty", col("stock.qty") + excluded("qty"))])"#,
            scope: None,
            op: Op::Insert(
                insert("stock")
                    .value("sku", "A1")
                    .value("qty", 5)
                    .on_conflict_update(["sku"], [("qty", col("stock.qty") + excluded("qty"))])
                    .lower(),
            ),
        },
        Case {
            name: "insert_do_nothing",
            description: "ON CONFLICT DO NOTHING",
            builder: r#"insert("tags").value("name", "x").on_conflict_do_nothing(["name"])"#,
            scope: None,
            op: Op::Insert(
                insert("tags")
                    .value("name", "x")
                    .on_conflict_do_nothing(["name"])
                    .lower(),
            ),
        },
        Case {
            name: "insert_from_select",
            description: "INSERT … SELECT",
            builder: r#"insert("archived_orders").from_select(["id", "total"], select("orders").columns([col("id"), col("total")]).filter(col("status").eq("closed")))"#,
            scope: None,
            op: Op::Insert(
                insert("archived_orders")
                    .from_select(
                        ["id", "total"],
                        select("orders")
                            .columns([col("id"), col("total")])
                            .filter(col("status").eq("closed")),
                    )
                    .lower(),
            ),
        },
        Case {
            name: "insert_json_value",
            description: "a bound JSON document — needs sql-json",
            builder: r#"insert("events").value("kind", "created").value("payload", json!({"id": 7, "tags": ["a"]}))"#,
            scope: None,
            op: Op::Insert(
                insert("events")
                    .value("kind", "created")
                    .value("payload", json!({"id": 7, "tags": ["a"]}))
                    .lower(),
            ),
        },
        Case {
            name: "update_basic",
            description: "UPDATE … SET … WHERE … RETURNING",
            builder: r#"update("orders").set("status", "paid").set("total", col("total") * 0.9).filter(col("id").eq(7)).returning([col("id"), col("total")])"#,
            scope: None,
            op: Op::Update(
                update("orders")
                    .set("status", "paid")
                    .set("total", col("total") * 0.9)
                    .filter(col("id").eq(7))
                    .returning([col("id"), col("total")])
                    .lower(),
            ),
        },
        Case {
            name: "delete_basic",
            description: "DELETE … WHERE",
            builder: r#"delete("sessions").filter(or([col("expires").lt(100), col("revoked").eq(true)]))"#,
            scope: None,
            op: Op::Delete(
                delete("sessions")
                    .filter(or([col("expires").lt(100), col("revoked").eq(true)]))
                    .lower(),
            ),
        },
        Case {
            name: "delete_returning",
            description: "DELETE … RETURNING (consume-and-read)",
            builder: r#"delete("jobs").filter(col("id").eq(3)).returning([col("payload")])"#,
            scope: None,
            op: Op::DeleteReturning(
                delete("jobs")
                    .filter(col("id").eq(3))
                    .returning([col("payload")])
                    .lower(),
            ),
        },
        Case {
            name: "attach_reference",
            description: "derived-tenant child insert, tenant projected from the scoped parent",
            builder: r#"attach_reference("comments", "posts", "id", 42).set("body", "hi")"#,
            scope: Some(json!({"column": "tenant_id", "tenant": "acme", "mode": "own"})),
            op: Op::AttachReference(
                attach_reference("comments", "posts", "id", 42)
                    .set("body", "hi")
                    .lower(),
            ),
        },
        Case {
            name: "promote",
            description: "claim the visitor's anonymous-session rows for their tenant",
            builder: r#"db.promote("carts")"#,
            scope: Some(json!({
                "column": "tenant_id", "tenant": "acme", "session": "s-1", "mode": "own",
                "tables": {"carts": {"tenant-or-session": {"tenant": "tenant_id", "session": "session_id"}}}
            })),
            op: Op::Promote("carts".into()),
        },
        Case {
            name: "typed_select",
            description: "the typed layer: #[derive(Table)] columns + typed comparisons",
            builder: r#"Order::select().filter(Order::STATUS.eq("open")).filter(Order::CUSTOMER.like("a%")).filter(Order::CREATED.ge(ts)).order_by_desc(Order::TOTAL).limit(3)"#,
            scope: None,
            op: Op::Select(
                Order::select()
                    .filter(Order::STATUS.eq("open"))
                    .filter(Order::CUSTOMER.like("a%"))
                    .filter(Order::CREATED.ge(ts))
                    .order_by_desc(Order::TOTAL)
                    .limit(3)
                    .lower(),
            ),
        },
        Case {
            name: "typed_insert",
            description: "Table::insert(&row) writes every non-generated column",
            builder: r#"Order::insert(&Order { id: 0, customer: "ada".into(), total: 9.5, status: "open".into(), note: None, created: ts })"#,
            scope: None,
            op: Op::Insert(
                Order::insert(&Order {
                    id: 0,
                    customer: "ada".into(),
                    total: 9.5,
                    status: "open".into(),
                    note: None,
                    created: ts,
                })
                .lower(),
            ),
        },
        Case {
            name: "typed_update_delete",
            description: "typed update; typed nullable comparison",
            builder: r#"Order::update().set(Order::STATUS, "paid").set(Order::NOTE, "ok").filter(Order::ID.eq(7).and(Order::NOTE.is_null()))"#,
            scope: None,
            op: Op::Update(
                Order::update()
                    .set(Order::STATUS, "paid")
                    .set(Order::NOTE, "ok")
                    .filter(Order::ID.eq(7).and(Order::NOTE.is_null()))
                    .lower(),
            ),
        },
        Case {
            name: "orders_get",
            description: "orders example GET /orders/:id: typed select by id",
            builder: r#"Order::select().filter(Order::ID.eq(7))"#,
            scope: None,
            op: Op::Select(
                example::Order::select()
                    .filter(example::Order::ID.eq(7))
                    .lower(),
            ),
        },
        Case {
            name: "orders_latest",
            description: "orders example POST /orders: read back the newest order",
            builder: r#"Order::select().order_by_desc(Order::ID).limit(1)"#,
            scope: None,
            op: Op::Select(
                example::Order::select()
                    .order_by_desc(example::Order::ID)
                    .limit(1)
                    .lower(),
            ),
        },
        Case {
            name: "orders_list",
            description: "orders example GET /orders: typed select + a correlated related_count roll-up, newest first",
            builder: r#"Order::select().column_as(related_count("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines").order_by_desc(Order::ID)"#,
            scope: None,
            op: Op::Select(
                example::Order::select()
                    .column_as(
                        related_count(
                            "order_lines",
                            col("order_lines.order_id").eq(col("orders.id")),
                        ),
                        "lines",
                    )
                    .order_by_desc(example::Order::ID)
                    .lower(),
            ),
        },
        Case {
            name: "orders_list_by_status",
            description: "orders example GET /orders?status=open: the roll-up plus a typed status filter",
            builder: r#"Order::select().column_as(related_count("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines").order_by_desc(Order::ID).filter(Order::STATUS.eq("open"))"#,
            scope: None,
            op: Op::Select(
                example::Order::select()
                    .column_as(
                        related_count(
                            "order_lines",
                            col("order_lines.order_id").eq(col("orders.id")),
                        ),
                        "lines",
                    )
                    .order_by_desc(example::Order::ID)
                    .filter(example::Order::STATUS.eq("open"))
                    .lower(),
            ),
        },
        Case {
            name: "orders_create",
            description: "orders example POST /orders: typed insert of a new open order (generated id left out)",
            builder: r#"Order::insert(&Order { id: 0, customer: "u1".into(), total: 12.5, status: "open".into() })"#,
            scope: None,
            op: Op::Insert(
                example::Order::insert(&example::Order {
                    id: 0,
                    customer: "u1".into(),
                    total: 12.5,
                    status: "open".into(),
                })
                .lower(),
            ),
        },
        Case {
            name: "orders_add_line",
            description: "orders example POST /orders/:id/lines: untyped insert of a line",
            builder: r#"orm::insert("order_lines").value("order_id", 7).value("sku", "A1")"#,
            scope: None,
            op: Op::Insert(
                insert("order_lines")
                    .value("order_id", 7)
                    .value("sku", "A1")
                    .lower(),
            ),
        },
        Case {
            name: "orders_pay",
            description: "orders example POST /orders/:id/pay: typed update by id",
            builder: r#"Order::update().set(Order::STATUS, "paid").filter(Order::ID.eq(7))"#,
            scope: None,
            op: Op::Update(
                example::Order::update()
                    .set(example::Order::STATUS, "paid")
                    .filter(example::Order::ID.eq(7))
                    .lower(),
            ),
        },
        Case {
            name: "orders_event_lines",
            description: "orders example GET /orders/:id/events: the order's line skus in id order",
            builder: r#"orm::select("order_lines").columns([col("sku")]).filter(col("order_id").eq(7)).order_by(col("id"))"#,
            scope: None,
            op: Op::Select(
                select("order_lines")
                    .columns([col("sku")])
                    .filter(col("order_id").eq(7))
                    .order_by(col("id"))
                    .lower(),
            ),
        },
        Case {
            name: "settings_own_first",
            description: "orders example GET /settings: base-vs-override read, the caller's own rows first",
            builder: r#"Setting::select().own_first().order_by(Setting::KEY)"#,
            // The route runs under in-site tenancy: the host force-scopes it own-or-null.
            scope: Some(own_scope()),
            op: Op::Select(
                example::Setting::select()
                    .own_first()
                    .order_by(example::Setting::KEY)
                    .lower(),
            ),
        },
    ]
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/orm")
}

fn bless() -> bool {
    std::env::var_os("BOATRAMP_BLESS").is_some()
}

#[test]
fn every_builder_lowers_to_its_fixture_arena() {
    let dir = fixtures_dir();
    let cases = cases();
    let mut failures = Vec::new();
    for c in &cases {
        let path = dir.join(format!("{}.json", c.name));
        let arena = serde_json::to_value(&c.op).unwrap();
        if bless() {
            let mut doc: serde_json::Map<String, Json> = std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            doc.insert("name".into(), c.name.into());
            doc.insert("description".into(), c.description.into());
            doc.insert("builder".into(), c.builder.into());
            doc.insert("scope".into(), c.scope.clone().unwrap_or(Json::Null));
            doc.insert("arena".into(), arena);
            doc.entry("sql").or_insert_with(|| json!({}));
            let mut text = serde_json::to_string_pretty(&Json::Object(doc)).unwrap();
            text.push('\n');
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, text).unwrap();
            continue;
        }
        let doc: Json = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap(),
            Err(e) => {
                failures.push(format!("{}: {e} (bless to create)", path.display()));
                continue;
            }
        };
        if doc["arena"] != arena {
            failures.push(format!(
                "{}: the Rust builder lowers to\n{}\nbut the fixture has\n{}",
                c.name,
                serde_json::to_string_pretty(&arena).unwrap(),
                serde_json::to_string_pretty(&doc["arena"]).unwrap()
            ));
        }
        if doc["scope"] != c.scope.clone().unwrap_or(Json::Null) {
            failures.push(format!("{}: scope differs from the case", c.name));
        }
        // The arena deserializes back to the same operation (the format is lossless).
        let back: Op = serde_json::from_value(doc["arena"].clone()).unwrap();
        assert_eq!(back, c.op, "{}", c.name);
    }
    // The fixture set is exactly the case set.
    let names: BTreeMap<String, ()> = cases.iter().map(|c| (c.name.to_string(), ())).collect();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("json") {
            let stem = p.file_stem().unwrap().to_string_lossy().to_string();
            if !names.contains_key(&stem) {
                failures.push(format!("{}: a fixture with no Rust case", p.display()));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Every arena the builder produces satisfies the host's structural rule: each child index is in
/// range and strictly below its parent's (expressions below expressions, predicate children below
/// predicates, a roll-up/CASE's referenced nodes below the node) — over every fixture case.
#[test]
fn every_arena_is_post_ordered() {
    use boatramp_sdk::orm::arena::{ExprNode, PredNode, SelectBody, SelectQuery};
    fn check(exprs: &[ExprNode], preds: &[PredNode]) {
        for (i, e) in exprs.iter().enumerate() {
            let below = |c: u32| assert!((c as usize) < i, "expr {i} -> {c}");
            let pred_ok = |p: u32| assert!((p as usize) < preds.len());
            match e {
                ExprNode::Aggregate(a) => below(a.arg),
                ExprNode::Binary(b) => {
                    below(b.left);
                    below(b.right);
                }
                ExprNode::Call(c) => c.args.iter().copied().for_each(below),
                ExprNode::JsonExtract(j) => below(j.base),
                ExprNode::Distance(d) => {
                    below(d.left);
                    below(d.right);
                }
                ExprNode::JsonExtractDyn(p) | ExprNode::JsonConcat(p) => {
                    below(p.left);
                    below(p.right);
                }
                ExprNode::CaseExpr(c) => {
                    for b in &c.branches {
                        pred_ok(b.when);
                        below(b.then);
                    }
                    if let Some(o) = c.otherwise {
                        below(o);
                    }
                }
                ExprNode::RelatedAggregate(r) => pred_ok(r.filter),
                ExprNode::RelatedScalar(r) => pred_ok(r.filter),
                _ => {}
            }
        }
        for (i, p) in preds.iter().enumerate() {
            let below = |c: u32| assert!((c as usize) < i, "pred {i} -> {c}");
            let expr_ok = |e: u32| assert!((e as usize) < exprs.len());
            match p {
                PredNode::Conj(cs) | PredNode::Disj(cs) => cs.iter().copied().for_each(below),
                PredNode::Negate(c) => below(*c),
                PredNode::Compare(c) => {
                    expr_ok(c.left);
                    expr_ok(c.right);
                }
                PredNode::InSubquery(n) => {
                    expr_ok(n.expr);
                    below(n.filter);
                }
                _ => {}
            }
        }
    }
    fn body(b: &SelectBody) {
        check(&b.exprs, &b.preds);
    }
    fn query(q: &SelectQuery) {
        check(&q.exprs, &q.preds);
        if let Some(u) = &q.union {
            body(&u.body);
        }
    }
    for c in cases() {
        match &c.op {
            Op::Select(q) => query(q),
            Op::Insert(q) => {
                check(&q.exprs, &[]);
                if let Some(s) = &q.select_source {
                    body(&s.source);
                }
            }
            Op::Update(q) => check(&q.exprs, &q.preds),
            Op::Delete(q) | Op::DeleteReturning(q) => check(&q.exprs, &q.preds),
            Op::AttachReference(q) => check(&q.exprs, &[]),
            _ => {}
        }
    }
}
