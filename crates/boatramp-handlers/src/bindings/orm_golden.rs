//! Golden lowering: every handler-SDK `orm` fixture (`crates/boatramp-sdk/fixtures/orm/*.json`) is
//! turned into the host's own WIT records, rebuilt by the **real** arena validator
//! (`to_core_select` / `to_core_insert` / … — the same functions a guest call reaches), optionally
//! force-scoped exactly as `OrmHost` does, and compiled by `boatramp_core::orm` for every dialect.
//! The SQL + bound parameters (or the refusal) must match the fixture's `sql` golden.
//!
//! The fixtures' `arena`s are produced by the SDK builders (`boatramp-sdk` `tests/orm_fixtures.rs`
//! asserts that, and the TypeScript SDK asserts the same arenas), so this closes the chain
//! *SDK builder → arena → host SQL*. Regenerate the goldens after an intended host change with
//! `BOATRAMP_BLESS=1 cargo test -p boatramp-handlers --features sql,orm-subquery golden` and review
//! the diff.

use std::path::PathBuf;

use boatramp_core::sql::Dialect;
use boatramp_core::tenancy::ResolvedScope;
use boatramp_sdk::orm::arena as a;
use serde_json::{Value as Json, json};

use super::*;

fn value(v: &boatramp_sdk::Value) -> wit::Value {
    match v {
        boatramp_sdk::Value::Null => wit::Value::Null,
        boatramp_sdk::Value::Boolean(b) => wit::Value::Boolean(*b),
        boatramp_sdk::Value::Integer(i) => wit::Value::Integer(*i),
        boatramp_sdk::Value::Float(f) => wit::Value::Float(*f),
        boatramp_sdk::Value::Text(s) => wit::Value::Text(s.clone()),
        boatramp_sdk::Value::Blob(b) => wit::Value::Blob(b.clone()),
        boatramp_sdk::Value::Json(j) => wit::Value::Json(j.as_str().to_owned()),
        other => panic!("unmapped SDK value {other:?}"),
    }
}

fn param_json(v: &SqlValue) -> Json {
    match v {
        SqlValue::Null => json!("null"),
        SqlValue::Boolean(b) => json!({ "boolean": b }),
        SqlValue::Integer(i) => json!({ "integer": i }),
        SqlValue::Real(f) => json!({ "float": f }),
        SqlValue::Text(s) => json!({ "text": s }),
        SqlValue::Blob(b) => json!({ "blob": b }),
        SqlValue::Json(s) => json!({ "json": s }),
    }
}

fn agg(x: a::Agg) -> wit::Agg {
    match x {
        a::Agg::Count => wit::Agg::Count,
        a::Agg::Sum => wit::Agg::Sum,
        a::Agg::Avg => wit::Agg::Avg,
        a::Agg::Min => wit::Agg::Min,
        a::Agg::Max => wit::Agg::Max,
        a::Agg::CountDistinct => wit::Agg::CountDistinct,
        other => panic!("unmapped agg {other:?}"),
    }
}

fn expr(n: &a::ExprNode) -> wit::ExprNode {
    match n {
        a::ExprNode::Column(c) => wit::ExprNode::Column(c.clone()),
        a::ExprNode::Literal(v) => wit::ExprNode::Literal(value(v)),
        a::ExprNode::Star => wit::ExprNode::Star,
        a::ExprNode::Aggregate(x) => wit::ExprNode::Aggregate(wit::AggNode {
            agg: agg(x.agg),
            arg: x.arg,
        }),
        a::ExprNode::Binary(x) => wit::ExprNode::Binary(wit::BinaryNode {
            op: match x.op {
                a::BinOp::Add => wit::BinOp::Add,
                a::BinOp::Sub => wit::BinOp::Sub,
                a::BinOp::Mul => wit::BinOp::Mul,
                a::BinOp::Div => wit::BinOp::Div,
                a::BinOp::Modulo => wit::BinOp::Modulo,
                other => panic!("unmapped op {other:?}"),
            },
            left: x.left,
            right: x.right,
        }),
        a::ExprNode::Call(x) => wit::ExprNode::Call(wit::CallNode {
            which: match x.which {
                a::ScalarFunc::LowerCase => wit::ScalarFunc::LowerCase,
                a::ScalarFunc::UpperCase => wit::ScalarFunc::UpperCase,
                a::ScalarFunc::Length => wit::ScalarFunc::Length,
                a::ScalarFunc::Trim => wit::ScalarFunc::Trim,
                a::ScalarFunc::Abs => wit::ScalarFunc::Abs,
                a::ScalarFunc::Round => wit::ScalarFunc::Round,
                a::ScalarFunc::Coalesce => wit::ScalarFunc::Coalesce,
                a::ScalarFunc::Now => wit::ScalarFunc::Now,
                other => panic!("unmapped func {other:?}"),
            },
            args: x.args.clone(),
        }),
        a::ExprNode::JsonExtract(x) => wit::ExprNode::JsonExtract(wit::JsonNode {
            base: x.base,
            path: x.path.clone(),
        }),
        a::ExprNode::Distance(x) => wit::ExprNode::Distance(wit::DistanceNode {
            left: x.left,
            right: x.right,
            metric: match x.metric {
                a::DistanceMetric::Cosine => wit::DistanceMetric::Cosine,
                a::DistanceMetric::L2 => wit::DistanceMetric::L2,
                other => panic!("unmapped metric {other:?}"),
            },
        }),
        a::ExprNode::VectorLiteral(s) => wit::ExprNode::VectorLiteral(s.clone()),
        a::ExprNode::RelatedAggregate(x) => {
            wit::ExprNode::RelatedAggregate(wit::RelatedAggregateNode {
                agg: agg(x.agg),
                arg: x.arg.clone(),
                table: x.table.clone(),
                filter: x.filter,
            })
        }
        a::ExprNode::CaseExpr(x) => wit::ExprNode::CaseExpr(wit::CaseNode {
            branches: x
                .branches
                .iter()
                .map(|b| wit::CaseBranch {
                    when: b.when,
                    then: b.then,
                })
                .collect(),
            otherwise: x.otherwise,
        }),
        a::ExprNode::JsonExtractDyn(x) => wit::ExprNode::JsonExtractDyn(wit::JsonPair {
            left: x.left,
            right: x.right,
        }),
        a::ExprNode::JsonConcat(x) => wit::ExprNode::JsonConcat(wit::JsonPair {
            left: x.left,
            right: x.right,
        }),
        a::ExprNode::RelatedScalar(x) => wit::ExprNode::RelatedScalar(wit::RelatedScalarNode {
            column: x.column.clone(),
            table: x.table.clone(),
            filter: x.filter,
        }),
        a::ExprNode::IsOwn => wit::ExprNode::IsOwn,
        other => panic!("unmapped expr {other:?}"),
    }
}

fn pred(n: &a::PredNode) -> wit::PredNode {
    match n {
        a::PredNode::Conj(c) => wit::PredNode::Conj(c.clone()),
        a::PredNode::Disj(c) => wit::PredNode::Disj(c.clone()),
        a::PredNode::Negate(c) => wit::PredNode::Negate(*c),
        a::PredNode::Compare(x) => wit::PredNode::Compare(wit::CompareNode {
            left: x.left,
            op: match x.op {
                a::CmpOp::Eq => wit::CmpOp::Eq,
                a::CmpOp::Ne => wit::CmpOp::Ne,
                a::CmpOp::Lt => wit::CmpOp::Lt,
                a::CmpOp::Le => wit::CmpOp::Le,
                a::CmpOp::Gt => wit::CmpOp::Gt,
                a::CmpOp::Ge => wit::CmpOp::Ge,
                other => panic!("unmapped cmp {other:?}"),
            },
            right: x.right,
        }),
        a::PredNode::Between(x) => wit::PredNode::Between(wit::BetweenNode {
            expr: x.expr,
            low: x.low,
            high: x.high,
            negated: x.negated,
        }),
        a::PredNode::Within(x) => wit::PredNode::Within(wit::InNode {
            expr: x.expr,
            values: x.values.clone(),
            negated: x.negated,
        }),
        a::PredNode::Matches(x) => wit::PredNode::Matches(wit::LikeNode {
            expr: x.expr,
            pattern: x.pattern.clone(),
            insensitive: x.insensitive,
            negated: x.negated,
        }),
        a::PredNode::IsNull(x) => wit::PredNode::IsNull(wit::NullNode {
            expr: x.expr,
            negated: x.negated,
        }),
        a::PredNode::InSubquery(x) => wit::PredNode::InSubquery(wit::InSubqueryNode {
            expr: x.expr,
            column: x.column.clone(),
            table: x.table.clone(),
            filter: x.filter,
            negated: x.negated,
        }),
        other => panic!("unmapped pred {other:?}"),
    }
}

fn item(x: &a::SelectItem) -> wit::SelectItem {
    wit::SelectItem {
        expr: x.expr,
        alias: x.alias.clone(),
    }
}

fn assignment(x: &a::Assignment) -> wit::Assignment {
    wit::Assignment {
        column: x.column.clone(),
        value: x.value,
    }
}

fn join(x: &a::Join) -> wit::Join {
    wit::Join {
        kind: match x.kind {
            a::JoinKind::Inner => wit::JoinKind::Inner,
            a::JoinKind::LeftJoin => wit::JoinKind::LeftJoin,
            other => panic!("unmapped join {other:?}"),
        },
        table: x.table.clone(),
        alias: x.alias.clone(),
        on: x.on,
    }
}

fn order(x: &a::OrderTerm) -> wit::OrderTerm {
    wit::OrderTerm {
        expr: x.expr,
        dir: match x.dir {
            a::Direction::Asc => wit::Direction::Asc,
            a::Direction::Desc => wit::Direction::Desc,
            other => panic!("unmapped dir {other:?}"),
        },
    }
}

fn scope(x: &Option<a::Scope>) -> Option<wit::Scope> {
    x.as_ref().map(|s| wit::Scope {
        column: s.column.clone(),
        value: value(&s.value),
    })
}

fn body(b: &a::SelectBody) -> wit::SelectBody {
    wit::SelectBody {
        exprs: b.exprs.iter().map(expr).collect(),
        preds: b.preds.iter().map(pred).collect(),
        table: b.table.clone(),
        table_alias: b.table_alias.clone(),
        columns: b.columns.iter().map(item).collect(),
        joins: b.joins.iter().map(join).collect(),
        filter: b.filter,
        scope: scope(&b.scope),
        group_by: b.group_by.clone(),
        having: b.having,
        distinct: b.distinct,
        distinct_on: b.distinct_on.clone(),
        order: b.order.iter().map(order).collect(),
        limit: b.limit,
        offset: b.offset,
    }
}

fn select(q: &a::SelectQuery) -> wit::SelectQuery {
    wit::SelectQuery {
        exprs: q.exprs.iter().map(expr).collect(),
        preds: q.preds.iter().map(pred).collect(),
        table: q.table.clone(),
        table_alias: q.table_alias.clone(),
        columns: q.columns.iter().map(item).collect(),
        joins: q.joins.iter().map(join).collect(),
        filter: q.filter,
        scope: scope(&q.scope),
        group_by: q.group_by.clone(),
        having: q.having,
        distinct: q.distinct,
        distinct_on: q.distinct_on.clone(),
        order: q.order.iter().map(order).collect(),
        limit: q.limit,
        offset: q.offset,
        union: q.union.as_ref().map(|u| wit::UnionArm {
            all: u.all,
            body: body(&u.body),
        }),
    }
}

fn insert(q: &a::InsertQuery) -> wit::InsertQuery {
    wit::InsertQuery {
        exprs: q.exprs.iter().map(expr).collect(),
        table: q.table.clone(),
        rows: q
            .rows
            .iter()
            .map(|r| wit::RowValues {
                cells: r.cells.iter().map(assignment).collect(),
            })
            .collect(),
        conflict: q.conflict.as_ref().map(|c| wit::OnConflict {
            conflict_columns: c.conflict_columns.clone(),
            update: c.update.iter().map(assignment).collect(),
        }),
        scope: scope(&q.scope),
        returning: q.returning.iter().map(item).collect(),
        select_source: q.select_source.as_ref().map(|s| wit::InsertSelect {
            columns: s.columns.clone(),
            source: body(&s.source),
        }),
    }
}

fn update(q: &a::UpdateQuery) -> wit::UpdateQuery {
    wit::UpdateQuery {
        exprs: q.exprs.iter().map(expr).collect(),
        preds: q.preds.iter().map(pred).collect(),
        table: q.table.clone(),
        set: q.set.iter().map(assignment).collect(),
        filter: q.filter,
        scope: scope(&q.scope),
        returning: q.returning.iter().map(item).collect(),
    }
}

fn delete(q: &a::DeleteQuery) -> wit::DeleteQuery {
    wit::DeleteQuery {
        exprs: q.exprs.iter().map(expr).collect(),
        preds: q.preds.iter().map(pred).collect(),
        table: q.table.clone(),
        filter: q.filter,
        scope: scope(&q.scope),
        returning: q.returning.iter().map(item).collect(),
    }
}

/// A fixture's host tenant scope: `{column, tenant, session?, mode, tables?}`.
fn core_scope(s: &Json) -> core::Scope {
    let text = |k: &str| {
        s.get(k)
            .and_then(Json::as_str)
            .map(|v| SqlValue::Text(v.to_owned()))
    };
    let mode = match s["mode"].as_str().unwrap_or("own") {
        "own" => core::ScopeMode::Own,
        "own-or-null" => core::ScopeMode::OwnOrNull,
        "null-only" => core::ScopeMode::NullOnly,
        "all" => core::ScopeMode::All,
        other => panic!("unknown scope mode {other}"),
    };
    let keys = match s.get("tables").and_then(Json::as_object) {
        None => core::TableKeys::Uniform,
        Some(tables) => core::TableKeys::PerTable(
            tables
                .iter()
                .map(|(t, r)| {
                    let resolved = if let Some(c) = r.get("column").and_then(Json::as_str) {
                        ResolvedScope::Column(c.to_owned())
                    } else if let Some(ts) = r.get("tenant-or-session") {
                        ResolvedScope::TenantOrSession {
                            tenant: ts["tenant"].as_str().unwrap().to_owned(),
                            session: ts["session"].as_str().unwrap().to_owned(),
                        }
                    } else if r.as_str() == Some("unscoped") {
                        ResolvedScope::Unscoped
                    } else {
                        panic!("unknown table scope {r}")
                    };
                    (t.clone(), resolved)
                })
                .collect(),
        ),
    };
    core::Scope {
        column: s["column"].as_str().unwrap().to_owned(),
        value: text("tenant"),
        session: text("session"),
        mode,
        keys,
        unscoped_writes: std::collections::BTreeSet::new(),
        pass_unresolved: false,
    }
}

/// Compile one fixture operation exactly as `OrmHost` would for `dialect`.
fn compile(
    op: &a::Op,
    scope: Option<&core::Scope>,
    dialect: Dialect,
) -> Result<(String, Vec<SqlValue>), String> {
    let e = |err: wit::Error| format!("{err:?}");
    let c = |err: core::OrmError| format!("{:?}", compile_err(err));
    match op {
        a::Op::Select(q) => {
            let mut core = to_core_select(&select(q)).map_err(e)?;
            if let Some(s) = scope {
                core.force_scope(s).map_err(c)?;
            }
            core.compile(dialect).map_err(c)
        }
        a::Op::Insert(q) => {
            let mut core = to_core_insert(&insert(q)).map_err(e)?;
            if let Some(s) = scope {
                core.force_scope(Some(s), Some(s)).map_err(c)?;
            }
            core.compile(dialect).map_err(c)
        }
        a::Op::Update(q) => {
            let mut core = to_core_update(&update(q)).map_err(e)?;
            if let Some(s) = scope {
                core.force_scope(s).map_err(c)?;
            }
            core.compile(dialect).map_err(c)
        }
        a::Op::Delete(q) | a::Op::DeleteReturning(q) => {
            let mut core = to_core_delete(&delete(q)).map_err(e)?;
            if let Some(s) = scope {
                core.force_scope(s).map_err(c)?;
            }
            core.compile(dialect).map_err(c)
        }
        a::Op::AttachReference(q) => {
            // Mirrors `OrmHost::attach_reference`: a write scope is mandatory, the ref value a literal.
            let s = scope.ok_or_else(|| c(core::OrmError::TenancyNoPrincipal))?;
            let exprs: Vec<wit::ExprNode> = q.exprs.iter().map(expr).collect();
            let ref_value = match build_expr(&exprs, &[], q.ref_value, exprs.len()).map_err(e)? {
                core::Expr::Value(v) => v,
                _ => return Err("attach_reference ref-value must be a literal".into()),
            };
            let set = q
                .set
                .iter()
                .map(|x| to_core_assignment(&exprs, &[], &assignment(x)))
                .collect::<Result<Vec<_>, _>>()
                .map_err(e)?;
            let spec = core::AttachReference {
                child: q.child.clone(),
                parent: q.parent.clone(),
                ref_column: q.ref_column.clone(),
                ref_value,
                set,
            };
            core::compile_attach_reference(s, &spec, dialect).map_err(c)
        }
        a::Op::Promote(table) => {
            let s = scope.ok_or_else(|| c(core::OrmError::TenancyNoPrincipal))?;
            core::compile_promote(s, table, dialect).map_err(c)
        }
        other => panic!("unmapped op {other:?}"),
    }
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../boatramp-sdk/fixtures/orm")
}

const DIALECTS: [(&str, Dialect); 3] = [
    ("sqlite", Dialect::Sqlite),
    ("postgres", Dialect::Postgres),
    ("mysql", Dialect::Mysql),
];

/// The golden: each fixture's arena compiles, per dialect, to exactly its recorded SQL + params
/// (or the recorded refusal).
#[test]
#[cfg(feature = "orm-subquery")]
fn sdk_fixtures_compile_to_golden_sql() {
    let bless = std::env::var_os("BOATRAMP_BLESS").is_some();
    let mut entries: Vec<_> = std::fs::read_dir(fixtures_dir())
        .expect("the SDK orm fixtures")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    entries.sort();
    assert!(
        entries.len() >= 20,
        "expected the SDK fixture set, found {}",
        entries.len()
    );
    let mut failures = Vec::new();
    for path in entries {
        let mut doc: serde_json::Map<String, Json> =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let op: a::Op = serde_json::from_value(doc["arena"].clone())
            .unwrap_or_else(|e| panic!("{}: arena: {e}", path.display()));
        let scope = doc.get("scope").filter(|s| !s.is_null()).map(core_scope);
        let mut got = serde_json::Map::new();
        for (name, dialect) in DIALECTS {
            let out = match compile(&op, scope.as_ref(), dialect) {
                Ok((sql, params)) => json!({
                    "sql": sql,
                    "params": params.iter().map(param_json).collect::<Vec<_>>(),
                }),
                Err(err) => json!({ "error": err }),
            };
            got.insert(name.to_owned(), out);
        }
        let got = Json::Object(got);
        if bless {
            doc.insert("sql".into(), got);
            let mut text = serde_json::to_string_pretty(&Json::Object(doc)).unwrap();
            text.push('\n');
            std::fs::write(&path, text).unwrap();
        } else if doc.get("sql") != Some(&got) {
            failures.push(format!(
                "{}: the host compiles the arena to\n{}\nbut the golden is\n{}",
                path.display(),
                serde_json::to_string_pretty(&got).unwrap(),
                serde_json::to_string_pretty(doc.get("sql").unwrap_or(&Json::Null)).unwrap()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// Without the host's `orm-subquery` feature the subquery fixtures are refused by the arena rebuild
/// itself (the runtime half of the `requires = ["orm-subquery"]` admission gate).
#[test]
#[cfg(not(feature = "orm-subquery"))]
fn subquery_fixtures_are_refused_without_orm_subquery() {
    for name in [
        "select_related_count",
        "select_in_subquery",
        "select_related_agg_scalar",
        "orders_list",
        "orders_list_by_status",
    ] {
        let doc: Json = serde_json::from_slice(
            &std::fs::read(fixtures_dir().join(format!("{name}.json"))).unwrap(),
        )
        .unwrap();
        let op: a::Op = serde_json::from_value(doc["arena"].clone()).unwrap();
        let err = compile(&op, None, Dialect::Sqlite).unwrap_err();
        assert!(err.contains("orm-subquery"), "{name}: {err}");
    }
}

/// Property: every arena the SDK builder can produce — over a pseudo-random sweep of nested
/// expressions/predicates — is accepted by the host's validator (`to_core_select`).
#[test]
fn builder_arenas_pass_the_host_validator() {
    use boatramp_sdk::orm::{self as o, Expr, Pred};
    // A tiny deterministic PRNG (no dependency): xorshift64*.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }
    fn gen_expr(r: &mut Rng, depth: u32) -> Expr {
        let leaf = depth == 0 || r.below(3) == 0;
        if leaf {
            return match r.below(3) {
                0 => o::col(format!("c{}", r.below(5))),
                1 => o::val(i64::try_from(r.below(100)).unwrap()),
                _ => o::val("s"),
            };
        }
        match r.below(7) {
            0 => gen_expr(r, depth - 1) + gen_expr(r, depth - 1),
            1 => gen_expr(r, depth - 1).lower(),
            2 => o::coalesce([gen_expr(r, depth - 1), gen_expr(r, depth - 1)]),
            3 => o::case_when(gen_pred(r, depth - 1), gen_expr(r, depth - 1))
                .otherwise(gen_expr(r, depth - 1)),
            4 => o::related_count("t", gen_pred(r, depth - 1)),
            5 => gen_expr(r, depth - 1).json(["a", "b"]),
            _ => o::sum(gen_expr(r, depth - 1)),
        }
    }
    fn gen_pred(r: &mut Rng, depth: u32) -> Pred {
        if depth == 0 || r.below(3) == 0 {
            return gen_expr(r, 0).eq(gen_expr(r, 0));
        }
        match r.below(6) {
            0 => o::and([gen_pred(r, depth - 1), gen_pred(r, depth - 1)]),
            1 => o::or([
                gen_pred(r, depth - 1),
                gen_pred(r, depth - 1),
                gen_pred(r, depth - 1),
            ]),
            2 => o::not(gen_pred(r, depth - 1)),
            3 => gen_expr(r, depth - 1).between(gen_expr(r, depth - 1), gen_expr(r, depth - 1)),
            4 => gen_expr(r, depth - 1).in_subquery("id", "t", gen_pred(r, depth - 1)),
            _ => gen_expr(r, depth - 1).in_list([gen_expr(r, depth - 1), gen_expr(r, depth - 1)]),
        }
    }
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..500 {
        let q = o::select("t")
            .column(gen_expr(&mut r, 4))
            .column_as(gen_expr(&mut r, 3), "x")
            .filter(gen_pred(&mut r, 4))
            .group_by([gen_expr(&mut r, 2)])
            .having(gen_pred(&mut r, 2))
            .order_by(gen_expr(&mut r, 2))
            .lower();
        let wq = select(&q);
        match to_core_select(&wq) {
            Ok(_) => {}
            // Without the cargo feature the subquery nodes are refused by design — anything else
            // is a malformed arena from the builder.
            Err(e) => {
                let msg = format!("{e:?}");
                assert!(
                    !cfg!(feature = "orm-subquery") && msg.contains("orm-subquery"),
                    "the host rejected a builder arena: {msg}\n{}",
                    serde_json::to_string(&q).unwrap()
                );
            }
        }
    }
}

/// The SDKs surface the host's MySQL engine refusals as a typed `SqlError::Unsupported` by
/// recognising the message the host sends through the WIT `syntax` variant. Pin that contract from
/// the HOST side: the real `RETURNING`-on-MySQL refusal (compiled from the `insert_rows` fixture) and
/// a real `UnsafeMysqlUpsert`, sent exactly as `compile_err` sends them, classify `Unsupported` in
/// the Rust SDK; an ordinary refusal stays `Syntax`. Rewording either host message turns this RED.
#[test]
fn mysql_engine_refusals_reach_the_sdk_as_unsupported() {
    use boatramp_sdk::SqlError;
    let to_sdk = |err: core::OrmError| match compile_err(err) {
        wit::Error::Syntax(m) => SqlError::from_orm_syntax(m),
        other => panic!("engine refusals travel as `syntax`, got {other:?}"),
    };
    let doc: serde_json::Map<String, Json> = serde_json::from_slice(
        &std::fs::read(fixtures_dir().join("insert_rows.json")).expect("insert_rows fixture"),
    )
    .unwrap();
    let op: a::Op = serde_json::from_value(doc["arena"].clone()).unwrap();
    let a::Op::Insert(q) = &op else {
        panic!("insert_rows is an insert")
    };
    let core = to_core_insert(&insert(q)).expect("rebuilds");
    let returning = core
        .compile(Dialect::Mysql)
        .expect_err("RETURNING is refused on MySQL");
    assert!(
        matches!(returning, core::OrmError::DialectUnsupported { .. }),
        "{returning:?}"
    );
    assert!(matches!(to_sdk(returning), SqlError::Unsupported(_)));
    let upsert = core::OrmError::UnsafeMysqlUpsert {
        table: "tags".into(),
        reason: "the unique key `name` does not include the tenant column".into(),
    };
    assert!(matches!(to_sdk(upsert), SqlError::Unsupported(_)));
    assert!(matches!(
        to_sdk(core::OrmError::InvalidIdentifier("x;y".into())),
        SqlError::Syntax(_)
    ));
    println!("MYSQL REFUSAL CLASSIFICATION PINNED OK");
}
