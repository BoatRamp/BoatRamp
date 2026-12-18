//! The guest side of `boatramp:handlers/orm`: arena → generated bindings, and the calls.

use super::arena as a;
use crate::error::{Error, Result};
use crate::hostconv::{rows_from_host, sql_error, value_to_host};
use crate::raw::boatramp::handlers::orm as w;
use crate::row::Rows;

pub(super) fn open(name: &str) -> Result<super::Database> {
    w::open(name)
        .map(|inner| super::Database { inner })
        .map_err(|e| Error::Sql(sql_error(e)))
}

fn err(e: w::Error) -> Error {
    // An engine refusal (MySQL `RETURNING`, an unsafe scoped upsert) arrives as `syntax`; surface it
    // as the typed `SqlError::Unsupported`.
    Error::Sql(match sql_error(e) {
        crate::error::SqlError::Syntax(m) => crate::error::SqlError::from_orm_syntax(m),
        other => other,
    })
}

pub(super) fn select(db: &w::Database, q: a::SelectQuery) -> Result<Rows> {
    db.select(&select_query(q)).map(rows_from_host).map_err(err)
}

pub(super) fn insert(db: &w::Database, q: a::InsertQuery) -> Result<u64> {
    db.insert(&insert_query(q)).map_err(err)
}

pub(super) fn update(db: &w::Database, q: a::UpdateQuery) -> Result<u64> {
    db.update(&update_query(q)).map_err(err)
}

pub(super) fn delete(db: &w::Database, q: a::DeleteQuery) -> Result<u64> {
    db.delete(&delete_query(q)).map_err(err)
}

pub(super) fn delete_returning(db: &w::Database, q: a::DeleteQuery) -> Result<Rows> {
    db.delete_returning(&delete_query(q))
        .map(rows_from_host)
        .map_err(err)
}

pub(super) fn promote(db: &w::Database, table: &str) -> Result<u64> {
    db.promote(table).map_err(err)
}

pub(super) fn attach_reference(db: &w::Database, q: a::AttachReferenceQuery) -> Result<u64> {
    db.attach_reference(&w::AttachReferenceQuery {
        exprs: q.exprs.into_iter().map(expr).collect(),
        child: q.child,
        parent: q.parent,
        ref_column: q.ref_column,
        ref_value: q.ref_value,
        set: q.set.into_iter().map(assignment).collect(),
    })
    .map_err(err)
}

fn agg(x: a::Agg) -> w::Agg {
    match x {
        a::Agg::Count => w::Agg::Count,
        a::Agg::Sum => w::Agg::Sum,
        a::Agg::Avg => w::Agg::Avg,
        a::Agg::Min => w::Agg::Min,
        a::Agg::Max => w::Agg::Max,
        a::Agg::CountDistinct => w::Agg::CountDistinct,
    }
}

fn bin_op(x: a::BinOp) -> w::BinOp {
    match x {
        a::BinOp::Add => w::BinOp::Add,
        a::BinOp::Sub => w::BinOp::Sub,
        a::BinOp::Mul => w::BinOp::Mul,
        a::BinOp::Div => w::BinOp::Div,
        a::BinOp::Modulo => w::BinOp::Modulo,
    }
}

fn func(x: a::ScalarFunc) -> w::ScalarFunc {
    match x {
        a::ScalarFunc::LowerCase => w::ScalarFunc::LowerCase,
        a::ScalarFunc::UpperCase => w::ScalarFunc::UpperCase,
        a::ScalarFunc::Length => w::ScalarFunc::Length,
        a::ScalarFunc::Trim => w::ScalarFunc::Trim,
        a::ScalarFunc::Abs => w::ScalarFunc::Abs,
        a::ScalarFunc::Round => w::ScalarFunc::Round,
        a::ScalarFunc::Coalesce => w::ScalarFunc::Coalesce,
        a::ScalarFunc::Now => w::ScalarFunc::Now,
    }
}

fn cmp(x: a::CmpOp) -> w::CmpOp {
    match x {
        a::CmpOp::Eq => w::CmpOp::Eq,
        a::CmpOp::Ne => w::CmpOp::Ne,
        a::CmpOp::Lt => w::CmpOp::Lt,
        a::CmpOp::Le => w::CmpOp::Le,
        a::CmpOp::Gt => w::CmpOp::Gt,
        a::CmpOp::Ge => w::CmpOp::Ge,
    }
}

fn metric(x: a::DistanceMetric) -> w::DistanceMetric {
    match x {
        a::DistanceMetric::Cosine => w::DistanceMetric::Cosine,
        a::DistanceMetric::L2 => w::DistanceMetric::L2,
    }
}

fn expr(n: a::ExprNode) -> w::ExprNode {
    match n {
        a::ExprNode::Column(c) => w::ExprNode::Column(c),
        a::ExprNode::Literal(v) => w::ExprNode::Literal(value_to_host(v)),
        a::ExprNode::Star => w::ExprNode::Star,
        a::ExprNode::Aggregate(x) => w::ExprNode::Aggregate(w::AggNode {
            agg: agg(x.agg),
            arg: x.arg,
        }),
        a::ExprNode::Binary(x) => w::ExprNode::Binary(w::BinaryNode {
            op: bin_op(x.op),
            left: x.left,
            right: x.right,
        }),
        a::ExprNode::Call(x) => w::ExprNode::Call(w::CallNode {
            which: func(x.which),
            args: x.args,
        }),
        a::ExprNode::JsonExtract(x) => w::ExprNode::JsonExtract(w::JsonNode {
            base: x.base,
            path: x.path,
        }),
        a::ExprNode::Distance(x) => w::ExprNode::Distance(w::DistanceNode {
            left: x.left,
            right: x.right,
            metric: metric(x.metric),
        }),
        a::ExprNode::VectorLiteral(s) => w::ExprNode::VectorLiteral(s),
        a::ExprNode::RelatedAggregate(x) => {
            w::ExprNode::RelatedAggregate(w::RelatedAggregateNode {
                agg: agg(x.agg),
                arg: x.arg,
                table: x.table,
                filter: x.filter,
            })
        }
        a::ExprNode::CaseExpr(x) => w::ExprNode::CaseExpr(w::CaseNode {
            branches: x
                .branches
                .into_iter()
                .map(|b| w::CaseBranch {
                    when: b.when,
                    then: b.then,
                })
                .collect(),
            otherwise: x.otherwise,
        }),
        a::ExprNode::JsonExtractDyn(x) => w::ExprNode::JsonExtractDyn(w::JsonPair {
            left: x.left,
            right: x.right,
        }),
        a::ExprNode::JsonConcat(x) => w::ExprNode::JsonConcat(w::JsonPair {
            left: x.left,
            right: x.right,
        }),
        a::ExprNode::RelatedScalar(x) => w::ExprNode::RelatedScalar(w::RelatedScalarNode {
            column: x.column,
            table: x.table,
            filter: x.filter,
        }),
        a::ExprNode::IsOwn => w::ExprNode::IsOwn,
    }
}

fn pred(n: a::PredNode) -> w::PredNode {
    match n {
        a::PredNode::Conj(c) => w::PredNode::Conj(c),
        a::PredNode::Disj(c) => w::PredNode::Disj(c),
        a::PredNode::Negate(c) => w::PredNode::Negate(c),
        a::PredNode::Compare(x) => w::PredNode::Compare(w::CompareNode {
            left: x.left,
            op: cmp(x.op),
            right: x.right,
        }),
        a::PredNode::Between(x) => w::PredNode::Between(w::BetweenNode {
            expr: x.expr,
            low: x.low,
            high: x.high,
            negated: x.negated,
        }),
        a::PredNode::Within(x) => w::PredNode::Within(w::InNode {
            expr: x.expr,
            values: x.values,
            negated: x.negated,
        }),
        a::PredNode::Matches(x) => w::PredNode::Matches(w::LikeNode {
            expr: x.expr,
            pattern: x.pattern,
            insensitive: x.insensitive,
            negated: x.negated,
        }),
        a::PredNode::IsNull(x) => w::PredNode::IsNull(w::NullNode {
            expr: x.expr,
            negated: x.negated,
        }),
        a::PredNode::InSubquery(x) => w::PredNode::InSubquery(w::InSubqueryNode {
            expr: x.expr,
            column: x.column,
            table: x.table,
            filter: x.filter,
            negated: x.negated,
        }),
    }
}

fn item(x: a::SelectItem) -> w::SelectItem {
    w::SelectItem {
        expr: x.expr,
        alias: x.alias,
    }
}

fn assignment(x: a::Assignment) -> w::Assignment {
    w::Assignment {
        column: x.column,
        value: x.value,
    }
}

fn join(x: a::Join) -> w::Join {
    w::Join {
        kind: match x.kind {
            a::JoinKind::Inner => w::JoinKind::Inner,
            a::JoinKind::LeftJoin => w::JoinKind::LeftJoin,
        },
        table: x.table,
        alias: x.alias,
        on: x.on,
    }
}

fn order(x: a::OrderTerm) -> w::OrderTerm {
    w::OrderTerm {
        expr: x.expr,
        dir: match x.dir {
            a::Direction::Asc => w::Direction::Asc,
            a::Direction::Desc => w::Direction::Desc,
        },
    }
}

// The guest never sends a scope (the host forces it and ignores a guest-supplied one).
fn body(b: a::SelectBody) -> w::SelectBody {
    w::SelectBody {
        exprs: b.exprs.into_iter().map(expr).collect(),
        preds: b.preds.into_iter().map(pred).collect(),
        table: b.table,
        table_alias: b.table_alias,
        columns: b.columns.into_iter().map(item).collect(),
        joins: b.joins.into_iter().map(join).collect(),
        filter: b.filter,
        scope: None,
        group_by: b.group_by,
        having: b.having,
        distinct: b.distinct,
        distinct_on: b.distinct_on,
        order: b.order.into_iter().map(order).collect(),
        limit: b.limit,
        offset: b.offset,
    }
}

fn select_query(q: a::SelectQuery) -> w::SelectQuery {
    w::SelectQuery {
        exprs: q.exprs.into_iter().map(expr).collect(),
        preds: q.preds.into_iter().map(pred).collect(),
        table: q.table,
        table_alias: q.table_alias,
        columns: q.columns.into_iter().map(item).collect(),
        joins: q.joins.into_iter().map(join).collect(),
        filter: q.filter,
        scope: None,
        group_by: q.group_by,
        having: q.having,
        distinct: q.distinct,
        distinct_on: q.distinct_on,
        order: q.order.into_iter().map(order).collect(),
        limit: q.limit,
        offset: q.offset,
        union: q.union.map(|u| w::UnionArm {
            all: u.all,
            body: body(u.body),
        }),
    }
}

fn insert_query(q: a::InsertQuery) -> w::InsertQuery {
    w::InsertQuery {
        exprs: q.exprs.into_iter().map(expr).collect(),
        table: q.table,
        rows: q
            .rows
            .into_iter()
            .map(|r| w::RowValues {
                cells: r.cells.into_iter().map(assignment).collect(),
            })
            .collect(),
        conflict: q.conflict.map(|c| w::OnConflict {
            conflict_columns: c.conflict_columns,
            update: c.update.into_iter().map(assignment).collect(),
        }),
        scope: None,
        returning: q.returning.into_iter().map(item).collect(),
        select_source: q.select_source.map(|s| w::InsertSelect {
            columns: s.columns,
            source: body(s.source),
        }),
    }
}

fn update_query(q: a::UpdateQuery) -> w::UpdateQuery {
    w::UpdateQuery {
        exprs: q.exprs.into_iter().map(expr).collect(),
        preds: q.preds.into_iter().map(pred).collect(),
        table: q.table,
        set: q.set.into_iter().map(assignment).collect(),
        filter: q.filter,
        scope: None,
        returning: q.returning.into_iter().map(item).collect(),
    }
}

fn delete_query(q: a::DeleteQuery) -> w::DeleteQuery {
    w::DeleteQuery {
        exprs: q.exprs.into_iter().map(expr).collect(),
        preds: q.preds.into_iter().map(pred).collect(),
        table: q.table,
        filter: q.filter,
        scope: None,
        returning: q.returning.into_iter().map(item).collect(),
    }
}
