//! Statements: `select` / `insert` / `update` / `delete` / `attach_reference`, and their lowering
//! to the host arena ([`super::arena`]).
//!
//! # Lowering order (normative — the TypeScript SDK lowers identically)
//!
//! Children are always appended before their parent (post-order), so every child index is
//! strictly below its parent's. Within one statement the arenas are filled in this order:
//!
//! - **select**: each column item; each join's `on`; the filter; each `group by`; `having`;
//!   each `distinct on`; each `order by`. A union branch has its own arenas (same order).
//! - **insert**: each row's cells (row by row, cell by cell); the upsert assignments; each
//!   `returning` item. An `INSERT … SELECT` source has its own arenas.
//! - **update**: each assignment; the filter; each `returning` item.
//! - **delete**: the filter; each `returning` item.
//! - **attach-reference**: each assignment; then the reference value.
//!
//! Within an expression: an aggregate's argument; a binary's left then right; a call's arguments
//! in order; a JSON extract's base; a distance's left then right; a correlated roll-up's (or scalar
//! subquery's) filter predicate before the node; a `CASE`'s branches in order (each `when`
//! predicate then its `then`), then the `else`. Within a predicate: `and`/`or` children in order;
//! a comparison's left then right; `between`'s expr, low, high; `in`'s expr then each value;
//! an `in (subquery)`'s expr then its filter. Repeated `filter(…)` calls are combined into one
//! `and` (a single call is lowered as-is).

use std::marker::PhantomData;

use super::arena::{self, Direction, ExprNode, JoinKind, PredNode};
use super::expr::{E, Expr, IntoExpr, P, Pred, and, col, is_own};
use crate::value::Value;

/// Post-order arena builder.
#[derive(Default)]
struct Lowerer {
    exprs: Vec<ExprNode>,
    preds: Vec<PredNode>,
}

fn idx(len: usize) -> u32 {
    u32::try_from(len).expect("an orm arena never exceeds u32::MAX nodes")
}

impl Lowerer {
    fn push_expr(&mut self, n: ExprNode) -> u32 {
        self.exprs.push(n);
        idx(self.exprs.len() - 1)
    }

    fn push_pred(&mut self, n: PredNode) -> u32 {
        self.preds.push(n);
        idx(self.preds.len() - 1)
    }

    fn expr(&mut self, e: &Expr) -> u32 {
        let node = match &e.0 {
            E::Column(c) => ExprNode::Column(c.clone()),
            E::Literal(v) => ExprNode::Literal(v.clone()),
            E::Star => ExprNode::Star,
            E::Aggregate(agg, arg) => {
                let arg = self.expr(arg);
                ExprNode::Aggregate(arena::AggNode { agg: *agg, arg })
            }
            E::Binary(op, l, r) => {
                let left = self.expr(l);
                let right = self.expr(r);
                ExprNode::Binary(arena::BinaryNode {
                    op: *op,
                    left,
                    right,
                })
            }
            E::Call(which, args) => {
                let args = args.iter().map(|a| self.expr(a)).collect();
                ExprNode::Call(arena::CallNode {
                    which: *which,
                    args,
                })
            }
            E::Json(base, path) => {
                let base = self.expr(base);
                ExprNode::JsonExtract(arena::JsonNode {
                    base,
                    path: path.clone(),
                })
            }
            E::Distance(l, r, metric) => {
                let left = self.expr(l);
                let right = self.expr(r);
                ExprNode::Distance(arena::DistanceNode {
                    left,
                    right,
                    metric: *metric,
                })
            }
            E::VectorLiteral(s) => ExprNode::VectorLiteral(s.clone()),
            E::RelatedAggregate {
                agg,
                arg,
                table,
                filter,
            } => {
                let filter = self.pred(filter);
                ExprNode::RelatedAggregate(arena::RelatedAggregateNode {
                    agg: *agg,
                    arg: arg.clone(),
                    table: table.clone(),
                    filter,
                })
            }
            E::Case {
                branches,
                otherwise,
            } => {
                let branches = branches
                    .iter()
                    .map(|(w, t)| {
                        let when = self.pred(w);
                        let then = self.expr(t);
                        arena::CaseBranch { when, then }
                    })
                    .collect();
                let otherwise = otherwise.as_ref().map(|o| self.expr(o));
                ExprNode::CaseExpr(arena::CaseNode {
                    branches,
                    otherwise,
                })
            }
            E::JsonDyn(l, r) => {
                let left = self.expr(l);
                let right = self.expr(r);
                ExprNode::JsonExtractDyn(arena::JsonPair { left, right })
            }
            E::JsonConcat(l, r) => {
                let left = self.expr(l);
                let right = self.expr(r);
                ExprNode::JsonConcat(arena::JsonPair { left, right })
            }
            E::RelatedScalar {
                column,
                table,
                filter,
            } => {
                let filter = self.pred(filter);
                ExprNode::RelatedScalar(arena::RelatedScalarNode {
                    column: column.clone(),
                    table: table.clone(),
                    filter,
                })
            }
            E::IsOwn => ExprNode::IsOwn,
        };
        self.push_expr(node)
    }

    fn pred(&mut self, p: &Pred) -> u32 {
        let node = match &p.0 {
            P::And(cs) => PredNode::Conj(cs.iter().map(|c| self.pred(c)).collect()),
            P::Or(cs) => PredNode::Disj(cs.iter().map(|c| self.pred(c)).collect()),
            P::Not(c) => PredNode::Negate(self.pred(c)),
            P::Cmp(l, op, r) => {
                let left = self.expr(l);
                let right = self.expr(r);
                PredNode::Compare(arena::CompareNode {
                    left,
                    op: *op,
                    right,
                })
            }
            P::Between {
                expr,
                low,
                high,
                negated,
            } => {
                let expr = self.expr(expr);
                let low = self.expr(low);
                let high = self.expr(high);
                PredNode::Between(arena::BetweenNode {
                    expr,
                    low,
                    high,
                    negated: *negated,
                })
            }
            P::In {
                expr,
                values,
                negated,
            } => {
                let expr = self.expr(expr);
                let values = values.iter().map(|v| self.expr(v)).collect();
                PredNode::Within(arena::InNode {
                    expr,
                    values,
                    negated: *negated,
                })
            }
            P::Like {
                expr,
                pattern,
                insensitive,
                negated,
            } => {
                let expr = self.expr(expr);
                PredNode::Matches(arena::LikeNode {
                    expr,
                    pattern: pattern.clone(),
                    insensitive: *insensitive,
                    negated: *negated,
                })
            }
            P::Null { expr, negated } => {
                let expr = self.expr(expr);
                PredNode::IsNull(arena::NullNode {
                    expr,
                    negated: *negated,
                })
            }
            P::InSubquery {
                expr,
                column,
                table,
                filter,
                negated,
            } => {
                let expr = self.expr(expr);
                let filter = self.pred(filter);
                PredNode::InSubquery(arena::InSubqueryNode {
                    expr,
                    column: column.clone(),
                    table: table.clone(),
                    filter,
                    negated: *negated,
                })
            }
        };
        self.push_pred(node)
    }

    fn items(&mut self, items: &[(Expr, Option<String>)]) -> Vec<arena::SelectItem> {
        items
            .iter()
            .map(|(e, alias)| arena::SelectItem {
                expr: self.expr(e),
                alias: alias.clone(),
            })
            .collect()
    }

    fn assignments(&mut self, set: &[(String, Expr)]) -> Vec<arena::Assignment> {
        set.iter()
            .map(|(c, e)| arena::Assignment {
                column: c.clone(),
                value: self.expr(e),
            })
            .collect()
    }
}

/// Combine accumulated `filter(…)` calls: none ⇒ `None`, one ⇒ itself, several ⇒ one `and`.
fn combined(filters: &[Pred]) -> Option<Pred> {
    match filters {
        [] => None,
        [one] => Some(one.clone()),
        many => Some(and(many.iter().cloned())),
    }
}

/// A column name for an assignment: a `&str`/`String` (untyped) or a typed [`super::Col`].
pub trait ColumnName {
    /// The column name.
    fn column_name(&self) -> String;
}

impl ColumnName for &str {
    fn column_name(&self) -> String {
        (*self).to_owned()
    }
}

impl ColumnName for String {
    fn column_name(&self) -> String {
        self.clone()
    }
}

/// One assignment target and its value: an untyped column with any expression, or a typed
/// [`super::Col<T>`] with a value of `T` (a mismatched type is a compile error).
pub trait Assign<V> {
    /// The `(column, value)` assignment.
    fn assign(self, value: V) -> (String, Expr);
}

impl<V: IntoExpr> Assign<V> for &str {
    fn assign(self, value: V) -> (String, Expr) {
        (self.to_owned(), value.into_expr())
    }
}

impl<V: IntoExpr> Assign<V> for String {
    fn assign(self, value: V) -> (String, Expr) {
        (self, value.into_expr())
    }
}

/// The `excluded.<column>` pseudo-row of an upsert (the value that would have been inserted).
#[must_use]
pub fn excluded(column: &str) -> Expr {
    col(format!("excluded.{column}"))
}

/// `(column, value)` assignments, in order.
type Assignments = Vec<(String, Expr)>;

#[derive(Debug, Clone, PartialEq)]
struct JoinSpec {
    kind: JoinKind,
    table: String,
    alias: Option<String>,
    on: Pred,
}

/// A `SELECT` (no union). `R` is the row type `fetch` decodes into (`()` for untyped use — read
/// [`super::Rows`] with `rows`, or decode with `fetch_as`). Build with [`select`] or a typed
/// table's `select()`.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct Select<R = ()> {
    table: String,
    alias: Option<String>,
    columns: Vec<(Expr, Option<String>)>,
    joins: Vec<JoinSpec>,
    filters: Vec<Pred>,
    group_by: Vec<Expr>,
    having: Option<Pred>,
    distinct: bool,
    distinct_on: Vec<Expr>,
    order: Vec<(Expr, Direction)>,
    limit: Option<u32>,
    offset: Option<u32>,
    _row: PhantomData<fn() -> R>,
}

/// `SELECT … FROM table`.
pub fn select(table: impl Into<String>) -> Select {
    Select::from_table(table)
}

impl<R> Select<R> {
    /// `SELECT * FROM table` (until columns are chosen).
    pub fn from_table(table: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            alias: None,
            columns: Vec::new(),
            joins: Vec::new(),
            filters: Vec::new(),
            group_by: Vec::new(),
            having: None,
            distinct: false,
            distinct_on: Vec::new(),
            order: Vec::new(),
            limit: None,
            offset: None,
            _row: PhantomData,
        }
    }

    /// Decode into `T` instead.
    pub fn into_typed<T>(self) -> Select<T> {
        Select {
            table: self.table,
            alias: self.alias,
            columns: self.columns,
            joins: self.joins,
            filters: self.filters,
            group_by: self.group_by,
            having: self.having,
            distinct: self.distinct,
            distinct_on: self.distinct_on,
            order: self.order,
            limit: self.limit,
            offset: self.offset,
            _row: PhantomData,
        }
    }

    /// `FROM table AS alias`.
    pub fn alias(mut self, alias: impl Into<String>) -> Self {
        self.alias = Some(alias.into());
        self
    }

    /// Replace the selected columns.
    pub fn columns<I, X>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = X>,
        X: IntoExpr,
    {
        self.columns = items.into_iter().map(|x| (x.into_expr(), None)).collect();
        self
    }

    /// Add one selected expression.
    pub fn column(mut self, e: impl IntoExpr) -> Self {
        self.columns.push((e.into_expr(), None));
        self
    }

    /// Add one selected expression `AS alias`.
    pub fn column_as(mut self, e: impl IntoExpr, alias: impl Into<String>) -> Self {
        self.columns.push((e.into_expr(), Some(alias.into())));
        self
    }

    fn join_impl(mut self, kind: JoinKind, table: String, alias: Option<String>, on: Pred) -> Self {
        self.joins.push(JoinSpec {
            kind,
            table,
            alias,
            on,
        });
        self
    }

    /// `INNER JOIN table ON on`.
    pub fn join(self, table: impl Into<String>, on: Pred) -> Self {
        self.join_impl(JoinKind::Inner, table.into(), None, on)
    }

    /// `INNER JOIN table AS alias ON on`.
    pub fn join_as(self, table: impl Into<String>, alias: impl Into<String>, on: Pred) -> Self {
        self.join_impl(JoinKind::Inner, table.into(), Some(alias.into()), on)
    }

    /// `LEFT JOIN table ON on`.
    pub fn left_join(self, table: impl Into<String>, on: Pred) -> Self {
        self.join_impl(JoinKind::LeftJoin, table.into(), None, on)
    }

    /// `LEFT JOIN table AS alias ON on`.
    pub fn left_join_as(
        self,
        table: impl Into<String>,
        alias: impl Into<String>,
        on: Pred,
    ) -> Self {
        self.join_impl(JoinKind::LeftJoin, table.into(), Some(alias.into()), on)
    }

    /// `WHERE p` (repeated calls are `AND`ed).
    pub fn filter(mut self, p: Pred) -> Self {
        self.filters.push(p);
        self
    }

    /// `GROUP BY …` (appends).
    pub fn group_by<I, X>(mut self, exprs: I) -> Self
    where
        I: IntoIterator<Item = X>,
        X: IntoExpr,
    {
        self.group_by
            .extend(exprs.into_iter().map(IntoExpr::into_expr));
        self
    }

    /// `HAVING p`.
    pub fn having(mut self, p: Pred) -> Self {
        self.having = Some(p);
        self
    }

    /// `SELECT DISTINCT`.
    pub fn distinct(mut self) -> Self {
        self.distinct = true;
        self
    }

    /// `SELECT DISTINCT ON (…)` (Postgres-only).
    pub fn distinct_on<I, X>(mut self, exprs: I) -> Self
    where
        I: IntoIterator<Item = X>,
        X: IntoExpr,
    {
        self.distinct_on
            .extend(exprs.into_iter().map(IntoExpr::into_expr));
        self
    }

    /// `ORDER BY e ASC` (appends).
    pub fn order_by(mut self, e: impl IntoExpr) -> Self {
        self.order.push((e.into_expr(), Direction::Asc));
        self
    }

    /// `ORDER BY e DESC` (appends).
    pub fn order_by_desc(mut self, e: impl IntoExpr) -> Self {
        self.order.push((e.into_expr(), Direction::Desc));
        self
    }

    /// Prefer the caller's own-tenant rows over shared base rows: `ORDER BY is_own DESC`
    /// (appended; put it first for base-vs-override reads). Needs `orm-own-pref`.
    pub fn own_first(self) -> Self {
        self.order_by_desc(is_own())
    }

    /// `LIMIT n`.
    pub fn limit(mut self, n: u32) -> Self {
        self.limit = Some(n);
        self
    }

    /// `OFFSET n`.
    pub fn offset(mut self, n: u32) -> Self {
        self.offset = Some(n);
        self
    }

    /// `… UNION <other>` (distinct rows). One level only (the host's WIT records cannot nest), so
    /// the result has no further `union`.
    pub fn union<S>(self, other: Select<S>) -> Union<R> {
        Union {
            base: self,
            all: false,
            branch: other.into_typed(),
        }
    }

    /// `… UNION ALL <other>`.
    pub fn union_all<S>(self, other: Select<S>) -> Union<R> {
        Union {
            base: self,
            all: true,
            branch: other.into_typed(),
        }
    }

    fn body(&self) -> arena::SelectBody {
        let mut l = Lowerer::default();
        let columns = l.items(&self.columns);
        let joins = self
            .joins
            .iter()
            .map(|j| arena::Join {
                kind: j.kind,
                table: j.table.clone(),
                alias: j.alias.clone(),
                on: l.pred(&j.on),
            })
            .collect();
        let filter = combined(&self.filters).map(|p| l.pred(&p));
        let group_by = self.group_by.iter().map(|e| l.expr(e)).collect();
        let having = self.having.as_ref().map(|p| l.pred(p));
        let distinct_on = self.distinct_on.iter().map(|e| l.expr(e)).collect();
        let order = self
            .order
            .iter()
            .map(|(e, dir)| arena::OrderTerm {
                expr: l.expr(e),
                dir: *dir,
            })
            .collect();
        arena::SelectBody {
            exprs: l.exprs,
            preds: l.preds,
            table: self.table.clone(),
            table_alias: self.alias.clone(),
            columns,
            joins,
            filter,
            scope: None,
            group_by,
            having,
            distinct: self.distinct,
            distinct_on,
            order,
            limit: self.limit,
            offset: self.offset,
        }
    }

    /// The host arena for this query.
    #[must_use]
    pub fn lower(&self) -> arena::SelectQuery {
        from_body(self.body(), None)
    }
}

fn from_body(b: arena::SelectBody, union: Option<arena::UnionArm>) -> arena::SelectQuery {
    arena::SelectQuery {
        exprs: b.exprs,
        preds: b.preds,
        table: b.table,
        table_alias: b.table_alias,
        columns: b.columns,
        joins: b.joins,
        filter: b.filter,
        scope: b.scope,
        group_by: b.group_by,
        having: b.having,
        distinct: b.distinct,
        distinct_on: b.distinct_on,
        order: b.order,
        limit: b.limit,
        offset: b.offset,
        union,
    }
}

/// `<select> UNION [ALL] <select>` — one level, each side tenant-scoped by the host on its own.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct Union<R = ()> {
    base: Select<R>,
    all: bool,
    branch: Select<R>,
}

impl<R> Union<R> {
    /// The host arena for this query.
    #[must_use]
    pub fn lower(&self) -> arena::SelectQuery {
        from_body(
            self.base.body(),
            Some(arena::UnionArm {
                all: self.all,
                body: self.branch.body(),
            }),
        )
    }
}

/// Anything that lowers to a `select-query` (a [`Select`] or a [`Union`]).
pub trait SelectStatement {
    /// The row type `fetch` decodes into.
    type Row;
    /// The host arena.
    fn lower_select(&self) -> arena::SelectQuery;
}

impl<R> SelectStatement for Select<R> {
    type Row = R;
    fn lower_select(&self) -> arena::SelectQuery {
        self.lower()
    }
}

impl<R> SelectStatement for Union<R> {
    type Row = R;
    fn lower_select(&self) -> arena::SelectQuery {
        self.lower()
    }
}

/// An `INSERT`. Build with [`insert`] or a typed table's `insert(&row)`.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct Insert {
    table: String,
    rows: Vec<Vec<(String, Expr)>>,
    conflict: Option<(Vec<String>, Assignments)>,
    returning: Vec<(Expr, Option<String>)>,
    from_select: Option<(Vec<String>, Select)>,
}

/// `INSERT INTO table …`.
pub fn insert(table: impl Into<String>) -> Insert {
    Insert {
        table: table.into(),
        rows: Vec::new(),
        conflict: None,
        returning: Vec::new(),
        from_select: None,
    }
}

impl Insert {
    /// Add one row from `(column, value)` cells.
    pub fn row<I, C, V>(mut self, cells: I) -> Self
    where
        I: IntoIterator<Item = (C, V)>,
        C: ColumnName,
        V: IntoExpr,
    {
        self.rows.push(
            cells
                .into_iter()
                .map(|(c, v)| (c.column_name(), v.into_expr()))
                .collect(),
        );
        self
    }

    /// Set one cell of the current (last) row, starting a row if there is none.
    pub fn value<C: Assign<V>, V>(mut self, column: C, value: V) -> Self {
        if self.rows.is_empty() {
            self.rows.push(Vec::new());
        }
        let cell = column.assign(value);
        self.rows.last_mut().expect("a row").push(cell);
        self
    }

    pub(crate) fn push_row(mut self, cells: Vec<(String, Value)>) -> Self {
        self.rows.push(
            cells
                .into_iter()
                .map(|(c, v)| (c, Expr(E::Literal(v))))
                .collect(),
        );
        self
    }

    /// `ON CONFLICT (cols) DO UPDATE SET …` — use [`excluded`] for the would-be-inserted values.
    /// An empty assignment list is `DO NOTHING`.
    ///
    /// On MySQL this renders `ON DUPLICATE KEY UPDATE`, which matches ANY unique key: under a tenant
    /// scope the host refuses it ([`SqlError::Unsupported`](crate::SqlError::Unsupported)) unless
    /// every unique key of the table is tenant-partitioned or the host can verify the table has no
    /// UPDATE trigger.
    pub fn on_conflict_update<I, C, J, A, V>(mut self, conflict_columns: I, set: J) -> Self
    where
        I: IntoIterator<Item = C>,
        C: ColumnName,
        J: IntoIterator<Item = (A, V)>,
        A: Assign<V>,
    {
        self.conflict = Some((
            conflict_columns
                .into_iter()
                .map(|c| c.column_name())
                .collect(),
            set.into_iter().map(|(a, v)| a.assign(v)).collect(),
        ));
        self
    }

    /// `ON CONFLICT (cols) DO NOTHING`.
    ///
    /// On MySQL this renders `ON DUPLICATE KEY UPDATE`, which matches ANY unique key: under a tenant
    /// scope the host refuses it ([`SqlError::Unsupported`](crate::SqlError::Unsupported)) unless
    /// every unique key of the table is tenant-partitioned or the host can verify the table has no
    /// UPDATE trigger.
    pub fn on_conflict_do_nothing<I, C>(mut self, conflict_columns: I) -> Self
    where
        I: IntoIterator<Item = C>,
        C: ColumnName,
    {
        self.conflict = Some((
            conflict_columns
                .into_iter()
                .map(|c| c.column_name())
                .collect(),
            Vec::new(),
        ));
        self
    }

    /// `RETURNING …`.
    ///
    /// Not available on MySQL (no `RETURNING` clause): the host refuses the query with
    /// [`SqlError::Unsupported`](crate::SqlError::Unsupported) — re-read the written rows with a
    /// `select` instead.
    pub fn returning<I, X>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = X>,
        X: IntoExpr,
    {
        self.returning = items.into_iter().map(|x| (x.into_expr(), None)).collect();
        self
    }

    /// `INSERT INTO table (columns) SELECT …` (replaces any `row`s).
    pub fn from_select<I, C, R>(mut self, columns: I, source: Select<R>) -> Self
    where
        I: IntoIterator<Item = C>,
        C: ColumnName,
    {
        self.from_select = Some((
            columns.into_iter().map(|c| c.column_name()).collect(),
            source.into_typed(),
        ));
        self
    }

    /// The host arena for this statement.
    #[must_use]
    pub fn lower(&self) -> arena::InsertQuery {
        let mut l = Lowerer::default();
        let rows = self
            .rows
            .iter()
            .map(|r| arena::RowValues {
                cells: l.assignments(r),
            })
            .collect();
        let conflict = self.conflict.as_ref().map(|(cols, set)| arena::OnConflict {
            conflict_columns: cols.clone(),
            update: l.assignments(set),
        });
        let returning = l.items(&self.returning);
        let select_source = self
            .from_select
            .as_ref()
            .map(|(cols, s)| arena::InsertSelect {
                columns: cols.clone(),
                source: s.body(),
            });
        arena::InsertQuery {
            exprs: l.exprs,
            table: self.table.clone(),
            rows,
            conflict,
            scope: None,
            returning,
            select_source,
        }
    }
}

/// An `UPDATE` without its (required) filter yet. Build with [`update`].
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct UpdateBuilder {
    table: String,
    set: Vec<(String, Expr)>,
}

/// `UPDATE table SET …` — finish with [`UpdateBuilder::filter`] (an unbounded update is refused
/// by the host, so the type requires a filter).
pub fn update(table: impl Into<String>) -> UpdateBuilder {
    UpdateBuilder {
        table: table.into(),
        set: Vec::new(),
    }
}

impl UpdateBuilder {
    /// `SET column = value`.
    pub fn set<C: Assign<V>, V>(mut self, column: C, value: V) -> Self {
        self.set.push(column.assign(value));
        self
    }

    /// `WHERE p` — the statement is now complete.
    pub fn filter(self, p: Pred) -> Update {
        Update {
            table: self.table,
            set: self.set,
            filters: vec![p],
            returning: Vec::new(),
        }
    }
}

/// A complete `UPDATE … WHERE …`.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct Update {
    table: String,
    set: Vec<(String, Expr)>,
    filters: Vec<Pred>,
    returning: Vec<(Expr, Option<String>)>,
}

impl Update {
    /// Another `SET column = value`.
    pub fn set<C: Assign<V>, V>(mut self, column: C, value: V) -> Self {
        self.set.push(column.assign(value));
        self
    }

    /// `AND p`.
    pub fn filter(mut self, p: Pred) -> Self {
        self.filters.push(p);
        self
    }

    /// `RETURNING …`.
    ///
    /// Not available on MySQL (no `RETURNING` clause): the host refuses the query with
    /// [`SqlError::Unsupported`](crate::SqlError::Unsupported) — re-read the written rows with a
    /// `select` instead.
    pub fn returning<I, X>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = X>,
        X: IntoExpr,
    {
        self.returning = items.into_iter().map(|x| (x.into_expr(), None)).collect();
        self
    }

    /// The host arena for this statement.
    #[must_use]
    pub fn lower(&self) -> arena::UpdateQuery {
        let mut l = Lowerer::default();
        let set = l.assignments(&self.set);
        let filter = l.pred(&combined(&self.filters).expect("an Update always has a filter"));
        let returning = l.items(&self.returning);
        arena::UpdateQuery {
            exprs: l.exprs,
            preds: l.preds,
            table: self.table.clone(),
            set,
            filter,
            scope: None,
            returning,
        }
    }
}

/// A `DELETE` without its (required) filter yet. Build with [`delete`].
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct DeleteBuilder {
    table: String,
}

/// `DELETE FROM table` — finish with [`DeleteBuilder::filter`] (an unbounded delete is refused by
/// the host, so the type requires a filter).
pub fn delete(table: impl Into<String>) -> DeleteBuilder {
    DeleteBuilder {
        table: table.into(),
    }
}

impl DeleteBuilder {
    /// `WHERE p` — the statement is now complete.
    pub fn filter(self, p: Pred) -> Delete {
        Delete {
            table: self.table,
            filters: vec![p],
            returning: Vec::new(),
        }
    }
}

/// A complete `DELETE … WHERE …`.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct Delete {
    table: String,
    filters: Vec<Pred>,
    returning: Vec<(Expr, Option<String>)>,
}

impl Delete {
    /// `AND p`.
    pub fn filter(mut self, p: Pred) -> Self {
        self.filters.push(p);
        self
    }

    /// `RETURNING …` (read the deleted rows with `delete_returning`).
    ///
    /// Not available on MySQL (no `RETURNING` clause): the host refuses the query with
    /// [`SqlError::Unsupported`](crate::SqlError::Unsupported) — re-read the written rows with a
    /// `select` instead.
    pub fn returning<I, X>(mut self, items: I) -> Self
    where
        I: IntoIterator<Item = X>,
        X: IntoExpr,
    {
        self.returning = items.into_iter().map(|x| (x.into_expr(), None)).collect();
        self
    }

    /// The host arena for this statement.
    #[must_use]
    pub fn lower(&self) -> arena::DeleteQuery {
        let mut l = Lowerer::default();
        let filter = l.pred(&combined(&self.filters).expect("a Delete always has a filter"));
        let returning = l.items(&self.returning);
        arena::DeleteQuery {
            exprs: l.exprs,
            preds: l.preds,
            table: self.table.clone(),
            filter,
            scope: None,
            returning,
        }
    }
}

/// A host-mediated derived-tenant insert: a row in `child` whose tenant is taken from the `parent`
/// row (reachable under the caller's scope) where `parent.<ref_column> = ref_value`.
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct AttachReference {
    child: String,
    parent: String,
    ref_column: String,
    ref_value: Expr,
    set: Vec<(String, Expr)>,
}

/// Start an attach-reference insert (see [`AttachReference`]). The reference value must be a
/// literal (the host refuses anything else).
pub fn attach_reference(
    child: impl Into<String>,
    parent: impl Into<String>,
    ref_column: impl Into<String>,
    ref_value: impl crate::value::ToValue,
) -> AttachReference {
    AttachReference {
        child: child.into(),
        parent: parent.into(),
        ref_column: ref_column.into(),
        ref_value: Expr(E::Literal(ref_value.to_value())),
        set: Vec::new(),
    }
}

impl AttachReference {
    /// A non-tenant column of the new child row.
    pub fn set<C: Assign<V>, V>(mut self, column: C, value: V) -> Self {
        self.set.push(column.assign(value));
        self
    }

    /// The host arena for this statement.
    #[must_use]
    pub fn lower(&self) -> arena::AttachReferenceQuery {
        let mut l = Lowerer::default();
        let set = l.assignments(&self.set);
        let ref_value = l.expr(&self.ref_value);
        arena::AttachReferenceQuery {
            exprs: l.exprs,
            child: self.child.clone(),
            parent: self.parent.clone(),
            ref_column: self.ref_column.clone(),
            ref_value,
            set,
        }
    }
}
