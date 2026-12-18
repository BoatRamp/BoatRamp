//! Expressions and predicates (the untyped layer).
//!
//! [`Expr`] and [`Pred`] are opaque trees: the only way to build a node that needs a host feature
//! (`related_*`/`in_subquery` → `orm-subquery`, [`is_own`] → `orm-own-pref`, [`count_distinct`] →
//! `count-distinct`, [`distance`]/[`vec_literal`] → `orm-vector`) is through the constructor that
//! carries its usage marker, so the component's `requires` is always derived from what it uses.

use std::ops::{Add, BitAnd, BitOr, Div, Mul, Not, Rem, Sub};

use super::arena::{Agg, BinOp, CmpOp, DistanceMetric, ScalarFunc};
use crate::requires;
use crate::value::{ToValue, Value};

/// A scalar expression.
#[derive(Debug, Clone, PartialEq)]
pub struct Expr(pub(crate) E);

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum E {
    Column(String),
    Literal(Value),
    Star,
    Aggregate(Agg, Box<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Call(ScalarFunc, Vec<Expr>),
    Json(Box<Expr>, Vec<String>),
    Distance(Box<Expr>, Box<Expr>, DistanceMetric),
    VectorLiteral(String),
    RelatedAggregate {
        agg: Agg,
        arg: Option<String>,
        table: String,
        filter: Box<Pred>,
    },
    Case {
        branches: Vec<(Pred, Expr)>,
        otherwise: Option<Box<Expr>>,
    },
    JsonDyn(Box<Expr>, Box<Expr>),
    JsonConcat(Box<Expr>, Box<Expr>),
    RelatedScalar {
        column: String,
        table: String,
        filter: Box<Pred>,
    },
    IsOwn,
}

/// A boolean predicate.
#[derive(Debug, Clone, PartialEq)]
pub struct Pred(pub(crate) P);

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum P {
    And(Vec<Pred>),
    Or(Vec<Pred>),
    Not(Box<Pred>),
    Cmp(Expr, CmpOp, Expr),
    Between {
        expr: Expr,
        low: Expr,
        high: Expr,
        negated: bool,
    },
    In {
        expr: Expr,
        values: Vec<Expr>,
        negated: bool,
    },
    Like {
        expr: Expr,
        pattern: String,
        insensitive: bool,
        negated: bool,
    },
    Null {
        expr: Expr,
        negated: bool,
    },
    InSubquery {
        expr: Expr,
        column: String,
        table: String,
        filter: Box<Pred>,
        negated: bool,
    },
}

/// Anything usable where an expression is expected: an [`Expr`], a typed column, or a plain Rust
/// value (which becomes a bound literal — the host binds it as `?N`, never interpolated).
pub trait IntoExpr {
    /// The expression.
    fn into_expr(self) -> Expr;
}

impl IntoExpr for Expr {
    fn into_expr(self) -> Expr {
        self
    }
}

impl IntoExpr for &Expr {
    fn into_expr(self) -> Expr {
        self.clone()
    }
}

impl<T: ToValue> IntoExpr for T {
    fn into_expr(self) -> Expr {
        Expr(E::Literal(self.to_value()))
    }
}

/// A column reference (`"name"` or `"table.name"`).
#[must_use]
pub fn col(name: impl Into<String>) -> Expr {
    Expr(E::Column(name.into()))
}

/// A bound literal value.
#[must_use]
pub fn val(v: impl ToValue) -> Expr {
    Expr(E::Literal(v.to_value()))
}

/// `*` (only valid as the [`count`] argument; see [`count_star`]).
#[must_use]
pub fn star() -> Expr {
    Expr(E::Star)
}

fn agg(a: Agg, e: impl IntoExpr) -> Expr {
    Expr(E::Aggregate(a, Box::new(e.into_expr())))
}

/// `count(e)`.
#[must_use]
pub fn count(e: impl IntoExpr) -> Expr {
    agg(Agg::Count, e)
}

/// `count(*)`.
#[must_use]
pub fn count_star() -> Expr {
    agg(Agg::Count, star())
}

/// `sum(e)`.
#[must_use]
pub fn sum(e: impl IntoExpr) -> Expr {
    agg(Agg::Sum, e)
}

/// `avg(e)`.
#[must_use]
pub fn avg(e: impl IntoExpr) -> Expr {
    agg(Agg::Avg, e)
}

/// `min(e)`.
#[must_use]
pub fn min(e: impl IntoExpr) -> Expr {
    agg(Agg::Min, e)
}

/// `max(e)`.
#[must_use]
pub fn max(e: impl IntoExpr) -> Expr {
    agg(Agg::Max, e)
}

/// `count(DISTINCT e)`. Needs the host's `count-distinct` feature (derived automatically).
#[must_use]
pub fn count_distinct(e: impl IntoExpr) -> Expr {
    requires::mark(&requires::COUNT_DISTINCT);
    agg(Agg::CountDistinct, e)
}

fn call(f: ScalarFunc, args: Vec<Expr>) -> Expr {
    Expr(E::Call(f, args))
}

/// `coalesce(a, b, …)`.
#[must_use]
pub fn coalesce<I, X>(args: I) -> Expr
where
    I: IntoIterator<Item = X>,
    X: IntoExpr,
{
    call(
        ScalarFunc::Coalesce,
        args.into_iter().map(IntoExpr::into_expr).collect(),
    )
}

/// The current timestamp (`now()` / `CURRENT_TIMESTAMP`, per dialect).
#[must_use]
pub fn now() -> Expr {
    call(ScalarFunc::Now, Vec::new())
}

/// A pgvector literal (`'[a,b,c]'::vector`, Postgres-only). Needs `orm-vector`.
#[must_use]
pub fn vec_literal(components: &[f64]) -> Expr {
    requires::mark(&requires::ORM_VECTOR);
    let body: Vec<String> = components.iter().map(f64::to_string).collect();
    Expr(E::VectorLiteral(format!("[{}]", body.join(","))))
}

/// The pgvector distance between two expressions (`<=>` cosine / `<->` L2, Postgres-only).
/// Needs `orm-vector`.
#[must_use]
pub fn distance(left: impl IntoExpr, right: impl IntoExpr, metric: DistanceMetric) -> Expr {
    requires::mark(&requires::ORM_VECTOR);
    Expr(E::Distance(
        Box::new(left.into_expr()),
        Box::new(right.into_expr()),
        metric,
    ))
}

/// A host-resolved "is this row the caller's own tenant?" `0`/`1` rank — order by it descending
/// to prefer the caller's own rows over the shared base rows (see [`super::Select::own_first`]).
/// The host lowers it against the resolved scope and refuses it without one. Needs
/// `orm-own-pref`.
#[must_use]
pub fn is_own() -> Expr {
    requires::mark(&requires::ORM_OWN_PREF);
    Expr(E::IsOwn)
}

/// The aggregate of a correlated roll-up ([`related_agg`]). `count(DISTINCT …)` is its own
/// function ([`related_count_distinct`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelAgg {
    Count,
    Sum,
    Avg,
    Min,
    Max,
}

impl RelAgg {
    fn agg(self) -> Agg {
        match self {
            Self::Count => Agg::Count,
            Self::Sum => Agg::Sum,
            Self::Avg => Agg::Avg,
            Self::Min => Agg::Min,
            Self::Max => Agg::Max,
        }
    }
}

fn related(agg: Agg, arg: Option<String>, table: impl Into<String>, filter: Pred) -> Expr {
    requires::mark(&requires::ORM_SUBQUERY);
    Expr(E::RelatedAggregate {
        agg,
        arg,
        table: table.into(),
        filter: Box::new(filter),
    })
}

/// A correlated count: `(SELECT count(*) FROM table WHERE filter)`. Needs `orm-subquery`.
#[must_use]
pub fn related_count(table: impl Into<String>, filter: Pred) -> Expr {
    related(Agg::Count, None, table, filter)
}

/// A correlated roll-up: `(SELECT agg(column) FROM table WHERE filter)`. Needs `orm-subquery`.
#[must_use]
pub fn related_agg(
    agg: RelAgg,
    column: impl Into<String>,
    table: impl Into<String>,
    filter: Pred,
) -> Expr {
    related(agg.agg(), Some(column.into()), table, filter)
}

/// A correlated `(SELECT count(DISTINCT column) FROM table WHERE filter)`. Needs `orm-subquery`
/// and `count-distinct`.
#[must_use]
pub fn related_count_distinct(
    column: impl Into<String>,
    table: impl Into<String>,
    filter: Pred,
) -> Expr {
    requires::mark(&requires::COUNT_DISTINCT);
    related(Agg::CountDistinct, Some(column.into()), table, filter)
}

/// A scalar subquery: `(SELECT column FROM table WHERE filter)`. Needs `orm-subquery`.
#[must_use]
pub fn related_scalar(column: impl Into<String>, table: impl Into<String>, filter: Pred) -> Expr {
    requires::mark(&requires::ORM_SUBQUERY);
    Expr(E::RelatedScalar {
        column: column.into(),
        table: table.into(),
        filter: Box::new(filter),
    })
}

/// Start a `CASE WHEN … THEN … [ELSE …] END`.
#[must_use]
pub fn case_when(when: Pred, then: impl IntoExpr) -> Case {
    Case {
        branches: vec![(when, then.into_expr())],
    }
}

/// A `CASE` expression under construction (at least one branch).
#[derive(Debug, Clone, PartialEq)]
#[must_use]
pub struct Case {
    branches: Vec<(Pred, Expr)>,
}

impl Case {
    /// Another `WHEN … THEN …` branch.
    pub fn when(mut self, when: Pred, then: impl IntoExpr) -> Self {
        self.branches.push((when, then.into_expr()));
        self
    }

    /// `ELSE otherwise END`.
    pub fn otherwise(self, otherwise: impl IntoExpr) -> Expr {
        Expr(E::Case {
            branches: self.branches,
            otherwise: Some(Box::new(otherwise.into_expr())),
        })
    }

    /// `END` with no `ELSE` (a non-matching row yields `NULL`).
    pub fn end(self) -> Expr {
        Expr(E::Case {
            branches: self.branches,
            otherwise: None,
        })
    }
}

impl IntoExpr for Case {
    fn into_expr(self) -> Expr {
        self.end()
    }
}

/// `AND` of every predicate (an empty list is `TRUE`).
#[must_use]
pub fn and<I: IntoIterator<Item = Pred>>(preds: I) -> Pred {
    Pred(P::And(preds.into_iter().collect()))
}

/// `OR` of every predicate (an empty list is `FALSE`).
#[must_use]
pub fn or<I: IntoIterator<Item = Pred>>(preds: I) -> Pred {
    Pred(P::Or(preds.into_iter().collect()))
}

/// `NOT p`.
#[must_use]
pub fn not(p: Pred) -> Pred {
    Pred(P::Not(Box::new(p)))
}

impl Expr {
    fn cmp(self, op: CmpOp, rhs: impl IntoExpr) -> Pred {
        Pred(P::Cmp(self, op, rhs.into_expr()))
    }

    /// `self = rhs`.
    #[must_use]
    pub fn eq(self, rhs: impl IntoExpr) -> Pred {
        self.cmp(CmpOp::Eq, rhs)
    }

    /// `self <> rhs`.
    #[must_use]
    pub fn ne(self, rhs: impl IntoExpr) -> Pred {
        self.cmp(CmpOp::Ne, rhs)
    }

    /// `self < rhs`.
    #[must_use]
    pub fn lt(self, rhs: impl IntoExpr) -> Pred {
        self.cmp(CmpOp::Lt, rhs)
    }

    /// `self <= rhs`.
    #[must_use]
    pub fn le(self, rhs: impl IntoExpr) -> Pred {
        self.cmp(CmpOp::Le, rhs)
    }

    /// `self > rhs`.
    #[must_use]
    pub fn gt(self, rhs: impl IntoExpr) -> Pred {
        self.cmp(CmpOp::Gt, rhs)
    }

    /// `self >= rhs`.
    #[must_use]
    pub fn ge(self, rhs: impl IntoExpr) -> Pred {
        self.cmp(CmpOp::Ge, rhs)
    }

    /// `self BETWEEN low AND high`.
    #[must_use]
    pub fn between(self, low: impl IntoExpr, high: impl IntoExpr) -> Pred {
        Pred(P::Between {
            expr: self,
            low: low.into_expr(),
            high: high.into_expr(),
            negated: false,
        })
    }

    /// `self NOT BETWEEN low AND high`.
    #[must_use]
    pub fn not_between(self, low: impl IntoExpr, high: impl IntoExpr) -> Pred {
        Pred(P::Between {
            expr: self,
            low: low.into_expr(),
            high: high.into_expr(),
            negated: true,
        })
    }

    /// `self IN (v, …)`.
    #[must_use]
    pub fn in_list<I, X>(self, values: I) -> Pred
    where
        I: IntoIterator<Item = X>,
        X: IntoExpr,
    {
        Pred(P::In {
            expr: self,
            values: values.into_iter().map(IntoExpr::into_expr).collect(),
            negated: false,
        })
    }

    /// `self NOT IN (v, …)`.
    #[must_use]
    pub fn not_in<I, X>(self, values: I) -> Pred
    where
        I: IntoIterator<Item = X>,
        X: IntoExpr,
    {
        Pred(P::In {
            expr: self,
            values: values.into_iter().map(IntoExpr::into_expr).collect(),
            negated: true,
        })
    }

    fn like_impl(self, pattern: impl Into<String>, insensitive: bool, negated: bool) -> Pred {
        Pred(P::Like {
            expr: self,
            pattern: pattern.into(),
            insensitive,
            negated,
        })
    }

    /// `self LIKE pattern` (the pattern is bound, never interpolated).
    #[must_use]
    pub fn like(self, pattern: impl Into<String>) -> Pred {
        self.like_impl(pattern, false, false)
    }

    /// `self NOT LIKE pattern`.
    #[must_use]
    pub fn not_like(self, pattern: impl Into<String>) -> Pred {
        self.like_impl(pattern, false, true)
    }

    /// Case-insensitive `LIKE` (`ILIKE` on Postgres, `lower(…) LIKE lower(…)` elsewhere).
    #[must_use]
    pub fn ilike(self, pattern: impl Into<String>) -> Pred {
        self.like_impl(pattern, true, false)
    }

    /// Case-insensitive `NOT LIKE`.
    #[must_use]
    pub fn not_ilike(self, pattern: impl Into<String>) -> Pred {
        self.like_impl(pattern, true, true)
    }

    /// `self IS NULL`.
    #[must_use]
    pub fn is_null(self) -> Pred {
        Pred(P::Null {
            expr: self,
            negated: false,
        })
    }

    /// `self IS NOT NULL`.
    #[must_use]
    pub fn is_not_null(self) -> Pred {
        Pred(P::Null {
            expr: self,
            negated: true,
        })
    }

    /// `self IN (SELECT column FROM table WHERE filter)`. Needs `orm-subquery`.
    #[must_use]
    pub fn in_subquery(
        self,
        column: impl Into<String>,
        table: impl Into<String>,
        filter: Pred,
    ) -> Pred {
        requires::mark(&requires::ORM_SUBQUERY);
        Pred(P::InSubquery {
            expr: self,
            column: column.into(),
            table: table.into(),
            filter: Box::new(filter),
            negated: false,
        })
    }

    /// `self NOT IN (SELECT column FROM table WHERE filter)`. Needs `orm-subquery`.
    #[must_use]
    pub fn not_in_subquery(
        self,
        column: impl Into<String>,
        table: impl Into<String>,
        filter: Pred,
    ) -> Pred {
        requires::mark(&requires::ORM_SUBQUERY);
        Pred(P::InSubquery {
            expr: self,
            column: column.into(),
            table: table.into(),
            filter: Box::new(filter),
            negated: true,
        })
    }

    /// The JSON value at `path` (`$.a.b` / `#>>'{a,b}'`), as text.
    #[must_use]
    pub fn json<I, S>(self, path: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(E::Json(
            Box::new(self),
            path.into_iter().map(Into::into).collect(),
        ))
    }

    /// The JSON value at a computed key (`self ->> key`; Postgres + SQLite).
    #[must_use]
    pub fn json_key(self, key: impl IntoExpr) -> Self {
        Self(E::JsonDyn(Box::new(self), Box::new(key.into_expr())))
    }

    /// JSON concatenation (`self || other`; Postgres-only `jsonb`).
    #[must_use]
    pub fn json_concat(self, other: impl IntoExpr) -> Self {
        Self(E::JsonConcat(Box::new(self), Box::new(other.into_expr())))
    }

    /// `lower(self)`.
    #[must_use]
    pub fn lower(self) -> Self {
        call(ScalarFunc::LowerCase, vec![self])
    }

    /// `upper(self)`.
    #[must_use]
    pub fn upper(self) -> Self {
        call(ScalarFunc::UpperCase, vec![self])
    }

    /// The length of `self`.
    #[must_use]
    pub fn length(self) -> Self {
        call(ScalarFunc::Length, vec![self])
    }

    /// `trim(self)`.
    #[must_use]
    pub fn trim(self) -> Self {
        call(ScalarFunc::Trim, vec![self])
    }

    /// `abs(self)`.
    #[must_use]
    pub fn abs(self) -> Self {
        call(ScalarFunc::Abs, vec![self])
    }

    /// `round(self)`.
    #[must_use]
    pub fn round(self) -> Self {
        call(ScalarFunc::Round, vec![self])
    }
}

macro_rules! arith {
    ($tr:ident, $m:ident, $op:ident) => {
        impl<R: IntoExpr> $tr<R> for Expr {
            type Output = Expr;
            fn $m(self, rhs: R) -> Expr {
                Expr(E::Binary(
                    BinOp::$op,
                    Box::new(self),
                    Box::new(rhs.into_expr()),
                ))
            }
        }
    };
}
arith!(Add, add, Add);
arith!(Sub, sub, Sub);
arith!(Mul, mul, Mul);
arith!(Div, div, Div);
arith!(Rem, rem, Modulo);

impl Pred {
    /// `self AND other`.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        and([self, other])
    }

    /// `self OR other`.
    #[must_use]
    pub fn or(self, other: Self) -> Self {
        or([self, other])
    }
}

impl BitAnd for Pred {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        self.and(rhs)
    }
}

impl BitOr for Pred {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.or(rhs)
    }
}

impl Not for Pred {
    type Output = Self;
    fn not(self) -> Self {
        not(self)
    }
}
