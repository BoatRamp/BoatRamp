//! The typed layer: `#[derive(Table)]` tables with typed [`Col<T>`] columns.
//!
//! ```ignore
//! use boatramp_sdk::orm::{self, Table};
//!
//! #[derive(Table, FromRow)]
//! #[table(name = "orders")]
//! struct Order {
//!     #[column(generated)]
//!     id: i64,
//!     customer: String,
//!     total: f64,
//!     status: String,
//! }
//!
//! let db = orm::open_default()?;
//! let open: Vec<Order> = Order::select()
//!     .filter(Order::STATUS.eq("open"))      // `Order::STATUS.eq(3)` is a compile error
//!     .order_by_desc(Order::TOTAL)
//!     .fetch(&db)?;
//! Order::insert(&Order { id: 0, customer: "ada".into(), total: 9.5, status: "open".into() })
//!     .execute(&db)?;
//! Order::update().set(Order::STATUS, "paid").filter(Order::ID.eq(7)).execute(&db)?;
//! ```

use std::marker::PhantomData;

use super::expr::{E, Expr, IntoExpr, Pred, col};
use super::query::{Assign, ColumnName, Delete, DeleteBuilder, Insert, Select, UpdateBuilder};
use crate::value::{ToValue, Value};

/// A typed column of a [`Table`]: comparisons and assignments only accept values of `T`.
pub struct Col<T> {
    name: &'static str,
    _t: PhantomData<fn() -> T>,
}

impl<T> Clone for Col<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Col<T> {}

impl<T> std::fmt::Debug for Col<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Col({})", self.name)
    }
}

/// A value usable against a `Col<T>`: a `T`, a borrowed `T`, a `&str` for text columns, a value
/// for a nullable column, another `Col<T>`, or an explicit [`Expr`] (the untyped escape hatch).
pub trait Operand<T> {
    /// The expression.
    fn into_operand(self) -> Expr;
}

impl<T: ToValue> Operand<T> for T {
    fn into_operand(self) -> Expr {
        Expr(E::Literal(self.to_value()))
    }
}

impl<T: ToValue> Operand<T> for &T {
    fn into_operand(self) -> Expr {
        Expr(E::Literal(self.to_value()))
    }
}

impl Operand<String> for &str {
    fn into_operand(self) -> Expr {
        Expr(E::Literal(Value::Text(self.to_owned())))
    }
}

impl Operand<Option<String>> for &str {
    fn into_operand(self) -> Expr {
        Expr(E::Literal(Value::Text(self.to_owned())))
    }
}

impl<T: ToValue> Operand<Option<T>> for T {
    fn into_operand(self) -> Expr {
        Expr(E::Literal(self.to_value()))
    }
}

impl<T> Operand<T> for Col<T> {
    fn into_operand(self) -> Expr {
        self.expr()
    }
}

impl<T> Operand<T> for Expr {
    fn into_operand(self) -> Expr {
        self
    }
}

impl<T> Col<T> {
    /// The column named `name` (what `#[derive(Table)]` generates).
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        Self {
            name,
            _t: PhantomData,
        }
    }

    /// The column name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// The untyped column expression.
    #[must_use]
    pub fn expr(self) -> Expr {
        col(self.name)
    }

    /// `self = v`.
    #[must_use]
    pub fn eq(self, v: impl Operand<T>) -> Pred {
        self.expr().eq(v.into_operand())
    }

    /// `self <> v`.
    #[must_use]
    pub fn ne(self, v: impl Operand<T>) -> Pred {
        self.expr().ne(v.into_operand())
    }

    /// `self < v`.
    #[must_use]
    pub fn lt(self, v: impl Operand<T>) -> Pred {
        self.expr().lt(v.into_operand())
    }

    /// `self <= v`.
    #[must_use]
    pub fn le(self, v: impl Operand<T>) -> Pred {
        self.expr().le(v.into_operand())
    }

    /// `self > v`.
    #[must_use]
    pub fn gt(self, v: impl Operand<T>) -> Pred {
        self.expr().gt(v.into_operand())
    }

    /// `self >= v`.
    #[must_use]
    pub fn ge(self, v: impl Operand<T>) -> Pred {
        self.expr().ge(v.into_operand())
    }

    /// `self BETWEEN low AND high`.
    #[must_use]
    pub fn between(self, low: impl Operand<T>, high: impl Operand<T>) -> Pred {
        self.expr().between(low.into_operand(), high.into_operand())
    }

    /// `self IN (…)`.
    #[must_use]
    pub fn in_list<I, X>(self, values: I) -> Pred
    where
        I: IntoIterator<Item = X>,
        X: Operand<T>,
    {
        self.expr()
            .in_list(values.into_iter().map(Operand::into_operand))
    }

    /// `self NOT IN (…)`.
    #[must_use]
    pub fn not_in<I, X>(self, values: I) -> Pred
    where
        I: IntoIterator<Item = X>,
        X: Operand<T>,
    {
        self.expr()
            .not_in(values.into_iter().map(Operand::into_operand))
    }

    /// `self IS NULL`.
    #[must_use]
    pub fn is_null(self) -> Pred {
        self.expr().is_null()
    }

    /// `self IS NOT NULL`.
    #[must_use]
    pub fn is_not_null(self) -> Pred {
        self.expr().is_not_null()
    }
}

/// Text-only operations.
pub trait TextCol {
    /// `self LIKE pattern`.
    fn like(self, pattern: impl Into<String>) -> Pred;
    /// Case-insensitive `LIKE`.
    fn ilike(self, pattern: impl Into<String>) -> Pred;
}

impl TextCol for Col<String> {
    fn like(self, pattern: impl Into<String>) -> Pred {
        self.expr().like(pattern)
    }
    fn ilike(self, pattern: impl Into<String>) -> Pred {
        self.expr().ilike(pattern)
    }
}

impl TextCol for Col<Option<String>> {
    fn like(self, pattern: impl Into<String>) -> Pred {
        self.expr().like(pattern)
    }
    fn ilike(self, pattern: impl Into<String>) -> Pred {
        self.expr().ilike(pattern)
    }
}

impl<T> IntoExpr for Col<T> {
    fn into_expr(self) -> Expr {
        self.expr()
    }
}

impl<T> ColumnName for Col<T> {
    fn column_name(&self) -> String {
        self.name.to_owned()
    }
}

impl<T, V: Operand<T>> Assign<V> for Col<T> {
    fn assign(self, value: V) -> (String, Expr) {
        (self.name.to_owned(), value.into_operand())
    }
}

/// A database table (implemented by `#[derive(Table)]`).
pub trait Table: Sized {
    /// The table name.
    const NAME: &'static str;
    /// Every column, in field order (what `select()` reads).
    const COLUMNS: &'static [&'static str];

    /// The `(column, value)` cells `insert` writes (every non-`generated` column).
    fn insert_cells(&self) -> Vec<(String, Value)>;

    /// `SELECT <every column> FROM <table>`, decoding into `Self`.
    fn select() -> Select<Self> {
        Select::from_table(Self::NAME).columns(Self::COLUMNS.iter().map(|c| col(*c)))
    }

    /// `INSERT INTO <table> (…) VALUES (…)` for one row.
    fn insert(row: &Self) -> Insert {
        super::query::insert(Self::NAME).push_row(row.insert_cells())
    }

    /// One multi-row `INSERT`.
    fn insert_many<'a, I>(rows: I) -> Insert
    where
        I: IntoIterator<Item = &'a Self>,
        Self: 'a,
    {
        rows.into_iter()
            .fold(super::query::insert(Self::NAME), |q, r| {
                q.push_row(r.insert_cells())
            })
    }

    /// `UPDATE <table> SET …` (finish with `.filter(…)`).
    fn update() -> UpdateBuilder {
        super::query::update(Self::NAME)
    }

    /// `DELETE FROM <table> WHERE p`.
    fn delete(filter: Pred) -> Delete {
        DeleteBuilder::filter(super::query::delete(Self::NAME), filter)
    }
}
