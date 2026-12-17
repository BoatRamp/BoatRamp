//! The `orm` wire form: the host's `boatramp:handlers/orm` records, one to one.
//!
//! Recursive expressions/predicates cross the WIT boundary as two flat arenas (`exprs`, `preds`)
//! whose child indices are always strictly lower than the parent's (`world.wit`, `orm`). The query
//! builder lowers into these types ([`super::Select::lower`], …); on a guest they are converted to
//! the generated bindings and sent to the host, which rebuilds and validates the tree.
//!
//! The serde form (kebab-case, externally tagged variants, every field always present) is the
//! **cross-language arena format**: the shared fixtures under `crates/boatramp-sdk/fixtures/orm/`
//! carry it, the Rust and TypeScript SDKs must lower the same query to the identical JSON, and the
//! host golden test compiles it with the host's real SQL compiler.

use serde::{Deserialize, Serialize};

use crate::value::Value;

/// Aggregate functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Agg {
    Count,
    Sum,
    Avg,
    Min,
    Max,
    /// `count(DISTINCT x)` — needs the host's `count-distinct` feature.
    CountDistinct,
}

/// Binary arithmetic operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Modulo,
}

/// Scalar functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ScalarFunc {
    LowerCase,
    UpperCase,
    Length,
    Trim,
    Abs,
    Round,
    Coalesce,
    Now,
}

/// Comparison operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// Join kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum JoinKind {
    Inner,
    LeftJoin,
}

/// Sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Direction {
    Asc,
    Desc,
}

/// pgvector distance metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum DistanceMetric {
    Cosine,
    L2,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AggNode {
    pub agg: Agg,
    pub arg: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct BinaryNode {
    pub op: BinOp,
    pub left: u32,
    pub right: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CallNode {
    pub which: ScalarFunc,
    pub args: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct JsonNode {
    pub base: u32,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct DistanceNode {
    pub left: u32,
    pub right: u32,
    pub metric: DistanceMetric,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RelatedAggregateNode {
    pub agg: Agg,
    pub arg: Option<String>,
    pub table: String,
    pub filter: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RelatedScalarNode {
    pub column: String,
    pub table: String,
    pub filter: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CaseBranch {
    pub when: u32,
    pub then: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CaseNode {
    pub branches: Vec<CaseBranch>,
    pub otherwise: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct JsonPair {
    pub left: u32,
    pub right: u32,
}

/// One expression-arena node (`orm.expr-node`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ExprNode {
    Column(String),
    Literal(Value),
    Star,
    Aggregate(AggNode),
    Binary(BinaryNode),
    Call(CallNode),
    JsonExtract(JsonNode),
    Distance(DistanceNode),
    VectorLiteral(String),
    RelatedAggregate(RelatedAggregateNode),
    CaseExpr(CaseNode),
    JsonExtractDyn(JsonPair),
    JsonConcat(JsonPair),
    RelatedScalar(RelatedScalarNode),
    IsOwn,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct CompareNode {
    pub left: u32,
    pub op: CmpOp,
    pub right: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct BetweenNode {
    pub expr: u32,
    pub low: u32,
    pub high: u32,
    pub negated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InNode {
    pub expr: u32,
    pub values: Vec<u32>,
    pub negated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct LikeNode {
    pub expr: u32,
    pub pattern: String,
    pub insensitive: bool,
    pub negated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InSubqueryNode {
    pub expr: u32,
    pub column: String,
    pub table: String,
    pub filter: u32,
    pub negated: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct NullNode {
    pub expr: u32,
    pub negated: bool,
}

/// One predicate-arena node (`orm.pred-node`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum PredNode {
    Conj(Vec<u32>),
    Disj(Vec<u32>),
    Negate(u32),
    Compare(CompareNode),
    Between(BetweenNode),
    Within(InNode),
    Matches(LikeNode),
    IsNull(NullNode),
    InSubquery(InSubqueryNode),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SelectItem {
    pub expr: u32,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct OrderTerm {
    pub expr: u32,
    pub dir: Direction,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Join {
    pub kind: JoinKind,
    pub table: String,
    pub alias: Option<String>,
    pub on: u32,
}

/// The host-injected tenant scope. The SDK never sets it (always `None`): the host forces the
/// resolved scope and ignores a guest-supplied one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Scope {
    pub column: String,
    pub value: Value,
}

/// A SELECT without UNION (a top-level body, a union branch, or an INSERT…SELECT source).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SelectBody {
    pub exprs: Vec<ExprNode>,
    pub preds: Vec<PredNode>,
    pub table: String,
    pub table_alias: Option<String>,
    pub columns: Vec<SelectItem>,
    pub joins: Vec<Join>,
    pub filter: Option<u32>,
    pub scope: Option<Scope>,
    pub group_by: Vec<u32>,
    pub having: Option<u32>,
    pub distinct: bool,
    pub distinct_on: Vec<u32>,
    pub order: Vec<OrderTerm>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct UnionArm {
    pub all: bool,
    pub body: SelectBody,
}

/// `orm.select-query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct SelectQuery {
    pub exprs: Vec<ExprNode>,
    pub preds: Vec<PredNode>,
    pub table: String,
    pub table_alias: Option<String>,
    pub columns: Vec<SelectItem>,
    pub joins: Vec<Join>,
    pub filter: Option<u32>,
    pub scope: Option<Scope>,
    pub group_by: Vec<u32>,
    pub having: Option<u32>,
    pub distinct: bool,
    pub distinct_on: Vec<u32>,
    pub order: Vec<OrderTerm>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
    pub union: Option<UnionArm>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Assignment {
    pub column: String,
    pub value: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RowValues {
    pub cells: Vec<Assignment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct OnConflict {
    pub conflict_columns: Vec<String>,
    pub update: Vec<Assignment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InsertSelect {
    pub columns: Vec<String>,
    pub source: SelectBody,
}

/// `orm.insert-query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct InsertQuery {
    pub exprs: Vec<ExprNode>,
    pub table: String,
    pub rows: Vec<RowValues>,
    pub conflict: Option<OnConflict>,
    pub scope: Option<Scope>,
    pub returning: Vec<SelectItem>,
    pub select_source: Option<InsertSelect>,
}

/// `orm.update-query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct UpdateQuery {
    pub exprs: Vec<ExprNode>,
    pub preds: Vec<PredNode>,
    pub table: String,
    pub set: Vec<Assignment>,
    pub filter: u32,
    pub scope: Option<Scope>,
    pub returning: Vec<SelectItem>,
}

/// `orm.delete-query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct DeleteQuery {
    pub exprs: Vec<ExprNode>,
    pub preds: Vec<PredNode>,
    pub table: String,
    pub filter: u32,
    pub scope: Option<Scope>,
    pub returning: Vec<SelectItem>,
}

/// `orm.attach-reference-query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct AttachReferenceQuery {
    pub exprs: Vec<ExprNode>,
    pub child: String,
    pub parent: String,
    pub ref_column: String,
    pub ref_value: u32,
    pub set: Vec<Assignment>,
}

/// Any lowered `orm` operation, tagged by its database method — the shape of a fixture's `arena`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", content = "query", rename_all = "kebab-case")]
#[non_exhaustive]
pub enum Op {
    Select(SelectQuery),
    Insert(InsertQuery),
    Update(UpdateQuery),
    Delete(DeleteQuery),
    DeleteReturning(DeleteQuery),
    AttachReference(AttachReferenceQuery),
    Promote(String),
}
