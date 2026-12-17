// `@boatramp/sdk/orm` — typed, injection-safe queries over the host's `boatramp:handlers/orm`.
//
// The host compiles each query to `?N` SQL for the bound database's engine and runs it in the
// same per-invocation transaction as `@boatramp/sdk/sql` (a handler may mix the two). The TENANT
// SCOPE IS NEVER AN INPUT: the host injects it.
//
// Two layers over one AST, lowered to the host's post-order arena exactly as the Rust SDK lowers
// it (byte-identical arena JSON — `arenaJson`):
//   - untyped: `col`, `val`, `select`, `insert`, `update`, `deleteFrom`, …
//   - typed:   `defineTable` + the column types of `@boatramp/sdk/columns`
//              (`import * as t from "@boatramp/sdk/columns"`; a mismatched operand type is a type
//              error). A namespace IMPORT of standalone functions, so the bundle keeps only the
//              column kinds a component declares — e.g. `t.json` (which binds JSON documents and so
//              marks `sql-json`) adds that requirement only when a table really has a JSON column.
//
//   import * as orm from "@boatramp/sdk/orm";
//   import { col, relatedCount, select } from "@boatramp/sdk/orm";
//   const db = orm.open();
//   const rows = select("orders")
//     .columns([col("id"), col("total")])
//     .columnAs(relatedCount("order_lines", col("order_lines.order_id").eq(col("orders.id"))), "lines")
//     .filter(col("status").eq("open"))
//     .orderByDesc(col("created_at"))
//     .limit(20)
//     .fetch(db);
//
// Nodes that need an optional host feature mark the component's `requires` automatically:
// `related*`/`inSubquery` → `orm-subquery`, `isOwn`/`ownFirst` → `orm-own-pref`, `countDistinct`
// → `count-distinct`, `distance`/`vecLiteral` → `orm-vector`, a JSON value → `sql-json`.

export { Database, open } from "./db.js";
export {
  and,
  avg,
  Case,
  caseWhen,
  coalesce,
  col,
  count,
  countDistinct,
  countStar,
  distance,
  Expr,
  type ExprLike,
  inSubquery,
  isOwn,
  max,
  min,
  not,
  notInSubquery,
  now,
  or,
  Pred,
  type RelAgg,
  relatedAgg,
  relatedCount,
  relatedCountDistinct,
  relatedScalar,
  star,
  sum,
  type ToExpr,
  val,
  vecLiteral,
} from "./expr.js";
export {
  AttachReference,
  attachReference,
  type Cell,
  type ColumnRef,
  type Decoder,
  Delete,
  DeleteBuilder,
  deleteFrom,
  excluded,
  Insert,
  insert,
  type OrmDatabase,
  ownFirst,
  Select,
  select,
  type SelectStatement,
  Union,
  Update,
  UpdateBuilder,
  update,
} from "./query.js";
export {
  Col,
  ColumnType,
  defineTable,
  type InsertOf,
  type Operand,
  type RowOf,
  type Table,
  type TableApi,
} from "./typed.js";
export { arenaJson, type DistanceMetric, type Op } from "./arena.js";
export { Row, Rows } from "../rows.js";
export { SqlError } from "../error.js";
