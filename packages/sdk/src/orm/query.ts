// Statements — `select` / `insert` / `update` / `delete` / `attachReference` — and their lowering
// to the host arena (`./arena.ts`).
//
// LOWERING ORDER (normative; identical to the Rust SDK, `boatramp_sdk::orm::query`). Children are
// appended before their parent (post-order), so every child index is strictly below its parent's.
// Within one statement the arenas are filled in this order:
//   - select: each column item; each join's `on`; the filter; each `group by`; `having`; each
//     `distinct on`; each `order by`. A union branch has its own arenas (same order).
//   - insert: each row's cells (row by row, cell by cell); the upsert assignments; each
//     `returning` item. An `INSERT … SELECT` source has its own arenas.
//   - update: each assignment; the filter; each `returning` item.
//   - delete: the filter; each `returning` item.
//   - attach-reference: each assignment; then the reference value.
// Within an expression: an aggregate's argument; a binary's left then right; a call's arguments in
// order; a JSON extract's base; a distance's left then right; a correlated roll-up's (or scalar
// subquery's) filter predicate before the node; a CASE's branches in order (each `when` then its
// `then`), then the `else`. Within a predicate: and/or children in order; a comparison's left then
// right; between's expr, low, high; in's expr then each value; an in-(subquery)'s expr then its
// filter. Repeated `filter(…)` calls are combined into one `and` (a single call is lowered as-is).

import { HttpError } from "../error.js";
import type { Row, Rows } from "../rows.js";
import { toValue, type ValueLike } from "../value.js";
import type {
  Assignment,
  Direction,
  ExprNode,
  HostAttachReferenceQuery,
  HostDeleteQuery,
  HostInsertQuery,
  HostSelectBody,
  HostSelectQuery,
  HostUpdateQuery,
  JoinKind,
  PredNode,
  SelectItem,
} from "./arena.js";
import { and, col, type E, Expr, type ExprLike, isOwn, type Pred, toExpr } from "./expr.js";

/** The orm database a statement runs on (`@boatramp/sdk/orm` `open()`). */
export interface OrmDatabase {
  select(q: SelectStatement<unknown>): Rows;
  insert(q: Insert): number;
  update(q: Update): number;
  delete(q: Delete): number;
  deleteReturning(q: Delete): Rows;
  attachReference(q: AttachReference): number;
}

/** A column given by name or by a typed column. */
export type ColumnRef = string | { readonly name: string };

const columnName = (c: ColumnRef): string => (typeof c === "string" ? c : c.name);

/** Post-order arena builder. */
class Lowerer {
  exprs: ExprNode[] = [];
  preds: PredNode[] = [];

  #pushExpr(n: ExprNode): number {
    this.exprs.push(n);
    return this.exprs.length - 1;
  }

  #pushPred(n: PredNode): number {
    this.preds.push(n);
    return this.preds.length - 1;
  }

  expr(x: Expr): number {
    const e: E = x.e;
    let node: ExprNode;
    switch (e.k) {
      case "column":
        node = { tag: "column", val: e.name };
        break;
      case "literal":
        node = { tag: "literal", val: e.value };
        break;
      case "star":
        node = { tag: "star" };
        break;
      case "aggregate": {
        const arg = this.expr(e.arg);
        node = { tag: "aggregate", val: { agg: e.agg, arg } };
        break;
      }
      case "binary": {
        const left = this.expr(e.left);
        const right = this.expr(e.right);
        node = { tag: "binary", val: { op: e.op, left, right } };
        break;
      }
      case "call": {
        const args = e.args.map((a) => this.expr(a));
        node = { tag: "call", val: { which: e.which, args } };
        break;
      }
      case "json": {
        const base = this.expr(e.base);
        node = { tag: "json-extract", val: { base, path: [...e.path] } };
        break;
      }
      case "distance": {
        const left = this.expr(e.left);
        const right = this.expr(e.right);
        node = { tag: "distance", val: { left, right, metric: e.metric } };
        break;
      }
      case "vector":
        node = { tag: "vector-literal", val: e.literal };
        break;
      case "related-aggregate": {
        const filter = this.pred(e.filter);
        node = {
          tag: "related-aggregate",
          val: { agg: e.agg, arg: e.arg, table: e.table, filter },
        };
        break;
      }
      case "case": {
        const branches = e.branches.map(([w, t]) => {
          const when = this.pred(w);
          const then = this.expr(t);
          return { when, then };
        });
        const otherwise = e.otherwise === undefined ? undefined : this.expr(e.otherwise);
        node = { tag: "case-expr", val: { branches, otherwise } };
        break;
      }
      case "json-dyn": {
        const left = this.expr(e.left);
        const right = this.expr(e.right);
        node = { tag: "json-extract-dyn", val: { left, right } };
        break;
      }
      case "json-concat": {
        const left = this.expr(e.left);
        const right = this.expr(e.right);
        node = { tag: "json-concat", val: { left, right } };
        break;
      }
      case "related-scalar": {
        const filter = this.pred(e.filter);
        node = { tag: "related-scalar", val: { column: e.column, table: e.table, filter } };
        break;
      }
      case "is-own":
        node = { tag: "is-own" };
        break;
    }
    return this.#pushExpr(node);
  }

  pred(x: Pred): number {
    const p = x.p;
    let node: PredNode;
    switch (p.k) {
      case "and":
        node = { tag: "conj", val: p.preds.map((c) => this.pred(c)) };
        break;
      case "or":
        node = { tag: "disj", val: p.preds.map((c) => this.pred(c)) };
        break;
      case "not":
        node = { tag: "negate", val: this.pred(p.pred) };
        break;
      case "cmp": {
        const left = this.expr(p.left);
        const right = this.expr(p.right);
        node = { tag: "compare", val: { left, op: p.op, right } };
        break;
      }
      case "between": {
        const expr = this.expr(p.expr);
        const low = this.expr(p.low);
        const high = this.expr(p.high);
        node = { tag: "between", val: { expr, low, high, negated: p.negated } };
        break;
      }
      case "in": {
        const expr = this.expr(p.expr);
        const values = p.values.map((v) => this.expr(v));
        node = { tag: "within", val: { expr, values, negated: p.negated } };
        break;
      }
      case "like": {
        const expr = this.expr(p.expr);
        node = {
          tag: "matches",
          val: { expr, pattern: p.pattern, insensitive: p.insensitive, negated: p.negated },
        };
        break;
      }
      case "null": {
        const expr = this.expr(p.expr);
        node = { tag: "is-null", val: { expr, negated: p.negated } };
        break;
      }
      case "in-subquery": {
        const expr = this.expr(p.expr);
        const filter = this.pred(p.filter);
        node = {
          tag: "in-subquery",
          val: { expr, column: p.column, table: p.table, filter, negated: p.negated },
        };
        break;
      }
    }
    return this.#pushPred(node);
  }

  items(items: readonly [Expr, string | undefined][]): SelectItem[] {
    return items.map(([e, alias]) => ({ expr: this.expr(e), alias }));
  }

  assignments(set: readonly [string, Expr][]): Assignment[] {
    return set.map(([column, e]) => ({ column, value: this.expr(e) }));
  }
}

/** Combine accumulated `filter(…)` calls: none ⇒ none, one ⇒ itself, several ⇒ one `and`. */
function combined(filters: readonly Pred[]): Pred | undefined {
  if (filters.length === 0) return undefined;
  if (filters.length === 1) return filters[0];
  return and(...filters);
}

/** The `excluded.<column>` pseudo-row of an upsert (the value that would have been inserted). */
export function excluded(column: ColumnRef): Expr {
  return col(`excluded.${columnName(column)}`);
}

/** How a statement's rows decode. */
export type Decoder<R> = (row: Row) => R;

const objectRow: Decoder<Record<string, unknown>> = (r) => r.object();

interface JoinSpec {
  kind: JoinKind;
  table: string;
  alias: string | undefined;
  on: Pred;
}

interface SelectState {
  table: string;
  alias: string | undefined;
  columns: [Expr, string | undefined][];
  joins: JoinSpec[];
  filters: Pred[];
  groupBy: Expr[];
  having: Pred | undefined;
  distinct: boolean;
  distinctOn: Expr[];
  order: [Expr, Direction][];
  limit: number | undefined;
  offset: number | undefined;
}

/** Anything that lowers to a `select-query` (a `Select` or a `Union`), decoding rows as `R`. */
export interface SelectStatement<R> {
  lowerSelect(): HostSelectQuery;
  /** @internal */
  readonly decoder: Decoder<R>;
}

function u32(n: number, what: string): number {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new RangeError(`${what} must be a u32, got ${n}`);
  }
  return n;
}

/**
 * A `SELECT` (no union). Immutable: every builder method returns a new statement. `R` is the row
 * type `fetch` decodes into — a plain object keyed by column name for an untyped select, the
 * table's row type for a typed one (`defineTable`).
 */
export class Select<R = Record<string, unknown>> implements SelectStatement<R> {
  readonly #s: SelectState;
  /** @internal */
  readonly decoder: Decoder<R>;

  /** @internal */
  constructor(s: SelectState, decoder: Decoder<R>) {
    this.#s = s;
    this.decoder = decoder;
  }

  #with(patch: Partial<SelectState>): Select<R> {
    return new Select({ ...this.#s, ...patch }, this.decoder);
  }

  /** Decode rows with `decoder` instead. */
  as<T>(decoder: Decoder<T>): Select<T> {
    return new Select(this.#s, decoder);
  }

  /** `FROM table AS alias`. */
  alias(alias: string): Select<R> {
    return this.#with({ alias });
  }

  /** Replace the selected columns. */
  columns(items: Iterable<ExprLike>): Select<R> {
    return this.#with({ columns: [...items].map((x) => [toExpr(x), undefined]) });
  }

  /** Add one selected expression. */
  column(e: ExprLike): Select<R> {
    return this.#with({ columns: [...this.#s.columns, [toExpr(e), undefined]] });
  }

  /** Add one selected expression `AS alias`. */
  columnAs(e: ExprLike, alias: string): Select<R> {
    return this.#with({ columns: [...this.#s.columns, [toExpr(e), alias]] });
  }

  #join(kind: JoinKind, table: string, alias: string | undefined, on: Pred): Select<R> {
    return this.#with({ joins: [...this.#s.joins, { kind, table, alias, on }] });
  }
  /** `INNER JOIN table ON on`. */
  join(table: string, on: Pred): Select<R> {
    return this.#join("inner", table, undefined, on);
  }
  /** `INNER JOIN table AS alias ON on`. */
  joinAs(table: string, alias: string, on: Pred): Select<R> {
    return this.#join("inner", table, alias, on);
  }
  /** `LEFT JOIN table ON on`. */
  leftJoin(table: string, on: Pred): Select<R> {
    return this.#join("left-join", table, undefined, on);
  }
  /** `LEFT JOIN table AS alias ON on`. */
  leftJoinAs(table: string, alias: string, on: Pred): Select<R> {
    return this.#join("left-join", table, alias, on);
  }

  /** `WHERE p` (repeated calls are `AND`ed). */
  filter(p: Pred): Select<R> {
    return this.#with({ filters: [...this.#s.filters, p] });
  }

  /** `GROUP BY …` (appends). */
  groupBy(exprs: Iterable<ExprLike>): Select<R> {
    return this.#with({ groupBy: [...this.#s.groupBy, ...[...exprs].map(toExpr)] });
  }

  /** `HAVING p`. */
  having(p: Pred): Select<R> {
    return this.#with({ having: p });
  }

  /** `SELECT DISTINCT`. */
  distinct(): Select<R> {
    return this.#with({ distinct: true });
  }

  /** `SELECT DISTINCT ON (…)` (Postgres-only). */
  distinctOn(exprs: Iterable<ExprLike>): Select<R> {
    return this.#with({ distinctOn: [...this.#s.distinctOn, ...[...exprs].map(toExpr)] });
  }

  /** `ORDER BY e ASC` (appends). */
  orderBy(e: ExprLike): Select<R> {
    return this.#with({ order: [...this.#s.order, [toExpr(e), "asc"]] });
  }

  /** `ORDER BY e DESC` (appends). */
  orderByDesc(e: ExprLike): Select<R> {
    return this.#with({ order: [...this.#s.order, [toExpr(e), "desc"]] });
  }

  /** `LIMIT n`. */
  limit(n: number): Select<R> {
    return this.#with({ limit: u32(n, "limit") });
  }

  /** `OFFSET n`. */
  offset(n: number): Select<R> {
    return this.#with({ offset: u32(n, "offset") });
  }

  /** `… UNION <other>` (distinct rows). One level only (the host's WIT records cannot nest). */
  union(other: Select<unknown>): Union<R> {
    return new Union(this, false, other);
  }

  /** `… UNION ALL <other>`. */
  unionAll(other: Select<unknown>): Union<R> {
    return new Union(this, true, other);
  }

  /** @internal The arena body. */
  body(): HostSelectBody {
    const s = this.#s;
    const l = new Lowerer();
    const columns = l.items(s.columns);
    const joins = s.joins.map((j) => ({
      kind: j.kind,
      table: j.table,
      alias: j.alias,
      on: l.pred(j.on),
    }));
    const f = combined(s.filters);
    const filter = f === undefined ? undefined : l.pred(f);
    const groupBy = s.groupBy.map((e) => l.expr(e));
    const having = s.having === undefined ? undefined : l.pred(s.having);
    const distinctOn = s.distinctOn.map((e) => l.expr(e));
    const order = s.order.map(([e, dir]) => ({ expr: l.expr(e), dir }));
    return {
      exprs: l.exprs,
      preds: l.preds,
      table: s.table,
      tableAlias: s.alias,
      columns,
      joins,
      filter,
      scope: undefined,
      groupBy,
      having,
      distinct: s.distinct,
      distinctOn,
      order,
      limit: s.limit,
      offset: s.offset,
    };
  }

  /** The host arena for this query. */
  lower(): HostSelectQuery {
    return { ...this.body(), union: undefined };
  }

  lowerSelect(): HostSelectQuery {
    return this.lower();
  }

  /** Run it and return the raw rows. */
  rows(db: OrmDatabase): Rows {
    return db.select(this);
  }

  /** Run it and decode every row. */
  fetch(db: OrmDatabase): R[] {
    return db.select(this).map(this.decoder);
  }

  /** Run it and decode the first row (`undefined` when there is none). */
  fetchOptional(db: OrmDatabase): R | undefined {
    const row = db.select(this).first();
    return row === undefined ? undefined : this.decoder(row);
  }

  /** Run it and decode the first row; no row is a `404` `HttpError`. */
  fetchOne(db: OrmDatabase): R {
    const r = this.fetchOptional(db);
    if (r === undefined) throw HttpError.notFound();
    return r;
  }
}

/** @internal A fresh select state. */
export function selectState(table: string): SelectState {
  return {
    table,
    alias: undefined,
    columns: [],
    joins: [],
    filters: [],
    groupBy: [],
    having: undefined,
    distinct: false,
    distinctOn: [],
    order: [],
    limit: undefined,
    offset: undefined,
  };
}

/** `SELECT … FROM table` (`SELECT *` until columns are chosen). */
export function select(table: string): Select {
  return new Select(selectState(table), objectRow);
}

/**
 * Prefer the caller's own-tenant rows over shared base rows: `ORDER BY is_own DESC` (appended —
 * put it first for base-vs-override reads). Needs `orm-own-pref` (a standalone function, so the
 * marker is in the bundle only when it is used).
 */
export function ownFirst<R>(q: Select<R>): Select<R> {
  return q.orderByDesc(isOwn());
}

/** `<select> UNION [ALL] <select>` — one level, each side tenant-scoped by the host on its own. */
export class Union<R = Record<string, unknown>> implements SelectStatement<R> {
  readonly #base: Select<R>;
  readonly #all: boolean;
  readonly #branch: Select<unknown>;

  /** @internal */
  constructor(base: Select<R>, all: boolean, branch: Select<unknown>) {
    this.#base = base;
    this.#all = all;
    this.#branch = branch;
  }

  /** @internal */
  get decoder(): Decoder<R> {
    return this.#base.decoder;
  }

  /** The host arena for this query. */
  lower(): HostSelectQuery {
    return { ...this.#base.body(), union: { all: this.#all, body: this.#branch.body() } };
  }

  lowerSelect(): HostSelectQuery {
    return this.lower();
  }

  /** Run it and return the raw rows. */
  rows(db: OrmDatabase): Rows {
    return db.select(this);
  }

  /** Run it and decode every row. */
  fetch(db: OrmDatabase): R[] {
    return db.select(this).map(this.decoder);
  }
}

/** One `(column, value)` cell. */
export type Cell = readonly [ColumnRef, ExprLike];

/** An `INSERT`. Immutable. */
export class Insert {
  readonly #table: string;
  readonly #rows: [string, Expr][][];
  readonly #conflict: [string[], [string, Expr][]] | undefined;
  readonly #returning: [Expr, string | undefined][];
  readonly #fromSelect: [string[], Select<unknown>] | undefined;

  /** @internal */
  constructor(
    table: string,
    rows: [string, Expr][][] = [],
    conflict: [string[], [string, Expr][]] | undefined = undefined,
    returning: [Expr, string | undefined][] = [],
    fromSelect: [string[], Select<unknown>] | undefined = undefined,
  ) {
    this.#table = table;
    this.#rows = rows;
    this.#conflict = conflict;
    this.#returning = returning;
    this.#fromSelect = fromSelect;
  }

  #copy(patch: {
    rows?: [string, Expr][][];
    conflict?: [string[], [string, Expr][]];
    returning?: [Expr, string | undefined][];
    fromSelect?: [string[], Select<unknown>];
  }): Insert {
    return new Insert(
      this.#table,
      patch.rows ?? this.#rows,
      patch.conflict ?? this.#conflict,
      patch.returning ?? this.#returning,
      patch.fromSelect ?? this.#fromSelect,
    );
  }

  /** Add one row from `(column, value)` cells — or from a plain `{ column: value }` object. */
  row(cells: Iterable<Cell> | Record<string, ExprLike>): Insert {
    const pairs: Cell[] =
      Symbol.iterator in Object(cells)
        ? [...(cells as Iterable<Cell>)]
        : Object.entries(cells as Record<string, ExprLike>);
    return this.#copy({
      rows: [...this.#rows, pairs.map(([c, v]) => [columnName(c), toExpr(v)] as [string, Expr])],
    });
  }

  /** Set one cell of the current (last) row, starting a row if there is none. */
  value(column: ColumnRef, value: ExprLike): Insert {
    const rows = this.#rows.length === 0 ? [[]] : this.#rows.map((r) => [...r]);
    (rows[rows.length - 1] as [string, Expr][]).push([columnName(column), toExpr(value)]);
    return this.#copy({ rows: rows as [string, Expr][][] });
  }

  /** @internal Add one row of literal cells (the typed layer's `insert(row)`). */
  pushRow(cells: [string, ValueLike][]): Insert {
    return this.#copy({
      rows: [
        ...this.#rows,
        cells.map(([c, v]) => [c, new Expr({ k: "literal", value: toValue(v) })] as [string, Expr]),
      ],
    });
  }

  /**
   * `ON CONFLICT (cols) DO UPDATE SET …` — use `excluded(col)` for the would-be-inserted value.
   * On MySQL this is `ON DUPLICATE KEY UPDATE`, which matches ANY unique key: under a tenant scope the host refuses it (`SqlError` kind `unsupported`) unless every unique key of the table is tenant-partitioned or the host can verify the table has no UPDATE trigger.
   */
  onConflictUpdate(conflictColumns: Iterable<ColumnRef>, set: Iterable<Cell>): Insert {
    return this.#copy({
      conflict: [
        [...conflictColumns].map(columnName),
        [...set].map(([c, v]) => [columnName(c), toExpr(v)] as [string, Expr]),
      ],
    });
  }

  /**
   * `ON CONFLICT (cols) DO NOTHING`.
   * On MySQL this is `ON DUPLICATE KEY UPDATE`, which matches ANY unique key: under a tenant scope the host refuses it (`SqlError` kind `unsupported`) unless every unique key of the table is tenant-partitioned or the host can verify the table has no UPDATE trigger.
   */
  onConflictDoNothing(conflictColumns: Iterable<ColumnRef>): Insert {
    return this.#copy({ conflict: [[...conflictColumns].map(columnName), []] });
  }

  /** `RETURNING …`. Not available on MySQL (no `RETURNING` clause): the host refuses the query (`SqlError` kind `unsupported`) — re-read the written rows with a `select`. */
  returning(items: Iterable<ExprLike>): Insert {
    return this.#copy({ returning: [...items].map((x) => [toExpr(x), undefined]) });
  }

  /** `INSERT INTO table (columns) SELECT …`. */
  fromSelect(columns: Iterable<ColumnRef>, source: Select<unknown>): Insert {
    return this.#copy({ fromSelect: [[...columns].map(columnName), source] });
  }

  /** The host arena for this statement. */
  lower(): HostInsertQuery {
    const l = new Lowerer();
    const rows = this.#rows.map((r) => ({ cells: l.assignments(r) }));
    const conflict =
      this.#conflict === undefined
        ? undefined
        : { conflictColumns: [...this.#conflict[0]], update: l.assignments(this.#conflict[1]) };
    const returning = l.items(this.#returning);
    const selectSource =
      this.#fromSelect === undefined
        ? undefined
        : { columns: [...this.#fromSelect[0]], source: this.#fromSelect[1].body() };
    return {
      exprs: l.exprs,
      table: this.#table,
      rows,
      conflict,
      scope: undefined,
      returning,
      selectSource,
    };
  }

  /** Run it; the number of rows inserted. */
  execute(db: OrmDatabase): number {
    return db.insert(this);
  }
}

/** `INSERT INTO table …`. */
export function insert(table: string): Insert {
  return new Insert(table);
}

/** An `UPDATE` without its (required) filter yet. */
export class UpdateBuilder {
  readonly #table: string;
  readonly #set: [string, Expr][];

  /** @internal */
  constructor(table: string, set: [string, Expr][] = []) {
    this.#table = table;
    this.#set = set;
  }

  /** `SET column = value`. */
  set(column: ColumnRef, value: ExprLike): UpdateBuilder {
    return new UpdateBuilder(this.#table, [...this.#set, [columnName(column), toExpr(value)]]);
  }

  /** `WHERE p` — the statement is now complete (an unbounded update is refused by the host). */
  filter(p: Pred): Update {
    return new Update(this.#table, this.#set, [p], []);
  }
}

/** `UPDATE table SET …` — finish with `.filter(…)`. */
export function update(table: string): UpdateBuilder {
  return new UpdateBuilder(table);
}

/** A complete `UPDATE … WHERE …`. */
export class Update {
  readonly #table: string;
  readonly #set: [string, Expr][];
  readonly #filters: Pred[];
  readonly #returning: [Expr, string | undefined][];

  /** @internal */
  constructor(
    table: string,
    set: [string, Expr][],
    filters: Pred[],
    returning: [Expr, string | undefined][],
  ) {
    this.#table = table;
    this.#set = set;
    this.#filters = filters;
    this.#returning = returning;
  }

  /** Another `SET column = value`. */
  set(column: ColumnRef, value: ExprLike): Update {
    return new Update(
      this.#table,
      [...this.#set, [columnName(column), toExpr(value)]],
      this.#filters,
      this.#returning,
    );
  }

  /** `AND p`. */
  filter(p: Pred): Update {
    return new Update(this.#table, this.#set, [...this.#filters, p], this.#returning);
  }

  /** `RETURNING …`. Not available on MySQL (no `RETURNING` clause): the host refuses the query (`SqlError` kind `unsupported`) — re-read the written rows with a `select`. */
  returning(items: Iterable<ExprLike>): Update {
    return new Update(
      this.#table,
      this.#set,
      this.#filters,
      [...items].map((x) => [toExpr(x), undefined]),
    );
  }

  /** The host arena for this statement. */
  lower(): HostUpdateQuery {
    const l = new Lowerer();
    const set = l.assignments(this.#set);
    const filter = l.pred(combined(this.#filters) as Pred);
    const returning = l.items(this.#returning);
    return {
      exprs: l.exprs,
      preds: l.preds,
      table: this.#table,
      set,
      filter,
      scope: undefined,
      returning,
    };
  }

  /** Run it; the number of rows updated. */
  execute(db: OrmDatabase): number {
    return db.update(this);
  }
}

/** A `DELETE` without its (required) filter yet. */
export class DeleteBuilder {
  readonly #table: string;

  /** @internal */
  constructor(table: string) {
    this.#table = table;
  }

  /** `WHERE p` — the statement is now complete (an unbounded delete is refused by the host). */
  filter(p: Pred): Delete {
    return new Delete(this.#table, [p], []);
  }
}

/** `DELETE FROM table` — finish with `.filter(…)`. */
export function deleteFrom(table: string): DeleteBuilder {
  return new DeleteBuilder(table);
}

/** A complete `DELETE … WHERE …`. */
export class Delete {
  readonly #table: string;
  readonly #filters: Pred[];
  readonly #returning: [Expr, string | undefined][];

  /** @internal */
  constructor(table: string, filters: Pred[], returning: [Expr, string | undefined][]) {
    this.#table = table;
    this.#filters = filters;
    this.#returning = returning;
  }

  /** `AND p`. */
  filter(p: Pred): Delete {
    return new Delete(this.#table, [...this.#filters, p], this.#returning);
  }

  /** `RETURNING …` (read the deleted rows with `executeReturning`). Not available on MySQL (no `RETURNING` clause): the host refuses the query (`SqlError` kind `unsupported`) — re-read the written rows with a `select`. */
  returning(items: Iterable<ExprLike>): Delete {
    return new Delete(
      this.#table,
      this.#filters,
      [...items].map((x) => [toExpr(x), undefined]),
    );
  }

  /** The host arena for this statement. */
  lower(): HostDeleteQuery {
    const l = new Lowerer();
    const filter = l.pred(combined(this.#filters) as Pred);
    const returning = l.items(this.#returning);
    return {
      exprs: l.exprs,
      preds: l.preds,
      table: this.#table,
      filter,
      scope: undefined,
      returning,
    };
  }

  /** Run it; the number of rows deleted. */
  execute(db: OrmDatabase): number {
    return db.delete(this);
  }

  /** Run it and return its `RETURNING` rows. */
  executeReturning(db: OrmDatabase): Rows {
    return db.deleteReturning(this);
  }
}

/**
 * A host-mediated derived-tenant insert: a row in `child` whose tenant is taken from the `parent`
 * row (reachable under the caller's scope) where `parent.<refColumn> = refValue`.
 */
export class AttachReference {
  readonly #child: string;
  readonly #parent: string;
  readonly #refColumn: string;
  readonly #refValue: Expr;
  readonly #set: [string, Expr][];

  /** @internal */
  constructor(
    child: string,
    parent: string,
    refColumn: string,
    refValue: Expr,
    set: [string, Expr][] = [],
  ) {
    this.#child = child;
    this.#parent = parent;
    this.#refColumn = refColumn;
    this.#refValue = refValue;
    this.#set = set;
  }

  /** A non-tenant column of the new child row. */
  set(column: ColumnRef, value: ExprLike): AttachReference {
    return new AttachReference(this.#child, this.#parent, this.#refColumn, this.#refValue, [
      ...this.#set,
      [columnName(column), toExpr(value)],
    ]);
  }

  /** The host arena for this statement. */
  lower(): HostAttachReferenceQuery {
    const l = new Lowerer();
    const set = l.assignments(this.#set);
    const refValue = l.expr(this.#refValue);
    return {
      exprs: l.exprs,
      child: this.#child,
      parent: this.#parent,
      refColumn: this.#refColumn,
      refValue,
      set,
    };
  }

  /** Run it; the number of child rows inserted (`0` when the parent is out of reach). */
  execute(db: OrmDatabase): number {
    return db.attachReference(this);
  }
}

/** Start an attach-reference insert. The reference value is a literal (the host refuses others). */
export function attachReference(
  child: string,
  parent: string,
  refColumn: string,
  refValue: ValueLike,
): AttachReference {
  return new AttachReference(
    child,
    parent,
    refColumn,
    new Expr({ k: "literal", value: toValue(refValue) }),
  );
}
