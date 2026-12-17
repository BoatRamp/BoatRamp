// Expressions and predicates (the untyped layer).
//
// `Expr` / `Pred` are opaque trees. A node that needs an optional host feature can only be built
// through a STANDALONE function that carries its usage marker (`relatedCount`/`relatedAgg`/
// `relatedScalar`/`inSubquery` → `orm-subquery`, `isOwn`/`ownFirst` → `orm-own-pref`,
// `countDistinct` → `count-distinct`, `distance`/`vecLiteral` → `orm-vector`) — never a class
// method, which a bundler cannot tree-shake — so the component's `requires` is derived from what
// it actually uses (plan §3.3, fallback B).

import {
  COUNT_DISTINCT,
  mark,
  ORM_OWN_PREF,
  ORM_SUBQUERY,
  ORM_VECTOR,
} from "../requires.js";
import { toValue, type Value, type ValueLike } from "../value.js";
import { rustDisplayFloat } from "./arena.js";
import type { Agg, BinOp, CmpOp, DistanceMetric, ScalarFunc } from "./arena.js";

/** @internal The expression tree. */
export type E =
  | { k: "column"; name: string }
  | { k: "literal"; value: Value }
  | { k: "star" }
  | { k: "aggregate"; agg: Agg; arg: Expr }
  | { k: "binary"; op: BinOp; left: Expr; right: Expr }
  | { k: "call"; which: ScalarFunc; args: Expr[] }
  | { k: "json"; base: Expr; path: string[] }
  | { k: "distance"; left: Expr; right: Expr; metric: DistanceMetric }
  | { k: "vector"; literal: string }
  | { k: "related-aggregate"; agg: Agg; arg: string | undefined; table: string; filter: Pred }
  | { k: "case"; branches: [Pred, Expr][]; otherwise: Expr | undefined }
  | { k: "json-dyn"; left: Expr; right: Expr }
  | { k: "json-concat"; left: Expr; right: Expr }
  | { k: "related-scalar"; column: string; table: string; filter: Pred }
  | { k: "is-own" };

/** @internal The predicate tree. */
export type P =
  | { k: "and"; preds: Pred[] }
  | { k: "or"; preds: Pred[] }
  | { k: "not"; pred: Pred }
  | { k: "cmp"; left: Expr; op: CmpOp; right: Expr }
  | { k: "between"; expr: Expr; low: Expr; high: Expr; negated: boolean }
  | { k: "in"; expr: Expr; values: Expr[]; negated: boolean }
  | { k: "like"; expr: Expr; pattern: string; insensitive: boolean; negated: boolean }
  | { k: "null"; expr: Expr; negated: boolean }
  | {
      k: "in-subquery";
      expr: Expr;
      column: string;
      table: string;
      filter: Pred;
      negated: boolean;
    };

/** Anything that names a column as an expression (a typed column implements it). */
export interface ToExpr {
  toExpr(): Expr;
}

/**
 * Anything usable where an expression is expected: an `Expr`, a typed column, or a plain value
 * (which becomes a BOUND literal — the host binds it as `?N`, never interpolated). A string is
 * a text literal, not a column: name a column with `col("name")`.
 */
export type ExprLike = Expr | ToExpr | ValueLike;

/** @internal */
export function toExpr(x: ExprLike): Expr {
  if (x instanceof Expr) return x;
  if (typeof x === "object" && x !== null && typeof (x as ToExpr).toExpr === "function") {
    return (x as ToExpr).toExpr();
  }
  return new Expr({ k: "literal", value: toValue(x as ValueLike) });
}

/** A boolean predicate. */
export class Pred {
  /** @internal */
  readonly p: P;

  /** @internal */
  constructor(p: P) {
    this.p = p;
  }

  /** `this AND other`. */
  and(other: Pred): Pred {
    return and(this, other);
  }

  /** `this OR other`. */
  or(other: Pred): Pred {
    return or(this, other);
  }

  /** `NOT this`. */
  not(): Pred {
    return not(this);
  }
}

/** A scalar expression. */
export class Expr {
  /** @internal */
  readonly e: E;

  /** @internal */
  constructor(e: E) {
    this.e = e;
  }

  toExpr(): Expr {
    return this;
  }

  #cmp(op: CmpOp, rhs: ExprLike): Pred {
    return new Pred({ k: "cmp", left: this, op, right: toExpr(rhs) });
  }

  /** `this = rhs`. */
  eq(rhs: ExprLike): Pred {
    return this.#cmp("eq", rhs);
  }
  /** `this <> rhs`. */
  ne(rhs: ExprLike): Pred {
    return this.#cmp("ne", rhs);
  }
  /** `this < rhs`. */
  lt(rhs: ExprLike): Pred {
    return this.#cmp("lt", rhs);
  }
  /** `this <= rhs`. */
  le(rhs: ExprLike): Pred {
    return this.#cmp("le", rhs);
  }
  /** `this > rhs`. */
  gt(rhs: ExprLike): Pred {
    return this.#cmp("gt", rhs);
  }
  /** `this >= rhs`. */
  ge(rhs: ExprLike): Pred {
    return this.#cmp("ge", rhs);
  }

  /** `this BETWEEN low AND high`. */
  between(low: ExprLike, high: ExprLike): Pred {
    return new Pred({
      k: "between",
      expr: this,
      low: toExpr(low),
      high: toExpr(high),
      negated: false,
    });
  }
  /** `this NOT BETWEEN low AND high`. */
  notBetween(low: ExprLike, high: ExprLike): Pred {
    return new Pred({
      k: "between",
      expr: this,
      low: toExpr(low),
      high: toExpr(high),
      negated: true,
    });
  }

  /** `this IN (v, …)`. */
  in(values: Iterable<ExprLike>): Pred {
    return new Pred({ k: "in", expr: this, values: [...values].map(toExpr), negated: false });
  }
  /** `this NOT IN (v, …)`. */
  notIn(values: Iterable<ExprLike>): Pred {
    return new Pred({ k: "in", expr: this, values: [...values].map(toExpr), negated: true });
  }

  #like(pattern: string, insensitive: boolean, negated: boolean): Pred {
    return new Pred({ k: "like", expr: this, pattern, insensitive, negated });
  }
  /** `this LIKE pattern` (the pattern is bound, never interpolated). */
  like(pattern: string): Pred {
    return this.#like(pattern, false, false);
  }
  /** `this NOT LIKE pattern`. */
  notLike(pattern: string): Pred {
    return this.#like(pattern, false, true);
  }
  /** Case-insensitive `LIKE` (`ILIKE` on Postgres, `lower(…) LIKE lower(…)` elsewhere). */
  ilike(pattern: string): Pred {
    return this.#like(pattern, true, false);
  }
  /** Case-insensitive `NOT LIKE`. */
  notIlike(pattern: string): Pred {
    return this.#like(pattern, true, true);
  }

  /** `this IS NULL`. */
  isNull(): Pred {
    return new Pred({ k: "null", expr: this, negated: false });
  }
  /** `this IS NOT NULL`. */
  isNotNull(): Pred {
    return new Pred({ k: "null", expr: this, negated: true });
  }

  /** The JSON value at `path` (`$.a.b` / `#>>'{a,b}'`), as text. */
  json(path: Iterable<string>): Expr {
    return new Expr({ k: "json", base: this, path: [...path] });
  }
  /** The JSON value at a computed key (`this ->> key`; Postgres + SQLite). */
  jsonKey(key: ExprLike): Expr {
    return new Expr({ k: "json-dyn", left: this, right: toExpr(key) });
  }
  /** JSON concatenation (`this || other`; Postgres-only `jsonb`). */
  jsonConcat(other: ExprLike): Expr {
    return new Expr({ k: "json-concat", left: this, right: toExpr(other) });
  }

  #call(which: ScalarFunc): Expr {
    return new Expr({ k: "call", which, args: [this] });
  }
  /** `lower(this)`. */
  lower(): Expr {
    return this.#call("lower-case");
  }
  /** `upper(this)`. */
  upper(): Expr {
    return this.#call("upper-case");
  }
  /** The length of `this`. */
  length(): Expr {
    return this.#call("length");
  }
  /** `trim(this)`. */
  trim(): Expr {
    return this.#call("trim");
  }
  /** `abs(this)`. */
  abs(): Expr {
    return this.#call("abs");
  }
  /** `round(this)`. */
  round(): Expr {
    return this.#call("round");
  }

  #bin(op: BinOp, rhs: ExprLike): Expr {
    return new Expr({ k: "binary", op, left: this, right: toExpr(rhs) });
  }
  /** `this + rhs`. */
  add(rhs: ExprLike): Expr {
    return this.#bin("add", rhs);
  }
  /** `this - rhs`. */
  sub(rhs: ExprLike): Expr {
    return this.#bin("sub", rhs);
  }
  /** `this * rhs`. */
  mul(rhs: ExprLike): Expr {
    return this.#bin("mul", rhs);
  }
  /** `this / rhs`. */
  div(rhs: ExprLike): Expr {
    return this.#bin("div", rhs);
  }
  /** `this % rhs`. */
  mod(rhs: ExprLike): Expr {
    return this.#bin("modulo", rhs);
  }
}

/** A column reference (`"name"` or `"table.name"`). */
export function col(name: string): Expr {
  return new Expr({ k: "column", name });
}

/** A bound literal value. */
export function val(v: ValueLike): Expr {
  return new Expr({ k: "literal", value: toValue(v) });
}

/** `*` (only valid as the `count` argument; see `countStar`). */
export function star(): Expr {
  return new Expr({ k: "star" });
}

function agg(a: Agg, e: ExprLike): Expr {
  return new Expr({ k: "aggregate", agg: a, arg: toExpr(e) });
}

/** `count(e)`. */
export function count(e: ExprLike): Expr {
  return agg("count", e);
}
/** `count(*)`. */
export function countStar(): Expr {
  return agg("count", star());
}
/** `sum(e)`. */
export function sum(e: ExprLike): Expr {
  return agg("sum", e);
}
/** `avg(e)`. */
export function avg(e: ExprLike): Expr {
  return agg("avg", e);
}
/** `min(e)`. */
export function min(e: ExprLike): Expr {
  return agg("min", e);
}
/** `max(e)`. */
export function max(e: ExprLike): Expr {
  return agg("max", e);
}

/** `count(DISTINCT e)`. Needs the host's `count-distinct` feature (derived automatically). */
export function countDistinct(e: ExprLike): Expr {
  mark(COUNT_DISTINCT);
  return agg("count-distinct", e);
}

/** `coalesce(a, b, …)`. */
export function coalesce(...args: ExprLike[]): Expr {
  return new Expr({ k: "call", which: "coalesce", args: args.map(toExpr) });
}

/** The current timestamp (`now()` / `CURRENT_TIMESTAMP`, per dialect). */
export function now(): Expr {
  return new Expr({ k: "call", which: "now", args: [] });
}

/** A pgvector literal (`'[a,b,c]'::vector`, Postgres-only). Needs `orm-vector`. */
export function vecLiteral(components: Iterable<number>): Expr {
  mark(ORM_VECTOR);
  return new Expr({ k: "vector", literal: `[${[...components].map(rustDisplayFloat).join(",")}]` });
}

/** The pgvector distance (`<=>` cosine / `<->` L2, Postgres-only). Needs `orm-vector`. */
export function distance(left: ExprLike, right: ExprLike, metric: DistanceMetric): Expr {
  mark(ORM_VECTOR);
  return new Expr({ k: "distance", left: toExpr(left), right: toExpr(right), metric });
}

/**
 * A host-resolved "is this row the caller's own tenant?" `0`/`1` rank — order by it descending
 * to prefer the caller's own rows over shared base rows (see `ownFirst`). Needs `orm-own-pref`.
 */
export function isOwn(): Expr {
  mark(ORM_OWN_PREF);
  return new Expr({ k: "is-own" });
}

/** The aggregate of a correlated roll-up (`relatedAgg`). */
export type RelAgg = "count" | "sum" | "avg" | "min" | "max";

function related(a: Agg, arg: string | undefined, table: string, filter: Pred): Expr {
  mark(ORM_SUBQUERY);
  return new Expr({ k: "related-aggregate", agg: a, arg, table, filter });
}

/** A correlated count: `(SELECT count(*) FROM table WHERE filter)`. Needs `orm-subquery`. */
export function relatedCount(table: string, filter: Pred): Expr {
  return related("count", undefined, table, filter);
}

/** A correlated roll-up: `(SELECT agg(column) FROM table WHERE filter)`. Needs `orm-subquery`. */
export function relatedAgg(a: RelAgg, column: string, table: string, filter: Pred): Expr {
  return related(a, column, table, filter);
}

/** `(SELECT count(DISTINCT column) FROM table WHERE filter)`. Needs `orm-subquery` + `count-distinct`. */
export function relatedCountDistinct(column: string, table: string, filter: Pred): Expr {
  mark(COUNT_DISTINCT);
  return related("count-distinct", column, table, filter);
}

/** A scalar subquery: `(SELECT column FROM table WHERE filter)`. Needs `orm-subquery`. */
export function relatedScalar(column: string, table: string, filter: Pred): Expr {
  mark(ORM_SUBQUERY);
  return new Expr({ k: "related-scalar", column, table, filter });
}

/** `expr IN (SELECT column FROM table WHERE filter)`. Needs `orm-subquery`. */
export function inSubquery(expr: ExprLike, column: string, table: string, filter: Pred): Pred {
  mark(ORM_SUBQUERY);
  return new Pred({ k: "in-subquery", expr: toExpr(expr), column, table, filter, negated: false });
}

/** `expr NOT IN (SELECT column FROM table WHERE filter)`. Needs `orm-subquery`. */
export function notInSubquery(expr: ExprLike, column: string, table: string, filter: Pred): Pred {
  mark(ORM_SUBQUERY);
  return new Pred({ k: "in-subquery", expr: toExpr(expr), column, table, filter, negated: true });
}

/** A `CASE` expression under construction (at least one branch). */
export class Case implements ToExpr {
  readonly #branches: [Pred, Expr][];

  /** @internal */
  constructor(branches: [Pred, Expr][]) {
    this.#branches = branches;
  }

  /** Another `WHEN … THEN …` branch. */
  when(when: Pred, then: ExprLike): Case {
    return new Case([...this.#branches, [when, toExpr(then)]]);
  }

  /** `ELSE otherwise END`. */
  otherwise(otherwise: ExprLike): Expr {
    return new Expr({ k: "case", branches: this.#branches, otherwise: toExpr(otherwise) });
  }

  /** `END` with no `ELSE` (a non-matching row yields `NULL`). */
  end(): Expr {
    return new Expr({ k: "case", branches: this.#branches, otherwise: undefined });
  }

  toExpr(): Expr {
    return this.end();
  }
}

/** Start a `CASE WHEN … THEN … [ELSE …] END`. */
export function caseWhen(when: Pred, then: ExprLike): Case {
  return new Case([[when, toExpr(then)]]);
}

/** `AND` of every predicate (an empty list is `TRUE`). */
export function and(...preds: Pred[]): Pred {
  return new Pred({ k: "and", preds });
}

/** `OR` of every predicate (an empty list is `FALSE`). */
export function or(...preds: Pred[]): Pred {
  return new Pred({ k: "or", preds });
}

/** `NOT p`. */
export function not(p: Pred): Pred {
  return new Pred({ k: "not", pred: p });
}
