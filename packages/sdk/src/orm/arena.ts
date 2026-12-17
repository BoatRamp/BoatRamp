// The `orm` wire form: the host's `boatramp:handlers/orm` records, one to one, in the shape the
// component bindings carry them (variants as `{ tag, val }`, enums as kebab strings, `option<T>`
// as `T | undefined`, records with camelCase fields, `u32` as `number`).
//
// `arenaJson(op)` serializes a lowered operation to the CROSS-LANGUAGE ARENA FORMAT — byte for
// byte what the Rust SDK's `serde_json::to_string(&arena::Op)` emits: kebab-case keys in the
// Rust struct field order, externally-tagged variants (`{"column":"x"}`, unit cases as a bare
// string: `"star"`), every field present with `null` for an absent option, floats spelled like
// serde_json (ryu: `1.0`, `1e16`, `1e-7`). The shared fixtures under
// `crates/boatramp-sdk/fixtures/orm/` carry it; both SDKs must produce identical bytes.

import type { Value } from "../value.js";

export type Agg = "count" | "sum" | "avg" | "min" | "max" | "count-distinct";
export type BinOp = "add" | "sub" | "mul" | "div" | "modulo";
export type ScalarFunc =
  | "lower-case"
  | "upper-case"
  | "length"
  | "trim"
  | "abs"
  | "round"
  | "coalesce"
  | "now";
export type CmpOp = "eq" | "ne" | "lt" | "le" | "gt" | "ge";
export type JoinKind = "inner" | "left-join";
export type Direction = "asc" | "desc";
export type DistanceMetric = "cosine" | "l2";

export type ExprNode =
  | { tag: "column"; val: string }
  | { tag: "literal"; val: Value }
  | { tag: "star" }
  | { tag: "aggregate"; val: { agg: Agg; arg: number } }
  | { tag: "binary"; val: { op: BinOp; left: number; right: number } }
  | { tag: "call"; val: { which: ScalarFunc; args: number[] } }
  | { tag: "json-extract"; val: { base: number; path: string[] } }
  | { tag: "distance"; val: { left: number; right: number; metric: DistanceMetric } }
  | { tag: "vector-literal"; val: string }
  | {
      tag: "related-aggregate";
      val: { agg: Agg; arg: string | undefined; table: string; filter: number };
    }
  | {
      tag: "case-expr";
      val: { branches: { when: number; then: number }[]; otherwise: number | undefined };
    }
  | { tag: "json-extract-dyn"; val: { left: number; right: number } }
  | { tag: "json-concat"; val: { left: number; right: number } }
  | { tag: "related-scalar"; val: { column: string; table: string; filter: number } }
  | { tag: "is-own" };

export type PredNode =
  | { tag: "conj"; val: number[] }
  | { tag: "disj"; val: number[] }
  | { tag: "negate"; val: number }
  | { tag: "compare"; val: { left: number; op: CmpOp; right: number } }
  | { tag: "between"; val: { expr: number; low: number; high: number; negated: boolean } }
  | { tag: "within"; val: { expr: number; values: number[]; negated: boolean } }
  | {
      tag: "matches";
      val: { expr: number; pattern: string; insensitive: boolean; negated: boolean };
    }
  | { tag: "is-null"; val: { expr: number; negated: boolean } }
  | {
      tag: "in-subquery";
      val: { expr: number; column: string; table: string; filter: number; negated: boolean };
    };

export interface SelectItem {
  expr: number;
  alias: string | undefined;
}
export interface OrderTerm {
  expr: number;
  dir: Direction;
}
export interface Join {
  kind: JoinKind;
  table: string;
  alias: string | undefined;
  on: number;
}
/** The host-injected tenant scope. The SDK never sets it (always `undefined`). */
export interface Scope {
  column: string;
  value: Value;
}
export interface Assignment {
  column: string;
  value: number;
}

export interface HostSelectBody {
  exprs: ExprNode[];
  preds: PredNode[];
  table: string;
  tableAlias: string | undefined;
  columns: SelectItem[];
  joins: Join[];
  filter: number | undefined;
  scope: Scope | undefined;
  groupBy: number[];
  having: number | undefined;
  distinct: boolean;
  distinctOn: number[];
  order: OrderTerm[];
  limit: number | undefined;
  offset: number | undefined;
}
export interface HostSelectQuery extends HostSelectBody {
  union: { all: boolean; body: HostSelectBody } | undefined;
}
export interface HostInsertQuery {
  exprs: ExprNode[];
  table: string;
  rows: { cells: Assignment[] }[];
  conflict: { conflictColumns: string[]; update: Assignment[] } | undefined;
  scope: Scope | undefined;
  returning: SelectItem[];
  selectSource: { columns: string[]; source: HostSelectBody } | undefined;
}
export interface HostUpdateQuery {
  exprs: ExprNode[];
  preds: PredNode[];
  table: string;
  set: Assignment[];
  filter: number;
  scope: Scope | undefined;
  returning: SelectItem[];
}
export interface HostDeleteQuery {
  exprs: ExprNode[];
  preds: PredNode[];
  table: string;
  filter: number;
  scope: Scope | undefined;
  returning: SelectItem[];
}
export interface HostAttachReferenceQuery {
  exprs: ExprNode[];
  child: string;
  parent: string;
  refColumn: string;
  refValue: number;
  set: Assignment[];
}

/** Any lowered `orm` operation, tagged by its database method (a fixture's `arena`). */
export type Op =
  | { op: "select"; query: HostSelectQuery }
  | { op: "insert"; query: HostInsertQuery }
  | { op: "update"; query: HostUpdateQuery }
  | { op: "delete"; query: HostDeleteQuery }
  | { op: "delete-returning"; query: HostDeleteQuery }
  | { op: "attach-reference"; query: HostAttachReferenceQuery }
  | { op: "promote"; query: string };

// ---- the cross-language arena JSON ---------------------------------------------------------------

/** A `f64` spelled exactly as serde_json (ryu) spells it. */
export function rustJsonFloat(n: number): string {
  if (!Number.isFinite(n)) return "null"; // serde_json writes a non-finite float as null
  if (n === 0) return Object.is(n, -0) ? "-0.0" : "0.0";
  const sign = n < 0 ? "-" : "";
  // Shortest round-trip digits (the same digit string ryu finds) + decimal exponent.
  const [mant, expText] = Math.abs(n).toExponential().split("e");
  const digits = (mant as string).replace(".", "");
  const len = digits.length;
  const e = Number(expText); // value = d.ddd × 10^e
  const kk = e + 1; // position of the decimal point relative to the digit string
  let body: string;
  if (len <= kk && kk <= 16) {
    body = `${digits}${"0".repeat(kk - len)}.0`;
  } else if (0 < kk && kk <= 16) {
    body = `${digits.slice(0, kk)}.${digits.slice(kk)}`;
  } else if (-5 < kk && kk <= 0) {
    body = `0.${"0".repeat(-kk)}${digits}`;
  } else if (len === 1) {
    body = `${digits}e${kk - 1}`;
  } else {
    body = `${digits[0]}.${digits.slice(1)}e${kk - 1}`;
  }
  return sign + body;
}

/** A `f64` spelled as Rust's `Display` spells it (no exponent: `1`, `0.5`, `0.0000001`). */
export function rustDisplayFloat(n: number): string {
  if (Number.isNaN(n)) return "NaN";
  if (!Number.isFinite(n)) return n > 0 ? "inf" : "-inf";
  if (n === 0) return Object.is(n, -0) ? "-0" : "0";
  const sign = n < 0 ? "-" : "";
  const [mant, expText] = Math.abs(n).toExponential().split("e");
  const digits = (mant as string).replace(".", "");
  const point = Number(expText) + 1;
  let body: string;
  if (point <= 0) body = `0.${"0".repeat(-point)}${digits}`;
  else if (point >= digits.length) body = digits + "0".repeat(point - digits.length);
  else body = `${digits.slice(0, point)}.${digits.slice(point)}`;
  return sign + body;
}

const str = (s: string): string => JSON.stringify(s);
const opt = <T>(v: T | undefined, f: (x: T) => string): string =>
  v === undefined || v === null ? "null" : f(v);
const list = <T>(xs: readonly T[], f: (x: T) => string): string => `[${xs.map(f).join(",")}]`;
const num = (n: number): string => String(n);
const obj = (fields: [string, string][]): string =>
  `{${fields.map(([k, v]) => `${str(k)}:${v}`).join(",")}}`;

function valueJson(v: Value): string {
  switch (v.tag) {
    case "null":
      return '"null"';
    case "boolean":
      return obj([["boolean", v.val ? "true" : "false"]]);
    case "integer":
      return obj([["integer", v.val.toString()]]);
    case "float":
      return obj([["float", rustJsonFloat(v.val)]]);
    case "text":
      return obj([["text", str(v.val)]]);
    case "blob":
      return obj([["blob", list([...v.val], num)]]);
    case "json":
      return obj([["json", str(v.val)]]);
  }
}

function exprJson(n: ExprNode): string {
  switch (n.tag) {
    case "column":
      return obj([["column", str(n.val)]]);
    case "literal":
      return obj([["literal", valueJson(n.val)]]);
    case "star":
      return '"star"';
    case "is-own":
      return '"is-own"';
    case "aggregate":
      return obj([["aggregate", obj([["agg", str(n.val.agg)], ["arg", num(n.val.arg)]])]]);
    case "binary":
      return obj([
        [
          "binary",
          obj([
            ["op", str(n.val.op)],
            ["left", num(n.val.left)],
            ["right", num(n.val.right)],
          ]),
        ],
      ]);
    case "call":
      return obj([["call", obj([["which", str(n.val.which)], ["args", list(n.val.args, num)]])]]);
    case "json-extract":
      return obj([
        ["json-extract", obj([["base", num(n.val.base)], ["path", list(n.val.path, str)]])],
      ]);
    case "distance":
      return obj([
        [
          "distance",
          obj([
            ["left", num(n.val.left)],
            ["right", num(n.val.right)],
            ["metric", str(n.val.metric)],
          ]),
        ],
      ]);
    case "vector-literal":
      return obj([["vector-literal", str(n.val)]]);
    case "related-aggregate":
      return obj([
        [
          "related-aggregate",
          obj([
            ["agg", str(n.val.agg)],
            ["arg", opt(n.val.arg, str)],
            ["table", str(n.val.table)],
            ["filter", num(n.val.filter)],
          ]),
        ],
      ]);
    case "case-expr":
      return obj([
        [
          "case-expr",
          obj([
            [
              "branches",
              list(n.val.branches, (b) =>
                obj([
                  ["when", num(b.when)],
                  ["then", num(b.then)],
                ]),
              ),
            ],
            ["otherwise", opt(n.val.otherwise, num)],
          ]),
        ],
      ]);
    case "json-extract-dyn":
    case "json-concat":
      return obj([
        [
          n.tag,
          obj([
            ["left", num(n.val.left)],
            ["right", num(n.val.right)],
          ]),
        ],
      ]);
    case "related-scalar":
      return obj([
        [
          "related-scalar",
          obj([
            ["column", str(n.val.column)],
            ["table", str(n.val.table)],
            ["filter", num(n.val.filter)],
          ]),
        ],
      ]);
  }
}

function predJson(n: PredNode): string {
  switch (n.tag) {
    case "conj":
    case "disj":
      return obj([[n.tag, list(n.val, num)]]);
    case "negate":
      return obj([["negate", num(n.val)]]);
    case "compare":
      return obj([
        [
          "compare",
          obj([
            ["left", num(n.val.left)],
            ["op", str(n.val.op)],
            ["right", num(n.val.right)],
          ]),
        ],
      ]);
    case "between":
      return obj([
        [
          "between",
          obj([
            ["expr", num(n.val.expr)],
            ["low", num(n.val.low)],
            ["high", num(n.val.high)],
            ["negated", String(n.val.negated)],
          ]),
        ],
      ]);
    case "within":
      return obj([
        [
          "within",
          obj([
            ["expr", num(n.val.expr)],
            ["values", list(n.val.values, num)],
            ["negated", String(n.val.negated)],
          ]),
        ],
      ]);
    case "matches":
      return obj([
        [
          "matches",
          obj([
            ["expr", num(n.val.expr)],
            ["pattern", str(n.val.pattern)],
            ["insensitive", String(n.val.insensitive)],
            ["negated", String(n.val.negated)],
          ]),
        ],
      ]);
    case "is-null":
      return obj([
        [
          "is-null",
          obj([
            ["expr", num(n.val.expr)],
            ["negated", String(n.val.negated)],
          ]),
        ],
      ]);
    case "in-subquery":
      return obj([
        [
          "in-subquery",
          obj([
            ["expr", num(n.val.expr)],
            ["column", str(n.val.column)],
            ["table", str(n.val.table)],
            ["filter", num(n.val.filter)],
            ["negated", String(n.val.negated)],
          ]),
        ],
      ]);
  }
}

const itemJson = (i: SelectItem): string =>
  obj([
    ["expr", num(i.expr)],
    ["alias", opt(i.alias, str)],
  ]);
const assignJson = (a: Assignment): string =>
  obj([
    ["column", str(a.column)],
    ["value", num(a.value)],
  ]);
const scopeJson = (s: Scope): string =>
  obj([
    ["column", str(s.column)],
    ["value", valueJson(s.value)],
  ]);

function bodyFields(b: HostSelectBody): [string, string][] {
  return [
    ["exprs", list(b.exprs, exprJson)],
    ["preds", list(b.preds, predJson)],
    ["table", str(b.table)],
    ["table-alias", opt(b.tableAlias, str)],
    ["columns", list(b.columns, itemJson)],
    [
      "joins",
      list(b.joins, (j) =>
        obj([
          ["kind", str(j.kind)],
          ["table", str(j.table)],
          ["alias", opt(j.alias, str)],
          ["on", num(j.on)],
        ]),
      ),
    ],
    ["filter", opt(b.filter, num)],
    ["scope", opt(b.scope, scopeJson)],
    ["group-by", list(b.groupBy, num)],
    ["having", opt(b.having, num)],
    ["distinct", String(b.distinct)],
    ["distinct-on", list(b.distinctOn, num)],
    [
      "order",
      list(b.order, (o) =>
        obj([
          ["expr", num(o.expr)],
          ["dir", str(o.dir)],
        ]),
      ),
    ],
    ["limit", opt(b.limit, num)],
    ["offset", opt(b.offset, num)],
  ];
}

const bodyJson = (b: HostSelectBody): string => obj(bodyFields(b));

function selectJson(q: HostSelectQuery): string {
  return obj([
    ...bodyFields(q),
    [
      "union",
      opt(q.union, (u) =>
        obj([
          ["all", String(u.all)],
          ["body", bodyJson(u.body)],
        ]),
      ),
    ],
  ]);
}

function insertJson(q: HostInsertQuery): string {
  return obj([
    ["exprs", list(q.exprs, exprJson)],
    ["table", str(q.table)],
    ["rows", list(q.rows, (r) => obj([["cells", list(r.cells, assignJson)]]))],
    [
      "conflict",
      opt(q.conflict, (c) =>
        obj([
          ["conflict-columns", list(c.conflictColumns, str)],
          ["update", list(c.update, assignJson)],
        ]),
      ),
    ],
    ["scope", opt(q.scope, scopeJson)],
    ["returning", list(q.returning, itemJson)],
    [
      "select-source",
      opt(q.selectSource, (s) =>
        obj([
          ["columns", list(s.columns, str)],
          ["source", bodyJson(s.source)],
        ]),
      ),
    ],
  ]);
}

function updateJson(q: HostUpdateQuery): string {
  return obj([
    ["exprs", list(q.exprs, exprJson)],
    ["preds", list(q.preds, predJson)],
    ["table", str(q.table)],
    ["set", list(q.set, assignJson)],
    ["filter", num(q.filter)],
    ["scope", opt(q.scope, scopeJson)],
    ["returning", list(q.returning, itemJson)],
  ]);
}

function deleteJson(q: HostDeleteQuery): string {
  return obj([
    ["exprs", list(q.exprs, exprJson)],
    ["preds", list(q.preds, predJson)],
    ["table", str(q.table)],
    ["filter", num(q.filter)],
    ["scope", opt(q.scope, scopeJson)],
    ["returning", list(q.returning, itemJson)],
  ]);
}

function attachJson(q: HostAttachReferenceQuery): string {
  return obj([
    ["exprs", list(q.exprs, exprJson)],
    ["child", str(q.child)],
    ["parent", str(q.parent)],
    ["ref-column", str(q.refColumn)],
    ["ref-value", num(q.refValue)],
    ["set", list(q.set, assignJson)],
  ]);
}

/** The cross-language arena JSON of a lowered operation (compact; serde_json byte-identical). */
export function arenaJson(op: Op): string {
  let query: string;
  switch (op.op) {
    case "select":
      query = selectJson(op.query);
      break;
    case "insert":
      query = insertJson(op.query);
      break;
    case "update":
      query = updateJson(op.query);
      break;
    case "delete":
    case "delete-returning":
      query = deleteJson(op.query);
      break;
    case "attach-reference":
      query = attachJson(op.query);
      break;
    case "promote":
      query = str(op.query);
      break;
  }
  return obj([
    ["op", str(op.op)],
    ["query", query],
  ]);
}
