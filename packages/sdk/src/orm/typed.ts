// The typed layer: `defineTable` tables with typed columns.
//
//   import * as t from "@boatramp/sdk/columns";
//   import { defineTable } from "@boatramp/sdk/orm";
//   const Orders = defineTable("orders", {
//     id: t.int().generated(),
//     customer: t.text(),
//     total: t.float(),
//     status: t.text(),
//     meta: t.json<{ notes?: string }>().nullable(),
//     createdAt: t.timestamp("created_at"),
//   });
//   const open = Orders.select().filter(Orders.status.eq("open")).fetch(db); // RowOf<typeof Orders>[]
//   Orders.status.eq(3);                       // a type error: status is text
//   Orders.insert({ customer: "ada", total: 9.5, status: "open", meta: null, createdAt: new Date() })
//     .execute(db);
//
// A column's type also fixes how a JavaScript operand is bound: `Orders.total.eq(3)` binds the
// float `3.0` (as the Rust SDK's `Col<f64>` does), a `t.json` column binds a JSON document.

import type { Row } from "../rows.js";
import { DecodeError, NULL, type Value } from "../value.js";
import { ColumnType } from "./coltype.js";
import { col, Expr, type Pred, type ToExpr } from "./expr.js";
import { deleteFrom, type Delete, Insert, Select, selectState, UpdateBuilder } from "./query.js";

export { ColumnType } from "./coltype.js";

/** A value or expression of a typed column's type. */
export type Operand<T> = T | Col<T> | Expr;

/** A typed column: comparisons take operands of its type only. */
export class Col<T> implements ToExpr {
  readonly name: string;
  readonly #type: ColumnType<T, boolean>;

  /** @internal */
  constructor(name: string, type: ColumnType<T, boolean>) {
    this.name = name;
    this.#type = type;
  }

  /** @internal Bind a JavaScript value of the column's type. */
  bind(v: T): Value {
    if (v === null || v === undefined) {
      if (!this.#type.isNullable) throw new TypeError(`column ${this.name} is not nullable`);
      return NULL;
    }
    return this.#type.k.bind(v);
  }

  /** @internal Decode a cell of this column. */
  decode(v: Value): T {
    if (v.tag === "null" && this.#type.isNullable) return null as T;
    return this.#type.k.decode(v) as T;
  }

  /** @internal */
  get generated(): boolean {
    return this.#type.isGenerated;
  }

  #op(v: Operand<T>): Expr {
    if (v instanceof Expr) return v;
    if (v instanceof Col) return v.toExpr();
    return new Expr({ k: "literal", value: this.bind(v as T) });
  }

  toExpr(): Expr {
    return col(this.name);
  }

  /** `col = v`. */
  eq(v: Operand<T>): Pred {
    return this.toExpr().eq(this.#op(v));
  }
  /** `col <> v`. */
  ne(v: Operand<T>): Pred {
    return this.toExpr().ne(this.#op(v));
  }
  /** `col < v`. */
  lt(v: Operand<T>): Pred {
    return this.toExpr().lt(this.#op(v));
  }
  /** `col <= v`. */
  le(v: Operand<T>): Pred {
    return this.toExpr().le(this.#op(v));
  }
  /** `col > v`. */
  gt(v: Operand<T>): Pred {
    return this.toExpr().gt(this.#op(v));
  }
  /** `col >= v`. */
  ge(v: Operand<T>): Pred {
    return this.toExpr().ge(this.#op(v));
  }
  /** `col BETWEEN low AND high`. */
  between(low: Operand<T>, high: Operand<T>): Pred {
    return this.toExpr().between(this.#op(low), this.#op(high));
  }
  /** `col IN (…)`. */
  in(values: Iterable<Operand<T>>): Pred {
    return this.toExpr().in([...values].map((v) => this.#op(v)));
  }
  /** `col NOT IN (…)`. */
  notIn(values: Iterable<Operand<T>>): Pred {
    return this.toExpr().notIn([...values].map((v) => this.#op(v)));
  }
  /** `col IS NULL`. */
  isNull(): Pred {
    return this.toExpr().isNull();
  }
  /** `col IS NOT NULL`. */
  isNotNull(): Pred {
    return this.toExpr().isNotNull();
  }
  /** `col LIKE pattern` (text columns). */
  like(this: Col<string> | Col<string | null>, pattern: string): Pred {
    return this.toExpr().like(pattern);
  }
  /** Case-insensitive `LIKE` (text columns). */
  ilike(this: Col<string> | Col<string | null>, pattern: string): Pred {
    return this.toExpr().ilike(pattern);
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Shape = Record<string, ColumnType<any, boolean>>;
type TypeOf<C> = C extends ColumnType<infer T, boolean> ? T : never;
type RowShape<S extends Shape> = { [K in keyof S]: TypeOf<S[K]> };

/** The row type of a table definition. */
export type RowOf<X> = X extends TableApi<infer S> ? RowShape<S> : never;

type GeneratedKeys<S extends Shape> = {
  [K in keyof S]: S[K] extends ColumnType<unknown, true> ? K : never;
}[keyof S];

/** The row `insert` takes: every column (a generated one may be omitted and is never written). */
export type InsertOf<S extends Shape> = { [K in GeneratedKeys<S>]?: TypeOf<S[K]> } & {
  [K in Exclude<keyof S, GeneratedKeys<S>>]: TypeOf<S[K]>;
};

const RESERVED = new Set([
  "name",
  "columns",
  "c",
  "select",
  "insert",
  "insertMany",
  "update",
  "delete",
  "decode",
  "shape",
]);

/** A typed table (`defineTable`). Its columns are `table.c.<key>` — and `table.<key>` too. */
export interface TableApi<S extends Shape> {
  /** The table name. */
  readonly name: string;
  /** The SQL column names, in definition order. */
  readonly columns: readonly string[];
  /** The typed columns by key. */
  readonly c: { readonly [K in keyof S]: Col<TypeOf<S[K]>> };
  /** `SELECT <every column> FROM <table>`, decoding into the row type. */
  select(): Select<{ [K in keyof S]: TypeOf<S[K]> }>;
  /** `INSERT INTO <table> (…) VALUES (…)` for one row (every non-generated column). */
  insert(row: InsertOf<S>): Insert;
  /** One multi-row `INSERT`. */
  insertMany(rows: Iterable<InsertOf<S>>): Insert;
  /** `UPDATE <table> SET …` (finish with `.filter(…)`). */
  update(): UpdateBuilder;
  /** `DELETE FROM <table> WHERE p`. */
  delete(filter: Pred): Delete;
  /** Decode one result row into the row type (by column name). */
  decode(row: Row): { [K in keyof S]: TypeOf<S[K]> };
}

/** A typed table: the API plus its columns as properties (where they do not clash). */
export type Table<S extends Shape> = TableApi<S> & {
  readonly [K in Exclude<keyof S, keyof TableApi<S>>]: Col<
    TypeOf<S[K]>
  >;
};

/** Define a typed table. */
export function defineTable<S extends Shape>(name: string, shape: S): Table<S> {
  type R = RowShape<S>;
  const keys = Object.keys(shape) as (keyof S & string)[];
  const cols = {} as Record<string, Col<unknown>>;
  for (const k of keys) {
    const ty = shape[k] as ColumnType<unknown, boolean>;
    cols[k] = new Col(ty.column ?? k, ty);
  }
  const columnNames = keys.map((k) => (cols[k] as Col<unknown>).name);
  const decode = (row: Row): R => {
    const out = {} as Record<string, unknown>;
    for (const k of keys) {
      const c = cols[k] as Col<unknown>;
      const v = row.value(c.name);
      if (v === undefined) throw new DecodeError(`no column named \`${c.name}\``);
      try {
        out[k] = c.decode(v);
      } catch (e) {
        throw new DecodeError(`column \`${c.name}\`: ${(e as Error).message}`);
      }
    }
    return out as R;
  };
  const cells = (row: InsertOf<S>): [string, Value][] =>
    keys
      .filter((k) => !(cols[k] as Col<unknown>).generated)
      .map((k) => {
        const c = cols[k] as Col<unknown>;
        return [c.name, c.bind((row as Record<string, unknown>)[k] ?? null)];
      });
  const api: TableApi<S> = {
    name,
    columns: columnNames,
    c: cols as TableApi<S>["c"],
    select: () =>
      new Select<R>(selectState(name), decode).columns(columnNames.map((n) => col(n))),
    insert: (row) => new Insert(name).pushRow(cells(row)),
    insertMany: (rows) => [...rows].reduce((q, r) => q.pushRow(cells(r)), new Insert(name)),
    update: () => new UpdateBuilder(name),
    delete: (filter) => deleteFrom(name).filter(filter),
    decode,
  };
  const table = { ...api } as Record<string, unknown>;
  for (const k of keys) if (!RESERVED.has(k)) table[k] = cols[k];
  return Object.freeze(table) as Table<S>;
}
