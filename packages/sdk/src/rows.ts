// Query results, decoded by COLUMN NAME (never by position): the `sql` and `orm` modules return
// `Rows`; `row.get("count")` reads the cell named `count`, whatever the select order.

import {
  asBigInt,
  asBlob,
  asBool,
  asFloat,
  asInt,
  asJson,
  asText,
  asTimestamp,
  DecodeError,
  fromValue,
  type Value,
} from "./value.js";

/** One result row: cells looked up by column name. */
export class Row {
  readonly #columns: readonly string[];
  readonly #cells: readonly Value[];

  constructor(columns: readonly string[], cells: readonly Value[]) {
    this.#columns = columns;
    this.#cells = cells;
  }

  /** The column names, in select order. */
  get columns(): readonly string[] {
    return this.#columns;
  }

  /** The raw cells, in select order. */
  get cells(): readonly Value[] {
    return this.#cells;
  }

  /** The raw cell named `column` (`undefined` when there is no such column). */
  value(column: string): Value | undefined {
    const i = this.#columns.indexOf(column);
    return i < 0 ? undefined : this.#cells[i];
  }

  #cell(column: string): Value {
    const v = this.value(column);
    if (v === undefined) throw new DecodeError(`no column named \`${column}\``);
    return v;
  }

  #typed<T>(column: string, f: (v: Value) => T, nullable: boolean): T | null {
    const v = this.#cell(column);
    if (nullable && v.tag === "null") return null;
    try {
      return f(v);
    } catch (e) {
      throw new DecodeError(`column \`${column}\`: ${(e as Error).message}`);
    }
  }

  /** The natural JavaScript value of the cell (see `fromValue`). */
  get(column: string): unknown {
    return fromValue(this.#cell(column));
  }

  /** An integer cell as a `number`. */
  int(column: string): number {
    return this.#typed(column, asInt, false) as number;
  }
  /** A nullable integer cell. */
  intOrNull(column: string): number | null {
    return this.#typed(column, asInt, true);
  }
  /** An integer cell as a `bigint`. */
  bigint(column: string): bigint {
    return this.#typed(column, asBigInt, false) as bigint;
  }
  /** A float cell (an integer cell converts). */
  float(column: string): number {
    return this.#typed(column, asFloat, false) as number;
  }
  /** A nullable float cell. */
  floatOrNull(column: string): number | null {
    return this.#typed(column, asFloat, true);
  }
  /** A text cell. */
  text(column: string): string {
    return this.#typed(column, asText, false) as string;
  }
  /** A nullable text cell. */
  textOrNull(column: string): string | null {
    return this.#typed(column, asText, true);
  }
  /** A boolean cell (`0`/`1` convert). */
  bool(column: string): boolean {
    return this.#typed(column, asBool, false) as boolean;
  }
  /** A blob cell. */
  blob(column: string): Uint8Array {
    return this.#typed(column, asBlob, false) as Uint8Array;
  }
  /** A JSON (or JSON-text) cell, parsed. */
  json<T = unknown>(column: string): T {
    return this.#typed(column, asJson, false) as T;
  }
  /** A timestamp cell (RFC 3339 text or Unix seconds) as a `Date`. */
  timestamp(column: string): Date {
    return this.#typed(column, asTimestamp, false) as Date;
  }

  /** Every cell's natural value, keyed by column name. */
  object(): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    this.#columns.forEach((c, i) => {
      out[c] = fromValue(this.#cells[i] as Value);
    });
    return out;
  }
}

/** The rows a query returned. */
export class Rows implements Iterable<Row> {
  readonly columns: readonly string[];
  readonly rows: readonly (readonly Value[])[];

  constructor(columns: readonly string[], rows: readonly (readonly Value[])[]) {
    this.columns = columns;
    this.rows = rows;
  }

  /** The host's `query-result` (`{ columns, rows: [{ values }] }`). */
  static fromHost(r: { columns: string[]; rows: { values: Value[] }[] }): Rows {
    return new Rows(
      r.columns,
      r.rows.map((row) => row.values),
    );
  }

  get length(): number {
    return this.rows.length;
  }

  *[Symbol.iterator](): Iterator<Row> {
    for (const cells of this.rows) yield new Row(this.columns, cells);
  }

  /** The first row, if any. */
  first(): Row | undefined {
    const cells = this.rows[0];
    return cells ? new Row(this.columns, cells) : undefined;
  }

  /** Every row decoded with `f`. */
  map<T>(f: (row: Row) => T): T[] {
    return [...this].map(f);
  }

  /** Every row as a plain object keyed by column name. */
  objects(): Record<string, unknown>[] {
    return this.map((r) => r.object());
  }
}
