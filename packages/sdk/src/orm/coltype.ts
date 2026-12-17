// A typed column's declaration (`t.*` in `./columns.ts`).

import type { Value } from "../value.js";

/** How a column kind binds and decodes. @internal */
export interface ColKind<T> {
  readonly kind: string;
  bind(v: T): Value;
  decode(v: Value): T;
}

/** A column's declaration inside `defineTable` (built with `t.*`). */
export class ColumnType<T, G extends boolean = false> {
  /** @internal */
  readonly k: ColKind<unknown>;
  /** @internal */
  readonly column: string | undefined;
  /** @internal */
  readonly isNullable: boolean;
  /** @internal */
  readonly isGenerated: boolean;
  declare readonly __type: T;
  declare readonly __generated: G;

  /** @internal */
  constructor(k: ColKind<unknown>, column?: string, nullable = false, generated = false) {
    this.k = k;
    this.column = column;
    this.isNullable = nullable;
    this.isGenerated = generated;
  }

  /** The column may be `NULL` (its JavaScript type becomes `T | null`). */
  nullable(): ColumnType<T | null, G> {
    return new ColumnType<T | null, G>(this.k, this.column, true, this.isGenerated);
  }

  /** The database generates it (an identity / default): `insert(row)` leaves it out. */
  generated(): ColumnType<T, true> {
    return new ColumnType<T, true>(this.k, this.column, this.isNullable, true);
  }
}
