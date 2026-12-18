// The shared state behind every host-import stub: what the SDK called, and what to answer.
import type { Value } from "../../src/value.js";

export interface QueryResult {
  columns: string[];
  rows: { values: Value[] }[];
}

/** A host error, thrown the way the component bindings throw a failed `result`. */
export class HostError extends Error {
  payload: unknown;
  constructor(payload: unknown) {
    super("host error (see payload)");
    this.payload = payload;
  }
}

export const host = {
  calls: [] as { iface: string; fn: string; args: unknown[] }[],
  /** Queue of answers for row-returning calls (`query`, `select`, `delete-returning`). */
  results: [] as (QueryResult | HostError)[],
  /** Queue of answers for count-returning calls (`execute`, `insert`, …). */
  counts: [] as (bigint | HostError)[],
  env: [] as [string, string][],
  principal: undefined as { tenant: string; persona: string | undefined } | undefined,
  principalIssuer: undefined as { issuer: string; trust: "single" | "multi" } | undefined,
  target: [] as [string, string][],
  reset(): void {
    this.calls = [];
    this.results = [];
    this.counts = [];
    this.env = [];
    this.principal = undefined;
    this.principalIssuer = undefined;
    this.target = [];
  },
  record(iface: string, fn: string, args: unknown[]): void {
    this.calls.push({ iface, fn, args });
  },
  nextResult(): QueryResult {
    const r = this.results.shift() ?? { columns: [], rows: [] };
    if (r instanceof HostError) throw r;
    return r;
  },
  nextCount(): bigint {
    const r = this.counts.shift() ?? 0n;
    if (r instanceof HostError) throw r;
    return r;
  },
};
