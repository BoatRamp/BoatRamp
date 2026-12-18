// The slice of the host's import surface the SDK's own modules call, typed for the SDK's build.
// (Not emitted: no public type of the SDK mentions these modules. The full generated typings for
// every `boatramp:handlers/*` specifier ship under `types/` — `npm run guest-types`.)
// At build time `boatramp function build` keeps these specifiers EXTERNAL and derives the
// component's world from the ones that survive tree-shaking (plan §3.3, fallback B).

declare module "boatramp:handlers/sql-query" {
  import type { Value } from "./value.js";
  export interface QueryResult {
    columns: string[];
    rows: { values: Value[] }[];
  }
  export class Database {
    query(statement: string, params: Value[]): QueryResult;
    execute(statement: string, params: Value[]): bigint;
  }
  export function open(name: string): Database;
  export function openReadOnly(name: string): Database;
}

declare module "boatramp:handlers/orm" {
  import type { QueryResult } from "boatramp:handlers/sql-query";
  import type {
    HostAttachReferenceQuery,
    HostDeleteQuery,
    HostInsertQuery,
    HostSelectQuery,
    HostUpdateQuery,
  } from "./orm/arena.js";
  export class Database {
    select(q: HostSelectQuery): QueryResult;
    insert(q: HostInsertQuery): bigint;
    update(q: HostUpdateQuery): bigint;
    delete(q: HostDeleteQuery): bigint;
    deleteReturning(q: HostDeleteQuery): QueryResult;
    promote(table: string): bigint;
    attachReference(q: HostAttachReferenceQuery): bigint;
  }
  export function open(name: string): Database;
}

declare module "wasi:cli/environment@0.2.10" {
  export function getEnvironment(): [string, string][];
}

declare module "wasi:logging/logging" {
  export type Level = "trace" | "debug" | "info" | "warn" | "error" | "critical";
  export function log(level: Level, context: string, message: string): void;
}

declare module "wasi:random/random@0.2.10" {
  export function getRandomBytes(len: bigint): Uint8Array;
}

declare module "boatramp:handlers/tenancy" {
  export function currentPrincipal(): { tenant: string; persona: string | undefined } | undefined;
  export function currentPrincipalIssuer(): { issuer: string; trust: "single" | "multi" } | undefined;
}

declare module "boatramp:handlers/target-context" {
  export function get(): [string, string][];
}
