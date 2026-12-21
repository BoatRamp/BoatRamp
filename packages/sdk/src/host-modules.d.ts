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

declare module "boatramp:handlers/migrate-ddl" {
  export function exec(script: string): void;
  export function execBatch(scripts: string[]): void;
  export function query(sql: string): string;
}

declare module "boatramp:handlers/messaging-producer" {
  export function publish(topic: string, data: Uint8Array): void;
  export function publishBatch(messages: { topic: string; data: Uint8Array }[]): void;
  export function publishDelayed(topic: string, data: Uint8Array, delayMs: bigint): void;
  export function publishWithTtl(topic: string, data: Uint8Array, ttlMs: bigint): void;
  export function publishWithPriority(topic: string, data: Uint8Array, priority: number): void;
}

declare module "boatramp:handlers/messaging-stats" {
  export function get(topic: string): { deadLetterCount: bigint; backlog: bigint; inFlight: bigint };
  export function groups(topic: string): { group: string; inFlight: bigint; lag: bigint }[];
}

declare module "wasi:keyvalue/store@0.2.0-draft" {
  export class Bucket {
    get(key: string): Uint8Array | undefined;
    set(key: string, value: Uint8Array): void;
    delete(key: string): void;
    exists(key: string): boolean;
    listKeys(cursor: bigint | undefined): { keys: string[]; cursor?: bigint };
  }
  export function open(identifier: string): Bucket;
}

declare module "wasi:keyvalue/atomics@0.2.0-draft" {
  import type { Bucket } from "wasi:keyvalue/store@0.2.0-draft";
  export function increment(bucket: Bucket, key: string, delta: bigint): bigint;
}

declare module "wasi:keyvalue/batch@0.2.0-draft" {
  import type { Bucket } from "wasi:keyvalue/store@0.2.0-draft";
  export function getMany(bucket: Bucket, keys: string[]): ([string, Uint8Array] | undefined)[];
  export function setMany(bucket: Bucket, keyValues: [string, Uint8Array][]): void;
  export function deleteMany(bucket: Bucket, keys: string[]): void;
}

declare module "wasi:blobstore/types@0.2.0-draft" {
  export interface OutputStream {
    blockingWriteAndFlush(contents: Uint8Array): void;
    [Symbol.dispose]?(): void;
  }
  export class IncomingValue {
    static incomingValueConsumeSync(value: IncomingValue): Uint8Array;
    size(): bigint;
  }
  export class OutgoingValue {
    static newOutgoingValue(): OutgoingValue;
    outgoingValueWriteBody(): OutputStream;
    static finish(value: OutgoingValue): void;
  }
}

declare module "wasi:blobstore/container@0.2.0-draft" {
  import type { IncomingValue, OutgoingValue } from "wasi:blobstore/types@0.2.0-draft";
  export class StreamObjectNames {
    readStreamObjectNames(len: bigint): [string[], boolean];
  }
  export class Container {
    name(): string;
    info(): { name: string; createdAt: bigint };
    getData(name: string, start: bigint, end: bigint): IncomingValue;
    writeData(name: string, data: OutgoingValue): void;
    listObjects(): StreamObjectNames;
    deleteObject(name: string): void;
    deleteObjects(names: string[]): void;
    hasObject(name: string): boolean;
    objectInfo(name: string): { name: string; container: string; createdAt: bigint; size: bigint };
    clear(): void;
  }
}

declare module "wasi:blobstore/blobstore@0.2.0-draft" {
  import type { Container } from "wasi:blobstore/container@0.2.0-draft";
  export function createContainer(name: string): Container;
  export function getContainer(name: string): Container;
  export function deleteContainer(name: string): void;
  export function containerExists(name: string): boolean;
  export function copyObject(src: { container: string; object: string }, dest: { container: string; object: string }): void;
  export function moveObject(src: { container: string; object: string }, dest: { container: string; object: string }): void;
}

declare module "boatramp:handlers/blob-list" {
  export function listPage(
    container: string,
    prefix: string | undefined,
    after: string | undefined,
    limit: number,
  ): { names: string[]; cursor?: string };
}

declare module "boatramp:handlers/http-egress" {
  export function emitHttpDynamic(
    host: string,
    port: number,
    request: { method: string; path: string; headers: { name: string; value: string }[]; body: Uint8Array },
  ): { status: number; headers: { name: string; value: string }[]; body: Uint8Array };
}

declare module "boatramp:handlers/email-sender" {
  export function send(message: {
    profile?: string;
    to: string[];
    cc: string[];
    bcc: string[];
    from?: string;
    replyTo?: string;
    subject: string;
    text?: string;
    html?: string;
    durable?: boolean;
  }): void;
}

declare module "boatramp:handlers/invoke" {
  export interface InvokeRequest {
    method: string;
    path: string;
    headers: { name: string; value: Uint8Array }[];
    body: Uint8Array;
  }
  export class IncomingResponse {
    status(): number;
    headers(): { name: string; value: Uint8Array }[];
    read(max: bigint): Uint8Array;
  }
  export function invoke(
    target: string,
    request: InvokeRequest,
  ): { status: number; headers: { name: string; value: Uint8Array }[]; body: Uint8Array };
  export function invokeStreaming(target: string, request: InvokeRequest): IncomingResponse;
}

declare module "boatramp:handlers/graphql" {
  export function run(request: {
    query: string;
    variables: string;
    operationName?: string;
    authorization?: string;
  }): Uint8Array;
  export function runPersisted(hash: string, variables: string, authorization: string | undefined): Uint8Array;
}
