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

declare module "boatramp:handlers/messaging-ephemeral" {
  export function publishEphemeral(topic: string, data: Uint8Array): number;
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

declare module "boatramp:handlers/run" {
  export class RunStream {
    next(): { runId: string; seq: bigint; kind: "progress" | "result" | "error" | "end" | "cancelled"; timestampMs: bigint; payload: Uint8Array } | undefined;
  }
  export function create(): string;
  export function emit(id: string, kind: "progress" | "result" | "error" | "end" | "cancelled", payload: Uint8Array): bigint;
  export function attach(id: string, afterSeq: bigint | undefined): RunStream;
  export function cancel(id: string): void;
  export function status(id: string): "active" | "ended" | "errored" | "cancelled";
}

declare module "boatramp:handlers/session" {
  export function send(payload: Uint8Array): bigint;
  export function checkpoint(snapshot: Uint8Array): void;
  export function close(reason: string): void;
  export function promoteConnection(
    host: string,
    port: number,
    tls: "plaintext" | "implicit-tls",
    sni: string | undefined,
    preamble: Uint8Array,
  ): void;
}

declare module "boatramp:handlers/tcp-connection-context" {
  export function security(): "plaintext" | "tls" | "starttls-pending";
  export function tlsActive(): boolean;
}

declare module "boatramp:handlers/tcp-egress" {
  import type { HostInput, HostOutput } from "./io.js";
  export class Connection {
    takeInput(): HostInput | undefined;
    takeOutput(): HostOutput | undefined;
    shutdownOutput(): void;
    startTls(sni: string, verify: "strict" | "opportunistic"): void;
  }
  export function connectTls(host: string, port: number, sni: string, verify: "strict" | "opportunistic"): Connection;
  export function connectPlaintext(host: string, port: number): Connection;
}

declare module "boatramp:handlers/dns-resolve" {
  export function resolveMx(domain: string): { preference: number; exchange: string }[];
  export function resolveAddr(host: string): string[];
  export function resolveTxt(name: string): string[];
}

declare module "boatramp:handlers/dns-publish" {
  type Svcb = { priority: number; target: string; params: { key: string; value: string }[] };
  export interface DnsRecord {
    name: string;
    ttl: number;
    data:
      | { tag: "a" | "aaaa" | "cname" | "ns" | "ptr"; val: string }
      | { tag: "txt"; val: string[] }
      | { tag: "mx"; val: { preference: number; exchange: string } }
      | { tag: "srv"; val: { priority: number; weight: number; port: number; target: string } }
      | { tag: "caa"; val: { flags: number; tag: "issue" | "issue-wild" | "iodef"; value: string } }
      | { tag: "https" | "svcb"; val: Svcb }
      | { tag: "tlsa"; val: { usage: number; selector: number; matching: number; data: string } };
  }
  export function registerZoneCredential(zoneRoot: string, provider: string, credential: { name: string; value: string }[]): void;
  export function unregisterZoneCredential(zoneRoot: string): void;
  export function upsert(rec: DnsRecord): void;
  function del(rec: DnsRecord): void;
  export { del as delete };
  export function upsertSet(records: DnsRecord[]): void;
}

declare module "boatramp:handlers/tenant-secrets" {
  export interface SecretMeta {
    name: string;
    createdAt: bigint;
    updatedAt: bigint;
    revision: number;
  }
  export function get(name: string): Uint8Array | undefined;
  export function set(name: string, value: Uint8Array): SecretMeta;
  function del(name: string): boolean;
  export { del as delete };
  export function list(): SecretMeta[];
}

declare module "boatramp:handlers/sealed-state" {
  export function mint(request: { pkce?: string; nonce?: string; ttlSeconds: bigint }): string;
}

declare module "boatramp:handlers/capability-minter" {
  export function mint(request: {
    targetTenant: string;
    publicSubset: string;
    appContext: [string, string][];
    ttlSeconds: bigint;
  }): string;
}

declare module "boatramp:handlers/blob-upload" {
  export function mint(request: {
    container: string;
    target: { key?: string; prefix?: string };
    perms: ("put" | "multipart")[];
    constraints: { maxBytes?: bigint; contentType?: string; requireSha256: boolean; createOnly: boolean };
    ttlSeconds: bigint;
  }):
    | {
        tag: "presigned-put";
        val: { url: string; method: string; requiredHeaders: [string, string][]; expiresAt: bigint; expiresInSecs: bigint };
      }
    | {
        tag: "temp-credentials";
        val: {
          accessKeyId: string;
          secret: string;
          sessionToken: string;
          endpoint: string;
          region: string;
          bucket: string;
          forcePathStyle: boolean;
          expiresAt: bigint;
          expiresInSecs: bigint;
          enforced: string[];
          advisory: string[];
        };
      };
}

declare module "boatramp:handlers/egress-register" {
  export function setEgress(hosts: string[]): void;
}

declare module "boatramp:handlers/admin" {
  export function domainAdd(site: string, host: string, method: string): { host: string; method: string; token: string };
  export function domainVerify(site: string, host: string): boolean;
  export function domainRemove(site: string, host: string): void;
  export function domainList(site: string): string[];
  export function emailSet(
    name: string,
    profile: {
      host?: string;
      port?: number;
      security?: string;
      username?: string;
      password?: string;
      from?: string;
      durable?: boolean;
      clearAuth: boolean;
    },
  ): void;
  export function emailDelete(name: string): void;
  export function emailList(): string[];
  export function siteConfigGet(site: string): string;
  export function siteConfigPut(site: string, config: string): void;
  export function secretSet(name: string, value: string): void;
  export function secretDelete(name: string): void;
  export function secretList(): string[];
}

declare module "boatramp:handlers/tenancy" {
  export function presentToken(token: string): void;
}
